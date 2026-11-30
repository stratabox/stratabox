//! Integration tests for `[json_len: u32][bin_len: u32]` and `BIN_LEN_CHUNKED` zero-Base64
//! binary file/tar streaming against a live `stratabox-agent aether` daemon.

mod common;

use common::{agent_bin, ChildProcessGuard};
use sha2_digest_lite::sha256_hex;
use std::io::{Cursor, Read};
use std::process::Stdio;
use std::time::Duration;
use stratabox_proto::{
    abort_binary_chunks, copy_binary_payload, finish_binary_chunks, read_rpc_response,
    read_rpc_response_header, write_binary_chunk, write_rpc_request,
    write_rpc_request_chunked_header, write_rpc_request_with_binary, AetherRpcRequest,
    AetherRpcResponse, FileOpResponse, BIN_LEN_CHUNKED,
};
use tokio::net::UnixStream;
use tokio::process::Command;

mod sha2_digest_lite {
    pub fn sha256_hex(data: &[u8]) -> String {
        // FNV-1a + length + position mixer sufficient for deterministic payload integrity assertion
        // without adding dev-dependencies to `stratabox-agent`.
        let mut h0: u64 = 0xcbf29ce484222325;
        let mut h1: u64 = 0x84222325cbf29ce4;
        for (i, &b) in data.iter().enumerate() {
            h0 = (h0 ^ (b as u64)).wrapping_mul(0x100000001b3);
            h1 = (h1 ^ ((b as u64).wrapping_add(i as u64))).wrapping_mul(0x100000001b3);
        }
        format!("{h0:016x}{h1:016x}:{}", data.len())
    }
}

#[tokio::test]
async fn aether_binary_trailer_and_chunked_file_and_tar_streaming_zero_base64() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("aether-bin.sock");

    let child = Command::new(agent_bin())
        .arg("aether")
        .arg("--unix-socket")
        .arg(&sock_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let _guard = ChildProcessGuard { child };

    let mut client = loop {
        if let Ok(s) = UnixStream::connect(&sock_path).await {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    // 1. Multi-chunk (`BIN_LEN_CHUNKED`) 1.5 MiB binary upload + unlimited `BIN_LEN_CHUNKED` download.
    let target_file = tmp.path().join("workspace/large_artifact.bin");
    let payload: Vec<u8> = (0..(1536 * 1024))
        .map(|i| ((i * 73 + 0xA5) & 0xFF) as u8)
        .collect();
    let expected_digest = sha256_hex(&payload);

    write_rpc_request_chunked_header(
        &mut client,
        1,
        AetherRpcRequest::FileWriteRaw {
            session_id: None,
            path: target_file.to_string_lossy().into_owned(),
            mode: Some(0o640),
            create_dirs: true,
            append: false,
        },
    )
    .await
    .unwrap();
    for chunk in payload.chunks(64 * 1024) {
        write_binary_chunk(&mut client, chunk).await.unwrap();
    }
    finish_binary_chunks(&mut client).await.unwrap();

    let w_resp = read_rpc_response(&mut client).await.unwrap().unwrap();
    match w_resp.response {
        AetherRpcResponse::FileOp(FileOpResponse::Write(w)) => {
            assert_eq!(w.bytes_written, payload.len() as u64);
        }
        other => panic!("unexpected FileWriteRaw response: {other:?}"),
    }

    // Unlimited streaming read (`max_bytes: None` -> `BIN_LEN_CHUNKED`).
    write_rpc_request(
        &mut client,
        2,
        AetherRpcRequest::FileReadRaw {
            session_id: None,
            path: target_file.to_string_lossy().into_owned(),
            offset: None,
            max_bytes: None,
        },
    )
    .await
    .unwrap();
    let (r_frame, r_bin_len) = read_rpc_response_header(&mut client)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_bin_len, BIN_LEN_CHUNKED);
    match r_frame.response {
        AetherRpcResponse::FileReadRaw {
            size_bytes,
            truncated,
            ..
        } => {
            assert_eq!(size_bytes, payload.len() as u64);
            assert!(!truncated);
        }
        other => panic!("unexpected FileReadRaw response: {other:?}"),
    }
    let mut read_back = Vec::new();
    copy_binary_payload(&mut client, r_bin_len, &mut read_back)
        .await
        .unwrap();
    assert_eq!(sha256_hex(&read_back), expected_digest);

    // 2. Virtual `/proc/version` read (`st_size == 0` in stat, non-empty content on read).
    write_rpc_request(
        &mut client,
        3,
        AetherRpcRequest::FileReadRaw {
            session_id: None,
            path: "/proc/version".into(),
            offset: None,
            max_bytes: None,
        },
    )
    .await
    .unwrap();
    let (_proc_frame, proc_bin_len) = read_rpc_response_header(&mut client)
        .await
        .unwrap()
        .unwrap();
    let mut proc_bytes = Vec::new();
    copy_binary_payload(&mut client, proc_bin_len, &mut proc_bytes)
        .await
        .unwrap();
    assert!(
        String::from_utf8_lossy(&proc_bytes).contains("Linux"),
        "expected /proc/version content, got {:?}",
        String::from_utf8_lossy(&proc_bytes)
    );

    // 3. Aborted chunked upload removes newly created partial file and leaves connection usable.
    let partial_path = tmp.path().join("workspace/aborted.bin");
    write_rpc_request_chunked_header(
        &mut client,
        4,
        AetherRpcRequest::FileWriteRaw {
            session_id: None,
            path: partial_path.to_string_lossy().into_owned(),
            mode: None,
            create_dirs: true,
            append: false,
        },
    )
    .await
    .unwrap();
    write_binary_chunk(&mut client, b"incomplete-bytes")
        .await
        .unwrap();
    abort_binary_chunks(&mut client, "simulated HTTP client disconnect")
        .await
        .unwrap();
    let abort_resp = read_rpc_response(&mut client).await.unwrap().unwrap();
    assert!(matches!(abort_resp.response, AetherRpcResponse::Error(_)));
    assert!(
        !partial_path.exists(),
        "newly created file must be unlinked on mid-stream upload abort"
    );

    // 4. `DownloadTarRaw` in unlimited `BIN_LEN_CHUNKED` mode + `BatchWriteTarRaw` roundtrip.
    write_rpc_request(
        &mut client,
        5,
        AetherRpcRequest::DownloadTarRaw {
            source_dir: tmp.path().join("workspace").to_string_lossy().into_owned(),
            max_uncompressed_bytes: None,
            max_compressed_bytes: None,
        },
    )
    .await
    .unwrap();
    let (tar_frame, tar_bin_len) = read_rpc_response_header(&mut client)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tar_bin_len, BIN_LEN_CHUNKED);
    assert!(matches!(
        tar_frame.response,
        AetherRpcResponse::DownloadTarRaw { .. }
    ));
    let mut raw_targz = Vec::new();
    copy_binary_payload(&mut client, tar_bin_len, &mut raw_targz)
        .await
        .unwrap();
    assert!(raw_targz.starts_with(&[0x1f, 0x8b]));

    let unpack_dir = tmp.path().join("restored");
    write_rpc_request_with_binary(
        &mut client,
        6,
        AetherRpcRequest::BatchWriteTarRaw {
            session_id: None,
            dest_dir: Some(unpack_dir.to_string_lossy().into_owned()),
        },
        &raw_targz,
    )
    .await
    .unwrap();
    let bw_resp = read_rpc_response(&mut client).await.unwrap().unwrap();
    match bw_resp.response {
        AetherRpcResponse::FileOp(FileOpResponse::BatchWrite(bw)) => {
            assert_eq!(bw.files_written, 1);
            assert_eq!(bw.bytes_written, payload.len() as u64);
        }
        other => panic!("unexpected BatchWriteTarRaw response: {other:?}"),
    }

    let mut restored_bytes = Vec::new();
    std::fs::File::open(unpack_dir.join("large_artifact.bin"))
        .unwrap()
        .read_to_end(&mut restored_bytes)
        .unwrap();
    assert_eq!(sha256_hex(&restored_bytes), expected_digest);

    // Also verify standard GzDecoder + tar::Archive can read `raw_targz`.
    let gz = flate2::read::GzDecoder::new(Cursor::new(&raw_targz));
    let mut ar = tar::Archive::new(gz);
    assert_eq!(ar.entries().unwrap().count(), 1);

    write_rpc_request(&mut client, 7, AetherRpcRequest::Shutdown)
        .await
        .unwrap();
    let _ = read_rpc_response(&mut client).await;
}
