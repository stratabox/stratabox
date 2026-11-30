use super::*;
use crate::constants::MAX_RPC_FRAME_BYTES;
use crate::models::{
    ExecRequest, ExecResponse, FileWriteResponse, PtyFrame, PtyWsClientControl, PtyWsServerControl,
};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn duplex_rpc_framing_and_clean_eof() {
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        let req1 = read_rpc_request(&mut server).await.unwrap().unwrap();
        assert_eq!(req1.request_id, 1);
        assert!(matches!(req1.request, AetherRpcRequest::Ping));
        write_rpc_response(
            &mut server,
            req1.request_id,
            AetherRpcResponse::Pong {
                pid: 42,
                active_sessions: 0,
            },
        )
        .await
        .unwrap();

        let req2 = read_rpc_request(&mut server).await.unwrap().unwrap();
        assert_eq!(req2.request_id, 2);
        match req2.request {
            AetherRpcRequest::Exec(exec) => {
                write_rpc_response(
                    &mut server,
                    req2.request_id,
                    AetherRpcResponse::Exec(ExecResponse {
                        exit_code: 0,
                        stdout: format!("ran: {}", exec.cmd),
                        stderr: String::new(),
                        truncated: false,
                        duration_ms: 3,
                        replayed_from_log: false,
                        background_pid: None,
                        auto_resumed: false,
                        auto_resume_ms: 0,
                    }),
                )
                .await
                .unwrap();
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let req3 = read_rpc_request(&mut server).await.unwrap().unwrap();
        assert_eq!(req3.request_id, 3);
        match req3.request {
            AetherRpcRequest::DownloadTar { source_dir } => {
                assert_eq!(source_dir, "/logs");
                write_rpc_response(
                    &mut server,
                    req3.request_id,
                    AetherRpcResponse::DownloadTar {
                        tar_b64: "H4sI".into(),
                        file_count: 2,
                        total_bytes: 128,
                    },
                )
                .await
                .unwrap();
            }
            other => panic!("unexpected request: {other:?}"),
        }

        // Client drops stream -> server observes clean `Ok(None)`.
        assert!(read_rpc_request(&mut server).await.unwrap().is_none());
    });

    write_rpc_request(&mut client, 1, AetherRpcRequest::Ping)
        .await
        .unwrap();
    let resp1 = read_rpc_response(&mut client).await.unwrap().unwrap();
    assert_eq!(resp1.request_id, 1);
    assert!(matches!(
        resp1.response,
        AetherRpcResponse::Pong { pid: 42, .. }
    ));

    write_rpc_request(
        &mut client,
        2,
        AetherRpcRequest::Exec(ExecRequest {
            cmd: "echo hi".into(),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    let resp2 = read_rpc_response(&mut client).await.unwrap().unwrap();
    assert_eq!(resp2.request_id, 2);
    match resp2.response {
        AetherRpcResponse::Exec(out) => assert_eq!(out.stdout, "ran: echo hi"),
        other => panic!("unexpected response: {other:?}"),
    }

    write_rpc_request(
        &mut client,
        3,
        AetherRpcRequest::DownloadTar {
            source_dir: "/logs".into(),
        },
    )
    .await
    .unwrap();
    let resp3 = read_rpc_response(&mut client).await.unwrap().unwrap();
    assert_eq!(resp3.request_id, 3);
    match resp3.response {
        AetherRpcResponse::DownloadTar {
            tar_b64,
            file_count,
            total_bytes,
        } => {
            assert_eq!(tar_b64, "H4sI");
            assert_eq!(file_count, 2);
            assert_eq!(total_bytes, 128);
        }
        other => panic!("unexpected response: {other:?}"),
    }

    drop(client);
    server_task.await.unwrap();
}

#[tokio::test]
async fn binary_trailer_and_multi_chunk_streaming_roundtrip_without_base64() {
    let (mut client, mut server) = tokio::io::duplex(32 * 1024);

    // 512 KiB non-UTF8 binary payload (> 32 KiB duplex buffer, forcing true async streaming).
    let raw_file: Vec<u8> = (0..(512 * 1024))
        .map(|i| ((i * 37 + 0x9F) & 0xFF) as u8)
        .collect();
    let expected_write = raw_file.clone();
    let expected_read = raw_file.clone();

    let srv = tokio::spawn(async move {
        let (req1, bin_len1) = read_rpc_request_header(&mut server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req1.request_id, 10);
        assert_eq!(bin_len1 as usize, expected_write.len());
        let mut got1 = Vec::new();
        copy_binary_payload(&mut server, bin_len1, &mut got1)
            .await
            .unwrap();
        assert_eq!(got1, expected_write);
        write_rpc_response(
            &mut server,
            req1.request_id,
            AetherRpcResponse::FileOp(FileOpResponse::Write(FileWriteResponse {
                path: "/workspace/blob.bin".into(),
                bytes_written: got1.len() as u64,
            })),
        )
        .await
        .unwrap();

        let (req2, bin_len2) = read_rpc_request_header(&mut server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req2.request_id, 11);
        assert_eq!(bin_len2, 0);
        write_rpc_response_chunked_header(
            &mut server,
            req2.request_id,
            AetherRpcResponse::FileReadRaw {
                path: "/workspace/blob.bin".into(),
                size_bytes: expected_read.len() as u64,
                truncated: false,
            },
        )
        .await
        .unwrap();
        let mut cursor = std::io::Cursor::new(&expected_read);
        let streamed = write_binary_chunks_from_reader(&mut server, &mut cursor)
            .await
            .unwrap();
        assert_eq!(streamed, expected_read.len() as u64);

        let (req3, bin_len3) = read_rpc_request_header(&mut server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req3.request_id, 12);
        assert_eq!(bin_len3, BIN_LEN_CHUNKED);
        let mut sink = Vec::new();
        let abort_err = copy_binary_payload(&mut server, bin_len3, &mut sink)
            .await
            .unwrap_err();
        assert!(
            matches!(abort_err, RpcFrameError::StreamAborted(ref msg) if msg.contains("client disconnected")),
            "expected StreamAborted, got {abort_err:?}"
        );
    });

    write_rpc_request_with_binary(
        &mut client,
        10,
        AetherRpcRequest::FileWriteRaw {
            session_id: None,
            path: "/workspace/blob.bin".into(),
            mode: Some(0o644),
            create_dirs: true,
            append: false,
        },
        &raw_file,
    )
    .await
    .unwrap();
    let resp1 = read_rpc_response(&mut client).await.unwrap().unwrap();
    assert_eq!(resp1.request_id, 10);

    write_rpc_request(
        &mut client,
        11,
        AetherRpcRequest::FileReadRaw {
            session_id: None,
            path: "/workspace/blob.bin".into(),
            offset: None,
            max_bytes: None,
        },
    )
    .await
    .unwrap();
    let (resp2, resp_bin_len) = read_rpc_response_header(&mut client)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp2.request_id, 11);
    assert_eq!(resp_bin_len, BIN_LEN_CHUNKED);
    let mut downloaded = Vec::new();
    let copied = copy_binary_payload(&mut client, resp_bin_len, &mut downloaded)
        .await
        .unwrap();
    assert_eq!(copied, raw_file.len() as u64);
    assert_eq!(downloaded, raw_file);

    write_rpc_request_chunked_header(
        &mut client,
        12,
        AetherRpcRequest::FileWriteRaw {
            session_id: None,
            path: "/workspace/partial.bin".into(),
            mode: None,
            create_dirs: true,
            append: false,
        },
    )
    .await
    .unwrap();
    write_binary_chunk(&mut client, b"partial-prefix")
        .await
        .unwrap();
    abort_binary_chunks(&mut client, "client disconnected mid-upload")
        .await
        .unwrap();

    srv.await.unwrap();
}

#[tokio::test]
async fn read_frame_rejects_oversized_and_truncated_headers_safely() {
    let (mut tx, mut rx) = tokio::io::duplex(1024);
    tx.write_all(&(32u32 * 1024 * 1024).to_be_bytes())
        .await
        .unwrap();
    tx.write_all(&(u32::MAX - 1).to_be_bytes()).await.unwrap();
    tx.write_all(b"short").await.unwrap();
    drop(tx);
    let err = read_rpc_request(&mut rx).await.unwrap_err();
    assert!(matches!(err, RpcFrameError::UnexpectedEof));

    let (mut tx_short, mut rx_short) = tokio::io::duplex(1024);
    tx_short.write_all(&[0, 0, 0, 12]).await.unwrap();
    drop(tx_short);
    let err_short = read_rpc_request(&mut rx_short).await.unwrap_err();
    assert!(matches!(err_short, RpcFrameError::UnexpectedEof));

    let (mut tx2, mut rx2) = tokio::io::duplex(1024);
    let too_big = (MAX_RPC_FRAME_BYTES as u32) + 1;
    tx2.write_all(&too_big.to_be_bytes()).await.unwrap();
    tx2.write_all(&0u32.to_be_bytes()).await.unwrap();
    drop(tx2);
    let err2 = read_rpc_request(&mut rx2).await.unwrap_err();
    assert!(matches!(err2, RpcFrameError::FrameTooLarge(_)));
}

#[tokio::test]
async fn pty_frame_binary_codec_and_ws_json_control_roundtrip() {
    let resize_json =
        serde_json::to_string(&PtyWsClientControl::Resize { cols: 120, rows: 40 }).unwrap();
    assert_eq!(resize_json, r#"{"type":"resize","cols":120,"rows":40}"#);
    let sig_json = serde_json::to_string(&PtyWsClientControl::Signal { signal: 2 }).unwrap();
    assert_eq!(sig_json, r#"{"type":"signal","signal":2}"#);
    let exit_json = serde_json::to_string(&PtyWsServerControl::Exit { exit_code: 0 }).unwrap();
    assert_eq!(exit_json, r#"{"type":"exit","exit_code":0}"#);

    let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
    let frames = vec![
        PtyFrame::Data(vec![0x00, 0xff, b'h', b'i', b'\n']),
        PtyFrame::Resize { cols: 132, rows: 43 },
        PtyFrame::Signal(2),
        PtyFrame::Eof,
        PtyFrame::Exit(42),
    ];
    for f in &frames {
        write_pty_frame(&mut tx, f).await.unwrap();
    }
    drop(tx);

    let mut received = Vec::new();
    while let Some(f) = read_pty_frame(&mut rx).await.unwrap() {
        received.push(f);
    }
    assert_eq!(received, frames);
}
