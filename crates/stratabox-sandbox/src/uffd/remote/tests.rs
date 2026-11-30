use super::super::abi::{
    create_userfaultfd, host_page_size, probe_uffd_support, uffd_api_handshake,
    uffd_register_missing,
};
use super::super::server::{
    is_all_zero, send_uffd_handshake, GuestRegionUffdMapping, UffdBacking, UffdServer,
    UffdServerConfig,
};
use super::*;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[test]
fn s3_snapshot_client_uses_shared_proto_sigv4_primitives_and_single_uri_encoding() {
    use stratabox_proto::crypto::hmac_sha256_hex;
    use stratabox_proto::models::RemoteSnapshotS3Config;
    use stratabox_proto::sigv4::EMPTY_PAYLOAD_SHA256;
    use stratabox_proto::time_util::format_amz_datetime;

    // RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?") via shared `stratabox_proto::crypto`.
    assert_eq!(
        hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // 2023-05-24T00:00:00Z = 1684886400 via shared `stratabox_proto::time_util`.
    let (dt, d) = format_amz_datetime(1_684_886_400);
    assert_eq!(d, "20230524");
    assert_eq!(dt, "20230524T000000Z");

    let client = S3SnapshotClient::new(RemoteSnapshotS3Config {
        endpoint: "http://127.0.0.1:9000".into(),
        bucket: "stratabox-snaps".into(),
        prefix: "v1/env=prod:ns+1".into(),
        region: "us-east-1".into(),
        access_key: "AKIAIOSFODNN7EXAMPLE".into(),
        secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        path_style: true,
    })
    .unwrap();

    let (url, hdrs) = client
        .sign_s3_request(
            "GET",
            "snap-1",
            "mem.blob",
            Some("bytes=0-262143"),
            EMPTY_PAYLOAD_SHA256,
            1_684_886_400,
        )
        .unwrap();

    assert_eq!(
        url,
        "http://127.0.0.1:9000/stratabox-snaps/v1/env%3Dprod%3Ans%2B1/snap-1/mem.blob"
    );
    assert!(
        !url.contains("%25"),
        "URI path must never be double-encoded: {url}"
    );
    let auth = hdrs.get("authorization").unwrap().to_str().unwrap();
    assert!(auth.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20230524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature="
    ));
    assert_eq!(hdrs.get("range").unwrap().to_str().unwrap(), "bytes=0-262143");
    assert_eq!(
        hdrs.get("x-amz-date").unwrap().to_str().unwrap(),
        "20230524T000000Z"
    );

    // Anonymous / empty access_key omits Authorization header cleanly while normalizing IPv6 `[::1]:80`.
    let anon = S3SnapshotClient::new(RemoteSnapshotS3Config {
        endpoint: "http://[::1]:80/minio/".into(),
        bucket: "bkt".into(),
        prefix: String::new(),
        region: "us-east-1".into(),
        access_key: String::new(),
        secret_key: String::new(),
        path_style: false,
    })
    .unwrap();
    let (vhost_url, vhost_hdrs) = anon
        .sign_s3_request(
            "GET",
            "snap-2",
            "chunk_manifest.json",
            None,
            EMPTY_PAYLOAD_SHA256,
            1_684_886_400,
        )
        .unwrap();
    assert_eq!(vhost_url, "http://bkt.[::1]/minio/snap-2/chunk_manifest.json");
    assert!(vhost_hdrs.get("authorization").is_none());
}

#[test]
fn remote_chunked_backing_s3_range_uffd_faults_and_sparse_materialization() {
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::ptr;
    use std::sync::atomic::AtomicUsize;
    use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
    use stratabox_proto::id::SandboxId;
    use stratabox_proto::models::{
        BackendKind, RemoteSnapshotS3Config, SnapshotChunkManifest, SnapshotInfo, SnapshotKind,
    };
    use stratabox_proto::traits::RemoteChunkFetcher;
    use tempfile::TempDir;

    // Spin up a local HTTP/1.1 mock S3 server verifying AWS SigV4 headers and serving `206 Partial Content`.
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let s3_addr = listener.local_addr().unwrap();
    listener.set_nonblocking(false).unwrap();

    let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let put_calls = Arc::new(AtomicUsize::new(0));
    let range_get_calls = Arc::new(AtomicUsize::new(0));
    let stop_s3 = Arc::new(AtomicBool::new(false));

    let objs_srv = Arc::clone(&objects);
    let puts_srv = Arc::clone(&put_calls);
    let ranges_srv = Arc::clone(&range_get_calls);
    let stop_srv = Arc::clone(&stop_s3);

    let s3_thread = thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            if stop_srv.load(Ordering::Acquire) {
                break;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                continue;
            }
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let method = parts[0].to_string();
            let path = parts[1].to_string();

            let mut content_len = 0usize;
            let mut range_hdr: Option<String> = None;
            let mut has_sigv4 = false;
            let mut has_amz_date = false;
            let mut has_amz_sha = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    let vt = v.trim();
                    match kl.as_str() {
                        "content-length" => content_len = vt.parse().unwrap_or(0),
                        "range" => range_hdr = Some(vt.to_string()),
                        "authorization" => {
                            has_sigv4 = vt.starts_with("AWS4-HMAC-SHA256 Credential=");
                        }
                        "x-amz-date" => has_amz_date = !vt.is_empty(),
                        "x-amz-content-sha256" => has_amz_sha = vt.len() == 64,
                        _ => {}
                    }
                }
            }

            if !has_sigv4 || !has_amz_date || !has_amz_sha {
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            }

            if method == "PUT" {
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                objs_srv.lock().insert(path, body);
                puts_srv.fetch_add(1, Ordering::Relaxed);
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            } else if method == "GET" {
                let guard = objs_srv.lock();
                let Some(data) = guard.get(&path) else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                };
                if let Some(r) = range_hdr {
                    ranges_srv.fetch_add(1, Ordering::Relaxed);
                    let spec = r.strip_prefix("bytes=").unwrap();
                    let (s_str, e_str) = spec.split_once('-').unwrap();
                    let s: usize = s_str.parse().unwrap();
                    let e: usize = e_str
                        .parse::<usize>()
                        .unwrap()
                        .min(data.len().saturating_sub(1));
                    let slice = &data[s..=e];
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {s}-{e}/{}\r\nConnection: close\r\n\r\n",
                        slice.len(),
                        data.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(slice);
                } else {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(data);
                }
            }
        }
    });

    let page_sz = host_page_size();
    let pages_per_chunk = ON_DEMAND_CHUNK_BYTES / page_sz;
    let total_pages = 8 * pages_per_chunk; // 2 MiB logical = 8 x 256 KiB chunks
    let tmp = TempDir::new().unwrap();
    let src_mem = tmp.path().join("src.mem");
    let export_blob = tmp.path().join("mem.blob");

    let f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&src_mem)
        .unwrap();
    f.set_len((total_pages * page_sz) as u64).unwrap();

    // Populate only pages in chunk 0, chunk 3, and chunk 7.
    // Chunks 1, 2, 4, 5, 6 remain completely sparse holes.
    let populated_pages = [
        0usize,
        1,
        pages_per_chunk - 1,
        3 * pages_per_chunk + 1,
        total_pages - 1,
    ];
    for &p in &populated_pages {
        let mut page = vec![0u8; page_sz];
        let tag = (0xA500_0000u32 | (p as u32)).to_le_bytes();
        page[0..4].copy_from_slice(&tag);
        page[page_sz - 4..page_sz].copy_from_slice(&tag);
        page[4..page_sz - 4].fill(((p & 0x7f) as u8) ^ 0x5A);
        f.write_all_at(&page, (p * page_sz) as u64).unwrap();
    }
    drop(f);

    let (logical_bytes, blob_bytes, extents, chunks) =
        export_sparse_file_to_blob(&src_mem, &export_blob, ON_DEMAND_CHUNK_BYTES).unwrap();
    assert_eq!(logical_bytes, (total_pages * page_sz) as u64);
    assert_eq!(
        chunks.len(),
        3,
        "only 3 of 8 256KiB chunks are non-zero: {chunks:?}"
    );
    assert_eq!(blob_bytes, (3 * ON_DEMAND_CHUNK_BYTES) as u64);

    let s3_cfg = RemoteSnapshotS3Config {
        endpoint: format!("http://{s3_addr}"),
        bucket: "snap-bucket".into(),
        prefix: "cluster-a".into(),
        region: "us-east-1".into(),
        access_key: "test-ak".into(),
        secret_key: "test-sk".into(),
        path_style: true,
    };

    let manifest = SnapshotChunkManifest {
        info: SnapshotInfo {
            snapshot_id: "snap-s3-uffd-1".into(),
            source_sandbox_id: SandboxId::generate("edge-01", BackendKind::MicroVm).unwrap(),
            edge_id: "edge-01".into(),
            project_id: None,
            backend: BackendKind::MicroVm,
            snapshot_kind: SnapshotKind::Full,
            parent_snapshot_id: None,
            mem_size_bytes: logical_bytes,
            dirty_bytes: blob_bytes,
            memory_limit_mb: 2,
            cpu_cores_limit: 1,
            created_at_ms: 1,
            labels: Default::default(),
        },
        chunk_size: ON_DEMAND_CHUNK_BYTES as u32,
        vmstate_b64: String::new(),
        mem_blob_bytes: blob_bytes,
        extents,
        chunks: chunks.clone(),
        rw_disk: None,
        docker_disk: None,
        pmem_layer_files: Vec::new(),
        pmem_layer_blobs: Vec::new(),
        staged_pmem_backings: Vec::new(),
        staged_ro_drive_backings: Vec::new(),
        has_tap: false,
        guest_mac: None,
        guest_ip: None,
        host_ip: None,
        vsock_port: 5000,
        upper_files_b64: Default::default(),
        lower_dirs: Vec::new(),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let s3_client = S3SnapshotClient::new(s3_cfg.clone()).unwrap();
    let s3_backend = RemoteSnapshotBackend::s3(s3_cfg).unwrap();
    let blob_raw = std::fs::read(&export_blob).unwrap();
    let manifest_raw = serde_json::to_vec(&manifest).unwrap();
    rt.block_on(async {
        s3_client
            .put_bytes("snap-s3-uffd-1", "mem.blob", blob_raw)
            .await
            .unwrap();
        s3_client
            .put_bytes("snap-s3-uffd-1", "chunk_manifest.json", manifest_raw)
            .await
            .unwrap();
    });
    assert_eq!(put_calls.load(Ordering::Relaxed), 2);

    let fetcher: Arc<dyn RemoteChunkFetcher> = Arc::new(s3_backend);
    let _enter = rt.enter();
    let chunk_cache_dir = tmp.path().join("chunk-cache");
    let remote_backing = Arc::new(
        RemoteChunkedBacking::new(
            &manifest,
            Arc::clone(&fetcher),
            Some(chunk_cache_dir),
            true,
        )
        .unwrap(),
    );

    if probe_uffd_support().privileged_ok {
        let sock_path = tmp.path().join("uffd-s3.sock");
        let mut server = UffdServer::start_with_config(
            &sock_path,
            UffdBacking::RemoteChunked(Arc::clone(&remote_backing)),
            None,
            UffdServerConfig {
                readahead_pages: 4,
                handshake_timeout: Duration::from_secs(5),
            },
        )
        .expect("start UffdServer with RemoteChunked backing");

        let total_len = total_pages * page_sz;
        let raw_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                total_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(raw_ptr, libc::MAP_FAILED);

        let uffd = create_userfaultfd(libc::O_CLOEXEC | libc::O_NONBLOCK).unwrap();
        let _ = uffd_api_handshake(uffd.as_raw_fd(), 0).unwrap();
        uffd_register_missing(uffd.as_raw_fd(), raw_ptr as u64, total_len as u64).unwrap();

        let mapping = GuestRegionUffdMapping {
            base_host_virt_addr: raw_ptr as u64,
            size: total_len,
            offset: 0,
            page_size: Some(page_sz),
            page_size_kib: Some(page_sz),
        };
        let stream = UnixStream::connect(&sock_path).unwrap();
        send_uffd_handshake(stream.as_raw_fd(), uffd.as_raw_fd(), &[mapping]).unwrap();
        drop(stream);

        // Fault every single page across the 2 MiB region and verify byte-exact contents.
        for p in 0..total_pages {
            let slice = unsafe {
                std::slice::from_raw_parts(raw_ptr.cast::<u8>().add(p * page_sz), page_sz)
            };
            if populated_pages.contains(&p) {
                let tag = (0xA500_0000u32 | (p as u32)).to_le_bytes();
                assert_eq!(&slice[0..4], &tag, "header mismatch on page {p}");
                assert_eq!(
                    &slice[page_sz - 4..page_sz],
                    &tag,
                    "trailer mismatch on page {p}"
                );
            } else {
                assert!(is_all_zero(slice), "expected zero page at hole page {p}");
            }
        }
        assert_eq!(server.metrics_snapshot().errors, 0);

        drop(uffd);
        unsafe {
            let _ = libc::munmap(raw_ptr, total_len);
        }
        server.shutdown();
    } else {
        // Userspace fallback when `userfaultfd(2)` is blocked by container seccomp:
        // verify sparse hole fast-path, S3 Range fetch, SHA-256 verification, and L1 cache hits.
        for chunk_idx in 0..8u64 {
            let first = remote_backing.get_or_fetch_chunk_sync(chunk_idx).unwrap();
            if matches!(chunk_idx, 0 | 3 | 7) {
                let data = first.expect("populated chunk must return Some");
                assert_eq!(data.len(), ON_DEMAND_CHUNK_BYTES);
                let second = remote_backing
                    .get_or_fetch_chunk_sync(chunk_idx)
                    .unwrap()
                    .unwrap();
                assert!(Arc::ptr_eq(&data, &second));
            } else {
                assert!(first.is_none(), "sparse hole chunk {chunk_idx} must not fetch");
            }
        }
    }

    assert_eq!(
        remote_backing.remote_chunks_fetched.load(Ordering::Relaxed),
        3,
        "exactly 3 populated 256KiB chunks should be fetched over S3 HTTP Range"
    );
    assert_eq!(range_get_calls.load(Ordering::Relaxed), 3);
    assert!(
        remote_backing.cache_hits.load(Ordering::Relaxed) >= 1,
        "subsequent pages in the same 256KiB chunk must hit L1 chunk cache"
    );

    // Now test atomic sparse background materialization from remote S3 chunks -> local sparse file.
    let materialized_mem = tmp.path().join("materialized-vm.mem");
    rt.block_on(async {
        materialize_sparse_file_from_chunks(
            "snap-s3-uffd-1",
            "mem.blob",
            logical_bytes,
            &chunks,
            0o600,
            true,
            fetcher,
            &materialized_mem,
        )
        .await
        .unwrap();
    });

    let meta = std::fs::metadata(&materialized_mem).unwrap();
    assert_eq!(meta.len(), logical_bytes);
    let allocated_bytes = meta.blocks() * 512;
    assert!(
        allocated_bytes < logical_bytes / 2,
        "materialized file must preserve 4KiB sparse holes (allocated={allocated_bytes}, logical={logical_bytes})"
    );

    let mf = std::fs::File::open(&materialized_mem).unwrap();
    for &p in &populated_pages {
        let mut buf = vec![0u8; page_sz];
        mf.read_exact_at(&mut buf, (p * page_sz) as u64).unwrap();
        let tag = (0xA500_0000u32 | (p as u32)).to_le_bytes();
        assert_eq!(&buf[0..4], &tag);
        assert_eq!(&buf[page_sz - 4..page_sz], &tag);
    }

    stop_s3.store(true, Ordering::Release);
    let _ = std::net::TcpStream::connect(s3_addr);
    let _ = s3_thread.join();
}
