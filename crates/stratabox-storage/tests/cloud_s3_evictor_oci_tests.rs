//! Integration tests for S3 HTTP Range backing, L2 chunk LRU eviction, and remote OCI auto-cache:
//! 1. Native `S3RangeBackend` against a real local Axum/TCP mock S3 server verifying cryptographic
//!    AWS SigV4 headers (`Authorization: AWS4-HMAC-SHA256`, `x-amz-date`, `x-amz-content-sha256`),
//!    `PUT` upload, `HEAD`, and `GET` with `Range: bytes=start-end` (`206 Partial Content`) serving
//!    256 KiB on-demand chunks to `ChunkedBackingStore` and kernel EROFS + FUSE + OverlayFS mounts
//!    across async and synchronous caller threads.
//! 2. Refcounted High/Low Watermark (`85% -> 70%`) Local L2 Chunk LRU Evictor (`max_l2_bytes` and
//!    real kernel `libc::statvfs` over `tmpfs`), strictly preserving chunks pinned by active
//!    mounted sandboxes (`refcount > 0`), rolling back pins on `prepare_rootfs` error paths, and
//!    evicting formerly-pinned chunks once `cleanup_rootfs` unmounts.
//! 3. Centralized OCI Image Auto-Convert-Once to S3 Remote Cache: Node A converts & uploads once
//!    (even under concurrent cold bursts); Node B (fresh empty local cache) mounts immediately from
//!    S3 via HTTP `Range` without re-converting, preserving `OciRuntimeConfig` and `.wh.` whiteouts.

mod common;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use common::{build_tar_gz, find_mountinfo_lines_containing, temp_ext4_dir};
use parking_lot::Mutex;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, ImportOciLayerRequest, LayerKind};
use stratabox_storage::fs_util::safe_layer_slug;
use stratabox_storage::{
    hmac_sha256, mount_tmpfs_scratch, sample_filesystem_usage_statvfs, sha256_hex, unmount_clean,
    ChunkedBackingStore, L2WatermarkConfig, LinuxStorageProvider, OciSourceResolver, RootfsSpec,
    S3BackendConfig, StorageConfig, StorageProvider, EMPTY_PAYLOAD_SHA256, ON_DEMAND_CHUNK_BYTES,
};
use tokio::sync::oneshot;

const TEST_ACCESS_KEY: &str = "AKIASTRATABOXTEST01";
const TEST_SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYSTRATABOXKEY";
const TEST_REGION: &str = "us-east-1";

#[derive(Debug, Clone)]
struct RecordedRangeGet {
    key: String,
    start: u64,
    end: u64,
}

struct MockS3State {
    access_key: String,
    secret_key: String,
    region: String,
    objects: Mutex<HashMap<String, Vec<u8>>>,
    put_keys: Mutex<Vec<String>>,
    head_keys: Mutex<Vec<String>>,
    full_get_keys: Mutex<Vec<String>>,
    range_gets: Mutex<Vec<RecordedRangeGet>>,
    sigv4_verified_count: AtomicUsize,
    sigv4_rejected_count: AtomicUsize,
}

/// Real local Axum/TCP mock S3 server running on its own background runtime thread.
struct MockS3Server {
    addr: SocketAddr,
    state: Arc<MockS3State>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    thread_handle: Option<std::thread::JoinHandle<()>>,
}

impl MockS3Server {
    fn start() -> Self {
        let state = Arc::new(MockS3State {
            access_key: TEST_ACCESS_KEY.to_string(),
            secret_key: TEST_SECRET_KEY.to_string(),
            region: TEST_REGION.to_string(),
            objects: Mutex::new(HashMap::new()),
            put_keys: Mutex::new(Vec::new()),
            head_keys: Mutex::new(Vec::new()),
            full_get_keys: Mutex::new(Vec::new()),
            range_gets: Mutex::new(Vec::new()),
            sigv4_verified_count: AtomicUsize::new(0),
            sigv4_rejected_count: AtomicUsize::new(0),
        });

        let state_for_srv = Arc::clone(&state);
        let (addr_tx, addr_rx) = std::sync::mpsc::sync_channel::<SocketAddr>(1);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let thread_handle = std::thread::Builder::new()
            .name("mock-s3-axum".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("build mock S3 runtime");

                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .expect("bind 127.0.0.1:0 for mock S3");
                    let local_addr = listener.local_addr().unwrap();
                    addr_tx.send(local_addr).unwrap();

                    let app = Router::new()
                        .fallback(handle_s3_http)
                        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
                        .with_state(state_for_srv);

                    axum::serve(listener, app)
                        .with_graceful_shutdown(async move {
                            let _ = shutdown_rx.await;
                        })
                        .await
                        .expect("mock S3 serve");
                });
            })
            .expect("spawn mock S3 thread");

        let addr = addr_rx.recv().expect("receive mock S3 bound addr");
        Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            thread_handle: Some(thread_handle),
        }
    }

    fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn s3_config(&self, bucket: &str, prefix: &str) -> S3BackendConfig {
        S3BackendConfig::new(self.endpoint(), bucket)
            .with_prefix(prefix)
            .with_region(TEST_REGION)
            .with_credentials(TEST_ACCESS_KEY, TEST_SECRET_KEY)
            .with_path_style(true)
    }
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.thread_handle.take() {
            let _ = h.join();
        }
    }
}

fn verify_incoming_sigv4(
    st: &MockS3State,
    method: &Method,
    raw_path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), String> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| "missing Authorization header".to_string())?;
    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| "missing x-amz-date header".to_string())?;
    let content_sha = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| "missing x-amz-content-sha256 header".to_string())?;

    let expected_body_sha = if method == Method::GET || method == Method::HEAD {
        EMPTY_PAYLOAD_SHA256.to_string()
    } else {
        sha256_hex(body)
    };
    if content_sha != expected_body_sha {
        return Err(format!(
            "x-amz-content-sha256 mismatch: got {content_sha}, expected {expected_body_sha}"
        ));
    }

    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or_else(|| "Authorization must start with AWS4-HMAC-SHA256".to_string())?;

    let mut cred = "";
    let mut signed_headers_csv = "";
    let mut client_sig = "";
    for part in rest.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("Credential=") {
            cred = v;
        } else if let Some(v) = p.strip_prefix("SignedHeaders=") {
            signed_headers_csv = v;
        } else if let Some(v) = p.strip_prefix("Signature=") {
            client_sig = v;
        }
    }

    let date_stamp = amz_date
        .get(..8)
        .ok_or_else(|| "invalid x-amz-date".to_string())?;
    let expected_cred = format!(
        "{}/{date_stamp}/{}/s3/aws4_request",
        st.access_key, st.region
    );
    if cred != expected_cred {
        return Err(format!(
            "credential mismatch: got {cred}, expected {expected_cred}"
        ));
    }

    let signed_names: Vec<&str> = signed_headers_csv.split(';').collect();
    if !signed_names.contains(&"host")
        || !signed_names.contains(&"x-amz-content-sha256")
        || !signed_names.contains(&"x-amz-date")
    {
        return Err(format!(
            "SignedHeaders missing required headers: {signed_headers_csv}"
        ));
    }
    if headers.contains_key("range") && !signed_names.contains(&"range") {
        return Err("Range header present on request but omitted from SignedHeaders".to_string());
    }

    let mut canon_headers = String::new();
    for &name in &signed_names {
        let val = headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| format!("signed header {name} missing from HTTP request"))?;
        canon_headers.push_str(name);
        canon_headers.push(':');
        canon_headers.push_str(val.trim());
        canon_headers.push('\n');
    }

    let canonical_request = format!(
        "{}\n{}\n\n{}\n{}\n{}",
        method.as_str(),
        raw_path,
        canon_headers,
        signed_headers_csv,
        content_sha
    );
    let scope = format!("{date_stamp}/{}/s3/aws4_request", st.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{}", st.secret_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, st.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let expected_sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    if client_sig != expected_sig {
        return Err(format!(
            "SigV4 signature mismatch: client={client_sig} expected={expected_sig}"
        ));
    }
    Ok(())
}

async fn handle_s3_http(
    State(st): State<Arc<MockS3State>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let raw_path = uri.path();
    if let Err(reason) = verify_incoming_sigv4(&st, &method, raw_path, &headers, &body) {
        st.sigv4_rejected_count.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    st.sigv4_verified_count.fetch_add(1, Ordering::Relaxed);

    let key = raw_path.trim_start_matches('/').to_string();
    match method {
        Method::PUT => {
            let if_none_match = headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let mut objs = st.objects.lock();
            if if_none_match == "*" && objs.contains_key(&key) {
                return (StatusCode::PRECONDITION_FAILED, "PreconditionFailed").into_response();
            }
            objs.insert(key.clone(), body.to_vec());
            drop(objs);
            st.put_keys.lock().push(key);
            StatusCode::OK.into_response()
        }
        Method::HEAD => {
            st.head_keys.lock().push(key.clone());
            let objs = st.objects.lock();
            if let Some(val) = objs.get(&key) {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-length", val.len().to_string())
                    .body(axum::body::Body::empty())
                    .unwrap()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
        Method::GET => {
            let objs = st.objects.lock();
            let Some(val) = objs.get(&key).cloned() else {
                return StatusCode::NOT_FOUND.into_response();
            };
            drop(objs);

            if let Some(range_hdr) = headers.get("range").and_then(|v| v.to_str().ok()) {
                let spec = range_hdr.strip_prefix("bytes=").unwrap_or("");
                let Some((s_str, e_str)) = spec.split_once('-') else {
                    return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                };
                let Ok(start) = s_str.parse::<u64>() else {
                    return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                };
                let Ok(req_end) = e_str.parse::<u64>() else {
                    return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                };
                if val.is_empty() || (start as usize) >= val.len() || req_end < start {
                    return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                }
                let clamped_end = req_end.min((val.len() - 1) as u64);
                st.range_gets.lock().push(RecordedRangeGet {
                    key: key.clone(),
                    start,
                    end: clamped_end,
                });
                let slice = val[start as usize..=clamped_end as usize].to_vec();
                let content_range = format!("bytes {start}-{clamped_end}/{}", val.len());
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header("content-range", content_range)
                    .header("content-length", slice.len().to_string())
                    .body(axum::body::Body::from(slice))
                    .unwrap()
            } else {
                st.full_get_keys.lock().push(key);
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-length", val.len().to_string())
                    .body(axum::body::Body::from(val))
                    .unwrap()
            }
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

/// Helper building a real multi-layer OCI Image Layout (`index.json` + `blobs/sha256/<hex>`) on disk.
fn build_multi_layer_oci_image_layout(
    layout_dir: &Path,
    image_ref: &str,
    python_bin_payload: &[u8],
    app_py_payload: &[u8],
) {
    let blobs_sha256 = layout_dir.join("blobs/sha256");
    fs::create_dir_all(&blobs_sha256).unwrap();

    let tmp_build = layout_dir.join(".tmp_layer_stage");
    let l0_src = tmp_build.join("l0");
    fs::create_dir_all(l0_src.join("usr/bin")).unwrap();
    fs::create_dir_all(l0_src.join("etc")).unwrap();
    fs::write(l0_src.join("usr/bin/python3.12"), python_bin_payload).unwrap();
    fs::write(
        l0_src.join("etc/os-release"),
        b"NAME=\"StrataBox Python OCI\"\n",
    )
    .unwrap();
    // File in Layer 0 that will be deleted by `.wh.` whiteout in Layer 1.
    fs::write(
        l0_src.join("etc/obsolete_token.conf"),
        b"leak=should_be_whited_out",
    )
    .unwrap();

    let l0_tgz = tmp_build.join("layer0.tar.gz");
    build_tar_gz(&l0_src, &l0_tgz);
    let l0_bytes = fs::read(&l0_tgz).unwrap();
    let l0_hex = sha256_hex(&l0_bytes);
    fs::write(blobs_sha256.join(&l0_hex), &l0_bytes).unwrap();

    let l1_src = tmp_build.join("l1");
    fs::create_dir_all(l1_src.join("etc")).unwrap();
    fs::create_dir_all(l1_src.join("workspace")).unwrap();
    fs::write(l1_src.join("etc/.wh.obsolete_token.conf"), b"").unwrap();
    fs::write(l1_src.join("workspace/app.py"), app_py_payload).unwrap();

    let l1_tgz = tmp_build.join("layer1.tar.gz");
    build_tar_gz(&l1_src, &l1_tgz);
    let l1_bytes = fs::read(&l1_tgz).unwrap();
    let l1_hex = sha256_hex(&l1_bytes);
    fs::write(blobs_sha256.join(&l1_hex), &l1_bytes).unwrap();

    let config_doc = json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "User": "1000:1000",
            "Env": [
                "PYTHONUNBUFFERED=1",
                "PATH=/usr/local/bin:/usr/bin:/bin"
            ],
            "Entrypoint": ["/usr/bin/python3.12"],
            "Cmd": ["/workspace/app.py"],
            "WorkingDir": "/workspace"
        }
    });
    let config_bytes = serde_json::to_vec_pretty(&config_doc).unwrap();
    let config_hex = sha256_hex(&config_bytes);
    fs::write(blobs_sha256.join(&config_hex), &config_bytes).unwrap();

    let manifest_doc = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config_hex}"),
            "size": config_bytes.len()
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{l0_hex}"),
                "size": l0_bytes.len()
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{l1_hex}"),
                "size": l1_bytes.len()
            }
        ]
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest_doc).unwrap();
    let manifest_hex = sha256_hex(&manifest_bytes);
    fs::write(blobs_sha256.join(&manifest_hex), &manifest_bytes).unwrap();

    let index_doc = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{manifest_hex}"),
                "size": manifest_bytes.len(),
                "platform": { "architecture": "amd64", "os": "linux" },
                "annotations": {
                    "org.opencontainers.image.ref.name": image_ref
                }
            }
        ]
    });
    fs::write(
        layout_dir.join("index.json"),
        serde_json::to_vec_pretty(&index_doc).unwrap(),
    )
    .unwrap();
    fs::write(
        layout_dir.join("oci-layout"),
        b"{\"imageLayoutVersion\":\"1.0.0\"}\n",
    )
    .unwrap();

    let _ = fs::remove_dir_all(&tmp_build);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_sigv4_range_206_ondemand_chunks_and_fuse_sync_bridge() {
    let s3 = MockS3Server::start();
    let work = temp_ext4_dir("stratabox-s3-range-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    // 1. Verify bad SigV4 credentials are cryptographically rejected with 403 Forbidden.
    {
        let bad_cfg = s3
            .s3_config("strata-bucket", "v1")
            .with_credentials(TEST_ACCESS_KEY, "wrong-secret-key");
        let bad_store = ChunkedBackingStore::with_s3(bad_cfg, work.path().join("bad_l2")).unwrap();
        let dummy_src = work.path().join("dummy_src");
        fs::create_dir_all(&dummy_src).unwrap();
        fs::write(dummy_src.join("a.txt"), b"hello").unwrap();
        let err = bad_store
            .publish_layer("ws/bad-auth:v1", LayerKind::Workspace, &dummy_src)
            .unwrap_err();
        assert!(
            err.message.contains("403"),
            "expected HTTP 403 on bad SigV4 signature, got: {err}"
        );
        assert!(s3.state.sigv4_rejected_count.load(Ordering::Relaxed) >= 1);
    }

    // 1b. Verify keys & prefixes containing reserved URI characters (`:`, `=`, `+`, `@`, space)
    // pass cryptographic SigV4 verification on PUT, HEAD, GET, and Range GET (no double URI encoding).
    {
        let special_backend = stratabox_storage::S3RangeBackend::new(
            s3.s3_config("strata-bucket", "env=prod/ns:1+alpha"),
        )
        .unwrap();
        use stratabox_storage::RemoteChunkBackend as _;
        let special_key = "blobs/img:v1+build@2026 rev/data.blob";
        let payload = b"0123456789abcdef-special-uri-chars-payload";
        special_backend.put_object(special_key, payload).unwrap();
        assert_eq!(
            special_backend.head_object(special_key).unwrap(),
            Some(payload.len() as u64)
        );
        assert_eq!(
            special_backend.get_object(special_key).unwrap(),
            payload.as_slice()
        );
        assert_eq!(
            special_backend.get_range(special_key, 10, 14).unwrap(),
            &payload[10..24]
        );
        s3.state.range_gets.lock().clear();
    }

    // 2. Publish a ~2.3 MiB layer to S3 on Publisher Node and mount on a cold Consumer Node via FUSE.
    let hot_payload: Vec<u8> = (0usize..310_000)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) % 251) as u8)
        .collect();
    {
        let pub_store = ChunkedBackingStore::with_s3(
            s3.s3_config("strata-bucket", "prod/layers"),
            work.path().join("publisher_l2"),
        )
        .unwrap();

        let src_dir = work.path().join("layer_src");
        fs::create_dir_all(src_dir.join("pkg")).unwrap();
        fs::write(src_dir.join("pkg/hot.bin"), &hot_payload).unwrap();
        for c in 0..4usize {
            let cold_payload: Vec<u8> = (0usize..(512 * 1024))
                .map(|j| ((j.wrapping_mul(131).wrapping_add(c * 997 + 17)) % 251) as u8)
                .collect();
            fs::write(src_dir.join(format!("pkg/cold_{c}.bin")), &cold_payload).unwrap();
        }

        let manifest = pub_store
            .publish_layer("ws/s3-app:v1", LayerKind::Workspace, &src_dir)
            .unwrap();
        assert!(manifest.blob_total_bytes >= 2_300_000);
        assert!(s3.state.sigv4_verified_count.load(Ordering::Relaxed) >= 4);

        let puts = s3.state.put_keys.lock().clone();
        assert!(puts.iter().any(|k| k.ends_with("/data.blob")));
        assert!(puts.iter().any(|k| k.ends_with("/blob_manifest.json")));
        assert!(puts.iter().any(|k| k.ends_with("/meta.erofs")));
        assert!(puts.iter().any(|k| k.ends_with("/layer_manifest.json")));

        // Cold consumer node with empty local L2 cache.
        let cold_store = Arc::new(
            ChunkedBackingStore::with_s3(
                s3.s3_config("strata-bucket", "prod/layers"),
                work.path().join("consumer_cold_l2"),
            )
            .unwrap(),
        );
        let provider = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("consumer_provider")),
            Some(Arc::clone(&cold_store)),
        )
        .unwrap();

        let sbx_id = SandboxId::generate("edge-s3", BackendKind::Container).unwrap();
        let rootfs = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_id.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec!["ws/s3-app:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        // Kernel `stat()` must not issue any S3 `GET Range` requests on `data.blob`.
        let hot_meta = fs::metadata(rootfs.merged_dir.join("pkg/hot.bin")).unwrap();
        let cold_meta = fs::metadata(rootfs.merged_dir.join("pkg/cold_3.bin")).unwrap();
        assert_eq!(hot_meta.len(), 310_000);
        assert_eq!(cold_meta.len(), 512 * 1024);
        assert!(
            s3.state.range_gets.lock().is_empty(),
            "stat() on EROFS/OverlayFS must trigger 0 S3 Range GETs"
        );

        // Read `pkg/hot.bin` from:
        // (a) direct async context, (b) `spawn_blocking`, and (c) raw `std::thread` + kernel FUSE mount.
        let store_for_std_thread = Arc::clone(&cold_store);
        let std_thread_bytes = std::thread::spawn(move || {
            store_for_std_thread
                .read_file_range("ws/s3-app:v1", "/pkg/hot.bin", 0, Some(64))
                .unwrap()
        })
        .join()
        .expect("sync S3 read on raw OS thread must never panic");
        assert_eq!(&std_thread_bytes[..], &hot_payload[..64]);

        // Also verify calling sync `read_file_range` directly on an async runtime worker thread never panics.
        let inline_async_slice = cold_store
            .read_file_range("ws/s3-app:v1", "/pkg/hot.bin", 64, Some(64))
            .unwrap();
        assert_eq!(&inline_async_slice[..], &hot_payload[64..128]);

        // Full read through kernel EROFS + `/dev/fuse` `--blobdev` + OverlayFS mount.
        let kernel_hot_path = rootfs.merged_dir.join("pkg/hot.bin");
        let kernel_bytes = tokio::task::spawn_blocking(move || fs::read(kernel_hot_path))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kernel_bytes, hot_payload);

        let range_log = s3.state.range_gets.lock().clone();
        assert!(
            (2..=3).contains(&range_log.len()),
            "expected 2..=3 S3 206 Range GETs for 310 KiB file, got {}: {range_log:?}",
            range_log.len()
        );
        for r in &range_log {
            assert!(r.key.ends_with("/data.blob"));
            assert_eq!(r.start % (ON_DEMAND_CHUNK_BYTES as u64), 0);
            assert!((r.end - r.start + 1) <= ON_DEMAND_CHUNK_BYTES as u64);
        }

        // Subsequent warm read must hit persistent L2 cache with zero new S3 Range GETs.
        let range_count_before = s3.state.range_gets.lock().len();
        let warm_bytes = fs::read(rootfs.merged_dir.join("pkg/hot.bin")).unwrap();
        assert_eq!(warm_bytes, hot_payload);
        assert_eq!(s3.state.range_gets.lock().len(), range_count_before);

        provider.cleanup_rootfs(&sbx_id, &rootfs).await.unwrap();
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l2_watermark_85_to_70_lru_eviction_preserves_mounted_pins_and_statvfs() {
    let work = temp_ext4_dir("stratabox-l2-evict-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    // Part A: `max_l2_bytes` 85% -> 70% LRU eviction + active mounted `prepare_rootfs` pin protection
    // + `prepare_rootfs` error-path RAII rollback + post-`cleanup_rootfs` eviction.
    {
        let remote_dir = work.path().join("remote_store");
        let local_l2_dir = work.path().join("local_l2");

        // Cap = 10 chunks * 256 KiB = 2,621,440 bytes.
        // High (85%) = 2,228,224 bytes (8.5 chunks -> crossed on 9th chunk).
        // Low (70%)  = 1,835,008 bytes (7.0 chunks -> evicts down to <= 7 chunks).
        let max_l2 = (10 * ON_DEMAND_CHUNK_BYTES) as u64;
        let watermarks = L2WatermarkConfig::new()
            .with_max_l2_bytes(Some(max_l2))
            .with_watermarks(85, 70)
            .with_statvfs_watermark(false);

        let store = Arc::new(
            ChunkedBackingStore::with_watermarks(&remote_dir, &local_l2_dir, watermarks).unwrap(),
        );

        let make_layer = |id: &str, seed: u8, num_chunks: usize| {
            let src = work.path().join(format!("src_{}", safe_layer_slug(id)));
            fs::create_dir_all(&src).unwrap();
            let payload: Vec<u8> = (0..(num_chunks * ON_DEMAND_CHUNK_BYTES))
                .map(|i| seed.wrapping_add((i % 251) as u8))
                .collect();
            fs::write(src.join("data.bin"), &payload).unwrap();
            let mf = store.publish_layer(id, LayerKind::Workspace, &src).unwrap();
            (mf, payload)
        };

        let (pinned_mf, pinned_payload) = make_layer("ws/pinned-active:v1", 0x11, 2);
        let (cold_a_mf, _) = make_layer("ws/cold-a:v1", 0x22, 4);
        let (_cold_b_mf, _) = make_layer("ws/cold-b:v1", 0x33, 3);
        let (_cold_c_mf, _) = make_layer("ws/cold-c:v1", 0x44, 2);

        let provider = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_root")),
            Some(Arc::clone(&store)),
        )
        .unwrap();

        // Verify RAII rollback on error path: valid layer + missing layer in `prepare_rootfs`
        // must fail and roll back refcount of `"ws/cold-a:v1"` to 0.
        let bad_sbx = SandboxId::generate("edge-err", BackendKind::Container).unwrap();
        let bad_res = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: bad_sbx,
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec![
                    "ws/cold-a:v1".into(),
                    "ws/definitely-missing-layer:v99".into(),
                ],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await;
        assert!(bad_res.is_err());
        assert_eq!(
            provider.layer_refcount("ws/cold-a:v1"),
            0,
            "failed prepare_rootfs must never leak layer pin refcount"
        );

        // Mount `"ws/pinned-active:v1"` in an active sandbox (`refcount > 0`) and read its 2 chunks first
        // so they are the oldest chunks in L2.
        let sbx_pinned = SandboxId::generate("edge-pin", BackendKind::Container).unwrap();
        let rootfs_pinned = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_pinned.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec!["ws/pinned-active:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert!(provider.layer_refcount("ws/pinned-active:v1") > 0);
        assert!(store.evictor().is_blob_pinned(&pinned_mf.blob_id));

        let read_pinned = fs::read(rootfs_pinned.merged_dir.join("data.bin")).unwrap();
        assert_eq!(read_pinned, pinned_payload);

        let pinned_chunk_dir = local_l2_dir
            .join("chunks")
            .join(safe_layer_slug(&pinned_mf.blob_id));
        assert!(pinned_chunk_dir.join("chunk_000000.bin").exists());
        assert!(pinned_chunk_dir.join("chunk_000001.bin").exists());

        // Hydrate 4 unpinned chunks from `ws/cold-a:v1` (total = 6 chunks = 60% <= 85%).
        store.hydrate_all("ws/cold-a:v1").unwrap();
        let cold_a_chunk_dir = local_l2_dir
            .join("chunks")
            .join(safe_layer_slug(&cold_a_mf.blob_id));
        for i in 0..4 {
            assert!(cold_a_chunk_dir.join(format!("chunk_{i:06}.bin")).exists());
        }

        // Touch chunk 0 of `ws/cold-a:v1` via cache hit so chunks 1 & 2 of `ws/cold-a:v1` are LRU oldest.
        let _ = store.fetch_chunk(&cold_a_mf.blob_id, 0).unwrap();

        // Hydrate 3 chunks of `ws/cold-b:v1` -> hits 9 chunks (90% > 85% high watermark).
        // Must evict 2 oldest unpinned chunks (`cold-a` chunk 1 & chunk 2) down to <= 70% (7 chunks),
        // while strictly preserving `ws/pinned-active:v1`'s chunks 0 & 1 and touched `cold-a` chunk 0.
        store.hydrate_all("ws/cold-b:v1").unwrap();

        let snap1 = store.evictor().snapshot();
        assert!(
            snap1.cached_bytes <= (max_l2 * 70 / 100),
            "expected cached_bytes <= 70% low watermark ({}), got {}",
            max_l2 * 70 / 100,
            snap1.cached_bytes
        );
        assert!(snap1.evicted_chunks >= 2);
        assert!(
            pinned_chunk_dir.join("chunk_000000.bin").exists()
                && pinned_chunk_dir.join("chunk_000001.bin").exists(),
            "chunks belonging to actively mounted sandbox MUST NEVER be evicted"
        );
        assert!(
            cold_a_chunk_dir.join("chunk_000000.bin").exists(),
            "cache-hit promoted chunk 0 must survive LRU eviction"
        );
        assert!(
            !cold_a_chunk_dir.join("chunk_000001.bin").exists()
                && !cold_a_chunk_dir.join("chunk_000002.bin").exists(),
            "oldest unpinned cold chunks 1 and 2 must be evicted first"
        );

        // Unmount `sbx_pinned` via `cleanup_rootfs`: refcount drops to 0.
        provider
            .cleanup_rootfs(&sbx_pinned, &rootfs_pinned)
            .await
            .unwrap();
        assert_eq!(provider.layer_refcount("ws/pinned-active:v1"), 0);
        assert!(!store.evictor().is_blob_pinned(&pinned_mf.blob_id));

        // Also explicitly verify synchronous `cleanup_rootfs_blocking` pin lifecycle (1 -> 0).
        let sbx_sync = SandboxId::generate("edge-pin-sync", BackendKind::Container).unwrap();
        let rootfs_sync = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_sync.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec!["ws/pinned-active:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();
        assert_eq!(provider.layer_refcount("ws/pinned-active:v1"), 1);
        provider
            .cleanup_rootfs_blocking(&sbx_sync, &rootfs_sync)
            .unwrap();
        assert_eq!(provider.layer_refcount("ws/pinned-active:v1"), 0);

        // Hydrate `ws/cold-c:v1` (2 chunks) -> crosses 85% high watermark again.
        // Now `ws/pinned-active:v1` chunks 0 & 1 are unpinned and are the oldest in LRU, so they get evicted.
        store.hydrate_all("ws/cold-c:v1").unwrap();
        assert!(
            !pinned_chunk_dir.join("chunk_000000.bin").exists()
                || !pinned_chunk_dir.join("chunk_000001.bin").exists(),
            "formerly-pinned chunks must be evictable once cleanup_rootfs unmounts the sandbox"
        );
        assert!(provider.detailed_stats().l2_chunks_evicted >= 4);
    }

    // Part B: Real kernel `libc::statvfs` watermark eviction on a dedicated 16 MiB `tmpfs` mount.
    {
        let tmpfs_l2 = work.path().join("real_statvfs_tmpfs_l2");
        mount_tmpfs_scratch(&tmpfs_l2, 16).unwrap();

        let remote_dir = work.path().join("statvfs_remote");
        let watermarks = L2WatermarkConfig::new()
            .with_max_l2_bytes(None)
            .with_watermarks(85, 70)
            .with_statvfs_watermark(true);
        let store =
            ChunkedBackingStore::with_watermarks(&remote_dir, &tmpfs_l2, watermarks).unwrap();

        // Pre-fill 10.5 MiB filler file on the 16 MiB tmpfs (~65.6%), then fetch 13 * 256 KiB (3.25 MiB)
        // of chunks so chunk #12 pushes real `libc::statvfs` used% to ~86% (>= 85% high watermark)
        // and immediately evicts unpinned LRU chunks down to <= 70% (~68.8%).
        fs::write(
            tmpfs_l2.join("filler.bin"),
            vec![0x55u8; 10 * 1024 * 1024 + 512 * 1024],
        )
        .unwrap();

        let big_src = work.path().join("statvfs_big_src");
        fs::create_dir_all(&big_src).unwrap();
        let big_payload: Vec<u8> = (0usize..(13 * ON_DEMAND_CHUNK_BYTES))
            .map(|j| ((j.wrapping_mul(73).wrapping_add(29)) % 251) as u8)
            .collect();
        fs::write(big_src.join("big.bin"), &big_payload).unwrap();
        store
            .publish_layer("ws/statvfs-test:v1", LayerKind::Workspace, &big_src)
            .unwrap();
        store.hydrate_all("ws/statvfs-test:v1").unwrap();

        let usage_after = sample_filesystem_usage_statvfs(&tmpfs_l2).unwrap();
        assert!(
            usage_after.used_pct <= 70.0,
            "real libc::statvfs eviction must bring tmpfs usage down to <= 70% low watermark, got {:.2}%",
            usage_after.used_pct
        );
        assert!(store.evictor().snapshot().evicted_chunks > 0);

        store.shutdown_blocking_cleanup();
        unmount_clean(&tmpfs_l2).unwrap();
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn oci_auto_convert_once_to_s3_and_cold_node_b_instant_range_mount() {
    let s3 = MockS3Server::start();
    let work = temp_ext4_dir("stratabox-oci-s3-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    let oci_layout_dir = work.path().join("oci_python_3_12_layout");
    let python_bin: Vec<u8> = (0usize..600_000)
        .map(|i| ((i.wrapping_mul(53).wrapping_add(19)) % 251) as u8)
        .collect();
    let app_py = b"import sys\nprint('hello from S3-cached OCI EROFS!', sys.version)\n";
    build_multi_layer_oci_image_layout(&oci_layout_dir, "python:3.12", &python_bin, app_py);

    // ---------------- Node A: Cold cluster first-touch (converts & uploads once under 6-way concurrency) ----------------
    let node_a_conversions = Arc::new(AtomicUsize::new(0));
    {
        let conv_counter = Arc::clone(&node_a_conversions);
        let layout_clone: PathBuf = oci_layout_dir.clone();
        let resolver_a: OciSourceResolver = Arc::new(move |img_ref: &str| {
            if img_ref == "python:3.12" || img_ref == "docker:python:3.12" {
                conv_counter.fetch_add(1, Ordering::SeqCst);
                Some(layout_clone.clone())
            } else {
                None
            }
        });

        let store_a = Arc::new(
            ChunkedBackingStore::with_s3(
                s3.s3_config("oci-cache-bucket", "cluster-a"),
                work.path().join("node_a_l2"),
            )
            .unwrap(),
        );
        let cfg_a =
            StorageConfig::new(work.path().join("node_a_root")).with_oci_resolver(resolver_a);
        let node_a = LinuxStorageProvider::with_config(cfg_a, Some(Arc::clone(&store_a))).unwrap();

        // Launch 6 concurrent `prepare_rootfs` calls on Node A requesting `"docker:python:3.12"`.
        let n_concurrent = 6usize;
        let barrier = Arc::new(tokio::sync::Barrier::new(n_concurrent));
        let mut tasks = Vec::with_capacity(n_concurrent);
        for _ in 0..n_concurrent {
            let prov = node_a.clone();
            let bar = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                bar.wait().await;
                let sbx = SandboxId::generate("node-a", BackendKind::Container).unwrap();
                let rf = prov
                    .prepare_rootfs(&RootfsSpec {
                        sandbox_id: sbx.clone(),
                        backend: BackendKind::Container,
                        base_layer: Some("docker:python:3.12".into()),
                        workspace_layers: vec![],
                        toolkit_layers: vec![],
                        scratch_quota_mb: None,
                        enable_docker_disk: false,
                    })
                    .await
                    .expect("Node A concurrent OCI auto-convert prepare_rootfs must succeed");
                (sbx, rf)
            }));
        }

        let mut mounted_a = Vec::with_capacity(n_concurrent);
        for t in tasks {
            mounted_a.push(t.await.unwrap());
        }

        assert_eq!(
            node_a_conversions.load(Ordering::SeqCst),
            1,
            "in-process singleflight must convert OCI image exactly ONCE across 6 concurrent requests"
        );

        let (_, ref rf0) = mounted_a[0];
        assert_eq!(
            fs::read(rf0.merged_dir.join("usr/bin/python3.12")).unwrap(),
            python_bin
        );
        assert_eq!(
            fs::read(rf0.merged_dir.join("workspace/app.py")).unwrap(),
            app_py
        );
        assert!(
            !rf0.merged_dir.join("etc/obsolete_token.conf").exists(),
            "OCI `.wh.` whiteout from upper layer must delete lower layer file"
        );

        let oci_cfg_a = node_a
            .get_layer_oci_config("python:3.12")
            .expect("OciRuntimeConfig must be registered on Node A");
        assert_eq!(
            oci_cfg_a.env.get("PYTHONUNBUFFERED").map(String::as_str),
            Some("1")
        );
        assert_eq!(oci_cfg_a.working_dir.as_deref(), Some("/workspace"));
        assert_eq!(oci_cfg_a.entrypoint, vec!["/usr/bin/python3.12"]);

        for (sbx, rf) in mounted_a {
            node_a.cleanup_rootfs(&sbx, &rf).await.unwrap();
        }
    }

    // ---------------- Node B: Fresh empty local cache, zero local OCI source ----------------
    // Node B requests `"python:3.12"` (and `"docker:python:3.12"` via `import_oci_layer(overwrite=false)`):
    // must hit S3 immediately, pull only compact metadata on mount/stat, and serve reads via HTTP 206 Range.
    let node_b_conversions = Arc::new(AtomicUsize::new(0));
    {
        let conv_b = Arc::clone(&node_b_conversions);
        let resolver_b: OciSourceResolver = Arc::new(move |_img_ref: &str| {
            conv_b.fetch_add(1, Ordering::SeqCst);
            panic!("Node B must NEVER invoke OCI source resolver when S3 remote cache already has the layer!");
        });

        let store_b = Arc::new(
            ChunkedBackingStore::with_s3(
                s3.s3_config("oci-cache-bucket", "cluster-a"),
                work.path().join("node_b_fresh_empty_l2"),
            )
            .unwrap(),
        );
        let cfg_b =
            StorageConfig::new(work.path().join("node_b_root")).with_oci_resolver(resolver_b);
        let node_b = LinuxStorageProvider::with_config(cfg_b, Some(Arc::clone(&store_b))).unwrap();

        let range_gets_before_b = s3.state.range_gets.lock().len();

        let sbx_b = SandboxId::generate("node-b", BackendKind::Container).unwrap();
        let rf_b = node_b
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_b.clone(),
                backend: BackendKind::Container,
                base_layer: Some("python:3.12".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .expect("Node B must mount python:3.12 directly from S3 remote cache");

        assert_eq!(node_b_conversions.load(Ordering::SeqCst), 0);

        // Verify metadata-only mount: `stat()` on `/usr/bin/python3.12` incurs 0 S3 Range chunk fetches.
        let py_meta = fs::metadata(rf_b.merged_dir.join("usr/bin/python3.12")).unwrap();
        assert_eq!(py_meta.len(), 600_000);
        assert!(
            !rf_b.merged_dir.join("etc/obsolete_token.conf").exists(),
            "whiteout must remain enforced on Node B's S3-backed EROFS mount"
        );
        assert_eq!(
            s3.state.range_gets.lock().len(),
            range_gets_before_b,
            "Node B prepare_rootfs + stat() must pull only lightweight manifest + meta.erofs (0 Range chunk GETs)"
        );

        // Verify `OciRuntimeConfig` traveled through S3 manifest to Node B.
        let oci_cfg_b = node_b
            .get_layer_oci_config("python:3.12")
            .expect("Node B must inherit OciRuntimeConfig from S3 manifest");
        assert_eq!(
            oci_cfg_b.env.get("PYTHONUNBUFFERED").map(String::as_str),
            Some("1")
        );
        assert_eq!(oci_cfg_b.working_dir.as_deref(), Some("/workspace"));
        assert_eq!(oci_cfg_b.cmd, vec!["/workspace/app.py"]);

        // Now read `/usr/bin/python3.12` on Node B -> served on-demand via 256 KiB S3 HTTP 206 Range GETs.
        let py_path_b = rf_b.merged_dir.join("usr/bin/python3.12");
        let py_bytes_b = tokio::task::spawn_blocking(move || fs::read(py_path_b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(py_bytes_b, python_bin);

        let range_gets_after_b = s3.state.range_gets.lock().len();
        assert!(
            range_gets_after_b >= range_gets_before_b + 2,
            "reading 600 KiB binary on Node B must trigger S3 206 Range GETs ({range_gets_before_b} -> {range_gets_after_b})"
        );

        // Also verify `import_oci_layer` with `overwrite: false` on a 3rd cold provider converges without re-converting.
        let store_c = Arc::new(
            ChunkedBackingStore::with_s3(
                s3.s3_config("oci-cache-bucket", "cluster-a"),
                work.path().join("node_c_l2"),
            )
            .unwrap(),
        );
        let node_c = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("node_c_root")),
            Some(store_c),
        )
        .unwrap();
        let info_c = node_c
            .import_oci_layer(&ImportOciLayerRequest {
                layer_id: "docker:python:3.12".into(),
                source: "/nonexistent/because/s3/cache/hits".into(),
                image_ref: None,
                multi_device: true,
                overwrite: false,
                pull_if_missing: false,
            })
            .await
            .expect(
                "import_oci_layer(overwrite=false) must hit S3 remote cache without local source",
            );
        assert_eq!(info_c.layer_id, "docker:python:3.12");
        assert!(info_c.oci_config.is_some());

        node_b.cleanup_rootfs(&sbx_b, &rf_b).await.unwrap();
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test]
async fn s3_sync_bridge_inside_current_thread_tokio_runtime_never_panics() {
    use stratabox_storage::{RemoteChunkBackend as _, S3RangeBackend};

    let s3 = MockS3Server::start();
    let work = temp_ext4_dir("stratabox-s3-curthread-");

    // 1. Verify reserved URI chars (`:`, `=`, `+`, `@`, space) in prefix & key against SigV4 MockS3Server.
    let special_s3 =
        S3RangeBackend::new(s3.s3_config("curthread-bucket", "env=prod/ns:1+alpha")).unwrap();
    let special_key = "blobs/img:v1+build@2026 rev/data.blob";
    let special_bytes = b"0123456789abcdef-sigv4-single-encode-verified";
    special_s3.put_object(special_key, special_bytes).unwrap();
    assert_eq!(
        special_s3.head_object(special_key).unwrap(),
        Some(special_bytes.len() as u64)
    );
    assert_eq!(
        special_s3.get_object(special_key).unwrap(),
        special_bytes.as_slice()
    );
    assert_eq!(
        special_s3.get_range(special_key, 17, 28).unwrap(),
        &special_bytes[17..45]
    );
    assert_eq!(s3.state.sigv4_rejected_count.load(Ordering::Relaxed), 0);

    // 2. Direct synchronous publish + cold chunk/reader fetch inside a single-threaded `#[tokio::test]` runtime.
    let store = ChunkedBackingStore::with_s3(
        s3.s3_config("curthread-bucket", "env=prod/ns:1+alpha"),
        work.path().join("l2"),
    )
    .unwrap();

    let src = work.path().join("src");
    fs::create_dir_all(&src).unwrap();
    let payload: Vec<u8> = (0usize..300_000).map(|i| (i % 251) as u8).collect();
    fs::write(src.join("file.bin"), &payload).unwrap();

    let mf = store
        .publish_layer("ws/curthread:v1", LayerKind::Workspace, &src)
        .unwrap();
    let store_cold = ChunkedBackingStore::with_s3(
        s3.s3_config("curthread-bucket", "env=prod/ns:1+alpha"),
        work.path().join("l2_cold"),
    )
    .unwrap();
    let chunk0 = store_cold.fetch_chunk(&mf.blob_id, 0).unwrap();
    assert_eq!(chunk0.len(), ON_DEMAND_CHUNK_BYTES);
    let reader = store_cold.open_blob_reader(&mf.blob_id).unwrap();
    let mut cross_buf = vec![0u8; 512];
    assert_eq!(
        reader
            .read_at((ON_DEMAND_CHUNK_BYTES - 256) as u64, &mut cross_buf)
            .unwrap(),
        512
    );
    assert_eq!(s3.state.sigv4_rejected_count.load(Ordering::Relaxed), 0);
}
