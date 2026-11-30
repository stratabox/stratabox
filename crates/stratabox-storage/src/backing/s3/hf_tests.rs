use super::*;
use crate::backing::ChunkedBackingStore;
use crate::fs_util::safe_layer_slug;
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::ErrorCode;
use stratabox_proto::models::LayerKind;

static ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

struct ScopedEnvVars {
    saved: Vec<(&'static str, Option<String>)>,
}

impl ScopedEnvVars {
    fn set(pairs: &[(&'static str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(key, val) in pairs {
            saved.push((key, std::env::var(key).ok()));
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        Self { saved }
    }
}

impl Drop for ScopedEnvVars {
    fn drop(&mut self) {
        for (key, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

#[derive(Default)]
struct MockHfState {
    objects: HashMap<String, Vec<u8>>,
    cdn_addr: String,
    hub_requests: AtomicUsize,
    cdn_requests: AtomicUsize,
    head_forbidden_hits: AtomicUsize,
    header_leak_hits: AtomicUsize,
    put_hits: AtomicUsize,
}

struct TwoPortHfServer {
    hub_endpoint: String,
    cdn_endpoint: String,
    state: Arc<MockHfState>,
    shutdown_hub: Option<tokio::sync::oneshot::Sender<()>>,
    shutdown_cdn: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for TwoPortHfServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_hub.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.shutdown_cdn.take() {
            let _ = tx.send(());
        }
        if let Some(th) = self.thread.take() {
            let _ = th.join();
        }
    }
}

impl TwoPortHfServer {
    fn start(objects: HashMap<String, Vec<u8>>) -> Self {
        let (ready_tx, ready_rx) =
            std::sync::mpsc::sync_channel::<(SocketAddr, SocketAddr, Arc<MockHfState>)>(1);
        let (hub_stop_tx, hub_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (cdn_stop_tx, cdn_stop_rx) = tokio::sync::oneshot::channel::<()>();

        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build mock HF runtime");
            rt.block_on(async move {
                let hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind hub");
                let cdn_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind cdn");
                let hub_addr = hub_listener.local_addr().expect("hub addr");
                let cdn_addr = cdn_listener.local_addr().expect("cdn addr");

                let state = Arc::new(MockHfState {
                    objects,
                    cdn_addr: format!("127.0.0.1:{}", cdn_addr.port()),
                    ..Default::default()
                });

                let hub_router = Router::new()
                    .route("/{*path}", any(handle_hub_redirect))
                    .with_state(Arc::clone(&state));
                let cdn_router = Router::new()
                    .route("/{*path}", any(handle_cdn_lfs))
                    .with_state(Arc::clone(&state));

                let _ = ready_tx.send((hub_addr, cdn_addr, Arc::clone(&state)));

                let hub_srv = axum::serve(hub_listener, hub_router).with_graceful_shutdown(async {
                    let _ = hub_stop_rx.await;
                });
                let cdn_srv = axum::serve(cdn_listener, cdn_router).with_graceful_shutdown(async {
                    let _ = cdn_stop_rx.await;
                });
                let _ = tokio::join!(hub_srv, cdn_srv);
            });
        });

        let (hub_addr, cdn_addr, state) = ready_rx.recv().expect("mock HF server ready");
        Self {
            hub_endpoint: format!("http://{hub_addr}"),
            cdn_endpoint: format!("http://{cdn_addr}"),
            state,
            shutdown_hub: Some(hub_stop_tx),
            shutdown_cdn: Some(cdn_stop_tx),
            thread: Some(thread),
        }
    }
}

async fn handle_hub_redirect(
    State(state): State<Arc<MockHfState>>,
    method: Method,
    headers: HeaderMap,
    AxumPath(path): AxumPath<String>,
) -> Response {
    state.hub_requests.fetch_add(1, Ordering::Relaxed);
    if method == Method::PUT {
        state.put_hits.fetch_add(1, Ordering::Relaxed);
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Body::from("hub read-only"))
            .unwrap();
    }
    if has_sigv4_leak(&headers) {
        state.header_leak_hits.fetch_add(1, Ordering::Relaxed);
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from("unexpected SigV4 header on anonymous hub"))
            .unwrap();
    }
    let location = format!("http://{}/cas/{path}", state.cdn_addr);
    Response::builder()
        .status(StatusCode::FOUND)
        .header("location", location)
        .body(Body::empty())
        .unwrap()
}

async fn handle_cdn_lfs(
    State(state): State<Arc<MockHfState>>,
    method: Method,
    headers: HeaderMap,
    AxumPath(path): AxumPath<String>,
) -> Response {
    state.cdn_requests.fetch_add(1, Ordering::Relaxed);
    if method == Method::PUT {
        state.put_hits.fetch_add(1, Ordering::Relaxed);
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Body::from("cdn read-only"))
            .unwrap();
    }

    // Reject cross-origin Host header leak (`421 Misdirected Request`) or `x-amz-*` / `authorization` leak (`400`).
    let host_hdr = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if host_hdr != state.cdn_addr {
        state.header_leak_hits.fetch_add(1, Ordering::Relaxed);
        return Response::builder()
            .status(StatusCode::MISDIRECTED_REQUEST)
            .body(Body::from(format!(
                "Host mismatch: got {host_hdr:?}, expected {:?}",
                state.cdn_addr
            )))
            .unwrap();
    }
    if has_sigv4_leak(&headers) {
        state.header_leak_hits.fetch_add(1, Ordering::Relaxed);
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from("leaked x-amz-* or authorization header to CDN"))
            .unwrap();
    }

    // Simulate Hugging Face LFS/Xet presigned GET URL rejecting HEAD with 403 Forbidden.
    if method == Method::HEAD {
        state.head_forbidden_hits.fetch_add(1, Ordering::Relaxed);
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Body::empty())
            .unwrap();
    }

    let Some(rel_key) = path.strip_prefix("cas/") else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    };
    let Some(payload) = state.objects.get(rel_key) else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    };

    // Special test object simulating an origin that ignores Range and returns 200 OK with Content-Length.
    if rel_key.ends_with("/ignore_range.bin") {
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-length", payload.len().to_string())
            .body(Body::from(payload.clone()))
            .unwrap();
    }

    // Special test object returning `Content-Range: bytes 0-0/*` on 206, falling back to Content-Length.
    if rel_key.ends_with("/wildcard_total.bin") {
        return Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header("content-range", "BYTES 0-0/*")
            .header("content-length", payload.len().to_string())
            .body(Body::from(payload.clone()))
            .unwrap();
    }

    if let Some(range_hdr) = headers.get("range").and_then(|v| v.to_str().ok()) {
        if let Some(spec) = range_hdr.strip_prefix("bytes=") {
            if let Some((s_str, e_str)) = spec.split_once('-') {
                if let (Ok(start), Ok(end_incl)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
                {
                    if payload.is_empty() || start >= payload.len() {
                        return Response::builder()
                            .status(StatusCode::RANGE_NOT_SATISFIABLE)
                            .header("content-range", format!("bytes */{}", payload.len()))
                            .body(Body::empty())
                            .unwrap();
                    }
                    let clamped_end = end_incl.min(payload.len() - 1);
                    let slice = &payload[start..=clamped_end];
                    return Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(
                            "content-range",
                            format!("bytes {start}-{clamped_end}/{}", payload.len()),
                        )
                        .header("content-length", slice.len().to_string())
                        .body(Body::from(slice.to_vec()))
                        .unwrap();
                }
            }
        }
    }

    Response::builder()
        .status(StatusCode::OK)
        .header("content-length", payload.len().to_string())
        .body(Body::from(payload.clone()))
        .unwrap()
}

fn has_sigv4_leak(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        let lower = name.as_str().to_ascii_lowercase();
        lower == "authorization" || lower.starts_with("x-amz-")
    })
}

#[test]
fn ambient_aws_credentials_isolated_and_env_loader_supports_hf_and_http() {
    let _lock = ENV_TEST_LOCK.lock();
    let _guard = ScopedEnvVars::set(&[
        ("AWS_ACCESS_KEY_ID", Some("AKIA_AMBIENT_LEAK_TEST")),
        ("AWS_SECRET_ACCESS_KEY", Some("SECRET_AMBIENT_LEAK_TEST")),
        ("AWS_SESSION_TOKEN", Some("STS_AMBIENT_LEAK_TEST")),
        ("STRATABOX_S3_ACCESS_KEY", Some("SB_AK_LEAK")),
        ("STRATABOX_S3_SECRET_KEY", Some("SB_SK_LEAK")),
        ("HF_ENDPOINT", Some("https://hf-mirror.com/")),
        ("STRATABOX_S3_URI", None),
        (
            "STRATABOX_REMOTE_URI",
            Some("hf://datasets/stratabox/swebench-erofs@rev9/layers-v1"),
        ),
    ]);

    let env_cfg = S3BackendConfig::from_env()
        .expect("STRATABOX_REMOTE_URI should trigger from_env")
        .expect("valid hf:// URI");
    assert!(!env_cfg.has_credentials());
    assert!(env_cfg.access_key.is_empty());
    assert!(env_cfg.secret_key.is_empty());
    assert!(env_cfg.session_token.is_none());
    assert_eq!(
        env_cfg.endpoint,
        "https://hf-mirror.com/datasets/stratabox/swebench-erofs/resolve"
    );
    assert_eq!(env_cfg.bucket, "rev9");
    assert_eq!(env_cfg.prefix, "layers-v1");

    let http_cfg = S3BackendConfig::from_uri("http://127.0.0.1:18080/mirror/v1").unwrap();
    assert!(!http_cfg.has_credentials());
    assert!(http_cfg.session_token.is_none());

    let explicit_creds = env_cfg.with_credentials("explicit_ak", "explicit_sk");
    assert!(explicit_creds.has_credentials());
}

#[test]
fn cross_origin_302_redirect_range_probe_readonly_put_and_hf_backing_store() {
    let work = tempfile::tempdir().expect("tempdir");
    let src_dir = work.path().join("layer_src");
    std::fs::create_dir_all(src_dir.join("app")).unwrap();
    let large_payload: Vec<u8> = (0usize..340_000)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) % 251) as u8)
        .collect();
    std::fs::write(src_dir.join("app/weights.bin"), &large_payload).unwrap();
    std::fs::write(src_dir.join("app/info.txt"), b"pytest 8.3.0\n").unwrap();

    // Build a genuine EROFS chunked layer locally, then serve its objects behind the 2-port
    // Hugging Face Hub (302 Found) -> LFS CDN mock server.
    let local_pub =
        ChunkedBackingStore::new(work.path().join("pub_remote"), work.path().join("pub_l2"))
            .unwrap();
    let layer_id = "swebench/ws:pytest-dev__pytest-5413";
    let published = local_pub
        .publish_layer(layer_id, LayerKind::Workspace, &src_dir)
        .unwrap();

    let layer_slug = safe_layer_slug(layer_id);
    let blob_slug = safe_layer_slug(&published.blob_id);
    let prefix = "datasets/stratabox/swebench-erofs/resolve/main";

    let mut objects = HashMap::new();
    for rel in [
        format!("layers/{layer_slug}/layer_manifest.json"),
        format!("layers/{layer_slug}/meta.erofs"),
        format!("layers/{layer_slug}/layer_id.txt"),
        format!("blobs/{blob_slug}/blob_manifest.json"),
    ] {
        let bytes = std::fs::read(work.path().join("pub_remote").join(&rel)).unwrap();
        objects.insert(format!("{prefix}/{rel}"), bytes);
    }

    // Concatenate published chunks into contiguous `blobs/<blob_slug>/data.blob`.
    let blob_manifest: ChunkedBlobManifest = serde_json::from_slice(
        &objects[&format!("{prefix}/blobs/{blob_slug}/blob_manifest.json")],
    )
    .unwrap();
    let mut contiguous_blob = Vec::with_capacity(blob_manifest.total_bytes as usize);
    for desc in &blob_manifest.chunks {
        let chunk_path = work
            .path()
            .join("pub_remote")
            .join(format!("blobs/{blob_slug}/chunk_{:06}.bin", desc.index));
        contiguous_blob.extend_from_slice(&std::fs::read(chunk_path).unwrap());
    }
    assert!(contiguous_blob.len() > ON_DEMAND_CHUNK_BYTES);
    objects.insert(
        format!("{prefix}/blobs/{blob_slug}/data.blob"),
        contiguous_blob,
    );

    // Special probe objects: 0-byte (416 bytes */0), 200 OK Content-Length, and wildcard Content-Range.
    objects.insert(format!("{prefix}/probes/empty.bin"), Vec::new());
    objects.insert(
        format!("{prefix}/probes/ignore_range.bin"),
        vec![b'x'; 8192],
    );
    objects.insert(
        format!("{prefix}/probes/wildcard_total.bin"),
        vec![b'y'; 4096],
    );

    let hf_srv = TwoPortHfServer::start(objects);

    let cfg = S3BackendConfig::from_hf_uri_with_endpoint(
        "hf://datasets/stratabox/swebench-erofs",
        &hf_srv.hub_endpoint,
    )
    .unwrap();
    let backend = S3RangeBackend::new(cfg).unwrap();

    // 1. Read-only guard: PUT and conditional PUT reject immediately without any network call.
    let err_put = backend.put_object("probes/write.bin", b"nope").unwrap_err();
    assert_eq!(err_put.code, ErrorCode::Forbidden);
    let err_cond = backend
        .put_object_if_absent("probes/write.bin", b"nope")
        .unwrap_err();
    assert_eq!(err_cond.code, ErrorCode::Forbidden);
    assert_eq!(hf_srv.state.put_hits.load(Ordering::Relaxed), 0);
    assert_eq!(hf_srv.state.hub_requests.load(Ordering::Relaxed), 0);

    // 2. Anonymous head_object probes via GET Range: bytes=0-0 across 302 redirect (zero HEAD 403s, zero header leaks).
    assert_eq!(
        backend
            .head_object(&format!("blobs/{blob_slug}/data.blob"))
            .unwrap(),
        Some(blob_manifest.total_bytes)
    );
    assert_eq!(backend.head_object("probes/empty.bin").unwrap(), Some(0));
    assert_eq!(
        backend.head_object("probes/ignore_range.bin").unwrap(),
        Some(8192)
    );
    assert_eq!(
        backend.head_object("probes/wildcard_total.bin").unwrap(),
        Some(4096)
    );
    assert_eq!(backend.head_object("probes/does_not_exist.bin").unwrap(), None);
    assert_eq!(hf_srv.state.head_forbidden_hits.load(Ordering::Relaxed), 0);
    assert_eq!(hf_srv.state.header_leak_hits.load(Ordering::Relaxed), 0);

    // 3. Direct anonymous HTTP URI against the CDN endpoint also stays credential-free.
    let direct_cdn_http_cfg = S3BackendConfig::from_http_uri(&format!(
        "{}/cas/{prefix}",
        hf_srv.cdn_endpoint
    ))
    .unwrap();
    assert!(!direct_cdn_http_cfg.has_credentials());
    let direct_cdn_backend = S3RangeBackend::new(direct_cdn_http_cfg).unwrap();
    assert_eq!(
        direct_cdn_backend.get_range(&format!("blobs/{blob_slug}/data.blob"), 16, 64).unwrap().len(),
        64
    );

    // 4. End-to-end ChunkedBackingStore::from_uri_or_path("hf://...") cold fetch over 302 redirect.
    let cold_l2 = work.path().join("cold_hf_l2");
    let hf_store = {
        let _lock = ENV_TEST_LOCK.lock();
        let _env = ScopedEnvVars::set(&[
            ("HF_ENDPOINT", Some(&hf_srv.hub_endpoint)),
            ("AWS_ACCESS_KEY_ID", Some("AMBIENT_AK_MUST_NOT_LEAK")),
            ("AWS_SECRET_ACCESS_KEY", Some("AMBIENT_SK_MUST_NOT_LEAK")),
        ]);
        ChunkedBackingStore::from_uri_or_path("hf://datasets/stratabox/swebench-erofs", &cold_l2)
            .unwrap()
    };

    assert!(hf_store.has_layer(layer_id));
    assert!(hf_store.has_raw_blob(&published.blob_id));

    let reader = hf_store.open_blob_reader(&published.blob_id).unwrap();
    assert_eq!(reader.total_bytes(), blob_manifest.total_bytes);
    assert!(reader.num_chunks() >= 2);
    let mut fetched_blob = vec![0u8; reader.total_bytes() as usize];
    let n = reader.read_at(0, &mut fetched_blob).unwrap();
    assert_eq!(n, fetched_blob.len());
    assert_eq!(
        sha256_hex(&fetched_blob),
        sha256_hex(&hf_srv.state.objects[&format!("{prefix}/blobs/{blob_slug}/data.blob")])
    );
    assert!(hf_store.stats().chunks_fetched >= 2);

    match hf_store.prefetch_metadata(layer_id) {
        Ok(prefetched) => {
            assert_eq!(prefetched.manifest.layer_id, layer_id);
            let read_weights = hf_store.read_file(layer_id, "app/weights.bin").unwrap();
            assert_eq!(read_weights, large_payload);
            let read_info = hf_store.read_file(layer_id, "app/info.txt").unwrap();
            assert_eq!(read_info, b"pytest 8.3.0\n");
        }
        Err(e) if e.message.contains("ENOSYS") || e.message.contains("EPERM") => {}
        Err(e) => panic!("unexpected prefetch_metadata error: {e}"),
    }

    assert_eq!(hf_srv.state.header_leak_hits.load(Ordering::Relaxed), 0);
    assert!(hf_srv.state.cdn_requests.load(Ordering::Relaxed) >= 5);
}
