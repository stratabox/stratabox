//! Integration tests for zero-copy dataplane streaming and HMAC transfer tickets in `stratabox-control`:
//! 1. True zero-copy `O(1)`-RAM byte-stream passthrough (`proxy_sandbox_raw_stream`) across
//!    `files/read`, `files/write`, `files/batch_write`, `files/download_tar`, `files/list`,
//!    `files/stat`, `files/delete`, and `diff_files` — proving `ApiServer` forwards raw bytes
//!    and `x-stratabox-*` headers without JSON deserialization or re-serialization.
//! 2. Raw binary streaming routes (`PUT/GET /v1/sandboxes/{id}/files/raw` > 64 MiB bypassing
//!    `DefaultBodyLimit`, and `GET /v1/sandboxes/{id}/files/tar_stream` returning `application/gzip`).
//! 3. Direct-Edge HMAC-SHA256 transfer ticket issuance (`POST /v1/sandboxes/{id}/transfer_ticket`)
//!    and Direct-Edge verification (valid `Read` / `ReadWrite`, wrong `sandbox_id`, tampered HMAC,
//!    expired ticket, IAM auth rejection).

mod common;
use common::*;

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, OriginalUri, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicU64;
use stratabox_proto::constants::{
    HEADER_AUTO_RESUMED, HEADER_AUTO_RESUME_MS, HEADER_TRANSFER_TICKET,
};
use stratabox_proto::error::ApiResult;
use stratabox_proto::models::{
    RawFileReadQuery, RawFileWriteQuery, RawTarStreamQuery, TransferTicketClaims,
    TransferTicketRequest, TransferTicketResponse, TransferTicketScope,
};

const TEST_HMAC_SECRET: &str = "r2-control-edge-shared-hmac-secret-key";
const LARGE_STREAM_TOTAL_BYTES: u64 = 68 * 1024 * 1024; // 68 MiB (> 64 MiB MAX_RPC_FRAME_BYTES)
const STREAM_CHUNK_SIZE: usize = 64 * 1024; // 64 KiB

struct StreamingCanaryEdgeState {
    edge_id: String,
    endpoint: String,
    hmac_secret: String,
    last_raw_json_body: Mutex<Vec<u8>>,
    last_forwarded_ticket: Mutex<Option<String>>,
    uploaded_raw_bytes: AtomicU64,
    uploaded_raw_sha256: Mutex<[u8; 32]>,
    last_raw_put_query: Mutex<Option<RawFileWriteQuery>>,
}

fn compute_hmac_sha256(secret: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let digest = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn base64url_nopad_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(input.len() * 3 / 4 + 3);
    let mut accum = 0u32;
    let mut bits = 0u8;
    for ch in input.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(format!("invalid base64url byte: {ch}")),
        };
        accum = (accum << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push(((accum >> bits) & 0xff) as u8);
        }
    }
    Ok(buf)
}

fn verify_ticket_on_mock_direct_edge(
    secret: &str,
    headers: &HeaderMap,
    expected_sandbox_id: &str,
    need_write: bool,
) -> ApiResult<TransferTicketClaims> {
    let raw = headers
        .get(HEADER_TRANSFER_TICKET)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing x-stratabox-transfer-ticket"))?;

    let mut parts = raw.split('.');
    let prefix = parts.next().unwrap_or("");
    let payload_b64 = parts.next().unwrap_or("");
    let sig_hex = parts.next().unwrap_or("");
    if prefix != "sbxt1" || payload_b64.is_empty() || sig_hex.len() != 64 || parts.next().is_some()
    {
        return Err(ApiError::unauthorized("malformed transfer ticket"));
    }

    let expected_sig = hex_encode_32(&compute_hmac_sha256(
        secret.as_bytes(),
        format!("stratabox-transfer-v1.{payload_b64}").as_bytes(),
    ));
    let mut diff = 0u8;
    for (a, b) in sig_hex.bytes().zip(expected_sig.bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(ApiError::unauthorized(
            "invalid transfer ticket HMAC signature",
        ));
    }

    let claims_bytes = base64url_nopad_decode(payload_b64).map_err(ApiError::unauthorized)?;
    let claims: TransferTicketClaims =
        serde_json::from_slice(&claims_bytes).map_err(|e| ApiError::unauthorized(e.to_string()))?;
    if claims.v != 1 {
        return Err(ApiError::unauthorized("unsupported ticket version"));
    }
    if claims.sid != expected_sandbox_id {
        return Err(ApiError::forbidden(format!(
            "ticket bound to '{}', cannot access '{expected_sandbox_id}'",
            claims.sid
        )));
    }
    if now_epoch_ms() > claims.exp {
        return Err(ApiError::unauthorized("transfer ticket expired"));
    }
    if need_write && !claims.scope.allows_write() {
        return Err(ApiError::forbidden(
            "read-only transfer ticket cannot perform write operation",
        ));
    }
    Ok(claims)
}

fn deterministic_chunk(chunk_idx: u64, len: usize) -> Bytes {
    let mut v = vec![0u8; len];
    let mut state = chunk_idx
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(0xD1B5_4A32_D192_ED03);
    for slot in v.as_chunks_mut::<8>().0 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        *slot = word.to_le_bytes();
    }
    Bytes::from(v)
}

async fn canary_heartbeat(
    State(st): State<Arc<StreamingCanaryEdgeState>>,
) -> Json<EdgeHeartbeatSnapshot> {
    Json(EdgeHeartbeatSnapshot {
        edge_id: st.edge_id.clone(),
        endpoint: st.endpoint.clone(),
        is_cloud: false,
        healthy: true,
        supported_backends: vec![BackendKind::Container],
        hardware_tags: vec!["cpu".into()],
        cached_layers: vec![],
        cached_snapshots: vec![],
        cpu_utilization: 0.05,
        cpu_cores_total: 32,
        memory_used_mb: 512,
        memory_total_mb: 65_536,
        active_sandboxes: 1,
        max_sandboxes: 64,
        counts_by_group: vec![],
        timestamp_ms: now_epoch_ms(),
        paused_sandboxes: 1,
        auto_pause_count: 1,
        auto_resume_count: 0,
        reclaimed_bytes_total: 0,
        paused_gib_hours_saved: 0.0,
        fncall_warm_pool: 0,
        fncall_warm_hits: 0,
        fncall_invocations: 0,
        host_resources: None,
    })
}

async fn canary_passthrough_echo(
    State(st): State<Arc<StreamingCanaryEdgeState>>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let _claims = verify_ticket_on_mock_direct_edge(&st.hmac_secret, &headers, &id, false)?;
    *st.last_raw_json_body.lock() = body.to_vec();
    *st.last_forwarded_ticket.lock() = headers
        .get(HEADER_TRANSFER_TICKET)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let exact_resp = format!(
        "{{\"_zero_copy_resp_canary\":  \"streamed-untouched\", \"edge_uri\": \"{}\"}}",
        uri
    );
    let mut resp = Response::new(Body::from(exact_resp));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static(HEADER_AUTO_RESUMED),
        HeaderValue::from_static("false"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static(HEADER_AUTO_RESUME_MS),
        HeaderValue::from_static("0"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static("x-stratabox-custom-diag"),
        HeaderValue::from_static("passthrough-ok"),
    );
    Ok(resp)
}

async fn canary_raw_put(
    State(st): State<Arc<StreamingCanaryEdgeState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<RawFileWriteQuery>,
    body: Body,
) -> ApiResult<(HeaderMap, Json<FileWriteResponse>)> {
    let _claims = verify_ticket_on_mock_direct_edge(&st.hmac_secret, &headers, &id, true)?;
    *st.last_raw_put_query.lock() = Some(query.clone());

    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut stream = body.into_data_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| ApiError::internal(format!("stream read error: {e}")))?;
        total += chunk.len() as u64;
        hasher.update(&chunk);
    }
    st.uploaded_raw_bytes.store(total, Ordering::SeqCst);
    *st.uploaded_raw_sha256.lock() = hasher.finalize().into();

    let mut out_headers = HeaderMap::new();
    out_headers.insert(
        HeaderName::from_static(HEADER_AUTO_RESUMED),
        HeaderValue::from_static("false"),
    );
    out_headers.insert(
        HeaderName::from_static(HEADER_AUTO_RESUME_MS),
        HeaderValue::from_static("0"),
    );
    Ok((
        out_headers,
        Json(FileWriteResponse {
            path: query.path,
            bytes_written: total,
        }),
    ))
}

async fn canary_raw_get(
    State(st): State<Arc<StreamingCanaryEdgeState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<RawFileReadQuery>,
) -> ApiResult<Response> {
    let _claims = verify_ticket_on_mock_direct_edge(&st.hmac_secret, &headers, &id, false)?;
    assert_eq!(query.path, "/workspace/weights.safetensors");

    let total_chunks = LARGE_STREAM_TOTAL_BYTES / (STREAM_CHUNK_SIZE as u64);
    let byte_stream = futures::stream::iter(0..total_chunks)
        .map(|idx| Ok::<Bytes, std::io::Error>(deterministic_chunk(idx, STREAM_CHUNK_SIZE)));

    let mut resp = Response::new(Body::from_stream(byte_stream));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&LARGE_STREAM_TOTAL_BYTES.to_string()).unwrap(),
    );
    resp.headers_mut().insert(
        HeaderName::from_static(HEADER_AUTO_RESUMED),
        HeaderValue::from_static("false"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static(HEADER_AUTO_RESUME_MS),
        HeaderValue::from_static("0"),
    );
    Ok(resp)
}

async fn canary_tar_stream_get(
    State(st): State<Arc<StreamingCanaryEdgeState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<RawTarStreamQuery>,
) -> ApiResult<Response> {
    let _claims = verify_ticket_on_mock_direct_edge(&st.hmac_secret, &headers, &id, false)?;
    assert_eq!(query.path, "/workspace");

    // Stream multi-chunk `.tar.gz` bytes (`0x1f 0x8b` gzip magic header + deterministic chunks)
    // to verify chunked `application/gzip` streaming passthrough without buffering.
    let mut chunks: Vec<Bytes> = Vec::with_capacity(5);
    chunks.push(Bytes::from_static(&[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
    ]));
    for idx in 0..4u64 {
        chunks.push(deterministic_chunk(10_000 + idx, STREAM_CHUNK_SIZE));
    }
    let byte_stream = futures::stream::iter(chunks.into_iter().map(Ok::<Bytes, std::io::Error>));

    let mut resp = Response::new(Body::from_stream(byte_stream));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static(HEADER_AUTO_RESUMED),
        HeaderValue::from_static("false"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static(HEADER_AUTO_RESUME_MS),
        HeaderValue::from_static("0"),
    );
    Ok(resp)
}

#[tokio::test]
async fn apiserver_zero_copy_stream_passthrough_68mib_raw_io_and_hmac_transfer_tickets() {
    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_url = format!("http://{}", edge_listener.local_addr().unwrap());
    let edge_id = "edge-stream-01";
    let sandbox_id = SandboxId::generate(edge_id, BackendKind::Container)
        .unwrap()
        .to_string();

    let edge_state = Arc::new(StreamingCanaryEdgeState {
        edge_id: edge_id.to_string(),
        endpoint: edge_url.clone(),
        hmac_secret: TEST_HMAC_SECRET.to_string(),
        last_raw_json_body: Mutex::new(Vec::new()),
        last_forwarded_ticket: Mutex::new(None),
        uploaded_raw_bytes: AtomicU64::new(0),
        uploaded_raw_sha256: Mutex::new([0u8; 32]),
        last_raw_put_query: Mutex::new(None),
    });

    let edge_router = Router::new()
        .route(routes::EDGE_HEARTBEAT, get(canary_heartbeat))
        .route(
            routes::EDGE_SANDBOX_FILE_READ,
            post(canary_passthrough_echo),
        )
        .route(
            routes::EDGE_SANDBOX_FILE_WRITE,
            post(canary_passthrough_echo),
        )
        .route(
            routes::EDGE_SANDBOX_FILES_BATCH_WRITE,
            post(canary_passthrough_echo),
        )
        .route(
            routes::EDGE_SANDBOX_FILES_DOWNLOAD_TAR,
            post(canary_passthrough_echo),
        )
        .route(
            routes::EDGE_SANDBOX_FILE_LIST,
            post(canary_passthrough_echo),
        )
        .route(
            routes::EDGE_SANDBOX_FILE_STAT,
            post(canary_passthrough_echo),
        )
        .route(
            routes::EDGE_SANDBOX_FILE_DELETE,
            post(canary_passthrough_echo),
        )
        .route(routes::EDGE_SANDBOX_DIFF_FILES, get(canary_passthrough_echo))
        .route(
            routes::EDGE_SANDBOX_FILE_RAW,
            get(canary_raw_get)
                .put(canary_raw_put)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            routes::EDGE_SANDBOX_TAR_STREAM,
            get(canary_tar_stream_get).layer(DefaultBodyLimit::disable()),
        )
        .with_state(Arc::clone(&edge_state));

    let edge_task = tokio::spawn(async move {
        let _ = axum::serve(edge_listener, edge_router).await;
    });

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints(vec![edge_url.clone()]),
        apiserver: ApiServerConfig {
            transfer_hmac_secret: TEST_HMAC_SECRET.to_string(),
            default_transfer_ticket_ttl_secs: 300,
            ..Default::default()
        },
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", api_listener.local_addr().unwrap());
    let api_srv = Arc::clone(&cp.apiserver);
    let api_task = tokio::spawn(async move {
        let _ = api_srv.serve(api_listener).await;
    });

    let http = build_http_client(Some(Duration::from_secs(60)));

    // -------------------------------------------------------------------------
    // 1. Prove zero JSON deserialize/re-serialize on ApiServer dataplane routes.
    // -------------------------------------------------------------------------
    let raw_canary_req =
        b"{  \"path\" : \"/workspace/canary.txt\" , \"_unmodeled_client_canary\" : [1,  2, 3]  }";
    for suffix in [
        "files/read",
        "files/write",
        "files/batch_write",
        "files/download_tar",
        "files/list",
        "files/stat",
        "files/delete",
    ] {
        let resp = http
            .post(format!("{api_url}/v1/sandboxes/{sandbox_id}/{suffix}"))
            .bearer_auth(DEFAULT_ROOT_TOKEN)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(raw_canary_req.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "failed on route {suffix}");
        assert_eq!(
            resp.headers()
                .get(HEADER_AUTO_RESUMED)
                .and_then(|v| v.to_str().ok()),
            Some("false")
        );
        assert_eq!(
            resp.headers()
                .get(HEADER_AUTO_RESUME_MS)
                .and_then(|v| v.to_str().ok()),
            Some("0")
        );
        assert_eq!(
            resp.headers()
                .get("x-stratabox-custom-diag")
                .and_then(|v| v.to_str().ok()),
            Some("passthrough-ok")
        );

        let resp_bytes = resp.bytes().await.unwrap();
        let resp_str = std::str::from_utf8(&resp_bytes).unwrap();
        assert!(
            resp_str.contains("\"_zero_copy_resp_canary\":  \"streamed-untouched\""),
            "ApiServer must stream response bytes untouched without JSON re-formatting: {resp_str}"
        );
        assert_eq!(
            edge_state.last_raw_json_body.lock().as_slice(),
            raw_canary_req,
            "ApiServer must stream request bytes untouched without JSON deserialization on {suffix}"
        );
        assert!(
            edge_state
                .last_forwarded_ticket
                .lock()
                .as_deref()
                .is_some_and(|t| t.starts_with("sbxt1.")),
            "ApiServer should attach internal signed transfer ticket for Edge"
        );
    }

    // Also verify `GET /v1/sandboxes/{id}/diff_files` zero-copy passthrough.
    let diff_resp = http
        .get(format!("{api_url}/v1/sandboxes/{sandbox_id}/diff_files"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(diff_resp.status().as_u16(), 200);
    assert!(diff_resp
        .text()
        .await
        .unwrap()
        .contains("\"_zero_copy_resp_canary\":  \"streamed-untouched\""));

    // -------------------------------------------------------------------------
    // 2. Stream > 64 MiB (68 MiB) raw binary upload + download via `/files/raw`
    //    and `.tar.gz` via `/files/tar_stream` with O(1) RAM and zero Base64.
    // -------------------------------------------------------------------------
    let total_chunks = LARGE_STREAM_TOTAL_BYTES / (STREAM_CHUNK_SIZE as u64);
    let mut expected_hasher = Sha256::new();
    for idx in 0..total_chunks {
        expected_hasher.update(deterministic_chunk(idx, STREAM_CHUNK_SIZE));
    }
    let expected_sha256: [u8; 32] = expected_hasher.finalize().into();

    let put_stream = futures::stream::iter(0..total_chunks)
        .map(|idx| Ok::<Bytes, std::io::Error>(deterministic_chunk(idx, STREAM_CHUNK_SIZE)));

    let put_resp = http
        .put(format!(
            "{api_url}/v1/sandboxes/{sandbox_id}/files/raw?path=%2Fworkspace%2Fweights.safetensors&mode=420&create_parents=true"
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .body(reqwest::Body::wrap_stream(put_stream))
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status().as_u16(), 200);
    assert_eq!(
        put_resp
            .headers()
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    let put_json: FileWriteResponse = put_resp.json().await.unwrap();
    assert_eq!(put_json.path, "/workspace/weights.safetensors");
    assert_eq!(put_json.bytes_written, LARGE_STREAM_TOTAL_BYTES);
    assert_eq!(
        edge_state.uploaded_raw_bytes.load(Ordering::SeqCst),
        LARGE_STREAM_TOTAL_BYTES
    );
    assert_eq!(*edge_state.uploaded_raw_sha256.lock(), expected_sha256);
    let recorded_query = edge_state.last_raw_put_query.lock().clone().unwrap();
    assert_eq!(recorded_query.mode, Some(420));
    assert!(recorded_query.create_parents);

    let get_resp = http
        .get(format!(
            "{api_url}/v1/sandboxes/{sandbox_id}/files/raw?path=%2Fworkspace%2Fweights.safetensors"
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status().as_u16(), 200);
    assert_eq!(
        get_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert_eq!(
        get_resp
            .headers()
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );

    let mut dl_hasher = Sha256::new();
    let mut dl_total = 0u64;
    let mut dl_stream = get_resp.bytes_stream();
    while let Some(chunk) = dl_stream.next().await {
        let bytes = chunk.unwrap();
        dl_total += bytes.len() as u64;
        dl_hasher.update(&bytes);
    }
    assert_eq!(dl_total, LARGE_STREAM_TOTAL_BYTES);
    let actual_dl_sha256: [u8; 32] = dl_hasher.finalize().into();
    assert_eq!(actual_dl_sha256, expected_sha256);

    // Verify `GET /v1/sandboxes/{id}/files/tar_stream` streams `application/gzip`.
    let tar_resp = http
        .get(format!(
            "{api_url}/v1/sandboxes/{sandbox_id}/files/tar_stream?path=%2Fworkspace"
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(tar_resp.status().as_u16(), 200);
    assert_eq!(
        tar_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/gzip")
    );
    let tar_gz_bytes = tar_resp.bytes().await.unwrap();
    assert_eq!(&tar_gz_bytes[..2], &[0x1f, 0x8b]);
    assert_eq!(tar_gz_bytes.len(), 10 + 4 * STREAM_CHUNK_SIZE);
    assert_eq!(
        &tar_gz_bytes[10..10 + STREAM_CHUNK_SIZE],
        deterministic_chunk(10_000, STREAM_CHUNK_SIZE).as_ref()
    );

    // -------------------------------------------------------------------------
    // 3. Direct-Edge HMAC Transfer Ticket (`POST /v1/sandboxes/{id}/transfer_ticket`)
    // -------------------------------------------------------------------------
    // 3a. Unauthenticated request -> 401 UNAUTHORIZED.
    let unauth_ticket = http
        .post(format!(
            "{api_url}/v1/sandboxes/{sandbox_id}/transfer_ticket"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_ticket.status().as_u16(), 401);

    // 3b. Unknown edge in `sandbox_id` -> 404 NOT_FOUND.
    let missing_sbx = SandboxId::generate("edge-missing-99", BackendKind::Container)
        .unwrap()
        .to_string();
    let missing_ticket = http
        .post(format!(
            "{api_url}/v1/sandboxes/{missing_sbx}/transfer_ticket"
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_ticket.status().as_u16(), 404);

    // 3c. Issue default `ReadWrite` ticket (empty body) and talk directly to `edge_endpoint`.
    let rw_ticket_resp = http
        .post(format!(
            "{api_url}/v1/sandboxes/{sandbox_id}/transfer_ticket"
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(rw_ticket_resp.status().as_u16(), 200);
    let rw_ticket: TransferTicketResponse = rw_ticket_resp.json().await.unwrap();
    assert_eq!(rw_ticket.sandbox_id, sandbox_id);
    assert_eq!(rw_ticket.edge_endpoint, edge_url);
    assert!(rw_ticket.expires_at_ms > now_epoch_ms());

    let direct_put_ok = http
        .put(format!(
            "{}/v1/edge/sandboxes/{sandbox_id}/files/raw?path=%2Fworkspace%2Fdirect.bin",
            rw_ticket.edge_endpoint
        ))
        .header(HEADER_TRANSFER_TICKET, &rw_ticket.ticket)
        .body(b"direct-edge-bypass-payload".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(direct_put_ok.status().as_u16(), 200);

    // 3d. Issue `Read`-scoped ticket and verify Direct-Edge allows `GET` (200) and blocks `PUT` (403).
    let ro_ticket_resp = http
        .post(format!(
            "{api_url}/v1/sandboxes/{sandbox_id}/transfer_ticket"
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&TransferTicketRequest {
            ttl_secs: Some(60),
            scope: TransferTicketScope::Read,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ro_ticket_resp.status().as_u16(), 200);
    let ro_ticket: TransferTicketResponse = ro_ticket_resp.json().await.unwrap();

    let direct_ro_tar = http
        .get(format!(
            "{}/v1/edge/sandboxes/{sandbox_id}/files/tar_stream?path=%2Fworkspace",
            ro_ticket.edge_endpoint
        ))
        .header(HEADER_TRANSFER_TICKET, &ro_ticket.ticket)
        .send()
        .await
        .unwrap();
    assert_eq!(direct_ro_tar.status().as_u16(), 200);

    let direct_ro_put_denied = http
        .put(format!(
            "{}/v1/edge/sandboxes/{sandbox_id}/files/raw?path=%2Fworkspace%2Fdenied.bin",
            ro_ticket.edge_endpoint
        ))
        .header(HEADER_TRANSFER_TICKET, &ro_ticket.ticket)
        .body(b"should-fail".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(direct_ro_put_denied.status().as_u16(), 403);

    // 3e. Presenting valid ticket for wrong `sandbox_id` -> 403 FORBIDDEN.
    let other_sbx = SandboxId::generate(edge_id, BackendKind::Container)
        .unwrap()
        .to_string();
    let wrong_sbx_resp = http
        .put(format!(
            "{}/v1/edge/sandboxes/{other_sbx}/files/raw?path=%2Fworkspace%2Fdenied.bin",
            rw_ticket.edge_endpoint
        ))
        .header(HEADER_TRANSFER_TICKET, &rw_ticket.ticket)
        .body(b"wrong-sandbox".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_sbx_resp.status().as_u16(), 403);

    // 3f. Tampered HMAC signature -> 401 UNAUTHORIZED.
    let mut tampered = rw_ticket.ticket.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    let tampered_resp = http
        .put(format!(
            "{}/v1/edge/sandboxes/{sandbox_id}/files/raw?path=%2Fworkspace%2Fdenied.bin",
            rw_ticket.edge_endpoint
        ))
        .header(HEADER_TRANSFER_TICKET, &tampered)
        .body(b"tampered".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(tampered_resp.status().as_u16(), 401);

    // 3g. Expired ticket -> 401 UNAUTHORIZED.
    let expired_claims_json = serde_json::to_vec(&TransferTicketClaims {
        v: 1,
        sid: sandbox_id.clone(),
        exp: now_epoch_ms().saturating_sub(5_000),
        scope: TransferTicketScope::ReadWrite,
    })
    .unwrap();
    let expired_b64 = {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in expired_claims_json.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3f) as usize] as char);
            }
        }
        out
    };
    let expired_sig = hex_encode_32(&compute_hmac_sha256(
        TEST_HMAC_SECRET.as_bytes(),
        format!("stratabox-transfer-v1.{expired_b64}").as_bytes(),
    ));
    let expired_ticket = format!("sbxt1.{expired_b64}.{expired_sig}");
    let expired_resp = http
        .put(format!(
            "{}/v1/edge/sandboxes/{sandbox_id}/files/raw?path=%2Fworkspace%2Fdenied.bin",
            rw_ticket.edge_endpoint
        ))
        .header(HEADER_TRANSFER_TICKET, &expired_ticket)
        .body(b"expired".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(expired_resp.status().as_u16(), 401);

    api_task.abort();
    edge_task.abort();
}
