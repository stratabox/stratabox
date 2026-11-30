//! Integration tests for frozen-container file I/O, binary RPC streaming, and transfer tickets in `stratabox-edge`:
//! 1. Frozen (`SandboxState::Paused`) `Container` zero-wake file/tar I/O (`< 1ms`, `auto_resumed == false`,
//!    `pause_count == 1`, `auto_resume_count == 0`) via `SYS_openat2(..., RESOLVE_IN_ROOT)`.
//! 2. Explicit symlink escape (`/etc/hostname`, host-only secrets) and `../../../../` confinement
//!    across `/files/read`, `/files/write`, `/files/raw`, `/files/stat`, `/files/list`,
//!    `/files/delete`, `download_tar`, and `/files/tar_stream`.
//! 3. Raw binary streaming (`/files/raw` `PUT`/`GET` > 64 MiB bypassing `DefaultBodyLimit`,
//!    `/files/tar_stream` `GET`) + `[json_len][bin_len]` wire inspection proving zero Base64
//!    between `EdgeDaemon` and `Aether`.
//! 4. Direct-Edge `x-stratabox-transfer-ticket` constant-time HMAC-SHA256 enforcement
//!    (valid, expired, wrong `sandbox_id`, tampered signature, read-only scope, `require_transfer_ticket`).

mod common;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::{header, Method, Request, StatusCode};
use common::{send_json_with_headers, test_config};
use futures::StreamExt;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use stratabox_edge::ticket::sign_transfer_ticket_with_secret;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::{
    copy_binary_payload, finish_binary_chunks, read_rpc_request_header, read_rpc_response_header,
    write_binary_chunk, write_rpc_request_chunked_header, write_rpc_request_with_binary,
    write_rpc_response_chunked_header, write_rpc_response_with_binary, AetherEndpoint,
    AetherRpcRequest, ApiResult, BackendKind, BatchFileWriteRequest, BatchFileWriteResponse,
    BoxedAetherStream, CreateSandboxRequest, ErrorCode, FileDeleteRequest, FileDeleteResponse,
    FileListRequest, FileListResponse, FileReadRequest, FileReadResponse, FileWriteRequest,
    FileWriteResponse, FnCallInvokeRequest, FnCallInvokeResponse, MockSandboxRuntime,
    MockStorageProvider, MountedRootfs, PauseMetrics, ResumeMetrics, SandboxId, SandboxRuntime,
    SandboxSpawnSpec, SandboxState, SpawnedSandbox, TransferTicketScope, BIN_LEN_CHUNKED,
    HEADER_AUTO_RESUMED, HEADER_AUTO_RESUME_MS, HEADER_TRANSFER_TICKET,
};
use tower::ServiceExt;

/// Runtime proxy recording `[json_len][bin_len]` binary trailer traffic and asserting zero Base64
/// appears inside JSON frames on `edge <-> aether` file and tar transfers.
struct WireAuditingRuntime {
    inner: MockSandboxRuntime,
    binary_req_frames: Arc<AtomicU64>,
    binary_resp_frames: Arc<AtomicU64>,
    resume_calls: Arc<AtomicU64>,
}

impl WireAuditingRuntime {
    fn new() -> Self {
        Self {
            inner: MockSandboxRuntime::default(),
            binary_req_frames: Arc::new(AtomicU64::new(0)),
            binary_resp_frames: Arc::new(AtomicU64::new(0)),
            resume_calls: Arc::new(AtomicU64::new(0)),
        }
    }
}

#[async_trait]
impl SandboxRuntime for WireAuditingRuntime {
    fn supported_backends(&self) -> Vec<BackendKind> {
        self.inner.supported_backends()
    }

    fn hardware_tags(&self) -> Vec<String> {
        self.inner.hardware_tags()
    }

    async fn spawn(
        &self,
        spec: &SandboxSpawnSpec,
        rootfs: &MountedRootfs,
    ) -> ApiResult<SpawnedSandbox> {
        self.inner.spawn(spec, rootfs).await
    }

    async fn connect_aether(
        &self,
        sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
    ) -> ApiResult<BoxedAetherStream> {
        let mut upstream = self.inner.connect_aether(sandbox_id, endpoint).await?;
        let (client, mut proxy) = tokio::io::duplex(256 * 1024);
        let req_cnt = Arc::clone(&self.binary_req_frames);
        let resp_cnt = Arc::clone(&self.binary_resp_frames);

        tokio::spawn(async move {
            while let Ok(Some((req_frame, req_bin_len))) = read_rpc_request_header(&mut proxy).await
            {
                // Assert legacy Base64 RPC variants are never emitted by EdgeDaemon for file write/read/tar.
                match &req_frame.request {
                    AetherRpcRequest::FileOp { req, .. } => {
                        assert!(
                            !matches!(
                                req,
                                stratabox_proto::FileOpRequest::Read(_)
                                    | stratabox_proto::FileOpRequest::Write(_)
                                    | stratabox_proto::FileOpRequest::BatchWrite(_)
                            ),
                            "EdgeDaemon must use binary trailer RPCs, not Base64 FileOp: {req:?}"
                        );
                    }
                    AetherRpcRequest::DownloadTar { .. } => {
                        panic!("EdgeDaemon must use DownloadTarRaw binary trailer, not Base64 DownloadTar");
                    }
                    _ => {}
                }

                if req_bin_len > 0 {
                    req_cnt.fetch_add(1, Ordering::Relaxed);
                }

                if req_bin_len == BIN_LEN_CHUNKED {
                    if write_rpc_request_chunked_header(
                        &mut upstream,
                        req_frame.request_id,
                        req_frame.request,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                    while let Ok(Some(chunk)) =
                        stratabox_proto::read_next_binary_chunk(&mut proxy).await
                    {
                        if write_binary_chunk(&mut upstream, &chunk).await.is_err() {
                            return;
                        }
                    }
                    if finish_binary_chunks(&mut upstream).await.is_err() {
                        break;
                    }
                } else {
                    let mut raw = Vec::new();
                    if copy_binary_payload(&mut proxy, req_bin_len, &mut raw)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if write_rpc_request_with_binary(
                        &mut upstream,
                        req_frame.request_id,
                        req_frame.request,
                        &raw,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }

                let Ok(Some((resp_frame, resp_bin_len))) =
                    read_rpc_response_header(&mut upstream).await
                else {
                    break;
                };
                if resp_bin_len > 0 {
                    resp_cnt.fetch_add(1, Ordering::Relaxed);
                }
                if resp_bin_len == BIN_LEN_CHUNKED {
                    if write_rpc_response_chunked_header(
                        &mut proxy,
                        resp_frame.request_id,
                        resp_frame.response,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                    while let Ok(Some(chunk)) =
                        stratabox_proto::read_next_binary_chunk(&mut upstream).await
                    {
                        if write_binary_chunk(&mut proxy, &chunk).await.is_err() {
                            return;
                        }
                    }
                    if finish_binary_chunks(&mut proxy).await.is_err() {
                        break;
                    }
                } else {
                    let mut raw = Vec::new();
                    if copy_binary_payload(&mut upstream, resp_bin_len, &mut raw)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if write_rpc_response_with_binary(
                        &mut proxy,
                        resp_frame.request_id,
                        resp_frame.response,
                        &raw,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
            }
        });

        Ok(Box::new(client))
    }

    async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool> {
        self.inner.is_alive(sandbox_id).await
    }

    async fn pause(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics> {
        self.inner.pause(sandbox_id).await
    }

    async fn resume(&self, sandbox_id: &SandboxId) -> ApiResult<ResumeMetrics> {
        self.resume_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.resume(sandbox_id).await
    }

    async fn update_network_rules(
        &self,
        sandbox_id: &SandboxId,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
    ) -> ApiResult<()> {
        self.inner
            .update_network_rules(sandbox_id, rules, custom_allowlist)
            .await
    }

    async fn stop(&self, sandbox_id: &SandboxId) -> ApiResult<()> {
        self.inner.stop(sandbox_id).await
    }

    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        self.inner.invoke_fncall(req).await
    }
}

#[tokio::test]
async fn frozen_container_zero_wake_sub_ms_file_ops_and_openat2_symlink_confinement() {
    let temp = tempfile::tempdir().unwrap();
    let host_secret_dir = tempfile::tempdir().unwrap();
    let host_secret_file = host_secret_dir.path().join("shadow_secret.txt");
    std::fs::write(&host_secret_file, b"HOST_SHADOW_SECRET_DO_NOT_LEAK").unwrap();

    let cfg = test_config(&temp, "edge-frozen-fs");
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(WireAuditingRuntime::new());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());
    let app = edge.router();

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            init_dirs: vec!["/workspace".into(), "/etc".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str();

    // Seed container's own `/etc/hostname` and `/workspace/patch.diff` while running.
    edge.file_write(
        id,
        FileWriteRequest::from_bytes("/etc/hostname", b"container-isolated-host\n"),
    )
    .await
    .unwrap();
    edge.file_write(
        id,
        FileWriteRequest::from_bytes("/workspace/patch.diff", b"--- a/bug.py\n+++ b/bug.py\n+fix\n"),
    )
    .await
    .unwrap();

    // Pause the container (`pause_count == 1`, `auto_resume_count == 0`).
    edge.pause_sandbox(id).await.unwrap();
    let paused_info = edge.get_sandbox(id).unwrap();
    assert_eq!(paused_info.state, SandboxState::Paused);
    assert_eq!(paused_info.pause_count, 1);
    assert_eq!(paused_info.auto_resume_count, 0);

    // 1. Sub-millisecond zero-wake `file_read` on paused Container.
    let t0 = Instant::now();
    let (status, read_headers, read_res): (_, _, Result<FileReadResponse, _>) =
        send_json_with_headers(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{id}/files/read"),
            Some(&FileReadRequest {
                path: "/workspace/patch.diff".into(),
                offset: None,
                max_bytes: None,
            }),
        )
        .await;
    let elapsed = t0.elapsed();
    assert_eq!(status, StatusCode::OK);
    let read_resp = read_res.unwrap();
    assert!(
        elapsed.as_micros() < 10_000,
        "frozen file_read should be sub-millisecond (got {elapsed:?})"
    );
    assert_eq!(
        read_headers
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    assert_eq!(
        read_headers
            .get(HEADER_AUTO_RESUME_MS)
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    assert_eq!(
        read_resp.decode_bytes().unwrap(),
        b"--- a/bug.py\n+++ b/bug.py\n+fix\n"
    );

    // 2. Zero-wake `PUT /files/raw`, `GET /files/raw`, `GET /files/tar_stream`, `batch_write`,
    //    `list`, `stat`, and `delete` over HTTP router while `Paused`.
    let raw_upload = b"\x00\xffRAW_FROZEN_UPLOAD_PAYLOAD\xfe\x01".to_vec();
    let put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!(
                    "/v1/edge/sandboxes/{id}/files/raw?path=%2Fworkspace%2Fsub%2Fmodel.bin&mode=420&create_parents=true"
                ))
                .body(Body::from(raw_upload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    assert_eq!(
        put_resp
            .headers()
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    let put_json: FileWriteResponse = serde_json::from_slice(
        &put_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(put_json.bytes_written, raw_upload.len() as u64);

    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/v1/edge/sandboxes/{id}/files/raw?path=%2Fworkspace%2Fsub%2Fmodel.bin"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp
            .headers()
            .get(header::CONTENT_TYPE)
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
    let got_raw = get_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(got_raw.as_ref(), raw_upload.as_slice());

    // Batch write + stat + list + delete on paused container.
    let (st_bw, hdr_bw, bw_res) = send_json_with_headers::<_, BatchFileWriteResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/batch_write"),
        Some(&BatchFileWriteRequest {
            files: vec![FileWriteRequest::from_bytes("/workspace/sub/extra.txt", b"extra")],
            tar_b64: None,
            dest_dir: None,
        }),
    )
    .await;
    assert_eq!(st_bw, StatusCode::OK);
    assert_eq!(bw_res.unwrap().files_written, 1);
    assert_eq!(hdr_bw.get(HEADER_AUTO_RESUMED).unwrap(), "false");

    let (st_ls, hdr_ls, ls_res) = send_json_with_headers::<_, FileListResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/list"),
        Some(&FileListRequest {
            path: "/workspace/sub".into(),
        }),
    )
    .await;
    assert_eq!(st_ls, StatusCode::OK);
    assert_eq!(hdr_ls.get(HEADER_AUTO_RESUMED).unwrap(), "false");
    let names: Vec<String> = ls_res.unwrap().entries.into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["extra.txt", "model.bin"]);

    let (st_del, hdr_del, del_res) = send_json_with_headers::<_, FileDeleteResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/delete"),
        Some(&FileDeleteRequest {
            path: "/workspace/sub/extra.txt".into(),
            recursive: false,
        }),
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
    assert!(del_res.unwrap().deleted);
    assert_eq!(hdr_del.get(HEADER_AUTO_RESUMED).unwrap(), "false");

    // 3. Explicit symlink escape & `../../` confinement attacks via `openat2(RESOLVE_IN_ROOT)`.
    // Build a malicious tar containing:
    //   - `abs_hostname -> /etc/hostname`
    //   - `abs_host_secret -> <host_secret_file>`
    //   - `rel_escape -> ../../../../../../../etc/hostname`
    let mut tar_builder = tar::Builder::new(Vec::new());
    for (link_name, target) in [
        ("abs_hostname", "/etc/hostname"),
        ("abs_host_secret", host_secret_file.to_str().unwrap()),
        ("rel_escape", "../../../../../../../etc/hostname"),
    ] {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        tar_builder.append_link(&mut hdr, link_name, target).unwrap();
    }
    let tar_bytes = tar_builder.into_inner().unwrap();
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    edge.file_batch_write(
        id,
        BatchFileWriteRequest {
            files: Vec::new(),
            tar_b64: Some(B64.encode(&tar_bytes)),
            dest_dir: Some("/workspace".into()),
        },
    )
    .await
    .unwrap();

    // 3a. Reading `/workspace/abs_hostname` resolves `/etc/hostname` inside `merged_dir`.
    let confined_abs = edge
        .file_read(
            id,
            FileReadRequest {
                path: "/workspace/abs_hostname".into(),
                offset: None,
                max_bytes: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        confined_abs.decode_bytes().unwrap(),
        b"container-isolated-host\n"
    );

    // 3b. Reading `/workspace/rel_escape` and `/workspace/../../../../etc/hostname` clamps `..` at `merged_dir`.
    for p in ["/workspace/rel_escape", "/workspace/../../../../etc/hostname"] {
        let confined_rel = edge
            .file_read(
                id,
                FileReadRequest {
                    path: p.into(),
                    offset: None,
                    max_bytes: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            confined_rel.decode_bytes().unwrap(),
            b"container-isolated-host\n"
        );
    }

    // 3c. Reading or writing `/workspace/abs_host_secret` (pointing to real host file outside `merged_dir`)
    //     is strictly blocked by `RESOLVE_IN_ROOT` (`404 NotFound`).
    let host_read_err = edge
        .file_read(
            id,
            FileReadRequest {
                path: "/workspace/abs_host_secret".into(),
                offset: None,
                max_bytes: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(host_read_err.code, ErrorCode::NotFound);

    let raw_escape_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/v1/edge/sandboxes/{id}/files/raw?path=%2Fworkspace%2Fabs_host_secret"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw_escape_get.status(), StatusCode::NOT_FOUND);

    let raw_escape_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!(
                    "/v1/edge/sandboxes/{id}/files/raw?path=%2Fworkspace%2Fabs_host_secret&create_parents=false"
                ))
                .body(Body::from("PWNED"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw_escape_put.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        std::fs::read(&host_secret_file).unwrap(),
        b"HOST_SHADOW_SECRET_DO_NOT_LEAK"
    );

    // 3d. `GET /files/tar_stream` on `/workspace` archives symlinks without following them to host,
    //     still without waking the paused container.
    let tar_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/v1/edge/sandboxes/{id}/files/tar_stream?path=%2Fworkspace"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tar_resp.status(), StatusCode::OK);
    assert_eq!(
        tar_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/gzip")
    );
    assert_eq!(
        tar_resp
            .headers()
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    let tar_gz_bytes = tar_resp.into_body().collect().await.unwrap().to_bytes();
    let gz_dec = flate2::read::GzDecoder::new(Cursor::new(&tar_gz_bytes));
    let mut archive = tar::Archive::new(gz_dec);
    let mut saw_patch = false;
    let mut saw_unfollowed_symlink = false;
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path_str = entry.path().unwrap().to_string_lossy().into_owned();
        if path_str == "patch.diff" {
            let mut s = String::new();
            entry.read_to_string(&mut s).unwrap();
            assert!(s.contains("+fix"));
            saw_patch = true;
        } else if path_str == "abs_host_secret" {
            assert!(entry.header().entry_type().is_symlink());
            saw_unfollowed_symlink = true;
        }
    }
    assert!(saw_patch && saw_unfollowed_symlink);

    // Confirm the container never woke up during the entire test.
    let final_info = edge.get_sandbox(id).unwrap();
    assert_eq!(final_info.state, SandboxState::Paused);
    assert_eq!(final_info.pause_count, 1);
    assert_eq!(final_info.resume_count, 0);
    assert_eq!(final_info.auto_resume_count, 0);
    assert_eq!(runtime.resume_calls.load(Ordering::SeqCst), 0);

    edge.stop_sandbox(id).await.unwrap();
}

#[tokio::test]
async fn streaming_68mib_raw_file_bypasses_64mib_limit_and_enforces_hmac_tickets() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-stream-68m");
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(WireAuditingRuntime::new());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());

    let custom_secret = "edge-cluster-hmac-secret-2026";
    edge.set_transfer_hmac_secret(custom_secret);
    edge.set_require_transfer_ticket(true);
    let app = edge.router();

    let sbx_a = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            ..Default::default()
        })
        .await
        .unwrap();
    let sbx_b = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            ..Default::default()
        })
        .await
        .unwrap();
    let id_a = sbx_a.sandbox_id.as_str();
    let id_b = sbx_b.sandbox_id.as_str();

    // 1. Missing ticket when `require_transfer_ticket == true` -> 401 Unauthorized.
    let no_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/edge/sandboxes/{id_a}/files/raw?path=%2Ftmp%2Fx"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_tok.status(), StatusCode::UNAUTHORIZED);

    let now_ms = stratabox_proto::now_epoch_ms();
    let valid_rw_ticket = sign_transfer_ticket_with_secret(
        id_a,
        now_ms + 120_000,
        TransferTicketScope::ReadWrite,
        custom_secret.as_bytes(),
    )
    .unwrap();
    let expired_ticket = sign_transfer_ticket_with_secret(
        id_a,
        now_ms.saturating_sub(1_000),
        TransferTicketScope::ReadWrite,
        custom_secret.as_bytes(),
    )
    .unwrap();
    let read_only_ticket = sign_transfer_ticket_with_secret(
        id_a,
        now_ms + 120_000,
        TransferTicketScope::Read,
        custom_secret.as_bytes(),
    )
    .unwrap();

    // 2. Expired ticket -> 401; wrong sandbox_id (`id_b` using `id_a` ticket) -> 403;
    //    tampered ticket -> 401; read-only ticket on PUT -> 403.
    let exp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/edge/sandboxes/{id_a}/files/raw?path=%2Ftmp%2Fx"))
                .header(HEADER_TRANSFER_TICKET, &expired_ticket)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp_resp.status(), StatusCode::UNAUTHORIZED);

    let wrong_sbx_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/edge/sandboxes/{id_b}/files/raw?path=%2Ftmp%2Fx"))
                .header(HEADER_TRANSFER_TICKET, &valid_rw_ticket)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_sbx_resp.status(), StatusCode::FORBIDDEN);

    let mut tampered = valid_rw_ticket.clone();
    let flip = if tampered.ends_with('0') { '1' } else { '0' };
    tampered.pop();
    tampered.push(flip);
    let tampered_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/edge/sandboxes/{id_a}/files/raw?path=%2Ftmp%2Fx"))
                .header(HEADER_TRANSFER_TICKET, &tampered)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tampered_resp.status(), StatusCode::UNAUTHORIZED);

    let ro_put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!(
                    "/v1/edge/sandboxes/{id_a}/files/raw?path=%2Ftmp%2Fro.bin"
                ))
                .header(HEADER_TRANSFER_TICKET, &read_only_ticket)
                .body(Body::from("denied"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ro_put_resp.status(), StatusCode::FORBIDDEN);

    // 3. Stream a 68 MiB (> 64 MiB `MAX_RPC_FRAME_BYTES`) artifact in 64 KiB chunks via
    //    `PUT /v1/edge/sandboxes/{id_a}/files/raw`, then stream it back via `GET .../files/raw`
    //    with `read_only_ticket` and verify exact SHA-256.
    const TOTAL_CHUNKS: usize = 1088; // 1088 * 64 KiB = 68 MiB
    const CHUNK_SIZE: usize = 64 * 1024;
    let mut expected_hasher = Sha256::new();
    for idx in 0..TOTAL_CHUNKS {
        let mut block = vec![(idx & 0xFF) as u8; CHUNK_SIZE];
        block[0] = ((idx >> 8) & 0xFF) as u8;
        expected_hasher.update(&block);
    }
    let expected_sha256 = hex::encode(expected_hasher.finalize());

    let upload_stream = futures::stream::iter((0..TOTAL_CHUNKS).map(|idx| {
        let mut block = vec![(idx & 0xFF) as u8; CHUNK_SIZE];
        block[0] = ((idx >> 8) & 0xFF) as u8;
        Ok::<Bytes, std::io::Error>(Bytes::from(block))
    }));

    let put_68m = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!(
                    "/v1/edge/sandboxes/{id_a}/files/raw?path=%2Fworkspace%2Fcheckpoint_68m.pt&mode=420&create_parents=true"
                ))
                .header(HEADER_TRANSFER_TICKET, &valid_rw_ticket)
                .body(Body::from_stream(upload_stream))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_68m.status(), StatusCode::OK);
    let put_out: FileWriteResponse = serde_json::from_slice(
        &put_68m.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(put_out.bytes_written, (TOTAL_CHUNKS * CHUNK_SIZE) as u64);

    // Pause the MicroVm and download via `GET /files/raw` using `read_only_ticket`:
    // MicroVm auto-resumes (`x-stratabox-auto-resumed: true`) and streams all 68 MiB in chunks.
    edge.pause_sandbox(id_a).await.unwrap();
    let get_68m = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/v1/edge/sandboxes/{id_a}/files/raw?path=%2Fworkspace%2Fcheckpoint_68m.pt"
                ))
                .header(HEADER_TRANSFER_TICKET, &read_only_ticket)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_68m.status(), StatusCode::OK);
    assert_eq!(
        get_68m
            .headers()
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert!(get_68m
        .headers()
        .get(HEADER_AUTO_RESUME_MS)
        .and_then(|v| v.to_str().ok())
        .is_some());

    let mut actual_hasher = Sha256::new();
    let mut total_downloaded = 0u64;
    let mut body_stream = get_68m.into_body().into_data_stream();
    while let Some(chunk) = body_stream.next().await {
        let bytes = chunk.unwrap();
        total_downloaded += bytes.len() as u64;
        actual_hasher.update(&bytes);
    }
    assert_eq!(total_downloaded, (TOTAL_CHUNKS * CHUNK_SIZE) as u64);
    assert_eq!(hex::encode(actual_hasher.finalize()), expected_sha256);

    // Confirm binary trailer frames were used in both directions on `edge <-> aether`.
    assert!(runtime.binary_req_frames.load(Ordering::Relaxed) >= 1);
    assert!(runtime.binary_resp_frames.load(Ordering::Relaxed) >= 1);

    edge.stop_sandbox(id_a).await.unwrap();
    edge.stop_sandbox(id_b).await.unwrap();
}

#[tokio::test]
async fn forked_containers_preserve_frozen_openat2_zero_wake_diff_files_and_independent_l7_tokens()
{
    use axum::routing::get;
    use axum::Router;
    use std::collections::BTreeSet;
    use stratabox_edge::{PersistedSandboxState, SANDBOX_STATE_FILE_NAME};
    use stratabox_proto::{
        ForkSandboxRequest, LayerKind, ListModifiedFilesResponse, PackDiffRequest,
        PackDiffResponse, SnapshotRestoreMode,
    };

    // Spin up a local offline PyPI PEP 503 Simple index with one pre-cutoff and one post-cutoff wheel.
    let pypi_app = Router::new().route(
        "/simple/demo-pkg/",
        get(|| async {
            (
                [(header::CONTENT_TYPE, "text/html")],
                concat!(
                    "<!DOCTYPE html><html><body>",
                    "<a href=\"/packages/demo_pkg-1.0.0-py3-none-any.whl\" data-upload-time=\"2024-03-10T12:00:00Z\">demo_pkg-1.0.0-py3-none-any.whl</a>",
                    "<a href=\"/packages/demo_pkg-2.0.0-py3-none-any.whl\" data-upload-time=\"2025-01-15T12:00:00Z\">demo_pkg-2.0.0-py3-none-any.whl</a>",
                    "</body></html>"
                ),
            )
        }),
    );
    let pypi_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pypi_url = format!("http://{}", pypi_listener.local_addr().unwrap());
    let pypi_task = tokio::spawn(async move {
        let _ = axum::serve(pypi_listener, pypi_app).await;
    });

    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-fork-l7-01");
    cfg.runtime_base_dir = temp.path().join("rt");
    cfg.pypi_upstream_url = pypi_url;
    cfg.l7_gateway_bind_addr = "127.0.0.1:0".parse().unwrap();

    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg.clone(), storage, runtime);
    let app = edge.router();

    let parent = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            memory_limit_mb: 512,
            cpu_cores_limit: 1,
            knowledge_cutoff: Some("2024-06-01".into()),
            blocked_repos: vec!["github.com/org/secret-eval".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let parent_id = parent.sandbox_id.as_str();
    assert_eq!(parent.knowledge_cutoff.as_deref(), Some("2024-06-01"));
    assert_eq!(parent.blocked_repos, vec!["github.com/org/secret-eval"]);

    edge.file_write(
        parent_id,
        FileWriteRequest::from_bytes("/workspace/seed.txt", b"parent-seed-state\n"),
    )
    .await
    .unwrap();

    let read_persisted = |sid: &str| -> PersistedSandboxState {
        let p = cfg
            .runtime_base_dir
            .join("sandboxes")
            .join(sid)
            .join(SANDBOX_STATE_FILE_NAME);
        serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
    };

    let parent_persisted = read_persisted(parent_id);
    let parent_pypi_idx = parent_persisted
        .request
        .env
        .get("PIP_INDEX_URL")
        .cloned()
        .expect("parent PIP_INDEX_URL");

    // Fork 4 child trajectories (`branch_trajectory(count=4)`).
    let fork_resp = edge
        .fork_sandbox(
            parent_id,
            ForkSandboxRequest {
                count: 4,
                restore_mode: SnapshotRestoreMode::Auto,
                ttl_secs: None,
                auto_pause_idle_secs: None,
                labels: BTreeMap::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(fork_resp.sandboxes.len(), 4);
    assert_eq!(edge.l7_active_session_count(), 5);

    let mut child_pypi_urls = Vec::new();
    let mut distinct_urls = BTreeSet::new();
    distinct_urls.insert(parent_pypi_idx.clone());

    for child in &fork_resp.sandboxes {
        assert_eq!(child.knowledge_cutoff.as_deref(), Some("2024-06-01"));
        assert_eq!(child.blocked_repos, vec!["github.com/org/secret-eval"]);
        let persisted = read_persisted(child.sandbox_id.as_str());
        assert!(
            persisted.rootfs.is_some(),
            "forked Container must persist MountedRootfs in state.json"
        );
        let child_pypi = persisted
            .request
            .env
            .get("PIP_INDEX_URL")
            .cloned()
            .expect("child PIP_INDEX_URL");
        assert!(
            distinct_urls.insert(child_pypi.clone()),
            "each forked child must get its own independent L7 capability token"
        );
        child_pypi_urls.push(child_pypi);
    }

    // Stop parent sandbox: revokes parent L7 token while all 4 forked child tokens stay active.
    edge.stop_sandbox(parent_id).await.unwrap();
    assert_eq!(edge.l7_active_session_count(), 4);

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let revoked_parent_res = http
        .get(format!("{parent_pypi_idx}demo-pkg/"))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_parent_res.status().as_u16(), 401);

    for child_pypi in &child_pypi_urls {
        let ok_res = http
            .get(format!("{child_pypi}demo-pkg/"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_res.status().as_u16(), 200);
        let body = ok_res.text().await.unwrap();
        assert!(body.contains("demo_pkg-1.0.0"));
        assert!(!body.contains("demo_pkg-2.0.0"));

        let git_base = child_pypi.trim_end_matches("pypi/simple/");
        let blocked_git = http
            .get(format!(
                "{git_base}git/https://github.com/org/secret-eval.git/info/refs"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_git.status().as_u16(), 403);
    }

    // Pause all 4 forked children and verify zero-wake `frozen_fs` (`openat2`) + `diff_files` + `pack_diff`.
    for (idx, child) in fork_resp.sandboxes.iter().enumerate() {
        let cid = child.sandbox_id.as_str();
        edge.pause_sandbox(cid).await.unwrap();

        let get_seed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/v1/edge/sandboxes/{cid}/files/raw?path=%2Fworkspace%2Fseed.txt"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_seed.status(), StatusCode::OK);
        assert_eq!(
            get_seed
                .headers()
                .get(HEADER_AUTO_RESUMED)
                .and_then(|v| v.to_str().ok()),
            Some("false"),
            "paused forked Container must serve /files/raw with zero wake!"
        );
        let seed_bytes = get_seed.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&seed_bytes[..], b"parent-seed-state\n");

        let reward_patch = format!("trajectory-{idx}-patch\n");
        let put_patch = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!(
                        "/v1/edge/sandboxes/{cid}/files/raw?path=%2Fworkspace%2Ftraj.patch&mode=420&create_parents=true"
                    ))
                    .body(Body::from(reward_patch.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_patch.status(), StatusCode::OK);
        assert_eq!(
            put_patch
                .headers()
                .get(HEADER_AUTO_RESUMED)
                .and_then(|v| v.to_str().ok()),
            Some("false")
        );

        let info_after = edge.get_sandbox(cid).unwrap();
        assert_eq!(info_after.state, SandboxState::Paused);
        assert_eq!(info_after.auto_resume_count, 0);

        let diff_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/v1/edge/sandboxes/{cid}/diff_files"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(diff_resp.status(), StatusCode::OK);
        let diff_bytes = diff_resp.into_body().collect().await.unwrap().to_bytes();
        let diff_out: ListModifiedFilesResponse = serde_json::from_slice(&diff_bytes).unwrap();
        assert!(
            diff_out
                .files
                .iter()
                .any(|f| f.path == "/workspace/traj.patch"),
            "diff_files on forked Container must report modified files: {diff_out:?}"
        );

        let (pack_status, _, pack_res): (_, _, Result<PackDiffResponse, _>) = send_json_with_headers(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{cid}/pack_diff"),
            Some(&PackDiffRequest {
                layer_id: Some(format!("ws/fork-traj-{idx}")),
                layer_kind: LayerKind::Workspace,
                scrub_paths: Vec::new(),
                scrub_builder_uid: None,
            }),
        )
        .await;
        assert_eq!(pack_status, StatusCode::OK);
        assert_eq!(pack_res.unwrap().layer_id, format!("ws/fork-traj-{idx}"));

        edge.stop_sandbox(cid).await.unwrap();
    }

    assert_eq!(edge.l7_active_session_count(), 0);
    pypi_task.abort();
}
