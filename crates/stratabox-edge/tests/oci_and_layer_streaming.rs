//! OCI runtime config auto-application, `scratch_quota_mb` forwarding, `timeout_ms == 0`
//! normalization, `stream/kill`, `layers/import_oci`, and streaming layer upload tests.

mod common;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{send_json, send_json_with_headers, test_config};
use http_body_util::BodyExt;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::routes;
use stratabox_proto::{
    AetherEndpoint, ApiError, ApiResult, BackendKind, BoxedAetherStream, CreateSandboxRequest,
    ExecRequest, ExecResponse, FnCallInvokeRequest, FnCallInvokeResponse, LayerKind,
    MockSandboxRuntime, MockStorageProvider, MountedRootfs, PackDiffRequest, PackDiffResponse,
    PauseMetrics, ResumeMetrics, SandboxId, SandboxRuntime, SandboxSpawnSpec, SpawnedSandbox,
};
use tower::ServiceExt;

type RecordedUploadFile = (String, LayerKind, String, bool, Vec<u8>, std::path::PathBuf);

struct RecordingStorage {
    inner: MockStorageProvider,
    oci_configs: parking_lot::Mutex<BTreeMap<String, stratabox_proto::OciRuntimeConfig>>,
    recorded_scratch_quotas: parking_lot::Mutex<Vec<Option<u64>>>,
    recorded_upload_files: parking_lot::Mutex<Vec<RecordedUploadFile>>,
    fail_import_file: AtomicBool,
}

impl RecordingStorage {
    fn new(layers: Vec<String>) -> Self {
        Self {
            inner: MockStorageProvider::new(layers),
            oci_configs: parking_lot::Mutex::new(BTreeMap::new()),
            recorded_scratch_quotas: parking_lot::Mutex::new(Vec::new()),
            recorded_upload_files: parking_lot::Mutex::new(Vec::new()),
            fail_import_file: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl stratabox_proto::StorageProvider for RecordingStorage {
    async fn prepare_rootfs(&self, spec: &stratabox_proto::RootfsSpec) -> ApiResult<MountedRootfs> {
        self.recorded_scratch_quotas
            .lock()
            .push(spec.scratch_quota_mb);
        self.inner.prepare_rootfs(spec).await
    }

    async fn pack_diff(
        &self,
        sandbox_id: &SandboxId,
        upper_dir: &std::path::Path,
        req: &PackDiffRequest,
    ) -> ApiResult<PackDiffResponse> {
        self.inner.pack_diff(sandbox_id, upper_dir, req).await
    }

    async fn cleanup_rootfs(
        &self,
        sandbox_id: &SandboxId,
        rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        self.inner.cleanup_rootfs(sandbox_id, rootfs).await
    }

    fn cached_layers(&self) -> Vec<String> {
        self.inner.cached_layers()
    }

    fn get_layer_oci_config(&self, layer_id: &str) -> Option<stratabox_proto::OciRuntimeConfig> {
        self.oci_configs.lock().get(layer_id).cloned()
    }

    async fn import_oci_layer(
        &self,
        req: &stratabox_proto::ImportOciLayerRequest,
    ) -> ApiResult<stratabox_proto::LayerInfo> {
        let cfg = stratabox_proto::OciRuntimeConfig {
            env: BTreeMap::from([("OCI_SRC".to_string(), req.source.clone())]),
            working_dir: Some("/app".to_string()),
            user: Some("appuser".to_string()),
            ..Default::default()
        };
        self.oci_configs
            .lock()
            .insert(req.layer_id.clone(), cfg.clone());
        Ok(stratabox_proto::LayerInfo {
            layer_id: req.layer_id.clone(),
            kind: LayerKind::Base,
            size_bytes: 12345,
            sha256: "abc123".to_string(),
            edge_ids: Vec::new(),
            oci_config: Some(cfg),
        })
    }

    async fn import_layer_file(
        &self,
        layer_id: &str,
        kind: LayerKind,
        path: &std::path::Path,
        format: &str,
        overwrite: bool,
    ) -> ApiResult<stratabox_proto::LayerInfo> {
        let bytes = tokio::fs::read(path)
            .await
            .map_err(|e| ApiError::internal(format!("read staged file: {e}")))?;
        self.recorded_upload_files.lock().push((
            layer_id.to_string(),
            kind,
            format.to_string(),
            overwrite,
            bytes.clone(),
            path.to_path_buf(),
        ));
        if self.fail_import_file.load(Ordering::Acquire) {
            return Err(ApiError::invalid_argument("simulated corrupt tar"));
        }
        Ok(stratabox_proto::LayerInfo {
            layer_id: layer_id.to_string(),
            kind,
            size_bytes: bytes.len() as u64,
            sha256: "deadbeef".to_string(),
            edge_ids: Vec::new(),
            oci_config: None,
        })
    }
}

struct InspectingRuntime {
    inner: MockSandboxRuntime,
    spawn_requests: parking_lot::Mutex<Vec<CreateSandboxRequest>>,
    observed_exec_timeouts: Arc<parking_lot::Mutex<Vec<u64>>>,
}

impl InspectingRuntime {
    fn new() -> Self {
        Self {
            inner: MockSandboxRuntime::default(),
            spawn_requests: parking_lot::Mutex::new(Vec::new()),
            observed_exec_timeouts: Arc::new(parking_lot::Mutex::new(Vec::new())),
        }
    }
}

#[async_trait]
impl SandboxRuntime for InspectingRuntime {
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
        self.spawn_requests.lock().push(spec.request.clone());
        self.inner.spawn(spec, rootfs).await
    }

    async fn connect_aether(
        &self,
        sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
    ) -> ApiResult<BoxedAetherStream> {
        let mut upstream = self.inner.connect_aether(sandbox_id, endpoint).await?;
        let (client, mut proxy) = tokio::io::duplex(256 * 1024);
        let timeouts = Arc::clone(&self.observed_exec_timeouts);
        tokio::spawn(async move {
            while let Ok(Some(frame)) = stratabox_proto::read_rpc_request(&mut proxy).await {
                if let stratabox_proto::AetherRpcRequest::Exec(ref exec) = frame.request {
                    timeouts.lock().push(exec.timeout_ms);
                }
                if stratabox_proto::write_rpc_request(
                    &mut upstream,
                    frame.request_id,
                    frame.request,
                )
                .await
                .is_err()
                {
                    break;
                }
                match stratabox_proto::read_rpc_response(&mut upstream).await {
                    Ok(Some(resp)) => {
                        if stratabox_proto::write_rpc_response(
                            &mut proxy,
                            resp.request_id,
                            resp.response,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    _ => break,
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
async fn oci_config_auto_apply_scratch_quota_and_timeout_zero_normalization() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-harbor-01");
    let storage = Arc::new(RecordingStorage::new(vec!["base/py312:latest".into()]));
    storage.oci_configs.lock().insert(
        "base/py312:latest".to_string(),
        stratabox_proto::OciRuntimeConfig {
            env: BTreeMap::from([
                ("PYTHONUNBUFFERED".to_string(), "1".to_string()),
                ("FROM_OCI".to_string(), "default_val".to_string()),
            ]),
            working_dir: Some("/testbed".to_string()),
            user: Some("worker".to_string()),
            ..Default::default()
        },
    );
    let runtime = Arc::new(InspectingRuntime::new());
    let edge = EdgeDaemon::new(cfg, storage.clone(), runtime.clone());
    let app = edge.router();

    // `apply_oci_config: true` merges OCI env/workdir/user without clobbering caller overrides
    // and forwards `scratch_quota_mb` into `RootfsSpec`.
    let sbx1 = edge
        .create_sandbox(CreateSandboxRequest {
            base_layer: Some("base/py312:latest".into()),
            env: BTreeMap::from([("FROM_OCI".to_string(), "caller_override".to_string())]),
            scratch_quota_mb: Some(1024),
            apply_oci_config: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sbx1.init_user, "worker");
    assert_eq!(*storage.recorded_scratch_quotas.lock(), vec![Some(1024)]);

    let spawn1 = runtime.spawn_requests.lock()[0].clone();
    assert_eq!(spawn1.init_user, "worker");
    assert_eq!(
        spawn1.env.get("PYTHONUNBUFFERED").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        spawn1.env.get("FROM_OCI").map(String::as_str),
        Some("caller_override"),
        "caller-specified env must not be clobbered by OCI defaults"
    );
    assert_eq!(
        spawn1.env.get("STRATABOX_OCI_WORKDIR").map(String::as_str),
        Some("/testbed")
    );

    // `apply_oci_config: false` skips OCI runtime config.
    let sbx2 = edge
        .create_sandbox(CreateSandboxRequest {
            base_layer: Some("base/py312:latest".into()),
            apply_oci_config: false,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sbx2.init_user, "root");
    let spawn2 = runtime.spawn_requests.lock()[1].clone();
    assert_eq!(spawn2.init_user, "root");
    assert!(!spawn2.env.contains_key("PYTHONUNBUFFERED"));
    assert!(!spawn2.env.contains_key("STRATABOX_OCI_WORKDIR"));

    // `ExecRequest { timeout_ms: 0 }` normalizes to `DEFAULT_EXEC_TIMEOUT_MS` in the forwarded RPC.
    let (status, exec_res) = send_json::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{}/exec", sbx1.sandbox_id),
        Some(&ExecRequest {
            cmd: "echo normalized".into(),
            timeout_ms: 0,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exec_res.unwrap().stdout, "normalized\n");
    assert_eq!(
        *runtime.observed_exec_timeouts.lock(),
        vec![stratabox_proto::DEFAULT_EXEC_TIMEOUT_MS]
    );

    edge.stop_sandbox(sbx1.sandbox_id.as_str()).await.unwrap();
    edge.stop_sandbox(sbx2.sandbox_id.as_str()).await.unwrap();
}

#[tokio::test]
async fn edge_stream_kill_import_oci_and_streaming_layer_upload_routes() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-harbor-02");
    let storage = Arc::new(RecordingStorage::new(vec!["base/ubuntu:24.04".into()]));
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage.clone(), runtime);
    let app = edge.router();

    // `POST /v1/edge/sandboxes/{id}/stream/kill` auto-resumes a paused sandbox and returns headers.
    let sbx = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str();
    edge.pause_sandbox(id).await.unwrap();

    let (status, headers, kill_res) =
        send_json_with_headers::<_, stratabox_proto::StreamKillResponse>(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{id}/stream/kill"),
            Some(&stratabox_proto::StreamKillRequest {
                stream_id: "stream-xyz".into(),
                signal: 9,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let killed = kill_res.unwrap();
    assert_eq!(killed.stream_id, "stream-xyz");
    assert!(killed.killed);
    assert_eq!(
        headers
            .get(stratabox_proto::HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    edge.stop_sandbox(id).await.unwrap();

    // `POST /v1/edge/layers/import_oci`
    let (status, imported) = send_json::<_, stratabox_proto::LayerInfo>(
        &app,
        Method::POST,
        routes::EDGE_LAYERS_IMPORT_OCI,
        Some(&stratabox_proto::ImportOciLayerRequest {
            layer_id: "base/custom-oci:v1".into(),
            source: "docker:alpine:3.20".into(),
            image_ref: Some("alpine:3.20".into()),
            multi_device: false,
            overwrite: true,
            pull_if_missing: true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let info = imported.unwrap();
    assert_eq!(info.layer_id, "base/custom-oci:v1");
    assert!(info.edge_ids.contains(&"edge-harbor-02".to_string()));
    assert_eq!(
        info.oci_config
            .as_ref()
            .and_then(|c| c.working_dir.as_deref()),
        Some("/app")
    );

    // `POST /v1/edge/layers/upload` streams raw bytes to staging and removes the temp file after import.
    let payload = vec![0xABu8; 512 * 1024];
    let upload_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/edge/layers/upload?layer_id=base/streamed:v1&kind=base&format=oci_tar&overwrite=false")
        .header("content-type", "application/octet-stream")
        .body(Body::from(payload.clone()))
        .unwrap();
    let resp = app.clone().oneshot(upload_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    let uploaded: stratabox_proto::LayerInfo = serde_json::from_slice(&raw).unwrap();
    assert_eq!(uploaded.layer_id, "base/streamed:v1");
    assert_eq!(uploaded.kind, LayerKind::Base);
    assert_eq!(uploaded.size_bytes, payload.len() as u64);
    assert!(uploaded.edge_ids.contains(&"edge-harbor-02".to_string()));

    {
        let rec = storage.recorded_upload_files.lock();
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].0, "base/streamed:v1");
        assert_eq!(rec[0].1, LayerKind::Base);
        assert_eq!(rec[0].2, "oci_tar");
        assert!(!rec[0].3);
        assert_eq!(rec[0].4, payload);
        assert!(
            !rec[0].5.exists(),
            "temp staging file must be cleaned up after upload"
        );
    }

    // Error path also removes the staging temp file.
    storage.fail_import_file.store(true, Ordering::Release);
    let fail_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/edge/layers/upload?layer_id=base/fail:v1&kind=workspace&format=rootfs_tar&overwrite=true")
        .body(Body::from(b"not-a-real-tar".to_vec()))
        .unwrap();
    let fail_resp = app.clone().oneshot(fail_req).await.unwrap();
    assert_eq!(fail_resp.status(), StatusCode::BAD_REQUEST);
    {
        let rec = storage.recorded_upload_files.lock();
        assert_eq!(rec.len(), 2);
        assert!(
            !rec[1].5.exists(),
            "temp staging file must be cleaned up when import_layer_file fails"
        );
    }

    let bad_fmt = Request::builder()
        .method(Method::POST)
        .uri("/v1/edge/layers/upload?layer_id=base/bad:v1&format=zip")
        .body(Body::from(b"abc".to_vec()))
        .unwrap();
    let bad_resp = app.clone().oneshot(bad_fmt).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
}
