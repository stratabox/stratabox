//! Dual Control-Plane (`/v1/...`) and standalone Edge (`/v1/edge/...`) HTTP client for
//! `stratabox create` and `stratabox run`.

use super::args::SandboxCreateArgs;
use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::time::Duration;
use stratabox_proto::constants::DEFAULT_CREATE_TIMEOUT_MS;
use stratabox_proto::error::ApiError;
use stratabox_proto::id::validate_and_encode_snapshot_id;
use stratabox_proto::models::{
    ExecRequest, ExecResponse, FnCallInvokeRequest, FnCallInvokeResponse, SandboxInfo,
    StreamInputRequest, StreamInputResponse, StreamKillRequest, StreamKillResponse,
    StreamPollRequest, StreamPollResponse, StreamStartRequest, StreamStartResponse,
};
use stratabox_proto::routes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteMode {
    Auto,
    Control,
    Edge,
}

/// Normalize a user-supplied `--endpoint` URL and detect if `/v1/edge` was explicitly included.
fn normalize_endpoint_base(raw: &str) -> (String, RouteMode) {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Some(base) = trimmed.strip_suffix("/v1/edge") {
        return (base.trim_end_matches('/').to_string(), RouteMode::Edge);
    }
    if let Some(base) = trimmed.strip_suffix("/v1") {
        return (base.trim_end_matches('/').to_string(), RouteMode::Auto);
    }
    (trimmed.to_string(), RouteMode::Auto)
}

/// Returns `true` when an HTTP `404 Not Found` body looks like an unmatched router path rather
/// than an application-level [`ApiError`] (`{"code":"NOT_FOUND", ...}`).
fn is_unmatched_route_404(status: StatusCode, body: &[u8]) -> bool {
    status == StatusCode::NOT_FOUND && serde_json::from_slice::<ApiError>(body).is_err()
}

fn format_http_error(method: &str, url: &str, status: StatusCode, body: &[u8]) -> anyhow::Error {
    if let Ok(api_err) = serde_json::from_slice::<ApiError>(body) {
        anyhow::anyhow!(
            "{method} {url} returned HTTP {} ({}): {}",
            status.as_u16(),
            api_err.code,
            api_err.message
        )
    } else {
        let text = String::from_utf8_lossy(body);
        anyhow::anyhow!(
            "{method} {url} returned HTTP {}: {}",
            status.as_u16(),
            text.trim()
        )
    }
}

enum RawHttpOutcome {
    Success(Vec<u8>),
    Unmatched404 { url: String, body: Vec<u8> },
    ApiFailure(anyhow::Error),
}

/// HTTP client supporting transparent `/v1/...` -> `/v1/edge/...` fallback so `stratabox create`
/// and `stratabox run` work identically against `ControlPlane` and standalone `EdgeDaemon`.
pub(crate) struct EndpointClient {
    http: reqwest::Client,
    base: String,
    token: String,
    mode: Mutex<RouteMode>,
}

impl EndpointClient {
    pub fn new(
        endpoint: &str,
        token: impl Into<String>,
        default_timeout_secs: u64,
    ) -> Result<Self> {
        let (base, initial_mode) = normalize_endpoint_base(endpoint);
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(default_timeout_secs.max(30)))
            .build()
            .context("failed building HTTP client for stratabox CLI")?;
        Ok(Self {
            http,
            base,
            token: token.into(),
            mode: Mutex::new(initial_mode),
        })
    }

    pub fn force_edge_mode(&self) {
        *self.mode.lock() = RouteMode::Edge;
    }

    async fn send_post_once<Req: Serialize>(
        &self,
        url: &str,
        body: &Req,
        timeout: Duration,
    ) -> Result<(StatusCode, Vec<u8>)> {
        let resp = self
            .http
            .post(url)
            .bearer_auth(&self.token)
            .timeout(timeout)
            .json(body)
            .send()
            .await
            .with_context(|| format!("POST {url} failed"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.context("failed reading response body")?;
        Ok((status, bytes.to_vec()))
    }

    /// Execute `POST` against `public_path` (`/v1/...`) with automatic fallback to `/v1/edge/...`
    /// if `/v1/...` returns an unmatched-route `404`.
    async fn post_with_edge_fallback<Req: Serialize>(
        &self,
        public_path: &str,
        body: &Req,
        timeout: Duration,
    ) -> Result<RawHttpOutcome> {
        let current_mode = *self.mode.lock();
        let control_url = format!("{}{public_path}", self.base);
        let edge_url = routes::to_edge_url(&self.base, public_path);

        if current_mode == RouteMode::Edge {
            let (status, bytes) = self.send_post_once(&edge_url, body, timeout).await?;
            if status.is_success() {
                return Ok(RawHttpOutcome::Success(bytes));
            }
            if is_unmatched_route_404(status, &bytes) {
                return Ok(RawHttpOutcome::Unmatched404 {
                    url: edge_url,
                    body: bytes,
                });
            }
            return Ok(RawHttpOutcome::ApiFailure(format_http_error(
                "POST", &edge_url, status, &bytes,
            )));
        }

        let (status, bytes) = self.send_post_once(&control_url, body, timeout).await?;
        if status.is_success() {
            *self.mode.lock() = RouteMode::Control;
            return Ok(RawHttpOutcome::Success(bytes));
        }

        if current_mode == RouteMode::Auto && is_unmatched_route_404(status, &bytes) {
            let (edge_status, edge_bytes) = self.send_post_once(&edge_url, body, timeout).await?;
            if edge_status.is_success() {
                *self.mode.lock() = RouteMode::Edge;
                return Ok(RawHttpOutcome::Success(edge_bytes));
            }
            if !is_unmatched_route_404(edge_status, &edge_bytes) {
                *self.mode.lock() = RouteMode::Edge;
                return Ok(RawHttpOutcome::ApiFailure(format_http_error(
                    "POST",
                    &edge_url,
                    edge_status,
                    &edge_bytes,
                )));
            }
            return Ok(RawHttpOutcome::Unmatched404 {
                url: control_url,
                body: bytes,
            });
        }

        if status != StatusCode::NOT_FOUND || serde_json::from_slice::<ApiError>(&bytes).is_ok() {
            *self.mode.lock() = RouteMode::Control;
        }
        Ok(RawHttpOutcome::ApiFailure(format_http_error(
            "POST",
            &control_url,
            status,
            &bytes,
        )))
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        public_path: &str,
        body: &Req,
        timeout: Duration,
    ) -> Result<Resp> {
        match self
            .post_with_edge_fallback(public_path, body, timeout)
            .await?
        {
            RawHttpOutcome::Success(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("invalid JSON response from POST {public_path}")),
            RawHttpOutcome::Unmatched404 { url, body } => Err(format_http_error(
                "POST",
                &url,
                StatusCode::NOT_FOUND,
                &body,
            )),
            RawHttpOutcome::ApiFailure(err) => Err(err),
        }
    }

    /// Provision a sandbox (handling both cold creation and `--from-snapshot` cloning across
    /// Control Plane and standalone Edge endpoints).
    pub async fn create_sandbox(&self, args: &SandboxCreateArgs) -> Result<SandboxInfo> {
        let create_timeout =
            Duration::from_millis(DEFAULT_CREATE_TIMEOUT_MS.saturating_add(15_000));

        if let Some(ref raw_snap_id) = args.from_snapshot {
            let (_snapshot_id, encoded_id) =
                validate_and_encode_snapshot_id(raw_snap_id).map_err(|e| anyhow::anyhow!("{e}"))?;
            let clone_path = format!("{}/{encoded_id}/clone", routes::SNAPSHOTS);

            if args.has_create_only_snapshot_overrides() {
                let create_req = args.to_create_request()?;
                match self
                    .post_with_edge_fallback(routes::SANDBOXES, &create_req, create_timeout)
                    .await?
                {
                    RawHttpOutcome::Success(bytes) => {
                        return serde_json::from_slice(&bytes)
                            .context("invalid CreateSandboxResponse JSON");
                    }
                    RawHttpOutcome::Unmatched404 { .. } => {
                        let clone_req = args.to_clone_snapshot_request()?;
                        return self
                            .post_json(&clone_path, &clone_req, create_timeout)
                            .await;
                    }
                    RawHttpOutcome::ApiFailure(err) => return Err(err),
                }
            } else {
                let clone_req = args.to_clone_snapshot_request()?;
                match self
                    .post_with_edge_fallback(&clone_path, &clone_req, create_timeout)
                    .await?
                {
                    RawHttpOutcome::Success(bytes) => {
                        return serde_json::from_slice(&bytes)
                            .context("invalid CloneSnapshotResponse JSON");
                    }
                    RawHttpOutcome::Unmatched404 { .. } => {
                        let create_req = args.to_create_request()?;
                        return self
                            .post_json(routes::SANDBOXES, &create_req, create_timeout)
                            .await;
                    }
                    RawHttpOutcome::ApiFailure(err) => return Err(err),
                }
            }
        }

        let create_req = args.to_create_request()?;
        self.post_json(routes::SANDBOXES, &create_req, create_timeout)
            .await
    }

    /// Stop and remove a sandbox (`DELETE /v1/sandboxes/{id}` or `/v1/edge/sandboxes/{id}`).
    pub async fn delete_sandbox(&self, sandbox_id: &str) -> Result<()> {
        let public_path = format!("{}/{sandbox_id}", routes::SANDBOXES);
        let control_url = format!("{}{public_path}", self.base);
        let edge_url = routes::to_edge_url(&self.base, &public_path);
        let timeout = Duration::from_secs(30);
        let current_mode = *self.mode.lock();

        if current_mode == RouteMode::Edge {
            let resp = self
                .http
                .delete(&edge_url)
                .bearer_auth(&self.token)
                .timeout(timeout)
                .send()
                .await
                .with_context(|| format!("DELETE {edge_url} failed"))?;
            let status = resp.status();
            if status.is_success() || status == StatusCode::NOT_FOUND {
                return Ok(());
            }
            let bytes = resp.bytes().await.unwrap_or_default();
            bail!("{}", format_http_error("DELETE", &edge_url, status, &bytes));
        }

        let resp = self
            .http
            .delete(&control_url)
            .bearer_auth(&self.token)
            .timeout(timeout)
            .send()
            .await
            .with_context(|| format!("DELETE {control_url} failed"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap_or_default();
        if status.is_success() {
            *self.mode.lock() = RouteMode::Control;
            return Ok(());
        }
        if current_mode == RouteMode::Auto && is_unmatched_route_404(status, &bytes) {
            let edge_resp = self
                .http
                .delete(&edge_url)
                .bearer_auth(&self.token)
                .timeout(timeout)
                .send()
                .await
                .with_context(|| format!("DELETE {edge_url} failed"))?;
            let edge_status = edge_resp.status();
            if edge_status.is_success() || edge_status == StatusCode::NOT_FOUND {
                *self.mode.lock() = RouteMode::Edge;
                return Ok(());
            }
            let edge_bytes = edge_resp.bytes().await.unwrap_or_default();
            bail!(
                "{}",
                format_http_error("DELETE", &edge_url, edge_status, &edge_bytes)
            );
        }
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        bail!(
            "{}",
            format_http_error("DELETE", &control_url, status, &bytes)
        )
    }

    pub async fn delete_sandbox_best_effort(&self, sandbox_id: &str) {
        if let Err(err) = self.delete_sandbox(sandbox_id).await {
            tracing::warn!(sandbox_id = %sandbox_id, error = %err, "failed removing sandbox during --rm cleanup");
        }
    }

    pub async fn exec_sandbox(&self, sandbox_id: &str, req: &ExecRequest) -> Result<ExecResponse> {
        let public_path = format!("{}/{sandbox_id}/exec", routes::SANDBOXES);
        let timeout = Duration::from_millis(req.timeout_ms.max(1_000).saturating_add(15_000));
        self.post_json(&public_path, req, timeout).await
    }

    pub async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> Result<FnCallInvokeResponse> {
        let timeout = Duration::from_millis(req.timeout_ms.max(1_000).saturating_add(15_000));
        self.post_json(routes::FNCALL_INVOKE, req, timeout).await
    }

    pub async fn stream_start(
        &self,
        sandbox_id: &str,
        req: &StreamStartRequest,
    ) -> Result<StreamStartResponse> {
        let public_path = format!("{}/{sandbox_id}/stream/start", routes::SANDBOXES);
        self.post_json(&public_path, req, Duration::from_secs(30))
            .await
    }

    pub async fn stream_input(
        &self,
        sandbox_id: &str,
        req: &StreamInputRequest,
    ) -> Result<StreamInputResponse> {
        let public_path = format!("{}/{sandbox_id}/stream/input", routes::SANDBOXES);
        self.post_json(&public_path, req, Duration::from_secs(30))
            .await
    }

    pub async fn stream_poll(
        &self,
        sandbox_id: &str,
        req: &StreamPollRequest,
    ) -> Result<StreamPollResponse> {
        let public_path = format!("{}/{sandbox_id}/stream/poll", routes::SANDBOXES);
        let wait_ms = req.wait_ms.unwrap_or(200);
        let timeout = Duration::from_millis(wait_ms.saturating_add(15_000));
        self.post_json(&public_path, req, timeout).await
    }

    pub async fn stream_kill(
        &self,
        sandbox_id: &str,
        req: &StreamKillRequest,
    ) -> Result<StreamKillResponse> {
        let public_path = format!("{}/{sandbox_id}/stream/kill", routes::SANDBOXES);
        self.post_json(&public_path, req, Duration::from_secs(15))
            .await
    }
}
