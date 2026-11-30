//! Shared per-`EdgeDaemon` async HTTP + `CONNECT` Time-Machine Gateway.
//!
//! Lazily binds a single TCP listener on first sandbox requiring L7 anti-contamination
//! (`knowledge_cutoff` or `blocked_repos`), authenticating each sandbox in `O(1)` via an
//! unguessable 256-bit capability token carried in either `/l7/<token>/...` registry paths or
//! `Proxy-Authorization: Basic sbx:<token>` HTTP/HTTPS proxy headers.

mod connect_tunnel;
mod http_proxy;
mod pypi_routes;
mod registry_routes;
mod session;

#[cfg(test)]
mod tests;

use session::{format_host_port, is_blocked_imds_host, SandboxL7Session};
pub use session::{
    RegisteredL7SandboxEnv, SandboxL7Policy, TimeMachineGatewayConfig, TimeMachineMetricsSnapshot,
};

use super::git_guard::normalize_host;
use axum::http::header::HOST;
use axum::http::HeaderMap;
use axum::Router;
use connect_tunnel::handle_connect_stream;
use dashmap::DashMap;
use http_proxy::handle_gateway_http_request;
use session::{generate_capability_token, merge_no_proxy};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{ApiError, ApiResult, SandboxId};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, OnceCell};

struct ChannelListener {
    rx: mpsc::Receiver<(TcpStream, SocketAddr)>,
    local_addr: SocketAddr,
}

impl axum::serve::Listener for ChannelListener {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> tokio::io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// Shared per-`EdgeDaemon` L7 anti-contamination proxy gateway.
pub struct TimeMachineGateway {
    pub(super) cfg: TimeMachineGatewayConfig,
    pub(super) http_client: reqwest::Client,
    sessions_by_token: DashMap<String, Arc<SandboxL7Session>>,
    tokens_by_sandbox: DashMap<SandboxId, String>,
    bound: OnceCell<(SocketAddr, String)>,
    pub(super) filtered_packages_total: AtomicU64,
    pub(super) blocked_repo_requests_total: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
}

impl TimeMachineGateway {
    pub fn new(cfg: TimeMachineGatewayConfig) -> Arc<Self> {
        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.stop();
            }
            if let Some(host) = attempt.url().host_str() {
                if is_blocked_imds_host(host) {
                    return attempt.error("redirect to cloud IMDS blocked");
                }
            }
            attempt.follow()
        });

        let http_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(redirect_policy)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_default();

        let (shutdown_tx, _) = watch::channel(false);

        Arc::new(Self {
            cfg,
            http_client,
            sessions_by_token: DashMap::new(),
            tokens_by_sandbox: DashMap::new(),
            bound: OnceCell::new(),
            filtered_packages_total: AtomicU64::new(0),
            blocked_repo_requests_total: AtomicU64::new(0),
            shutdown_tx,
        })
    }

    /// Lazily bind the shared HTTP + `CONNECT` listener and return `(bound_addr, advertise_host_port)`.
    pub async fn ensure_started(self: &Arc<Self>) -> ApiResult<(SocketAddr, String)> {
        self.ensure_started_with_preferred_port(None).await
    }

    /// Lazily bind the shared listener, attempting `preferred_port` first when `cfg.bind_addr`
    /// uses an ephemeral `:0` port so hot-upgraded L7 sandboxes keep their existing proxy port.
    pub async fn ensure_started_with_preferred_port(
        self: &Arc<Self>,
        preferred_port: Option<u16>,
    ) -> ApiResult<(SocketAddr, String)> {
        let pair = self
            .bound
            .get_or_try_init(|| async {
                let mut bound_opt = None;
                if self.cfg.bind_addr.port() == 0 {
                    if let Some(pref_port) = preferred_port.filter(|&p| p > 0) {
                        let pref_addr = SocketAddr::new(self.cfg.bind_addr.ip(), pref_port);
                        if let Ok(l) = TcpListener::bind(pref_addr).await {
                            bound_opt = Some(l);
                        } else if self.cfg.bind_addr.ip().is_unspecified() {
                            let fallback =
                                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), pref_port);
                            if let Ok(l) = TcpListener::bind(fallback).await {
                                bound_opt = Some(l);
                            }
                        }
                    }
                }
                let listener = match bound_opt {
                    Some(l) => l,
                    None => match TcpListener::bind(self.cfg.bind_addr).await {
                        Ok(l) => l,
                        Err(first_err) if self.cfg.bind_addr.ip().is_unspecified() => {
                            let fallback = SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::LOCALHOST),
                                self.cfg.bind_addr.port(),
                            );
                            TcpListener::bind(fallback).await.map_err(|_| {
                                ApiError::internal(format!(
                                    "failed binding L7 Time-Machine gateway on {}: {first_err}",
                                    self.cfg.bind_addr
                                ))
                            })?
                        }
                        Err(err) => {
                            return Err(ApiError::internal(format!(
                                "failed binding L7 Time-Machine gateway on {}: {err}",
                                self.cfg.bind_addr
                            )));
                        }
                    },
                };

                let bound_addr = listener.local_addr().map_err(|e| {
                    ApiError::internal(format!("failed reading L7 gateway local_addr: {e}"))
                })?;

                let advertise_host = match self
                    .cfg
                    .advertise_host
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(explicit) => explicit.to_string(),
                    None if !bound_addr.ip().is_unspecified() => bound_addr.ip().to_string(),
                    None => "127.0.0.1".to_string(),
                };
                let host_port = format_host_port(&advertise_host, bound_addr.port());

                let (http_tx, http_rx) = mpsc::channel::<(TcpStream, SocketAddr)>(1024);
                let gw_for_accept = Arc::clone(self);
                let mut accept_shutdown = self.shutdown_tx.subscribe();

                tokio::spawn(async move {
                    loop {
                        let accepted = tokio::select! {
                            res = listener.accept() => res,
                            changed = accept_shutdown.changed() => {
                                if changed.is_err() || *accept_shutdown.borrow() {
                                    break;
                                }
                                continue;
                            }
                        };
                        let Ok((stream, peer_addr)) = accepted else {
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let tx = http_tx.clone();
                        let gw_conn = Arc::clone(&gw_for_accept);
                        tokio::spawn(async move {
                            let mut peek_buf = [0u8; 8];
                            match tokio::time::timeout(
                                Duration::from_secs(10),
                                stream.peek(&mut peek_buf),
                            )
                            .await
                            {
                                Ok(Ok(n))
                                    if n >= 8
                                        && peek_buf[..8].eq_ignore_ascii_case(b"CONNECT ") =>
                                {
                                    handle_connect_stream(gw_conn, stream, peer_addr).await;
                                }
                                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {}
                                Ok(Ok(_)) => {
                                    let _ = tx.send((stream, peer_addr)).await;
                                }
                            }
                        });
                    }
                });

                let app = Router::new()
                    .fallback(handle_gateway_http_request)
                    .with_state(Arc::clone(self));
                let chan_listener = ChannelListener {
                    rx: http_rx,
                    local_addr: bound_addr,
                };
                let mut srv_shutdown = self.shutdown_tx.subscribe();
                tokio::spawn(async move {
                    let _ = axum::serve(chan_listener, app)
                        .with_graceful_shutdown(async move {
                            while !*srv_shutdown.borrow() {
                                if srv_shutdown.changed().await.is_err() {
                                    break;
                                }
                            }
                        })
                        .await;
                });

                tracing::info!(
                    bound_addr = %bound_addr,
                    advertise = %host_port,
                    "started StrataBox L7 Time-Machine anti-contamination gateway"
                );
                Ok((bound_addr, host_port))
            })
            .await?;

        Ok(pair.clone())
    }

    /// Register a sandbox's L7 policy and mint an unguessable per-sandbox capability token.
    pub async fn register_sandbox(
        self: &Arc<Self>,
        sandbox_id: &SandboxId,
        policy: SandboxL7Policy,
        existing_no_proxy: Option<&str>,
    ) -> ApiResult<RegisteredL7SandboxEnv> {
        let (_, host_port) = self.ensure_started().await?;
        let token = generate_capability_token(sandbox_id);

        let session = Arc::new(SandboxL7Session {
            sandbox_id: sandbox_id.clone(),
            token: token.clone(),
            policy,
            approved_artifacts: DashMap::new(),
            approved_filenames: DashMap::new(),
            rejected_filenames: DashMap::new(),
        });

        if let Some((_, prev_tok)) = self.tokens_by_sandbox.remove(sandbox_id) {
            self.sessions_by_token.remove(&prev_tok);
        }
        self.tokens_by_sandbox
            .insert(sandbox_id.clone(), token.clone());
        self.sessions_by_token.insert(token.clone(), session);

        let pypi_simple = format!("http://{host_port}/l7/{token}/pypi/simple/");
        let npm_registry = format!("http://{host_port}/l7/{token}/npm/");
        let proxy_url = format!("http://sbx:{token}@{host_port}");
        let no_proxy_val = merge_no_proxy(existing_no_proxy);

        let mut env_overrides = BTreeMap::new();
        env_overrides.insert("PIP_INDEX_URL".to_string(), pypi_simple.clone());
        env_overrides.insert("UV_INDEX_URL".to_string(), pypi_simple);
        env_overrides.insert("NPM_CONFIG_REGISTRY".to_string(), npm_registry);
        env_overrides.insert("HTTP_PROXY".to_string(), proxy_url.clone());
        env_overrides.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
        env_overrides.insert("http_proxy".to_string(), proxy_url.clone());
        env_overrides.insert("https_proxy".to_string(), proxy_url);
        env_overrides.insert("NO_PROXY".to_string(), no_proxy_val.clone());
        env_overrides.insert("no_proxy".to_string(), no_proxy_val);

        Ok(RegisteredL7SandboxEnv {
            token,
            gateway_host_port: host_port,
            env_overrides,
        })
    }

    /// Restore a previously minted per-sandbox L7 capability token during `EdgeDaemon` startup
    /// hot-upgrade recovery (`recover_sandboxes`).
    pub async fn restore_sandbox_session(
        self: &Arc<Self>,
        sandbox_id: &SandboxId,
        token: String,
        policy: SandboxL7Policy,
    ) -> ApiResult<()> {
        self.restore_sandbox_session_with_port(sandbox_id, token, policy, None)
            .await
    }

    pub async fn restore_sandbox_session_with_port(
        self: &Arc<Self>,
        sandbox_id: &SandboxId,
        token: String,
        policy: SandboxL7Policy,
        preferred_port: Option<u16>,
    ) -> ApiResult<()> {
        let _ = self.ensure_started_with_preferred_port(preferred_port).await?;
        let session = Arc::new(SandboxL7Session {
            sandbox_id: sandbox_id.clone(),
            token: token.clone(),
            policy,
            approved_artifacts: DashMap::new(),
            approved_filenames: DashMap::new(),
            rejected_filenames: DashMap::new(),
        });
        if let Some((_, prev_tok)) = self.tokens_by_sandbox.remove(sandbox_id) {
            self.sessions_by_token.remove(&prev_tok);
        }
        self.tokens_by_sandbox
            .insert(sandbox_id.clone(), token.clone());
        self.sessions_by_token.insert(token, session);
        Ok(())
    }

    /// Remove a sandbox's L7 capability token in `O(1)` when the sandbox stops or rolls back.
    pub fn unregister_sandbox(&self, sandbox_id: &SandboxId) -> bool {
        if let Some((_, token)) = self.tokens_by_sandbox.remove(sandbox_id) {
            self.sessions_by_token.remove(&token);
            true
        } else {
            false
        }
    }

    /// Current number of active per-sandbox capability tokens registered in the gateway.
    pub fn active_session_count(&self) -> usize {
        self.sessions_by_token.len()
    }

    /// Snapshot cumulative L7 filtering and blocked-repo Prometheus counters.
    pub fn metrics_snapshot(&self) -> TimeMachineMetricsSnapshot {
        TimeMachineMetricsSnapshot {
            filtered_packages_total: self.filtered_packages_total.load(Ordering::Relaxed),
            blocked_repo_requests_total: self.blocked_repo_requests_total.load(Ordering::Relaxed),
            active_sessions: self.sessions_by_token.len() as u64,
        }
    }

    /// Signal the gateway listener and background tasks to stop and clear all sessions.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send_replace(true);
        self.sessions_by_token.clear();
        self.tokens_by_sandbox.clear();
    }

    #[inline]
    fn lookup_token(&self, token: &str) -> Option<Arc<SandboxL7Session>> {
        self.sessions_by_token
            .get(token)
            .map(|e| Arc::clone(e.value()))
    }

    pub(super) fn gateway_base_url(&self, req_headers: &HeaderMap) -> String {
        if let Some((_, ref adv)) = self.bound.get() {
            return format!("http://{adv}");
        }
        if let Some(h) = req_headers.get(HOST).and_then(|v| v.to_str().ok()) {
            return format!("http://{}", h.trim());
        }
        "http://127.0.0.1".to_string()
    }

    pub(super) fn is_self_gateway_endpoint(&self, host: &str, port: u16) -> bool {
        let Some((bound_addr, ref adv)) = self.bound.get() else {
            return false;
        };
        if port != bound_addr.port() {
            return false;
        }
        let adv_host = normalize_host(adv);
        host == adv_host
            || host == "127.0.0.1"
            || host == "localhost"
            || host == "0.0.0.0"
            || host == "::1"
    }

    pub(super) fn is_disallowed_ssrf_target(&self, host: &str, port: u16) -> Option<&'static str> {
        if is_blocked_imds_host(host) {
            return Some("access to cloud metadata / link-local IMDS endpoint is forbidden");
        }
        if self.is_self_gateway_endpoint(host, port) {
            return Some("recursive proxy request to L7 gateway port is forbidden");
        }
        if self.cfg.edge_listen_port != 0
            && port == self.cfg.edge_listen_port
            && (host == "127.0.0.1" || host == "localhost" || host == "0.0.0.0" || host == "::1")
        {
            return Some("proxy access to host EdgeDaemon control port is forbidden");
        }
        None
    }

    pub(super) fn resolve_upstream_override_base(&self, host_lower: &str) -> Option<&str> {
        self.cfg
            .upstream_overrides
            .get(host_lower)
            .map(String::as_str)
            .or_else(|| {
                self.cfg
                    .upstream_overrides
                    .iter()
                    .find(|(k, _)| normalize_host(k) == host_lower)
                    .map(|(_, v)| v.as_str())
            })
    }
}
