//! Stateless cluster control-plane services for StrataBox:
//!
//! - [`IamService`]: Nested project hierarchy (`root -> team -> harness -> sub-agent`),
//!   scoped bearer tokens, permission subsetting, quota monotonicity, and atomic hierarchical
//!   sandbox admission accounting.
//! - [`WatcherService`]: In-memory periodic `/v1/edge/heartbeat` poller with monotonic
//!   `snapshot_seq` stamping and single-poll fleet crash recovery.
//! - [`PlacementEngine`]: Two-stage scheduler combining capability/headroom and >80% on-prem
//!   cloud-bursting filters with Power-of-k-Choices and `LocalInFlightDelta` overlay.
//! - [`ApiServer`]: Stateless ingress gateway with O(1) `<edge_id>` routing from `SandboxId`
//!   (`stratabox-<edge_id>-<backend_code>-<uid>`) and transparent `503` placement retry.
//!
//! All four services can run either as independent HTTP microservices (`service.router()` /
//! `service.serve(...)`) or wired together in-memory via [`ControlPlane`].

pub mod apiserver;
pub mod iam;
pub mod metrics;
pub mod placement;
pub mod util;
pub mod watcher;

pub use stratabox_proto;

pub use apiserver::{ApiServer, ApiServerConfig};
pub use iam::{
    IamClient, IamConfig, IamService, DEFAULT_ROOT_PROJECT_ID, DEFAULT_ROOT_PROJECT_NAME,
    DEFAULT_ROOT_TOKEN, IAM_DB_PATH_ENV,
};
pub use metrics::{
    ControlMetrics, IamMetrics, IamMetricsSnapshot, PlacementMetrics, PlacementMetricsSnapshot,
};
pub use placement::{PlacementClient, PlacementConfig, PlacementEngine};
pub use util::{build_http_client, extract_bearer_token, ApiJson, CausalStamp};
pub use watcher::{
    compute_on_prem_utilization, WatcherClient, WatcherConfig, WatcherPollerHandle, WatcherService,
};

use axum::Router;
use std::sync::Arc;

/// Unified configuration bundling all 4 control-plane services for single-process or cluster-in-a-box
/// deployments (`stratabox-daemon`).
#[derive(Debug, Clone, Default)]
pub struct ControlPlaneConfig {
    pub iam: IamConfig,
    pub watcher: WatcherConfig,
    pub placement: PlacementConfig,
    pub apiserver: ApiServerConfig,
}

/// Unified in-memory composition of `IamService`, `WatcherService`, `PlacementEngine`, and
/// `ApiServer` exposing a single Axum `Router`.
#[derive(Clone)]
pub struct ControlPlane {
    pub iam: Arc<IamService>,
    pub watcher: Arc<WatcherService>,
    pub placement: Arc<PlacementEngine>,
    pub apiserver: Arc<ApiServer>,
}

impl Default for ControlPlane {
    fn default() -> Self {
        Self::new(ControlPlaneConfig::default())
    }
}

impl ControlPlane {
    pub fn new(config: ControlPlaneConfig) -> Self {
        let iam = Arc::new(IamService::new(config.iam));
        let watcher = Arc::new(WatcherService::new(config.watcher));
        watcher.set_iam_reconciler(IamClient::in_process(Arc::clone(&iam)));
        let placement = Arc::new(PlacementEngine::new(config.placement, Arc::clone(&watcher)));
        let apiserver = Arc::new(ApiServer::new(
            config.apiserver,
            Arc::clone(&iam),
            Arc::clone(&watcher),
            Arc::clone(&placement),
        ));
        Self {
            iam,
            watcher,
            placement,
            apiserver,
        }
    }

    /// Unified Axum router serving all public and internal control-plane endpoints.
    pub fn router(&self) -> Router {
        self.apiserver.router()
    }

    /// Spawn the `Watcher` periodic background heartbeat poller.
    pub fn start_watcher_poller(&self) -> WatcherPollerHandle {
        self.watcher.spawn_poller()
    }

    /// Serve the unified control plane on `listener`.
    pub async fn serve(&self, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        axum::serve(listener, self.router()).await
    }
}
