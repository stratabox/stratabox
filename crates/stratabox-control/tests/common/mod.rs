//! Shared control-plane integration test harness (`RunningMockEdge`, `MockEdgeState`, and
//! `spawn_router_server`).

#![allow(dead_code, unused_imports)]

pub mod mock_catalog;
pub mod mock_dataplane;
pub mod mock_edge;
pub use mock_edge::*;

pub use futures::future::join_all;
pub use std::collections::{BTreeMap, BTreeSet};
pub use std::sync::atomic::Ordering;
pub use std::sync::Arc;
pub use std::time::{Duration, Instant};
pub use stratabox_control::{
    build_http_client, ApiServer, ApiServerConfig, CausalStamp, ControlPlane, ControlPlaneConfig,
    IamConfig, IamService, PlacementConfig, PlacementEngine, WatcherConfig, WatcherService,
    DEFAULT_ROOT_PROJECT_ID, DEFAULT_ROOT_TOKEN,
};
pub use stratabox_proto::error::{ApiError, ErrorCode};
pub use stratabox_proto::iam::{
    CreateProjectRequest, IssueTokenRequest, Permission, Project, ProjectQuotas,
    UpdateProjectQuotasRequest,
};
pub use stratabox_proto::id::SandboxId;
pub use stratabox_proto::models::{
    BackendKind, BatchFileWriteRequest, BatchFileWriteResponse, BatchStopSandboxesResponse,
    CloneSnapshotRequest, CloseSessionResponse, CreateSandboxRequest, CreateSnapshotRequest,
    CreateSnapshotResponse, DeleteLayerResponse, DeleteSnapshotResponse, EdgeHeartbeatSnapshot,
    ExecRequest, ExecResponse, FileDeleteRequest, FileDeleteResponse, FileListRequest,
    FileListResponse, FileReadRequest, FileReadResponse, FileStatRequest, FileStatResponse,
    FileWriteRequest, FileWriteResponse, FleetSnapshot, FnCallInvokeRequest, FnCallInvokeResponse,
    GpuMode, HttpProxyRequest, HttpProxyResponse, ImportOciLayerRequest, LayerInfo, LayerKind,
    ListLayersResponse, ListModifiedFilesResponse, ListSandboxesResponse, ListSnapshotsResponse,
    PackDiffRequest, PackDiffResponse, PauseResponse, PlacementSelectRequest, QoSClass,
    RegisterEdgeRequest, RegisterEdgeResponse, ResumeResponse, SandboxInfo, SandboxState,
    SnapshotInfo, SnapshotKind, SnapshotRestoreMode, StopSandboxResponse, StreamInputRequest,
    StreamInputResponse, StreamKillRequest, StreamKillResponse, StreamPollRequest,
    StreamPollResponse, StreamStartRequest, StreamStartResponse, UpdateNetworkRulesRequest,
    UpdateNetworkRulesResponse, UploadLayerRequest,
};
pub use stratabox_proto::{now_epoch_ms, routes};
pub use tokio::net::TcpListener;
