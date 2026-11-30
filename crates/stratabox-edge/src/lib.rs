//! Node-local lifecycle and resource manager for StrataBox.
//!
//! Built over `Arc<dyn StorageProvider>` and `Arc<dyn SandboxRuntime>`, exposing both
//! programmatic methods on [`EdgeDaemon`] and the `/v1/edge/*` Axum router via [`build_edge_router`].

pub mod admission;
pub mod command_log;
pub mod config;
pub mod host_probe;
pub mod metrics;
pub mod router;
pub mod service;
pub mod state;
pub mod ticket;
pub mod time_machine;

pub use admission::{AdmissionController, AdmissionRejectionSnapshot, AdmissionSnapshot};
pub use command_log::{CommandLog, CommandLogEntry};
pub use config::{EdgeConfig, HostWatermarkThresholds};
pub use host_probe::{
    compute_cpu_utilization, parse_proc_meminfo, parse_proc_stat_cpu, parse_stat_fs_output,
    DiskStatFn, HostResourceProbe, LinuxHostResourceProbe, MockHostResourceProbe, ProcMemInfo,
    ProcStatCpuSample,
};
pub use router::{build_edge_router, EdgeJson, EdgeQuery};
pub use service::{AutoResumeOutcome, EdgeDaemon, RecoveryReport};
pub use state::{
    write_persisted_state_atomic, PersistedSandboxState, SandboxRecord, SANDBOX_STATE_FILE_NAME,
    SANDBOX_STATE_TMP_FILE_NAME,
};
pub use stratabox_proto;
pub use time_machine::{TimeMachineGateway, TimeMachineMetricsSnapshot};
