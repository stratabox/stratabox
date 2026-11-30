//! `stratabox-daemon` — Composition root, multi-edge cluster runner, EROFS layer CLI,
//! host diagnostics, and quantitative benchmark suite for StrataBox.

pub mod bench;
pub mod bootstrap;
pub mod cluster;
pub mod doctor;
pub mod fs_atomic;
pub mod layer_cli;
pub mod node;
pub mod ops_cli;
pub mod storage_sync;

pub use bench::{
    discover_smt_sibling_pairs, render_benchmark_markdown, run_benchmark_suite, Bench1Metrics,
    Bench2Metrics, Bench3Metrics, Bench4Metrics, BenchConfig, BenchSuiteReport,
};
pub use bootstrap::{
    cleanup_process_bootstrap_cache, detect_upstream_dns_servers, discover_existing_agent_binary,
    ensure_default_base_erofs, ensure_static_agent_binary, load_startup_oci_manifests,
    locate_agent_binary, locate_static_shell_binary, parse_non_loopback_dns_from_resolv_conf,
    purge_stale_bootstrap_caches, register_default_base_layers, stage_protected_static_shell,
    STATIC_AGENT_BUILD_HINT, STATIC_AGENT_CARGO_CMD, STATIC_AGENT_TARGET,
};
pub use cluster::{
    ClusterConfig, ClusterEdgeSpec, ClusterReadyManifest, EdgeEndpointEntry, RunningCluster,
};
pub use doctor::{
    render_doctor_report, run_host_doctor, CheckStatus, DoctorCheck, DoctorReport, GuestModuleAudit,
};
pub use layer_cli::{
    build_erofs_layer, compact_layer_specs, execute_layer_command, import_layer_source,
    import_oci_image, import_oci_into_provider, load_persisted_oci_manifests, publish_layer_dir,
    register_oci_import_manifest, register_oci_import_manifest_file, CompactedLayerSummary,
    ImportedOciLayer, LayerCommand, LayerKindArg, OciCompactedLayerEntry, OciImportManifest,
    OciImportOptions, OciRuntimeConfig, PublishLayerDirOptions, PublishedLayerDirSummary,
};
pub use node::{
    bind_reusable_tcp_listener, heal_persistent_work_dir, heal_persistent_work_dir_with_checker,
    host_disk_stat_fn, parse_service_rule_spec, EdgeNodeConfig, RunningEdgeNode, WorkDirHealReport,
    WorkDirOwnerLock, WORK_DIR_OWNER_LOCK_FILE,
};
pub use ops_cli::{
    build_cli_command, build_tracing_subscriber, complete_cli_words, init_tracing_with_format,
    normalize_exit_code, parse_cli_from, render_completion_script, render_fleet_dashboard,
    render_layers_table, run_binary_entrypoint, run_cli_with_name, BackendArg, Cli, Commands,
    CompletionCandidate, CompletionShell, FleetDashboardPayload, FleetEdgeView, LayerListItem,
    LogFormat, QosArg, RestoreModeArg, SandboxCreateArgs, SandboxRunArgs, DEFAULT_CLI_ENDPOINT,
};
pub use storage_sync::Shared3fsStorageProvider;
pub use stratabox_control;
pub use stratabox_edge;
pub use stratabox_proto;
pub use stratabox_sandbox;
pub use stratabox_storage;
