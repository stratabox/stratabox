//! L7 "Time-Machine" Anti-Contamination Proxy Gateway (`knowledge_cutoff` + `blocked_repos`)
//! for reproducible, leak-free SWE-bench and RL evaluation sandboxes.

pub mod cutoff;
pub mod gateway;
pub mod git_guard;
pub mod npm;
pub mod pypi;

pub use cutoff::{days_in_month, is_leap_year, parse_package_timestamp, KnowledgeCutoff, UtcTimestamp};
pub use gateway::{
    RegisteredL7SandboxEnv, SandboxL7Policy, TimeMachineGateway, TimeMachineGatewayConfig,
    TimeMachineMetricsSnapshot,
};
pub use git_guard::{extract_tls_client_hello_sni, BlockedRepoPolicy, GitBlockDecision};
pub use npm::{filter_npm_packument, NpmFilterOutcome};
pub use pypi::{
    extract_pypi_pkg_from_filename, filter_pep503_simple_html, filter_pep691_simple_json,
    filter_pypi_package_json, html_has_anchor_without_upload_time, normalize_pep503_package_name,
    PypiFilterOutcome,
};
