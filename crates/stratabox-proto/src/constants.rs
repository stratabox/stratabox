//! Production constants and protocol defaults for StrataBox.

/// Offline OCI base-layer compaction size threshold (3 GiB).
/// Consecutive base layers whose combined size is <= 3 GiB are merged offline into a single
/// EROFS image while preserving overlayfs whiteouts.
pub const COMPACTION_THRESHOLD_BYTES: u64 = 3 * 1024 * 1024 * 1024;

/// On-demand remote fetch and node-local L2 cache chunk size (256 KiB).
pub const ON_DEMAND_CHUNK_BYTES: usize = 256 * 1024;

/// `virtio-balloon` Free-Page Reporting (FPR) default page order (order 9 = 2 MiB).
pub const BALLOON_FPR_ORDER: u32 = 9;

/// Byte size of an order-9 (`BALLOON_FPR_ORDER`) contiguous physical block (512 * 4 KiB = 2 MiB).
pub const BALLOON_FPR_BLOCK_BYTES: usize = (1usize << BALLOON_FPR_ORDER) * 4096;

/// `virtio-pmem` guest `struct page` metadata overhead ratio denominator (`1 / 64`).
pub const VIRTIO_PMEM_STRUCT_PAGE_RATIO_DENOM: u64 = 64;

/// Default per-command stdout/stderr capture limit in `chronus` (16 MiB).
/// Prevents runaway commands from exhausting host disk space.
pub const DEFAULT_MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum binary length-prefixed RPC frame size between `edge`, `aether`, and `chronus` (64 MiB).
pub const MAX_RPC_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// On-premise cluster utilization threshold above which the placement engine enables cloud bursting.
pub const CLOUD_BURST_UTIL_THRESHOLD: f64 = 0.80;

/// Linux XFS extent-swap ioctl command (`('X' << 8) | 109` = `0x586d`) blocked by seccomp.
pub const XFS_IOC_SWAPEXT_CMD: u64 = 0x586d;

/// Default container memory limit (4096 MiB).
pub const DEFAULT_MEMORY_LIMIT_MB: u64 = 4096;

/// Default CPU cores limit (4 cores).
pub const DEFAULT_CPU_CORES_LIMIT: u32 = 4;

/// Default idle running TTL before automatic stop (300 seconds).
pub const DEFAULT_TTL_RUNNING_STOP_SECS: u64 = 300;

/// Default hard maximum sandbox lifetime cap (14,400 seconds = 4 hours).
pub const DEFAULT_TTL_MAX_LIFETIME_SECS: u64 = 14_400;

/// Default sandbox creation timeout (120,000 ms = 120 seconds).
pub const DEFAULT_CREATE_TIMEOUT_MS: u64 = 120_000;

/// Default shell execution timeout (60,000 ms = 60 seconds).
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 60_000;

/// Default in-sandbox HTTP proxy request timeout (30,000 ms = 30 seconds).
pub const DEFAULT_HTTP_PROXY_TIMEOUT_MS: u64 = 30_000;

/// Default initial user inside sandboxes (`"root"`).
pub const DEFAULT_INIT_USER: &str = "root";

/// Default stateful `chronus` session identifier (`"default"`).
pub const DEFAULT_SESSION_ID: &str = "default";

/// Default Power-of-k-Choices sample count (`k = 2`).
pub const DEFAULT_PLACEMENT_K: usize = 2;

/// Maximum placement retries by `apiserver` when an `edge` returns `503 RESOURCE_EXHAUSTED`.
pub const DEFAULT_MAX_PLACEMENT_RETRIES: usize = 4;

/// Response header indicating whether a data-plane operation triggered a transparent auto-resume (`"true"` / `"false"`).
pub const HEADER_AUTO_RESUMED: &str = "x-stratabox-auto-resumed";

/// Response header reporting transparent auto-resume latency in milliseconds (`"0"` when not auto-resumed).
pub const HEADER_AUTO_RESUME_MS: &str = "x-stratabox-auto-resume-ms";

/// Response header reporting how many `503 RESOURCE_EXHAUSTED` placement retries occurred in `ApiServer`.
pub const HEADER_PLACEMENT_RETRIES: &str = "x-stratabox-placement-retries";

/// Internal request header forwarding the snapshot creator/owner Edge endpoint for zero-config cross-edge HTTP Range pull.
pub const HEADER_SNAPSHOT_SOURCE: &str = "x-stratabox-snapshot-source";

/// Request header carrying a short-lived HMAC-SHA256 Direct-Edge transfer ticket (`POST /v1/sandboxes/{id}/transfer_ticket`).
pub const HEADER_TRANSFER_TICKET: &str = "x-stratabox-transfer-ticket";

/// Cluster environment variable configuring the shared HMAC-SHA256 secret for Direct-Edge transfer tickets.
pub const ENV_TRANSFER_HMAC_SECRET: &str = "STRATABOX_TRANSFER_HMAC_SECRET";

/// Safe default HMAC-SHA256 secret used in local/single-binary deployments when `STRATABOX_TRANSFER_HMAC_SECRET` is unset.
pub const DEFAULT_TRANSFER_HMAC_SECRET: &str =
    "stratabox-default-cluster-transfer-hmac-secret-v1";

/// Default lifetime (in seconds) of a Direct-Edge transfer ticket (300 seconds = 5 minutes).
pub const DEFAULT_TRANSFER_TICKET_TTL_SECS: u64 = 300;

/// Maximum permitted lifetime (in seconds) of a Direct-Edge transfer ticket (24 hours).
pub const MAX_TRANSFER_TICKET_TTL_SECS: u64 = 86_400;

/// Streaming binary chunk size (64 KiB) used across `edge <-> aether` and HTTP raw file/tar streams.
pub const BINARY_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Sensitive `/proc` paths masked inside container sandboxes.
pub const MASKED_PROC_PATHS: &[&str] = &[
    "/proc/kcore",
    "/proc/kpagecgroup",
    "/proc/keys",
    "/proc/timer_list",
    "/proc/sysrq-trigger",
    "/proc/kallsyms",
    "/proc/acpi",
    "/proc/scsi",
];

/// Sensitive `/sys` paths masked or mounted read-only inside container sandboxes.
pub const MASKED_SYS_PATHS: &[&str] = &["/sys/firmware"];
