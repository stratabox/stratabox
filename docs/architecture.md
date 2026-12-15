# StrataBox Architecture & Wire Contracts

> **Reference Specification**: [`docs/paper_spec.md`](paper_spec.md) (*DeepSeek Elastic Compute (DSec)*, `arXiv:2609.22978`)  
> **Host Kernel & Runtime Reference**: [`docs/env_report.md`](env_report.md)  
> **Canonical Shared Contract Crate**: [`crates/stratabox-proto`](../crates/stratabox-proto/src/lib.rs)

---

## 1. Host Kernel, Multi-Architecture & Virtualization Requirements

StrataBox targets modern **`x86_64` and `aarch64`** Linux hosts (`Linux 6.12+` / `7.0+` recommended — Intel/AMD bare-metal & cloud VMs, NVIDIA Grace, AWS Graviton4, and Apple Silicon Linux VMs) with zero custom kernel patches:

| Subsystem / Primitive | Kernel & Userspace Requirement | Architectural Role in StrataBox |
| :--- | :--- | :--- |
| **Multi-Architecture Host & Guest (`x86_64` + `aarch64`)** | `EM_X86_64` / `EM_AARCH64` static musl `stratabox-agent` | Architecture-aware ELF inspection, dual-arch seccomp-BPF (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`), Firecracker (`vmlinux` on `x86_64`, `Image` + `keep_bootcon` on `aarch64`), and QEMU (`pc`/`q35` on `x86_64`, `virt,gic-version=max` on `aarch64`). |
| **EROFS Image Builder (`mkfs.erofs`)** | `erofs-utils 1.7+` (`/usr/bin/mkfs.erofs`) | Builds immutable layer images with `--blobdev=X`, `--chunksize=262144` (256 KiB), `--ovlfs-strip=0` (preserving overlayfs whiteouts), and `-zzstd` / `-zlz4` compression, plus singleflight **Auto OCI-to-EROFS Remote Cache** conversion on miss. |
| **File-Backed EROFS Mount** | Kernel `erofs` module (`Linux 6.12+` / `7.0+`) | Mounts `mount -t erofs <image.erofs> <target_dir>` directly from regular files without `/dev/loop` allocation inside private mount namespaces, and attaches chunked data blobs via `-o device=<blob_path>`. |
| **OverlayBD (`ZFile` + `LSM-Tree`) & `ublk` VM Block Engine** | Kernel `ublk_drv` (`/dev/ublk-control`, `io_uring` `IORING_OP_URING_CMD`) with `/dev/loop` + `/dev/fuse` fallback | Provisions `MicroVm` / `FullVm` CoW block volumes (`/dev/ublkbN` or `/dev/loopN`) over 32 KiB random-access zstd `ZFile` layers, 4 KiB `LsmBlockIndex` extent/discard-tombstone stacks, and WAL-backed `ActiveRwLayer` dirty-byte quotas, with `UBLK_F_USER_RECOVERY` hot-upgrade reattachment and `OverlayBdSandboxSidecar` zero-cold-read sparse VM snapshots. |
| **Kernel `overlayfs` & Frozen `openat2` I/O** | Kernel `overlay` + `openat2(2)` (`Linux 5.6+`) | Composes `lowerdir=<tk_K>:...:<tk_1>:<ws_N>:...:<ws_1>:<base>,upperdir=<upper>,workdir=<work>`, and serves zero-wake host file I/O on `Paused` containers via `openat2(..., RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS)` (`~0.1 ms`, `auto_resumed = false`). |
| **Cloud Chunk Store, FUSE & L2 Evictor** | `/dev/fuse` (`fuse.stratabox`) + S3 / `hf://` / `https://` HTTP `Range` | Fetches 256 KiB chunks on demand from SharedDir/3FS, Peer-Edge HTTP, AWS SigV4 S3 (`s3://`), anonymous Hugging Face Hub datasets (`hf://datasets/<org>/<repo>[@<rev>][/<prefix>]` + `HF_ENDPOINT`), or generic `http(s)://` endpoints (`Range: bytes=offset-end`, `206 Partial Content`) into a refcount-pinned **85% $\rightarrow$ 70% watermark LRU L2 cache**. |
| **Pure-Rust Netlink & Global Cgroup eBPF** | `AF_NETLINK (NETLINK_ROUTE)` + cgroup v2 `sock_addr` eBPF | Zero-subprocess veth/IP/route provisioning, once-per-node NAT bootstrap, and **1 global pair of cgroup v2 eBPF programs** (`connect4`/`connect6` + `udp4`/`udp6`) keyed by `bpf_get_current_cgroup_id()` over `BPF_MAP_TYPE_HASH_OF_MAPS` (`LPM_TRIE` inner maps + `::ffff:a.b.c.d` IPv4-mapped IPv6 bypass protection; zero per-sandbox `BPF_PROG_LOAD`). |
| **Firecracker MicroVM (`BackendKind::MicroVm`)** | `/dev/kvm` + `Firecracker v1.18+` + `jailer` | Boots uncompressed `vmlinux`/`Image` + cpio initramfs with `virtio-mmio` drives, `virtio-balloon` (`free_page_reporting: true`), host `vsock.sock` UDS multiplexer, 256 KiB sparse `SEEK_DATA`/`SEEK_HOLE` cross-node snapshots, `userfaultfd` (`UFFD`) $\rightarrow$ `file` (`MAP_PRIVATE`) restore, and `POST /v1/sandboxes/{id}/fork`. |
| **QEMU/KVM Full VM (`BackendKind::FullVm`)** | `/dev/kvm` + `/dev/vhost-vsock` + `qemu-system-{x86_64,aarch64}` | Boots guest kernels or COTS OS disk images under hardware virtualization (`-accel kvm`) with `vhost-vsock-pci` (`AF_VSOCK`) transport to in-guest `stratabox-agent aether`. |
| **GPU / MIG Leasing & Compiler Cache** | `/dev/nvidia*`, `/dev/nvidia-caps/*`, optional `sccache` | Shared `GpuDeviceAllocator` leasing isolated GPU or `ExclusiveMig` device nodes into both `FnCall` slots and stateful `Container` sandboxes, paired with a node-shared `FnCall` C++/CUDA/Rust `CompilerCachePool`. |
| **Private Mounts, `pivot_root` & Shim Survival** | `CLONE_NEWNS` (`MS_REC \| MS_PRIVATE`) + `pivot_root(2)` | Isolates sandbox mount propagation and rootfs, while `containerd-shim`-style process decoupling (omitting `PR_SET_PDEATHSIG` on stateful sandboxes + atomic `state.json` + startup `recover_sandboxes()` live `Ping` re-attach) enables zero-downtime `EdgeDaemon` hot upgrades. |

---

## 2. Workspace Layout, Crate Architecture & Ecosystem

### 2.1 Crate Dependency Graph

```mermaid
flowchart TD
    Daemon["crates/stratabox-daemon (Composition Root, Cluster & CLI incl. stratabox ssh)"]
    Control["crates/stratabox-control (SQLite WAL IAM + Watcher + Placement + Zero-Copy ApiServer + Preview Proxy)"]
    Edge["crates/stratabox-edge (Admission + Hot-Upgrade State + Frozen openat2 + L7 Time-Machine + Snapshots/Fork)"]
    Storage["crates/stratabox-storage (EROFS + OverlayBD ZFile/LSM + ublk/FUSE + S3 Range + L2 Evictor)"]
    Sandbox["crates/stratabox-sandbox (FnCall + CompilerCache + GPU/MIG Container + Netlink/Global eBPF + KVM VMs)"]
    Agent["crates/stratabox-agent (Static Musl Aether Multiplexer + PTY/TcpTunnel + Chronus Worker)"]
    Proto["crates/stratabox-proto (DTOs, 8-Byte RPC Framing, Crypto/SigV4/WS/Time Primitives & Traits)"]

    Daemon --> Control
    Daemon --> Edge
    Daemon --> Storage
    Daemon --> Sandbox
    Daemon --> Agent
    Control --> Proto
    Edge --> Proto
    Storage --> Proto
    Sandbox --> Proto
    Agent --> Proto
```

### 2.2 Crate Responsibilities & Modular Decomposition

1. **[`stratabox-proto`](../crates/stratabox-proto/src/lib.rs)**: Canonical wire protocol DTOs ([`src/models/`](../crates/stratabox-proto/src/models/)), edge-encoded `SandboxId` codec ([`src/id.rs`](../crates/stratabox-proto/src/id.rs)), shared Axum REST route constants and URL codecs ([`src/routes.rs`](../crates/stratabox-proto/src/routes.rs)), **8-byte dual-length RPC framing** `[json_len: u32][bin_len: u32]` + `BIN_LEN_CHUNKED` ([`src/rpc/`](../crates/stratabox-proto/src/rpc/): `types`, `framing`, `chunked`), structured error envelopes ([`src/error.rs`](../crates/stratabox-proto/src/error.rs)), zero-dependency Prometheus 0.0.4 exposition and lock-free latency histograms (`PrometheusBuilder`, `LatencyHistogram`, `DEFAULT_BLOCK_IO_LATENCY_BUCKETS` in [`src/metrics.rs`](../crates/stratabox-proto/src/metrics.rs)), multi-arch ELF linkage inspection ([`src/elf/`](../crates/stratabox-proto/src/elf/)), subsystem boundary traits and telemetry snapshots (`StorageProvider`, `SandboxRuntime`, `UffdTelemetry`, and `BlockIoTelemetry` in [`src/traits/`](../crates/stratabox-proto/src/traits/)), deterministic in-memory test mocks ([`src/mocks/`](../crates/stratabox-proto/src/mocks/)), and deduplicated zero-bloat shared primitives:
   - **`src/time_util.rs`** (always available, zero extra deps): Howard Hinnant civil calendar math, `format_amz_datetime`, and strict ISO-8601 / RFC3339 cutoff parser (`parse_iso8601_cutoff_epoch_ms`).
   - **`src/crypto.rs`** (`#[cfg(feature = "host")]`): SHA-256 helpers, `hmac_sha256`, and `constant_time_eq` (gated under `host` so static musl `stratabox-agent` with `default-features = false` stays ultra-lean).
   - **`src/sigv4.rs`** (`#[cfg(feature = "host")]`): Single-pass URI encoding, AWS SigV4 request signing (`sign_s3_v4_request`), and bracketed-IPv6-safe S3 endpoint URL parsing.
   - **`src/ws/`** (`#[cfg(feature = "host")]`): RFC 6455 WebSocket handshake (`client_http11_ws_handshake`, `compute_websocket_accept`, coalesced post-`101` byte preservation via `PrefixedReader`), frame codec, and XOR payload masking.
2. **[`stratabox-agent`](../crates/stratabox-agent/src/lib.rs)**: Static musl (`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`) in-sandbox guest binary implementing the `aether` session multiplexer (`AF_UNIX` and `AF_VSOCK` listeners in [`src/aether/`](../crates/stratabox-agent/src/aether/)) and `chronus` per-session stateful worker ([`src/chronus/`](../crates/stratabox-agent/src/chronus/)). Provides shell execution with `builtin_sh` fallback, `openpty` + `TIOCSWINSZ` interactive PTY sessions (`PtySessionStart`), sandbox-local raw TCP port tunneling (`TcpTunnel` for Preview URL HTTP & WebSocket upgrades), `setpgid` process-group reaping ([`src/reaper.rs`](../crates/stratabox-agent/src/reaper.rs)), 16 MiB stdout/stderr output caps, `(rollout_id, step_seq, idempotency_key)` command-log replay, zero-Base64 binary trailer filesystem & streaming tar operations ([`src/fs_ops/`](../crates/stratabox-agent/src/fs_ops/)), bidirectional streaming I/O, and sandbox-internal HTTP proxying ([`src/http_proxy.rs`](../crates/stratabox-agent/src/http_proxy.rs)).
3. **[`stratabox-storage`](../crates/stratabox-storage/src/lib.rs)**: `StorageProvider` implementation (`LinuxStorageProvider` in [`src/provider/`](../crates/stratabox-storage/src/provider/)) managing loop-free composable `Base` / `Workspace` / `Toolkit` EROFS and `overlayfs` mounts for containers ([`src/erofs/`](../crates/stratabox-storage/src/erofs/)), native **OverlayBD (`ZFile` + 4 KiB `LsmBlockIndex` + WAL `ActiveRwLayer`)** VM CoW volumes ([`src/overlaybd/`](../crates/stratabox-storage/src/overlaybd/)) exposed via pure-Rust Linux **`ublk` (`io_uring` `IORING_OP_URING_CMD`)** `/dev/ublkbN` devices with transparent `LoopFuse` `/dev/loopN` fallback ([`src/ublk_dev/`](../crates/stratabox-storage/src/ublk_dev/) and [`src/cow_block/`](../crates/stratabox-storage/src/cow_block/)), lock-free L2 chunk cache and `ublk`/OverlayBD block I/O telemetry (`StorageStats` and `BlockIoTelemetry` in [`src/stats.rs`](../crates/stratabox-storage/src/stats.rs) and `src/block_metrics.rs`), singleflight **Auto OCI-to-EROFS Remote Cache** conversion on unknown image references ([`src/oci.rs`](../crates/stratabox-storage/src/oci.rs)), offline $\le 3\text{ GiB}$ layer compaction preserving whiteouts ([`src/compactor.rs`](../crates/stratabox-storage/src/compactor.rs)), 256 KiB chunked on-demand blob loading ([`src/backing/`](../crates/stratabox-storage/src/backing/) + [`src/fuse_dev/`](../crates/stratabox-storage/src/fuse_dev/)) backed by SharedDir/3FS (`LocalDirBackend`, including contiguous single-file `blobs/<blob_slug>/data.blob` export mode via `with_contiguous_blobs(true)`) or `S3RangeBackend` (`src/backing/s3`: authenticated AWS SigV4 `s3://` as well as zero-credential `hf://datasets/<org>/<repo>[@<rev>][/<prefix>]` with `HF_ENDPOINT` and `http(s)://` HTTP `Range: bytes=offset-end` `206 Partial Content`, cross-origin `302` redirect header isolation, and `HEAD` `403` $\rightarrow$ `GET Range: bytes=0-0` size probing) with a refcount-pinned **85% $\rightarrow$ 70% high/low watermark L2 LRU evictor** (`src/backing/evictor.rs`), per-sandbox scratch quotas ([`src/quota/`](../crates/stratabox-storage/src/quota/)), orphan mount/cgroup garbage collection ([`src/orphan_gc/`](../crates/stratabox-storage/src/orphan_gc/)), and secret-scrubbed `pack_diff` packaging ([`src/scrub.rs`](../crates/stratabox-storage/src/scrub.rs)).
4. **[`stratabox-sandbox`](../crates/stratabox-sandbox/src/lib.rs)**: `SandboxRuntime` implementation (`LinuxSandboxRuntime` in `src/runtime/`, including cross-node sparse snapshot export/clone/fork in `src/runtime/snapshots` and zero-downtime live sandbox re-attachment in `src/runtime/reattach`) across all four backends on `x86_64` and `aarch64`:
   - **`FnCall` (`src/fncall/`)**: Pre-warmed CPU/GPU/MIG worker pools, warm Python 3 processes, shared `GpuDeviceAllocator` (`src/fncall/gpu`), and node-shared C++/CUDA/Rust compilation cache (`CompilerCachePool` + `sccache` in `src/fncall/compile_cache`).
   - **`Container` (`src/container/`)**: Linux namespaces, `pivot_root`, masked `/proc` & `/sys`, isolated stateful GPU / `ExclusiveMig` `/dev/nvidia*` + driver `.so` bind-mounts (`gpu_mode`), cgroups v2 ([`src/cgroup/`](../crates/stratabox-sandbox/src/cgroup/)), multi-arch seccomp-BPF (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`) blocking `XFS_IOC_SWAPEXT` `0x586d`, Landlock and AppArmor ([`src/seccomp/`](../crates/stratabox-sandbox/src/seccomp/)), two-layer `SCHED_IDLE` + `PR_SCHED_CORE` QoS ([`src/qos.rs`](../crates/stratabox-sandbox/src/qos.rs)), `cgroup.freeze` + `memory.reclaim` + `MADV_WILLNEED` pause/resume ([`src/reclaim/`](../crates/stratabox-sandbox/src/reclaim/)), pure-Rust `AF_NETLINK (NETLINK_ROUTE)` veth setup (`src/network/netlink/`), once-per-node NAT bootstrap, and global cgroup v2 eBPF `BPF_MAP_TYPE_HASH_OF_MAPS` (`LPM_TRIE`) firewall (`src/network/ebpf/`).
   - **`MicroVm` (`src/firecracker/`, `src/jailer/`, `src/uffd/`)**: Jailed `Firecracker` (`MS_NODEV` chroot precheck for `/dev/ublkb*` and `/dev/loop*` drives) with incremental `Diff` snapshots, `OverlayBdSandboxSidecar` (`overlaybd_volume.json`) dirty-range + `SEEK_DATA`/`SEEK_HOLE` 256 KiB sparse disk export (zero cold remote reads on untouched LBAs), `userfaultfd` (`src/uffd/remote`) demand-paged cold restore + background sparse file materialization, and node-level monotonic `UffdTelemetry` aggregation across live and retired `UffdServer` instances (`SandboxRuntime::uffd_telemetry`).
   - **`FullVm` (`src/vm/`)**: `QEMU/KVM` (`x86_64` `pc`/`q35` and `aarch64` `virt,gic-version=max`) over `AF_VSOCK`.
5. **[`stratabox-edge`](../crates/stratabox-edge/src/lib.rs)**: Node-local lifecycle and resource manager (`EdgeDaemon` in [`src/service/`](../crates/stratabox-edge/src/service/) and `/v1/edge/*` Axum router in [`src/router/`](../crates/stratabox-edge/src/router/)) enforcing host watermark admission (`503 RESOURCE_EXHAUSTED` in [`src/admission.rs`](../crates/stratabox-edge/src/admission.rs)), native Prometheus 0.0.4 `GET /metrics` exposition ([`src/metrics/`](../crates/stratabox-edge/src/metrics/): sandbox lifecycle, 5D host watermarks, HTTP `MatchedPath` histograms, L2 chunk cache, `ublk`/OverlayBD block storage, Firecracker UFFD demand paging, snapshot I/O semaphore, and L7 Time-Machine counters), `containerd-shim`-style atomic `state.json` persistence & startup `recover_sandboxes()` re-attach (`src/state/`), zero-wake frozen container host file I/O via `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` (`src/service/frozen_fs/`), streaming raw binary/tar file operations (`src/service/file_ops/`), WebSocket PTY & `TcpTunnel` port forwarding (`src/service/dataplane/`), HMAC-SHA256 Direct-Edge transfer ticket validation ([`src/ticket.rs`](../crates/stratabox-edge/src/ticket.rs)), bounded `max_concurrent_snapshots` heavy-I/O `Semaphore` + cross-node UFFD$\rightarrow$File clone + `POST /v1/edge/sandboxes/{id}/fork` (`src/service/snapshots/`), and the **L7 Time-Machine Anti-Contamination Proxy Gateway** (`src/time_machine/`: `knowledge_cutoff` PyPI/npm temporal rollback + `blocked_repos` Git/HTTP/SNI guard).
6. **[`stratabox-control`](../crates/stratabox-control/src/lib.rs)**: Horizontally scalable cluster control plane bundling nested `IamService` ([`src/iam/`](../crates/stratabox-control/src/iam/), featuring `O(1)` in-memory SHA-256 token auth backed by write-through **embedded SQLite WAL** durability via `STRATABOX_IAM_DB_PATH` in `src/iam/sqlite_store`), `WatcherService` ([`src/watcher/`](../crates/stratabox-control/src/watcher/)), `PlacementEngine` ([`src/placement.rs`](../crates/stratabox-control/src/placement.rs), enforcing `"gpu"`/`"mig"` capability tags, `cached_snapshots` affinity, $>80\%$ cloud bursting, and Power-of-$k$-Choices with `LocalInFlightDelta`), and `ApiServer` ([`src/apiserver/`](../crates/stratabox-control/src/apiserver/), providing `O(1)` `SandboxId` routing, `O(1)`-memory zero-copy byte-stream passthrough, HMAC transfer ticket issuance, WebSocket PTY upgrades, and the **O(1) Stateless Wildcard Subdomain Preview Proxy** in `src/apiserver/preview`).
7. **[`stratabox-daemon`](../crates/stratabox-daemon/src/lib.rs)**: Unified composition root and CLI (`stratabox` / `stratabox-daemon`) wiring local and multi-edge cluster runners ([`src/cluster.rs`](../crates/stratabox-daemon/src/cluster.rs), [`src/node/`](../crates/stratabox-daemon/src/node/)), operator CLI subcommands including interactive full-duplex **`stratabox ssh <sandbox_id>`** ([`src/ops_cli/`](../crates/stratabox-daemon/src/ops_cli/)), OCI and EROFS layer tooling including contiguous 5-file remote directory publishing **`stratabox layer publish-dir`** ([`src/layer_cli/`](../crates/stratabox-daemon/src/layer_cli/)), host capability diagnostics ([`src/doctor/`](../crates/stratabox-daemon/src/doctor/)), distributed storage sync ([`src/storage_sync/`](../crates/stratabox-daemon/src/storage_sync/)), and the empirical §8 benchmark suite ([`src/bench/`](../crates/stratabox-daemon/src/bench/)).

### 2.3 Official 4-Language SDKs & RL Framework Integrations

- **4-Language SDK Parity**:
  - **Python SDK** (`stratabox-sdk-python` — async `StrataBoxClient` + sync `SyncStrataBoxClient`)
  - **Rust SDK** (`stratabox-sdk-rust` — native `tokio` + `reqwest` + WebSocket PTY & streaming I/O)
  - **Go SDK** (`stratabox-sdk-go` — zero-external-dependency Go 1.22+ stdlib client with `context.Context` & race-free `PtySession`)
  - **TypeScript / JavaScript SDK** (`stratabox-sdk-js` — zero-runtime-dependency Node.js ESM + CJS dual build)
  - All four SDKs expose full wire parity across `fork(1..128)`, interactive WebSocket PTY (`connect_pty`), stateless `preview_url(port)`, `gpu_mode` / `gpu_count` / `allocated_gpus`, `knowledge_cutoff` / `blocked_repos`, and zero-copy raw file/tar streaming with `direct_edge` HMAC transfer tickets.
- **First-Class Agentic Eval & RL Integrations**:
  - **[`integrations/harbor/`](../integrations/harbor/README.md)** (`stratabox-harbor`): Zero-fork Harbor Framework environment adapter across all 4 backends (`SWE-bench`, `Terminal-Bench`, `OSWorld`).
  - **[`integrations/verl/`](../integrations/verl/README.md)** (`stratabox-verl`): Official ByteDance `verl` distributed multi-turn RL tool & rollout environment (`StrataBoxVerlTool`, `StrataBoxRolloutEnv`) with sub-second tree-of-thought / Step-GRPO branching (`branch_trajectory` powered by `sandbox.fork(n)`) and built-in L7 anti-contamination (`knowledge_cutoff` & `blocked_repos`).

---

## 3. Sandbox ID Codec, Stateless Routing & Wildcard Preview Proxy

### 3.1 Edge-Encoded `SandboxId` ([`stratabox_proto::id`](../crates/stratabox-proto/src/id.rs))

Format:
```text
stratabox-<edge_id>-<backend_code>-<uid>
```
- `<edge_id>`: `[A-Za-z0-9_.-]+` (hyphens inside `edge_id` such as `edge-01` are supported cleanly).
- `<backend_code>`:
  - `BackendKind::FnCall` $\rightarrow$ `"fn"` (JSON enum wire value: `"fncall"`)
  - `BackendKind::Container` $\rightarrow$ `"ctr"` (JSON enum wire value: `"container"`)
  - `BackendKind::MicroVm` $\rightarrow$ `"uvm"` (JSON enum wire value: `"microvm"`)
  - `BackendKind::FullVm` $\rightarrow$ `"vm"` (JSON enum wire value: `"fullvm"`)
- `<uid>`: 32-char lowercase hex UUIDv4 (`[A-Za-z0-9_]+`, no hyphens).
- **Stateless O(1) Routing**: `SandboxId::extract_edge_id(raw_id)` extracts `&str` in $O(1)$ with zero allocations. `ApiServer` looks up `edge_id -> endpoint` from `Watcher`'s fleet map and forwards `/v1/sandboxes/{id}/*` directly to `{edge_endpoint}/v1/edge/sandboxes/{id}/*` via `stratabox_proto::routes::to_edge_url`.

### 3.2 O(1) Stateless Wildcard Subdomain Preview Proxy (`src/apiserver/preview`)

- **URL Format**: `https://{port}-{sandbox_id}.{preview_base_domain}` (or `http://{port}-{sandbox_id}.sandbox.localhost:18080` in local clusters; configured via `STRATABOX_PREVIEW_BASE_DOMAIN`).
- **Zero Per-Sandbox State (`resting_sandbox_state_len() == 0`)**: `ApiServer` parses `{port}` (`1..=65535`) and `{sandbox_id}` directly from the incoming HTTP `Host` header, resolves `edge_id` in $O(1)$ from `sandbox_id`, and proxies the request to `{edge_endpoint}/v1/edge/sandboxes/{id}/port/{port}` with `x-stratabox-forward-uri` and `x-stratabox-forward-host`.
- **Full HTTP & WebSocket Upgrade Splice**: On `Edge`, `port_tunnel` opens an `AetherRpcRequest::TcpTunnel { port }` stream into the sandbox's `127.0.0.1:{port}` (auto-resuming `Paused` sandboxes transparently) and splices both standard HTTP responses and bidirectional `Upgrade: websocket` streams (Vite/Next.js HMR, Chrome DevTools Protocol / Playwright CDP, VNC/noVNC) with zero central route registration.

---

## 4. REST Routes, Direct-Edge Tickets, Auth & Error Contracts

### 4.1 Authentication, SQLite WAL IAM & Direct-Edge Transfer Tickets
- **IAM Bearer Auth & SQLite WAL Durability**: Control-plane endpoints expect `Authorization: Bearer <token>` (default bootstrap root token `stratabox-root-token`). `IamService` hashes tokens with SHA-256 into a lock-free `DashMap` for $O(1)$ constant-time hot-path auth while persisting nested projects, quota mutations, and token digests write-through to an embedded **SQLite WAL** database (`STRATABOX_IAM_DB_PATH`, defaulting to `{state_dir}/iam.sqlite3` in daemon/cluster deployments and `:memory:` in unit tests).
- **Direct-Edge HMAC-SHA256 Transfer Tickets**: For multi-gigabyte raw file/checkpoint transfers that should bypass `ApiServer` bandwidth entirely, clients request a short-lived (`DEFAULT_TRANSFER_TICKET_TTL_SECS` = 300s) HMAC-SHA256 signed ticket via `POST /v1/sandboxes/{id}/transfer_ticket` (shared secret `STRATABOX_TRANSFER_HMAC_SECRET`) and stream `GET/PUT /v1/edge/sandboxes/{id}/files/raw` or `GET /v1/edge/sandboxes/{id}/files/tar_stream` directly to the owning `Edge` with header `x-stratabox-transfer-ticket: <ticket>`.
- **Zero-Copy `ApiServer` Byte-Stream Passthrough**: When clients stream through `ApiServer` instead of Direct-Edge, `ApiServer` pipes `axum::body::Body::into_data_stream()` $\leftrightarrow$ `reqwest::Body::wrap_stream(...)` chunk-by-chunk with $O(1)$ memory (`64 KiB` chunks) rather than buffering payloads in RAM.

### 4.2 Public Control-Plane Routes (`stratabox-control`) & Node Routes (`stratabox-edge`)

Route templates use Axum `0.8` `{param}` syntax and are canonically defined in [`stratabox_proto::routes`](../crates/stratabox-proto/src/routes.rs):

| Method | Public `ApiServer` Path (`stratabox_proto::routes`) | Target `Edge` Path | Req / Query | Resp / Stream | Auth / Permission |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `GET` | `/healthz`, `/metrics` | `/healthz`, `/metrics` | — | `{"status":"ok"}` / Prometheus text | Public |
| `POST` | `/v1/iam/projects` | — | `CreateProjectRequest` | `CreateProjectResponse` | `ManageSubproject` |
| `GET` | `/v1/iam/projects/{project_id}` | — | — | `Project` | Bearer Token |
| `PATCH` | `/v1/iam/projects/{project_id}/quotas` | — | `UpdateProjectQuotasRequest` | `Project` | `ManageSubproject` |
| `POST` | `/v1/iam/tokens` | — | `IssueTokenRequest` | `IssueTokenResponse` | `ManageSubproject` |
| `POST` | `/v1/iam/authorize` | — | `IamAuthorizeRequest` | `IamAuthorizeResponse` | Internal |
| `GET` | `/v1/watcher/fleet` | `GET /v1/edge/heartbeat` | — | `FleetSnapshot` / `EdgeHeartbeatSnapshot` | Internal / Bearer |
| `POST` | `/v1/watcher/edges/register` | — | `RegisterEdgeRequest` | `RegisterEdgeResponse` | Internal |
| `POST` | `/v1/placement/select` | — | `PlacementSelectRequest` | `PlacementSelectResponse` | Internal |
| `POST` | `/v1/sandboxes` | `POST /v1/edge/sandboxes` | `CreateSandboxRequest` | `SandboxInfo` | `Create` |
| `GET` | `/v1/sandboxes` | `GET /v1/edge/sandboxes` | `?state=&backend=&project_id=` | `ListSandboxesResponse` | Bearer Token |
| `DELETE` | `/v1/sandboxes` | — | `?project_id=` | Bulk stop response | `Delete` |
| `GET` | `/v1/sandboxes/{id}` | `GET /v1/edge/sandboxes/{id}` | — | `SandboxInfo` | Bearer Token |
| `DELETE` | `/v1/sandboxes/{id}` | `DELETE /v1/edge/sandboxes/{id}` | — | `StopSandboxResponse` | `Delete` |
| `POST` | `/v1/sandboxes/{id}/fork` | `POST /v1/edge/sandboxes/{id}/fork` | `ForkSandboxRequest` (`count: 1..128`) | `ForkSandboxResponse` | `Create` |
| `POST` | `/v1/sandboxes/{id}/exec` | `POST /v1/edge/sandboxes/{id}/exec` | `ExecRequest` | `ExecResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/stream/start` | `POST /v1/edge/sandboxes/{id}/stream/start` | `StreamStartRequest` | `StreamStartResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/stream/input` | `POST /v1/edge/sandboxes/{id}/stream/input` | `StreamInputRequest` | `StreamInputResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/stream/poll` | `POST /v1/edge/sandboxes/{id}/stream/poll` | `StreamPollRequest` | `StreamPollResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/stream/kill` | `POST /v1/edge/sandboxes/{id}/stream/kill` | `StreamKillRequest` | `StreamKillResponse` | Bearer Token |
| `GET` (WS) | `/v1/sandboxes/{id}/pty` | `GET /v1/edge/sandboxes/{id}/pty` | `?cmd=&cols=&rows=&cwd=&pty=&user=` | Full-duplex RFC 6455 WebSocket PTY | Bearer Token |
| `ANY` | `Host: {port}-{id}.{preview_domain}` | `ANY /v1/edge/sandboxes/{id}/port/{port}` | HTTP or WS Upgrade | Stateless Preview `TcpTunnel` stream | Subdomain capability |
| `POST` | `/v1/sandboxes/{id}/transfer_ticket` | — | Optional `{"ttl_secs": ...}` | `TransferTicketResponse` | Bearer Token |
| `GET`/`PUT` | `/v1/sandboxes/{id}/files/raw` | `GET`/`PUT /v1/edge/sandboxes/{id}/files/raw` | `?path=&mode=&create_parents=&append=&offset=&max_bytes=` | Raw `application/octet-stream` / `FileWriteResponse` | Bearer or Transfer Ticket |
| `GET` | `/v1/sandboxes/{id}/files/tar_stream` | `GET /v1/edge/sandboxes/{id}/files/tar_stream` | `?path=` | Streaming `.tar.gz` (`application/gzip`) | Bearer or Transfer Ticket |
| `POST` | `/v1/sandboxes/{id}/files/read` | `POST /v1/edge/sandboxes/{id}/files/read` | `FileReadRequest` | `FileReadResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/files/write` | `POST /v1/edge/sandboxes/{id}/files/write` | `FileWriteRequest` | `FileWriteResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/files/batch_write` | `POST /v1/edge/sandboxes/{id}/files/batch_write` | `BatchFileWriteRequest` | `BatchFileWriteResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/files/download_tar` | `POST /v1/edge/sandboxes/{id}/files/download_tar` | `DownloadTarRequest` | `DownloadTarResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/files/list` | `POST /v1/edge/sandboxes/{id}/files/list` | `FileListRequest` | `FileListResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/files/stat` | `POST /v1/edge/sandboxes/{id}/files/stat` | `FileStatRequest` | `FileStatResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/files/delete` | `POST /v1/edge/sandboxes/{id}/files/delete` | `FileDeleteRequest` | `FileDeleteResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/diff_files` | `POST /v1/edge/sandboxes/{id}/diff_files` | `{}` | `ListModifiedFilesResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/http` | `POST /v1/edge/sandboxes/{id}/http` | `HttpProxyRequest` | `HttpProxyResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/sessions/{session_id}/close` | `POST /v1/edge/sandboxes/{id}/sessions/{session_id}/close` | `{}` | `CloseSessionResponse` | Bearer Token |
| `POST` | `/v1/sandboxes/{id}/pause` | `POST /v1/edge/sandboxes/{id}/pause` | `{}` | `PauseResponse` | `Pause` |
| `POST` | `/v1/sandboxes/{id}/resume` | `POST /v1/edge/sandboxes/{id}/resume` | `{}` | `ResumeResponse` | `Pause` |
| `POST` | `/v1/sandboxes/{id}/pack_diff` | `POST /v1/edge/sandboxes/{id}/pack_diff` | `PackDiffRequest` | `PackDiffResponse` | `PackDiff` |
| `PATCH` | `/v1/sandboxes/{id}/network_rules` | `PATCH /v1/edge/sandboxes/{id}/network_rules` | `UpdateNetworkRulesRequest` | `UpdateNetworkRulesResponse` | `UpdateNetwork` |
| `POST` | `/v1/sandboxes/{id}/snapshots` | `POST /v1/edge/sandboxes/{id}/snapshots` | `CreateSnapshotRequest` | `CreateSnapshotResponse` | `Pause` or `PackDiff` |
| `GET` | `/v1/snapshots` | `GET /v1/edge/snapshots` | — | `ListSnapshotsResponse` | Bearer Token |
| `GET`/`DELETE` | `/v1/snapshots/{snapshot_id}` | `GET`/`DELETE /v1/edge/snapshots/{snapshot_id}` | — | `SnapshotInfo` / `DeleteSnapshotResponse` | Bearer / `Delete` |
| `POST` | `/v1/snapshots/{snapshot_id}/clone` | `POST /v1/edge/snapshots/{snapshot_id}/clone` | `CloneSnapshotRequest` | `SandboxInfo` | `Create` |
| `GET` | — (Peer-Edge internal) | `GET /v1/edge/snapshots/{snapshot_id}/remote_manifest` | — | `SnapshotChunkManifest` | Peer-Edge |
| `GET` | — (Peer-Edge internal) | `GET /v1/edge/snapshots/{snapshot_id}/artifacts/{artifact}` | `Range: bytes=offset-end` | `206 Partial Content` chunk bytes | Peer-Edge |
| `GET`/`POST`/`DELETE` | `/v1/layers`, `/v1/layers/upload`, `/v1/layers/import_oci`, `/v1/layers/{*id}` | `/v1/edge/layers*` | Layer metadata / OCI / EROFS stream | Layer catalog responses | Bearer / `Create` |
| `POST` | `/v1/fncall/invoke` | `POST /v1/edge/fncall/invoke` | `FnCallInvokeRequest` | `FnCallInvokeResponse` | `FnCall` |

### 4.3 Error Envelope & Placement Retry Contract ([`stratabox_proto::error`](../crates/stratabox-proto/src/error.rs))
JSON wire body for all errors:
```json
{
  "code": "RESOURCE_EXHAUSTED",
  "message": "edge active sandboxes (64/64) at capacity",
  "edge_id": "edge-01"
}
```

| `ErrorCode` | Wire String | HTTP Status | Semantics & Retry Rule |
| :--- | :--- | :---: | :--- |
| `InvalidArgument` | `"INVALID_ARGUMENT"` | `400` | Malformed request / unsupported backend / invalid path or `knowledge_cutoff` |
| `Unauthorized` | `"UNAUTHORIZED"` | `401` | Missing, invalid, or expired bearer token or HMAC transfer ticket |
| `Forbidden` | `"FORBIDDEN"` | `403` | Authenticated principal lacks required `Permission`, project scope, or ticket sandbox match |
| `NotFound` | `"NOT_FOUND"` | `404` | Unknown `sandbox_id`, `snapshot_id`, `project_id`, `session_id`, or file path |
| `QuotaExceeded` | `"QUOTA_EXCEEDED"` | `429` | Tenant/ancestor IAM project quota exceeded (**DO NOT retry placement**) |
| `Internal` | `"INTERNAL"` | `500` | Unexpected internal system failure |
| `SandboxFailed` | `"SANDBOX_FAILED"` | `502` | Sandbox crashed or `aether` control channel closed unexpectedly (`state == FAILED`) |
| `ResourceExhausted` | `"RESOURCE_EXHAUSTED"` | `503` | Node-local `edge` admission rejected (**`ApiServer` adds `edge_id` to `exclude_edges` and retries `PlacementEngine::select` up to `DEFAULT_MAX_PLACEMENT_RETRIES`!**) |
| `Timeout` | `"TIMEOUT"` | `504` | Command execution, HTTP proxy, snapshot heavy-I/O permit wait, or sandbox boot exceeded timeout |

---

## 5. In-Sandbox Frame Protocol & Streaming Channels (`edge <-> aether <-> chronus`)

Defined in `stratabox_proto::rpc` (`crates/stratabox-proto/src/rpc/`):

1. **8-Byte Dual-Length Header (`[json_len: u32][bin_len: u32]` Big-Endian)**:
   Every frame over `AF_UNIX`, `AF_VSOCK`, or TCP starts with an **8-byte big-endian header**:
   - `json_len: u32` (`<= MAX_RPC_FRAME_BYTES` = 64 MiB): byte length of the UTF-8 JSON `RpcRequestFrame` or `RpcResponseFrame` (`INITIAL_FRAME_ALLOC_CAP` = 64 KiB guards against spoofed pre-allocation OOMs).
   - `bin_len: u32`: raw binary trailer descriptor immediately following the JSON bytes, eliminating Base64's 33% payload inflation and CPU overhead as well as the 64 MiB single-frame ceiling:
     - `bin_len == 0`: pure JSON control RPC fast path (`Ping`, `Exec`, `FileStat`, etc.) with zero extra bytes.
     - `0 < bin_len < BIN_LEN_CHUNKED`: exact `bin_len` raw binary bytes follow (`reader.take(bin_len)`).
     - `bin_len == BIN_LEN_CHUNKED` (`u32::MAX`): multi-chunk binary continuation stream of `[chunk_len: u32 BE][chunk_bytes]` frames (`BINARY_STREAM_CHUNK_BYTES` = 64 KiB) terminated by `[0u32 BE]`, or aborted cleanly mid-stream via `CHUNK_ABORT_BIT | err_len` (`0x8000_0000`) so truncated streams never commit partial files. Supports $O(1)$-RAM streaming for files and tarballs $> 64\text{ MiB}$ and $> 4\text{ GiB}$ (`FileReadRaw`, `FileWriteRaw`, `BatchWriteTarRaw`, `DownloadTarRaw`).
2. **Upgraded Bidirectional Stream Modes (`PtySessionStart` & `TcpTunnel`)**:
   - **`PtySessionStart` (`GET /v1/sandboxes/{id}/pty` & `stratabox ssh <id>`)**: After returning `AetherRpcResponse::PtySessionStarted { pid }`, the `edge <-> aether` stream switches to full-duplex `PtyFrame` exchange (`Stdin`, `Stdout`, `Resize { cols, rows }` via `TIOCSWINSZ`, `Signal`, `Eof`, `Exit { exit_code }`) backed by kernel `openpty` inside the sandbox. On the external WebSocket, raw PTY `stdin`/`stdout` bytes flow as binary frames (`0x2`) while `resize`/`signal`/`eof`/`exit` control events use compact JSON text frames (`0x1`).
   - **`TcpTunnel { port }` (Stateless Preview Proxy)**: After returning `AetherRpcResponse::TcpTunnelReady`, `aether` connects to `127.0.0.1:{port}` inside the sandbox network namespace and hands the raw stream over to `tokio::io::copy_bidirectional` for zero-framing HTTP and WebSocket traffic.
3. **Control Socket Security Invariant (§6.4, §6.5)**:
   - `aether`'s listening UDS resides in `SandboxSpawnSpec.host_runtime_dir` (`<runtime_dir>/aether.sock` on the host filesystem, bound before `pivot_root` or passed via inherited FD) and is never mounted or visible inside the untrusted sandbox's `merged_dir`.
   - `aether <-> chronus` IPC uses anonymous `socketpair(AF_UNIX, SOCK_STREAM)` FDs (`FD_CLOEXEC` set before `chronus` spawns untrusted shell commands) so untrusted agent processes cannot discover or forge RPCs to `chronus`.

---

## 6. Subsystem Trait Contracts & Advanced Lifecycle Flows ([`stratabox_proto::traits`](../crates/stratabox-proto/src/traits/))

### 6.1 `StorageProvider` (`crates/stratabox-storage`)
- `prepare_rootfs(&RootfsSpec) -> ApiResult<MountedRootfs>`:
  - Stacks immutable layers in strict priority order: `toolkit_K > ... > toolkit_1 > workspace_N > ... > workspace_1 > base`, keeping `FnCall` and `Container` on the loop-free native `EROFS + overlayfs` path with node-local `upper_dir` and `work_dir`.
  - For `MicroVm` and `FullVm`, pairs shared `EROFS` `pmem_layer_files` (`virtio-pmem` DAX) with a writable CoW `ManagedBlockDevice` (`/dev/ublkbN` via `io_uring` `IORING_OP_URING_CMD` when `/dev/ublk-control` is accessible, falling back automatically to `LoopFuse` `/dev/loopN`) backed by `OverlayBdVolume` (`ZFile` 32 KiB compressed frames coalesced into 256 KiB remote chunks + 4 KiB `LsmBlockIndex` extent/discard-tombstone stack + WAL-persisted `ActiveRwLayer` enforcing `scratch_quota_mb` `ENOSPC` dirty-byte quotas), and maintains `<sandbox_root>/overlaybd_volume.json` (`OverlayBdSandboxSidecar`) for zero-cold-read VM snapshot export and `O(dirty_blocks)` `snapshot_vm_overlaybd` incremental commits.
  - Automatically converts uncached OCI images into 256 KiB-chunked EROFS layers via singleflight **Auto OCI-to-EROFS Remote Cache**, fetches cold 256 KiB chunks via SharedDir/3FS or HTTP `Range` (`206 Partial Content` over AWS SigV4 `s3://`, anonymous `hf://` + `HF_ENDPOINT`, or `http(s)://` via `STRATABOX_REMOTE_URI` / `STRATABOX_S3_*`), and pins active EROFS and `ZFile` layer blobs via `LayerPinGuard` while evicting unreferenced L2 chunks when disk/cache usage crosses **85% high watermark down to 70% low watermark**.
- `pack_diff(sandbox_id, upper_dir, &PackDiffRequest) -> ApiResult<PackDiffResponse>`:
  - Stages `upper_dir`, scrubs `req.scrub_paths`, `req.scrub_builder_uid`, and build residuals, compiles an immutable EROFS artifact (`mkfs.erofs --ovlfs-strip=0`), and registers it under `layer_id`.
- `cleanup_rootfs(sandbox_id, &MountedRootfs) -> ApiResult<()>`:
  - Unmounts `merged_dir` (`MNT_DETACH`), detaches `/dev/ublkbN`, `/dev/loopN`, and FUSE devices in reverse-topological order, decrements L2 pin refcounts, and removes `upper_dir` & `work_dir`.
- `storage_stats() -> StorageStats` & `block_io_telemetry() -> BlockIoTelemetry`:
  - Exposes lock-free 256 KiB L2 chunk cache counters alongside `ublk` / `loop_fuse` and OverlayBD telemetry (live attached `ublk` and `loop_fuse` device gauges, active `OverlayBdVolume` count and dirty byte sum, monotonic `read`/`write`/`flush`/`discard` operation counters, `read`/`write` byte counters, I/O error counter, and 12-bucket `[0.0001..5.0]` s read/write duration histograms).

### 6.2 `SandboxRuntime` (`crates/stratabox-sandbox`) & `EdgeDaemon` (`crates/stratabox-edge`)
- **Zero-Subprocess Networking, Global Cgroup eBPF & L7 Time-Machine**:
  - Container `veth` pairs, IPs, and routes are programmed directly via pure-Rust `AF_NETLINK (NETLINK_ROUTE)` sockets; host masquerade NAT is bootstrapped once per node; and per-sandbox L3/L4 egress policies (`network_rules` + `custom_network_allowlist`) update per-cgroup `LPM_TRIE` inner maps inside **1 global pair of cgroup v2 eBPF programs** (`connect4`/`connect6` + `udp4`/`udp6`, blocking `::ffff:a.b.c.d` IPv4-mapped IPv6 bypasses with zero per-sandbox `BPF_PROG_LOAD`).
  - When `knowledge_cutoff` (ISO-8601 date/timestamp) or `blocked_repos` (`owner/repo` or URLs) are set on `CreateSandboxRequest`, `EdgeDaemon` mints a per-sandbox capability token in the node-local **L7 Time-Machine Gateway**, locks sandbox egress exclusively to the gateway listener, rewrites `PIP_INDEX_URL` / `NPM_CONFIG_REGISTRY` / `HTTP_PROXY` / `HTTPS_PROXY`, filters post-cutoff PyPI (PEP 691 JSON + PEP 503 HTML) and npm packument releases (`dist-tags.latest` rolled back), and blocks forbidden Git/API/raw/tarball repositories across HTTP and HTTPS `CONNECT` (including TLS SNI inspection).
- **Pause, Transparent Auto-Resume & Zero-Wake Frozen `openat2` File I/O**:
  - Execution and network operations (`exec`, `pty`, `stream/*`, `http`, `port/*`, `sessions/*/close`) arriving for a `Paused` sandbox automatically invoke `runtime.resume(id)` (`auto_resumed = true` via `x-stratabox-auto-resumed`).
  - **Zero-Wake Fast Path for `Paused` Containers**: Host-side file operations (`files/read`, `files/write`, `files/raw`, `files/batch_write`, `files/list`, `files/stat`, `files/delete`, `files/download_tar`, `files/tar_stream`, `diff_files`, `pack_diff`) on a `Paused` `Container` execute directly against the sandbox's `merged_dir` on the host using Linux `openat2(dirfd, rel_path, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` in `~0.1 ms` **without unfreezing the container or paging in swapped RAM** (`x-stratabox-auto-resumed: false`).
- **Cross-Node VM Snapshots, `sandbox.fork(n)` & Heavy-I/O Semaphore**:
  - Snapshots export guest memory and writable disks via `SEEK_DATA`/`SEEK_HOLE` into compacted 256 KiB chunks (`SnapshotChunkManifest`) published to SharedDir, S3, or Peer-Edge HTTP `Range` endpoints.
  - On a cold Edge node, the **1st clone** boots in milliseconds via **`UFFD`** on-demand remote chunk paging while a background task materializes the sparse `vm.mem` file on local disk; **2nd..Nth clones** automatically switch (`SnapshotRestoreMode::Auto`) to **`file` (`MAP_PRIVATE`)** so all clones share a single host kernel Page Cache copy (`~19 MiB` RSS/VM).
  - `POST /v1/sandboxes/{id}/fork` (`count = 1..128`) snapshots a live `MicroVm`, `FullVm`, or `Container` (`fork_rootfs` CoW + isolated per-child L7 tokens) once and spawns $N$ independent clones in a single batch call. Heavy snapshot/pause/fork disk I/O is bounded per node by `EdgeConfig.max_concurrent_snapshots` (default `4`).
- **Zero-Downtime `EdgeDaemon` Hot Upgrade**:
  - Stateful sandboxes omit `PR_SET_PDEATHSIG` so container PID-1 processes, Firecracker VMMs, and QEMU VMs survive `EdgeDaemon` restarts. `EdgeDaemon` persists `PersistedSandboxState` atomically to `{runtime_base_dir}/sandboxes/{id}/state.json`; with `preserve_sandboxes_on_shutdown = true` and `recover_on_startup = true`, the upgraded `EdgeDaemon` re-attaches live sandboxes via `AetherRpcRequest::Ping` and garbage-collects dead orphans automatically.
- **Node-Level Prometheus Exposition (`GET /metrics`)**:
  - `SandboxRuntime::uffd_telemetry() -> UffdTelemetry` aggregates live `active_sessions` and monotonic cumulative counters (`faults_served_total`, `bytes_copied_total`, `zero_pages_served_total`, `diff`/`base` layer hits, `concurrent_eexist_total`, `remove_events_total`, `eagain_retries_total`, `errors_total`) across active and retired Firecracker `UffdServer` instances. `EdgeDaemon` renders both `UffdTelemetry` (`stratabox_uffd_*`) and `StorageProvider::block_io_telemetry()` (`stratabox_storage_block_*`, `stratabox_storage_overlaybd_*`) on `GET /metrics` with low-cardinality labels (`edge_id`, `layer`, `backend`, `op`).
