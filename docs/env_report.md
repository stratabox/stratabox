# Linux Host Kernel & Runtime Capability Reference

> **Architecture & Wire Contracts**: [`docs/architecture.md`](architecture.md)  
> **Automated Host Diagnostics**: `stratabox-daemon doctor` ([`crates/stratabox-daemon/src/doctor/`](../crates/stratabox-daemon/src/doctor/))

---

## 1. Overview

StrataBox relies exclusively on mainline Linux kernel primitives (`Linux 6.12+` / `7.0+` recommended) on both **`x86_64` and `aarch64`** hosts (Intel/AMD servers, NVIDIA Grace, AWS Graviton4, and Apple Silicon Linux VMs) with zero custom kernel patches. At startup or on demand via `stratabox doctor`, StrataBox probes host capabilities across namespaces, file-backed EROFS and `overlayfs` mounts, `openat2(2)` confinement, unified cgroups v2, pure-Rust `AF_NETLINK` + global cgroup eBPF networking, LSMs/seccomp/Landlock, NVIDIA GPU/MIG devices, and `/dev/kvm` hardware virtualization to determine which isolation backends (`FnCall`, `Container`, `MicroVm`, `FullVm`) and storage optimizations are active on a node.

---

## 2. Required & Optional Linux Kernel Primitives

### 2.1 Process & Namespace Isolation (`unshare` / `clone3`)

| Primitive | Syscall / Flag | Role in StrataBox |
| :--- | :--- | :--- |
| **Mount Namespace** | `CLONE_NEWNS` + `MS_REC \| MS_PRIVATE` | Isolates per-sandbox EROFS, `overlayfs`, `/proc`, `/dev`, and `tmpfs` mount tables from the host. |
| **PID Namespace** | `CLONE_NEWPID` | Gives each container sandbox an isolated PID tree (`PID 1` zombie reaper) so host processes are invisible. |
| **User Namespace** | `CLONE_NEWUSER` | Supports UID/GID mapping when unprivileged execution is configured. |
| **Network Namespace & Netlink** | `CLONE_NEWNET` + `AF_NETLINK (NETLINK_ROUTE)` | Isolates container loopback and `/30` veth pairs programmed directly via pure-Rust Netlink sockets (zero `ip` subprocesses) with once-per-node NAT bootstrap (zero per-container `nft` subprocesses). |
| **IPC & UTS Namespaces** | `CLONE_NEWIPC`, `CLONE_NEWUTS` | Isolates SysV IPC, POSIX message queues, and sandbox hostnames. |
| **Cgroup & Time Namespaces** | `CLONE_NEWCGROUP`, `CLONE_NEWTIME` | Virtualizes `/proc/self/cgroup` roots and monotonic/boottime clocks where supported. |

### 2.2 Storage, Filesystems & Root Isolation

| Primitive | Kernel / Userspace Component | Role in StrataBox |
| :--- | :--- | :--- |
| **EROFS Image Builder & Auto OCI Cache** | `mkfs.erofs` (`erofs-utils 1.7+`) | Builds immutable `Base`, `Workspace`, and `Toolkit` layers (`--chunksize=262144`, `--ovlfs-strip=0` preserving overlayfs whiteouts, `-zzstd` / `-zlz4`), with singleflight **Auto OCI-to-EROFS Remote Cache** conversion on miss. |
| **File-Backed EROFS Mount** | Kernel `erofs` (`Linux 6.12+` / `7.0+`) | Mounts `.erofs` files directly (`mount -t erofs <image.erofs> <target>`) without `/dev/loop` contention, supporting multi-device chunked blobs (`-o device=<blob>`). |
| **Kernel `overlayfs`** | Kernel `overlay` (`ext4` & `tmpfs`) | Stacks read-only lower layers (`tk_K:...:tk_1:ws_N:...:ws_1:base`) beneath a node-local writable `upperdir` and `workdir` (`tmpfs` or quota-backed `ext4`). |
| **S3 Range FUSE, L2 Evictor & CoW Disks** | `/dev/fuse` (`fuse.stratabox`), S3 HTTP `Range`, `/dev/loopN` | Fetches 256 KiB chunks on demand from SharedDir/3FS or AWS SigV4 **S3 HTTP `Range` (`206 Partial Content`)** into a refcount-pinned **85% $\rightarrow$ 70% watermark L2 LRU cache**, plus per-VM CoW `ext4` disks. |
| **Zero-Wake Frozen File I/O** | `openat2(RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS)` | Serves host-side file read/write/tar/diff operations directly against `Paused` container `merged_dir` roots in `~0.1 ms` (`auto_resumed = false`) while preventing symlink escape. |
| **`pivot_root(2)` Root Swap** | `SYS_pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` | Swaps root into the merged `overlayfs` tree and detaches the old root without leaving a `put_old` mount point. |
| **Sanitized `/proc` & `/dev`** | `proc`, `tmpfs`, `devpts -o newinstance`, `openpty` | Mounts a fresh PID-scoped `/proc` (`nosuid,noexec,nodev`) with sensitive paths masked, minimal `/dev` with isolated PTYs (`TIOCSWINSZ` resize for WebSocket PTY / `stratabox ssh`), and optional isolated `/dev/nvidia*` + MIG cap bind-mounts. |
| **Detached Mount Trees** | `open_tree(OPEN_TREE_CLONE)` + `move_mount` | Enables low-overhead mount-tree cloning for pre-warmed worker pools. |

### 2.3 Resource Control, QoS, GPU Leasing & Process Lifecycle

| Primitive | Interface | Role in StrataBox |
| :--- | :--- | :--- |
| **Unified Cgroups v2** | `/sys/fs/cgroup` (`+cpu +cpuset +memory +io +pids`) | Enforces `memory.max`, `memory.swap.max`, `cpu.max`, `cpuset.cpus`, and `pids.max` on leaf cgroups (`/sys/fs/cgroup/stratabox/<sandbox_id>`). |
| **Atomic Spawn, Kill & Shim Survival** | `clone3(CLONE_INTO_CGROUP \| CLONE_PIDFD)` & `cgroup.kill` | Places spawned sandboxes directly into their target cgroup, omits `PR_SET_PDEATHSIG` on stateful sandboxes so they survive `EdgeDaemon` hot upgrades (`state.json` + live `Ping` re-attach), and kills process trees atomically on explicit teardown. |
| **Pause & Cold-Page Reclaim** | `cgroup.freeze`, `memory.reclaim`, `process_madvise` | Freezes idle/preempted container cgroups, reclaims anonymous/clean pages (`MADV_PAGEOUT` / `FADV_DONTNEED`), and prefetches working sets on resume (`MADV_WILLNEED`). |
| **Two-Layer CPU QoS** | `SCHED_IDLE` + `prctl(PR_SCHED_CORE)` | Places Best-Effort (`BE`) sandboxes under `SCHED_IDLE` and assigns Linux Core Scheduling cookies to Latency-Sensitive (`LS`) sandboxes to prevent SMT sibling interference. |
| **GPU / MIG Leasing & Compiler Cache** | `/dev/nvidia*`, `/dev/nvidia-caps/*`, `sccache` | Leases whole GPUs (`shared`) or isolated MIG slices (`exclusive_mig`) across `FnCall` and stateful `Container` sandboxes, paired with a node-shared `FnCall` C++/CUDA/Rust `CompilerCachePool`. |
| **Process & FD Bounds** | `setrlimit`, `setpgid`, `PR_SET_CHILD_SUBREAPER`, `close_range` | Caps address space, file descriptors, and file sizes; isolates each `chronus` session in its own process group (`kill(-pgid, SIGKILL)`); and closes inherited FDs cleanly before `exec`. |

### 2.4 Security Filters, LSMs, Global eBPF & L7 Time-Machine

| Primitive | Interface | Role in StrataBox |
| :--- | :--- | :--- |
| **Privilege Reduction** | `PR_SET_NO_NEW_PRIVS` + capability set drop | Drops administrative capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_NET_ADMIN`, `CAP_BPF`, etc.) before entering untrusted user code. |
| **Multi-Arch Seccomp-BPF** | `SECCOMP_SET_MODE_FILTER` (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`) | Blocks kernel/filesystem escape syscalls (`mount`, `umount2`, `pivot_root`, `kexec_load`, `bpf`, `open_by_handle_at`) and dangerous `ioctl` commands including `XFS_IOC_SWAPEXT` (`0x586d`) on both `x86_64` and `aarch64`. |
| **Landlock & AppArmor** | Landlock LSM (up to ABI v8) & `apparmor_parser` | Restricts filesystem hierarchy access rights, abstract Unix sockets, cross-scope signals, and runtime control binaries/sockets even against `uid=0` inside containers. |
| **Global Cgroup v2 eBPF Firewall** | `connect4`/`connect6` + `udp4`/`udp6` (`BPF_MAP_TYPE_HASH_OF_MAPS`) | Attaches **1 global pair of cgroup v2 eBPF programs** per node keyed by `bpf_get_current_cgroup_id()` -> per-sandbox `LPM_TRIE` inner maps (with `::ffff:a.b.c.d` IPv4-mapped IPv6 bypass protection and zero per-sandbox `BPF_PROG_LOAD`), blocking IMDS (`169.254.0.0/16`), RFC1918, and sibling sandboxes by default. |
| **L7 Time-Machine Gateway** | Node-local HTTP / `CONNECT` + TLS SNI Inspection Proxy | Enforces `knowledge_cutoff` (PyPI PEP 691/503 + npm packument temporal rollback) and `blocked_repos` (Git smart HTTP, HTTPS `CONNECT` SNI, GitHub API/raw/tarball blocking) for zero-contamination RL evaluation. |

### 2.5 Hardware Virtualization (`MicroVm` & `FullVm` on `x86_64` & `aarch64`)

| Component | Requirement | Role in StrataBox |
| :--- | :--- | :--- |
| **KVM (`x86_64` & `aarch64`)** | `/dev/kvm` (`KVM_GET_API_VERSION = 12`) | Hardware-assisted `x86_64` (`Intel VT-x` / `AMD-V`) and `aarch64` (`ARMv8/v9` EL2 / Grace / Graviton4 / Apple Silicon VM) CPU/memory virtualization required for `MicroVm` and `FullVm`. |
| **Firecracker + Jailer** | `Firecracker v1.18+`, `jailer`, `vmlinux` (`x86_64`) / `Image` (`aarch64`) | Powers `BackendKind::MicroVm` (`131.7 /s` 1k cold boot @ `~63 MiB`/VM; `189.5 /s` 1k snapshot clone @ `~19 MiB`/VM across 10 Edges), `virtio-balloon` free-page reporting, host `vsock.sock` UDS multiplexing, `Full`/`Diff` snapshots, and `POST /v1/sandboxes/{id}/fork`. |
| **Cross-Node `userfaultfd` (`UFFD`)** | `/dev/userfaultfd` or `SYS_userfaultfd` + `SEEK_DATA`/`SEEK_HOLE` | Exports 256 KiB sparse snapshot chunks to SharedDir/S3/Peer-Edge; boots the 1st cold-node clone instantly via `UFFD` demand paging while background-materializing sparse `vm.mem` so 2nd..Nth clones share host Page Cache via `file` (`MAP_PRIVATE`). |
| **QEMU + `vhost-vsock`** | `qemu-system-{x86_64,aarch64} 8.2+`, `/dev/vhost-vsock` | Powers `BackendKind::FullVm` (`pc`/`q35` on `x86_64`, `virt,gic-version=max` on `aarch64`) for full guest kernels and COTS OS disk images over `AF_VSOCK`. |

---

## 3. Kernel & Runtime Operational Considerations

1. **Mount Propagation Isolation (`MS_REC | MS_PRIVATE`)**:
   Systemd-managed Linux hosts mount `/` and `/tmp` with `shared` propagation by default. Every StrataBox mount namespace immediately executes `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)` before creating or detaching mounts so sandbox mounts never leak into the host mount table.
2. **AppArmor Unprivileged User-Namespace Policy (`Ubuntu 24.04 LTS+`)**:
   Modern Ubuntu kernels enable `kernel.apparmor_restrict_unprivileged_userns = 1`, blocking unprivileged processes without a dedicated AppArmor profile from writing `/proc/self/uid_map` (`EPERM`). StrataBox creates namespaces from the privileged runtime daemon before dropping UID/GID and capabilities; once inside the sandbox, this sysctl provides additional defense-in-depth against nested user-namespace kernel exploits.
3. **Direct `pivot_root(2)` Syscall Invocation**:
   Minimal Linux distributions and `uutils`-based userlands may omit a standalone `/sbin/pivot_root` binary. StrataBox invokes `SYS_pivot_root` directly via `nix` / `libc` without external shell utilities.
4. **Device Nodes vs. `nodev` Scratch Mounts**:
   Host `/tmp` `tmpfs` mounts commonly carry `nodev,nosuid`, which prevents opening character devices created via `mknod` directly under `/tmp`. Container bootstrap mounts a dedicated `/dev` `tmpfs` (or bind-mounts `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty` from host `devtmpfs` plus `devpts -o newinstance`) inside the sandbox mount namespace.
5. **Cgroup v2 Internal-Process Constraint & `pids.max`**:
   Cgroups v2 forbids placing processes directly in non-leaf cgroups that delegate controllers (`+cpu +memory +pids`) to children, and `RLIMIT_NPROC` is bypassed when a sandbox runs as `uid=0`. StrataBox enables subtree controllers on an empty parent cgroup (`/sys/fs/cgroup/stratabox`) and places each sandbox into its own leaf cgroup (`/sys/fs/cgroup/stratabox/<sandbox_id>`) where `pids.max` enforces fork-bomb containment regardless of UID.

---

## 4. Multi-Node Cloud Cluster Reference Environment

All large-scale multi-node throughput, density, and tail-latency benchmarks in [`docs/gcp_loadtest_report.md`](gcp_loadtest_report.md) and [`docs/firecracker_notes.md`](firecracker_notes.md) were executed and verified on the following Google Cloud Platform (`us-central1-a`) cluster topologies (reproducible via [`deploy/gcp-loadtest/`](../deploy/gcp-loadtest/README.md)):

| Component | Verified Cluster Specification |
| :--- | :--- |
| **Scale-Out Cluster Topology (Cluster B)** | **10 × `n2-standard-16` Spot Edge nodes** (160 Edge vCPUs / 640 GiB Edge RAM, 8 GiB swap + `zswap`) + `1 × n2-standard-16` Control Plane + `1 × n2-standard-16` LoadGen & Prometheus (**192 vCPUs / 768 GiB total RAM**) |
| **High-Spec Cluster Topology (Cluster A)** | **4 × `n2-standard-32` Spot Edge nodes** (128 Edge vCPUs / 512 GiB Edge RAM, 4×375 GiB Local NVMe SSD + 32 GiB swap + `zswap`) + `1 × n2-standard-16` Control Plane + `1 × n2-standard-16` LoadGen & Prometheus (**160 vCPUs / 640 GiB total RAM**) |
| **Processor & Virtualization** | Intel Xeon Ice Lake (`x86_64`, `--enable-nested-virtualization`, `/dev/kvm` API v12 `Intel VT-x`) |
| **Host OS & Kernel** | Ubuntu 24.04 LTS HWE (`Linux 7.0+` / `7.0.0-1018-gcp`, unified cgroup v2, loop-free file-backed `erofs`, `overlayfs`, `PR_SCHED_CORE`, AppArmor, Landlock, eBPF) |
| **Guest MicroVM Kernel** | Custom slim [`7.0.0-stratabox-microvm`](../deploy/firecracker-kernel/microvm.config) (`15.75 MiB` uncompressed ELF `vmlinux`, 46 built-in drivers `=y`, 0 `.ko` modules required; built via [`deploy/firecracker-kernel/build-vmlinux.sh`](../deploy/firecracker-kernel/build-vmlinux.sh)) |
| **Hypervisors & In-Sandbox Agent** | `Firecracker v1.18.0` + `Jailer v1.18.0` (`MicroVm`), `QEMU 8.2+` (`8.2.2` + `/dev/vhost-vsock`, `FullVm`), 100% static `x86_64-unknown-linux-musl` `stratabox-agent` |
| **Storage & Security Tooling** | `erofs-utils 1.7+` (`1.7.1`), `libseccomp`, `nftables`, `iproute2`, `apparmor` + `landlock` + `bpf` LSMs |
