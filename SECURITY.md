# Security Policy

## Reporting a Vulnerability

Because StrataBox executes untrusted, potentially adversarial code (including in-sandbox `root` workloads for agentic RL and security evaluations), we treat isolation boundary escapes, privilege escalations, control-socket leaks, and firewall bypasses with top priority.

**Please do not open public GitHub issues for undisclosed security vulnerabilities.**

Instead, report vulnerabilities privately via one of the following channels:

1. **GitHub Private Vulnerability Reporting**: Use the **Security → Report a vulnerability** button on [`stratabox/stratabox`](https://github.com/stratabox/stratabox/security).
2. **Direct Email**: Send details to `openstrata@gmail.com` with the subject `[StrataBox Security] <short summary>`.

Please include:
- Affected backend (`FnCall`, `Container`, `MicroVm`, `FullVm`) and component crate
- Host kernel version, hypervisor version (if applicable), and reproduction steps or PoC
- Expected vs. observed isolation behavior

We aim to acknowledge reports within **48 hours** and coordinate disclosure once a fix is verified.

## Security Boundary Notes

- **`Container` & `FnCall` backends** rely on Linux namespaces, `pivot_root`, `cgroups v2`, AppArmor (`stratabox-sandbox`), Landlock ABI v8, Seccomp-BPF, masked `/proc`/`/sys`, hidden host control sockets (`--listen-fd 3`), and cgroup v2 eBPF + `nftables` firewalls. They share the host Linux kernel; for hostile kernel-exploit workloads, use **`MicroVm`** (Firecracker KVM) or **`FullVm`** (QEMU KVM).
- **Default-deny egress**: `Container` and `FnCall` enforce outbound policy via a single node-global pair of cgroup v2 `sock_addr` eBPF programs (`connect4`/`connect6` and `udp4`/`udp6` backed by `BPF_MAP_TYPE_HASH_OF_MAPS` and per-sandbox `LPM_TRIE` inner maps, blocking IPv4-mapped IPv6 `::ffff:a.b.c.d` bypasses) plus netns `nftables` (`table inet stratabox_fw`). `MicroVm` and `FullVm` enforce default-deny egress through host-side per-TAP `nftables` tables (`table inet stratabox_vm_<ifname>`), with optional L7 Time-Machine (`knowledge_cutoff` and `blocked_repos`) filtering.
- **Environment sanitization & injection**: `sanitize_container_tenant_env` and `sanitize_fncall_tenant_env` strip reserved runtime and loader variables (`STRATABOX_*` except `STRATABOX_OCI_WORKDIR`, `VM_IMAGE`, `LD_PRELOAD`, `LD_AUDIT`, and GPU visibility overrides) and reject NUL or `=` keys. VM sandboxes inject sanitized environment maps through a per-sandbox initramfs CPIO overlay (`/.stratabox/env`, loaded via `stratabox-agent --env-file /.stratabox/env`) rather than the kernel command line.
- **Hidden control sockets**: `Container` binds `aether.sock` on the host before `pivot_root` and passes the listening descriptor via `--listen-fd 3` with `O_CLOEXEC` re-applied before spawning child processes; `aether` and `chronus` communicate over anonymous `socketpair(AF_UNIX, SOCK_STREAM)` descriptors (`FD_CLOEXEC`), while `MicroVm` and `FullVm` use Firecracker `vsock` UDS multiplexing and kernel `AF_VSOCK`.
- See [`docs/architecture.md`](docs/architecture.md) and [`tests/e2e/`](tests/e2e/) for the verified red-team defense matrix.
