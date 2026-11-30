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
- See [`docs/architecture.md`](docs/architecture.md) and [`tests/e2e/`](tests/e2e/) for the verified red-team defense matrix.
