# Contributing to StrataBox

Thank you for your interest in contributing to **StrataBox**! We welcome bug reports, kernel/platform compatibility fixes, ecosystem adapters (RL trainers, evaluation harnesses, orchestrators), benchmark reproductions, and documentation improvements.

## Repository Ecosystem

StrataBox spans the core Rust runtime and four standalone client SDK repositories:

- **Core runtime & daemon (this repo)**: [`stratabox/stratabox`](https://github.com/stratabox/stratabox)
- **Harbor Framework backend**: [`integrations/harbor/`](integrations/harbor/README.md) (in this repo)
- **Rust SDK**: [`stratabox/stratabox-sdk-rust`](https://github.com/stratabox/stratabox-sdk-rust)
- **Python SDK**: [`stratabox/stratabox-sdk-python`](https://github.com/stratabox/stratabox-sdk-python)
- **Go SDK**: [`stratabox/stratabox-sdk-go`](https://github.com/stratabox/stratabox-sdk-go)
- **TypeScript/JS SDK**: [`stratabox/stratabox-sdk-js`](https://github.com/stratabox/stratabox-sdk-js)

### Workspace Crate Map

| Crate | Role |
| :--- | :--- |
| `crates/stratabox-proto` | Shared wire DTOs, Aether length-prefixed JSON RPC codec, ELF linkage inspector, route/ID codecs, and core `StorageProvider` / `SandboxRuntime` traits (`--no-default-features` builds cleanly for `x86_64-unknown-linux-musl`). |
| `crates/stratabox-agent` | Zero-glibc static `musl` guest agent (`aether` RPC server + `chronus` session supervisor + built-in POSIX shell) injected into Containers, Firecracker MicroVMs, and QEMU FullVMs. |
| `crates/stratabox-storage` | 256 KiB chunked EROFS builder/mounts, OverlayFS composition, multi-device `--blobdev` / FUSE CoW block backing, and lock-verified orphan GC. |
| `crates/stratabox-sandbox` | Linux 7.0 Container namespaces/cgroups v2/seccomp/Landlock, Firecracker v1.18+ MicroVM (jailer + UFFD diff snapshots), QEMU/KVM FullVM, warm `FnCall` pool, and two-layer CPU QoS (`SCHED_IDLE` + `PR_SCHED_CORE`). |
| `crates/stratabox-edge` | Node-local `/v1/edge/*` Axum HTTP/WebSocket daemon, sandbox lifecycle state machine, and memory watermark auto-pause controller. |
| `crates/stratabox-control` | Stateless Control Plane (`IAM`, `Watcher`, Power-of-k-Choices `PlacementEngine`, and `/v1/*` `ApiServer` with O(1) sandbox routing). |
| `crates/stratabox-daemon` | Composition root (`stratabox` & `stratabox-daemon` binaries), `RunningEdgeNode` / `RunningCluster`, OCI-to-EROFS compiler (`layer`), `doctor`, and §8 benchmark suite (`bench`). |

## Development & Verification

### 1. Fast Unprivileged Checks (No Root / KVM Required)

These work on standard Linux development machines:

```bash
# Full workspace compilation & strict lints across all targets (lib, bins, tests)
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings

# Unprivileged unit & stateless control-plane integration suites
cargo test --locked -p stratabox-proto --all-features
cargo test --locked -p stratabox-agent --lib
cargo test --locked -p stratabox-control
cargo test --locked -p stratabox-edge --lib
cargo test --locked -p stratabox-sandbox --lib
cargo test --locked -p stratabox-storage --lib
cargo test --locked -p stratabox-daemon --lib bootstrap::
cargo test --locked -p stratabox-daemon --test cli_ops_tests

# Static zero-glibc musl guest agent build
make build-agent
```

### 2. Full Bare-Metal Kernel, E2E & Benchmark Suites

On a bare-metal Linux `x86_64` host (`6.12+` / `7.0+` recommended) with `root` / `CAP_SYS_ADMIN`, `erofs-utils`, `nftables`, and optional `firecracker` / `qemu-system-x86_64`:

```bash
# Full workspace unit + kernel integration tests (EROFS/FUSE, CoW block, cgroups v2, eBPF, AppArmor/Landlock)
cargo test --locked --workspace

# Multi-edge E2E & red-team security suite (requires `stratabox[dev]` installed)
pytest -v tests/e2e/

# Run local functional & ablation microbenchmarks
make build
./target/release/stratabox-daemon bench --output /var/tmp/stratabox-bench.md
```

## Pull Request Guidelines

1. **Keep PRs focused**: Prefer small, self-contained PRs targeting one crate, integration, or documentation area.
2. **Preserve wire compatibility**: If you modify REST DTOs or routes in `crates/stratabox-proto` / `crates/stratabox-edge` / `crates/stratabox-control`, note the impact on the four standalone SDKs in your PR description.
3. **Zero-alloc post-fork rule**: In `crates/stratabox-sandbox`, code executing between `clone`/`fork` and `execve` must remain strictly async-signal-safe with zero heap allocations.
4. **Commit messages**: Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `perf:`, `docs:`, `test:`, `refactor:`, `ci:`).

## Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in StrataBox is dual-licensed under **MIT OR Apache-2.0** ([`LICENSE-MIT`](LICENSE-MIT) / [`LICENSE-APACHE`](LICENSE-APACHE)), without any additional terms or conditions.
