<div align="center">

<img src="docs/assets/stratabox-icon.svg" alt="StrataBox" width="84" />

# StrataBox

**High-density, composable elastic sandbox infrastructure for agentic RL & large-scale evaluation**

*An independent open-source Rust implementation inspired by [DeepSeek Elastic Compute (DSec, arXiv:2609.22978)](https://arxiv.org/abs/2609.22978) — featuring a kernel-native data plane, zero-state control plane, and official Rust, Python, Go, and TypeScript/JS SDKs.*

[![CI](https://github.com/stratabox/stratabox/actions/workflows/ci.yml/badge.svg)](https://github.com/stratabox/stratabox/actions/workflows/ci.yml)
[![Website](https://img.shields.io/badge/Website-stratabox.github.io-0EA5E9.svg)](https://stratabox.github.io/)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust Edition](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](Cargo.toml)
[![Official SDKs](https://img.shields.io/badge/SDKs-Rust%20%7C%20Python%20%7C%20Go%20%7C%20TypeScript-3776AB.svg)](#official-sdks)
[![Linux Kernel](https://img.shields.io/badge/Linux-6.12%2B%20%2F%207.0%20%C2%B7%20EROFS%20%C2%B7%20KVM%20%C2%B7%20eBPF-FCC624.svg)](docs/architecture.md)
[![arXiv](https://img.shields.io/badge/arXiv-2609.22978-b31b1b.svg)](https://arxiv.org/abs/2609.22978)

[English](README.md) | [简体中文](README_CN.md) | [Website](https://stratabox.github.io/)

[Zero-Config `hf://` Demo](#zero-config-agentic-benchmarks-over-hugging-face-http-range) · [Benchmarks](#verified-benchmarks) · [Quick Peek](#quick-peek) · [Comparison](#how-stratabox-compares) · [Integrations & SDKs](#ecosystem-integrations--official-sdks) · [Architecture](#architecture-backends--capabilities) · [Quick Start](#quick-start) · [Examples](#end-to-end-examples)

</div>

---

## Zero-Config Agentic Benchmarks over Hugging Face HTTP `Range`

<div align="center">
  <img src="docs/assets/swebench-50-boot.gif" alt="50 SWE-bench Verified sandboxes booting cold over hf:// HTTP Range" width="100%" />
</div>

Point StrataBox directly at any public Hugging Face EROFS dataset — **zero Docker daemon, zero S3 credentials, and zero 100+ GiB image pulls**. We publish **5 official contiguous 256 KiB EROFS datasets** covering **`2,675` benchmark tasks** (`5.20 TiB` aggregate logical rootfs -> `2.66 TiB` published EROFS, **`98.1%–99.9%`** cold-boot network transfer saved over HTTP `Range` `206 Partial Content`):

| Hugging Face EROFS Dataset | Upstream Benchmark | Tasks | Layers (`base`+`tk`+`ws`) | Logical -> EROFS (Ratio) | Live `hf://` Cold-Boot Network Saved |
| :--- | :--- | ---: | ---: | :---: | :--- |
| [`stratabox/swebench-verified-erofs`](https://huggingface.co/datasets/stratabox/swebench-verified-erofs) | `princeton-nlp/SWE-bench_Verified` (12 repos) | **500** | `1 + 80 + 500` | `1,278.6 -> 105.5 GiB` (**12.12x**) | **50** sbxs: `558.5 MiB` / `151.5 GiB` (**99.64% saved**) |
| [`stratabox/swebench-multilingual-erofs`](https://huggingface.co/datasets/stratabox/swebench-multilingual-erofs) | `SWE-bench/SWE-bench_Multilingual` (41 repos, 9 langs) | **300** | `300 + 0 + 300` | `481.7 -> 457.2 GiB` (`1.05x`) | **32** sbxs: `1,149.3 MiB` / `59.1 GiB` (**98.10% saved**) |
| [`stratabox/swebench-pro-erofs`](https://huggingface.co/datasets/stratabox/swebench-pro-erofs) | `ScaleAI/SWE-bench_Pro` (`v1`, 11 repos, 4 langs) | **731** | `731 + 0 + 731` | `2,078.4 -> 2,072.2 GiB` (`1.003x`) | **30** sbxs: `1,024.7 MiB` / `87.6 GiB` (**98.86% saved**) |
| [`stratabox/livecodebench-erofs`](https://huggingface.co/datasets/stratabox/livecodebench-erofs) | `livecodebench/code_generation_lite` (`v1`–`v6`) | **1,055** | `1 + 1 + 1,055` | `1,409.5 -> 9.72 GiB` (**144.95x**) | **50** sbxs: `70.9 MiB` / `66.6 GiB` (**99.90% saved**) |
| [`stratabox/terminal-bench-erofs`](https://huggingface.co/datasets/stratabox/terminal-bench-erofs) | `harborframework/terminal-bench-2.0` (16 categories) | **89** | `89 + 0 + 89` | `81.6 -> 80.0 GiB` (`1.02x`) | **25** sbxs: `164.0 MiB` / `17.5 GiB` (**99.08% saved**) |

*(The legacy URL `stratabox/swebench-erofs` redirects automatically to `stratabox/swebench-verified-erofs` on the Hub; over a local/LAN HTTP Range mirror, 50 Verified sandboxes cold-boot in `9.7s` with `~1.7 GiB` host RAM delta.)*

```bash
# Install prebuilt Linux x86_64/aarch64 binaries & Python SDK (or build from source — see Quick Start)
curl -fsSL https://stratabox.github.io/install.sh | sh
pip install stratabox httpx

# Terminal 1: Launch a local StrataBox cluster backed directly by Hugging Face HTTP Range
export STRATABOX_REMOTE_URI="hf://datasets/stratabox/swebench-verified-erofs"
stratabox cluster --edges 1

# Terminal 2: Concurrently boot 50 3-layer SWE-bench Verified sandboxes & verify pytest + /testbed targets
export STRATABOX_REMOTE_URI="hf://datasets/stratabox/swebench-verified-erofs"
python3 examples/swebench_50_boot_demo.py
# Or try the other 4 suites: examples/{swebench_multilingual,swebench_pro,livecodebench,terminal_bench}_boot_demo.py
```

Package and publish your own composable EROFS dataset in contiguous 5-file per-layer directories (`blobs/<slug>/{data.blob,blob_manifest.json}` + `layers/<slug>/{meta.erofs,layer_id.txt,layer_manifest.json}`, zero `chunk_*.bin` files — avoiding Hugging Face Hub's 10,000-file-per-directory ceiling):

```bash
python3 examples/swebench_pack_3layer.py --out-remote-dir ./hf_export --max-instances 500
# Or publish any single directory / tarball / OCI image directly:
stratabox layer publish-dir \
  --source docker:ubuntu:22.04 --layer-id swebench/base:ubuntu22 --kind base --out-remote-dir ./hf_export

hf upload-large-folder stratabox/swebench-verified-erofs ./hf_export --repo-type=dataset
# (On huggingface_hub >= 1.0 CLI: hf upload stratabox/swebench-verified-erofs ./hf_export . --repo-type=dataset)
```

---

## Why StrataBox?

Agentic reinforcement learning rollouts and large-scale evaluations (SWE-bench, competitive coding judges, GPU kernel benchmarks, security exploits, GUI agents) break conventional microservice container orchestrators across four bottlenecks:

- **Sub-second burst provisioning storms** — One RL step launches thousands of sandboxes at once, overwhelming state-backed orchestrators. StrataBox embeds the target node directly in `stratabox-<edge_id>-<code>-<uid>` for **zero-state O(1) routing** paired with Power-of-k-Choices placement (`cached_snapshots` affinity + local in-flight load tracking), sustaining **`40,000` live containers** (`1.00x` skew) and **`56,104 QPS`** `FnCall` on a single 16-vCPU `ApiServer` at `21.2%` CPU.
- **100+ TB, low-fanout corpora with 4.2%–13.3% sparse reads** — Pulling full `tar.gz` images wastes **87%–96%** of bandwidth and incurs **>5.5x** local disk write amplification. StrataBox stacks loop-free native **`EROFS` + `OverlayFS`** (`Base + Workspace + Toolkit`) over a pure-Rust `/dev/fuse` (`fuse.stratabox`) **256 KiB on-demand pager** with prefetched metadata.
- **Long-lived stateful memory with ~90% idle CPUs (≤ 5% mean utilization)** — Multi-turn rollouts stay alive while waiting on LLM generation. StrataBox combines cross-sandbox page-cache sharing (**`~13 MiB`** physical RAM/container, **`~19 MiB`**/cloned Firecracker MicroVM with the `15.75 MiB` `7.0.0-stratabox-microvm` slim kernel), `virtio-pmem` DAX, automatic **`idle_auto_pause_ms`** memory reclamation (`100%` VMM RAM freed on Firecracker `pause()`), and **`SCHED_IDLE + PR_SCHED_CORE`** SMT core scheduling.
- **Untrusted root execution, benchmark contamination & reward-hacking adversaries** — Models with in-sandbox `root` probe internal sockets, scrape build artifacts, or exfiltrate post-cutoff answers via package registries and GitHub. StrataBox layers **1 global pair of cgroup v2 eBPF programs** (`connect4`/`connect6` + `udp4`/`udp6` over `BPF_MAP_TYPE_HASH_OF_MAPS`, zero per-sandbox `BPF_PROG_LOAD`), pure-Rust `AF_NETLINK` veth setup, the **L7 Time-Machine Anti-Contamination Gateway** (`knowledge_cutoff` + `blocked_repos`), **Landlock ABI v8**, **AppArmor**, dual-arch **Seccomp-BPF** (`XFS_IOC_SWAPEXT` blocked), hidden pre-`pivot_root` UDS (`--listen-fd 3`), and scrubbed `pack_diff` snapshots.

---

## Verified Benchmarks

### 10-Edge Multi-Node Cluster Scale-Out & Burst Stress

Measured on a 10-Edge GCP Spot cluster (`10 × n2-standard-16` = `160` Edge vCPUs / `640 GiB` Edge RAM with nested KVM + `1 × 16-vCPU` stateless `stratabox-control` + `1 × 16-vCPU` load generator, Ubuntu 24.04 `Linux 7.0.0-1018-gcp`, custom `15.75 MiB` [`7.0.0-stratabox-microvm`](deploy/firecracker-kernel/microvm.config) guest kernel, Firecracker `v1.18.0`, QEMU `8.2.2`, 2-second Prometheus + `node_exporter` scraping — [full load test report](docs/gcp_loadtest_report.md)):

| Execution Backend | Peak Live / Scale | Peak Rate / QPS | Create & Exec Latency | Physical Host RAM & Pause/Resume | Control CPU · Skew · Leaks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`FnCall`** (Warm Python) | **`105,000` calls** (up to `2,048` conc., `100%` warm hit) | **`56,104 QPS`** (`c=512`; `54,649 QPS` @ `c=1,024`) | **`< 5 ms`** server (`0.47 ms` mean) · **`6.18 / 28.84 ms`** E2E p50 / p99 (`c=512`) | Constant pre-warmed worker pool | — · **`1.00x` skew** · **`0` leaks** |
| **`Container`** (`EROFS` + `eBPF`) | **`40,000 / 40,000` live** (`4,000`/node, `3,998–4,002` spread) | **`1,068.7 /s`** (4k)<br/>`916.2 /s` (10k) · `477.9 /s` (40k) | `523.5 ms` 4k / `1,318 ms` 40k create p50 · **`490.5 ms`** 40k exec p99 | **`~13 MiB`** (`10.5 GiB` min free/node) · `357 ms` pause → **`2.0 ms`** auto-resume p50 | **`21.2%` CPU** · **`1.00x` skew** (±2/40k) · **`0` leaks** |
| **`MicroVm`** (`Firecracker v1.18.0` + `15.75 MiB` slim kernel + 10-Edge `file` clone) | **`4,535` live** clones (`256 MiB` spec; `4,155` slim cold; `599/599` 3-node subset affinity) | **`189.5 /s`** clone (1k)<br/>**`131.7 /s`** slim cold (1k) | **`567 / 3,460 ms`** 4k clone p50/p99 (`1,494 ms` slim cold p50) · `379.9 ms` 4k exec p99 | **`~19 MiB`** clone (`49.7–54.1 GiB` free/node; `~63 MiB` slim cold) · `631 ms` pause → **`218.5 ms`** auto-resume p50 (`6.26 GiB` freed) | **`7.43%` CPU** · `1.18x` skew · **`0` leaks** |
| **`FullVm`** (`QEMU/KVM 8.2.2`, `512 MiB` spec, 16,384-CID `GuestCidLease`) | **`1,600 / 1,600` live** (`160`/node; `2,000` physical cliff) | **`39.8 /s`** (900)<br/>`22.1 /s` (1.6k) | `3,382 / 17,877 ms` 1.6k create p50/p99 · **`167.6 ms`** 1.6k exec p99 | **`~265 MiB`** (`512 MiB` spec) · `973 ms` pause → **`241.5 ms`** QMP auto-resume p50 (`8.56 GiB` freed) | **`1.31%` CPU** · `1.15x` (`1.09x` @ 2k) · **`0` leaks** |

### MicroVM Slim Kernel & 10-Edge Snapshot Clone Progression

Apples-to-apples progression on the identical `10 × n2-standard-16` Spot cluster (`256 MiB` guest RAM spec), comparing the `67.72 MiB` generic Ubuntu guest kernel against the custom `15.75 MiB` [`7.0.0-stratabox-microvm`](deploy/firecracker-kernel/microvm.config) kernel (`46` built-in drivers, `0` `.ko` modules) and Power-of-k `cached_snapshots` scheduling:

| Mode (`10 × n2-standard-16`) | 1,000-VM Burst Rate | 2,000-VM Rate & Min Free RAM | ~4,000–4,200-VM Create p50 / p99 | Peak Live & Min Free RAM / Node | Physical Host RAM / VM |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **R1: Generic Kernel Cold Boot** (`67.72 MiB` Ubuntu `vmlinux`) | `75.4 /s` (`13.27 s`) | `64.8 /s` · `18.37 GiB` | `3,064 / 8,720 ms` (`4,200`) | `4,200 / 4,200` · `4.30 GiB` | `~138 MiB` (`1.0x`) |
| **R2: Slim Kernel Cold Boot** (`15.75 MiB` `7.0.0-stratabox-microvm`) | **`131.7 /s`** (`7.59 s`, **+74.7%**) | **`120.4 /s`** (**+85.8%**) · **`46.05 GiB`** | **`1,494 / 5,651 ms`** (`4,127`, **`-51.2%` p50**) | **`4,155 / 4,155`** · **`31.57 GiB`** | **`~63 MiB`** (**`2.2x` less**) |
| **R2: 10-Edge `file` Snapshot Clone** (`15.75 MiB` slim + `cached_snapshots`) | **`189.5 /s`** (`5.28 s`, **`2.51x`**) | **`139.1 /s`** (**`2.15x`**) · **`52.35 GiB`** | **`567 / 3,460 ms`** (`3,996`, **`5.4x` faster p50**) | **`4,535 / 4,535`** · **`49.69 GiB`** | **`~19 MiB`** (**`7.3x` less**) |

![StrataBox Benchmark Overview](docs/assets/benchmark-overview.svg)

> Reproduce the multi-node GCP Spot burst benchmarks under [`deploy/gcp-loadtest/`](deploy/gcp-loadtest/README.md) ([`docs/gcp_loadtest_report.md`](docs/gcp_loadtest_report.md)) and the 9-dataset Hugging Face RL trajectory replay benchmarks under [`deploy/gcp-hf-replay/`](deploy/gcp-hf-replay/README.md) ([`docs/gcp_hf_rl_replay_report.md`](docs/gcp_hf_rl_replay_report.md)).

---

## Quick Peek

One unified Python client (`stratabox`) drives composable `EROFS` layers, SMT QoS isolation, automatic idle memory reclamation, live anti-reward-hacking firewall lockdown, and scrubbed `pack_diff` snapshots — and switches between `container`, `microvm`, and `fullvm` via a single parameter:

```python
import asyncio
from stratabox import QoSClass, StrataBoxSandboxRunArgs, local_cluster

async def main() -> None:
    # Auto-launch a local ephemeral multi-edge cluster (or use `StrataBoxClient()` directly against a running cluster)
    async with local_cluster(edges=2) as cluster, cluster.client() as client:
        args = StrataBoxSandboxRunArgs(
            backend="container",                   # Swap to "microvm" or "fullvm" with the same API
            base_layer="base:default",
            workspace_layers=["ws/swe-repo:v1"],   # Composable read-only 256 KiB EROFS layers
            qos_class=QoSClass.LS,                 # PR_SCHED_CORE SMT isolation for LS workloads
            idle_auto_pause_ms=30_000,             # Auto-freeze idle RAM; transparent wake on next RPC
            network_rules={"pypi": True, "npm": False},
        )
        async with client.run_sandbox(args) as sbx:
            await sbx.run_shell("pip install -e . && pytest -q")
            await sbx.update_network_rules({"pypi": False, "npm": False})   # Atomic eBPF/nftables lockdown
            verdict = await sbx.run_shell("python3 -I /opt/harness/grade.py")
            snap = await sbx.pack_diff("ws/swe-repo-solved:v1", scrub_paths=["/tmp/build_secret.txt"])
            print(f"exit={verdict.exit_code} layer={snap.layer_id} scrubbed={snap.scrubbed_entries}")

asyncio.run(main())
```

---

## How StrataBox Compares

StrataBox is built specifically for high-density agentic RL and evaluation clusters on bare-metal Linux. Here is an objective look at where it excels — and where its trade-offs lie:

| Capability | **StrataBox** | Docker / containerd | Raw Firecracker | Managed Cloud Sandboxes (E2B / Modal / Daytona) | Kata / gVisor |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Backends & Isolation** | **4 unified backends (`x86_64` & `aarch64`)**: `FnCall` (warm pool + GPU/MIG + shared `CompilerCachePool`), `Container` (namespaces + MAC/global eBPF + **stateful GPU/MIG** + **zero-wake `openat2` frozen I/O**), `MicroVm` (Firecracker KVM + `15.75 MiB` slim kernel + **cross-node `UFFD`$\rightarrow$`file` clone & `fork(n)`**), `FullVm` (QEMU KVM `pc`/`q35` & `virt,gic-version=max` + 16k-CID `AF_VSOCK` + DRM) | Linux namespaces + cgroups (+ runc/OCI) | KVM microVM only (DIY guest agent, networking, storage, orchestrator) | Hosted microVMs or containers (vendor-managed) | Lightweight VM (Kata) or user-space kernel (gVisor) via OCI/CRI |
| **Startup & Cluster Burst** | `< 5 ms` server & `56,104 QPS` (`FnCall`), `1,068.7 /s` burst, `2.0 ms` auto-resume & `~0.1 ms` frozen `openat2` I/O (`Container`), `189.5 /s` 10-Edge clone (`567 ms` 4k p50) / `131.7 /s` slim cold & `218.5 ms` batch auto-resume (`MicroVm`), `39.8 /s` burst (`FullVm`) | `~100–500 ms` (after full image pull) | `~125–300 ms` cold / `~10–30 ms` snapshot restore | `~150 ms–2 s` (+ WAN/API RTT) | `~150–600 ms` (Kata) / `~50–150 ms` (gVisor) |
| **256 KiB Composable On-Demand EROFS, OverlayBD & Cloud Paging** | **Built-in**: loop-free `EROFS` + `OverlayFS` (`Base+WS+TK`) for containers, native **OverlayBD (`ZFile` + `LSM-Tree`) + `ublk` (`io_uring`)** CoW disks for VMs, **Auto OCI-to-EROFS cache**, pure-Rust `/dev/fuse` + **zero-config `hf://` (`HF_ENDPOINT`) / `https://` / AWS SigV4 S3 HTTP `Range` (`206`)** 256 KiB pager + refcount-pinned **`85% -> 70%` L2 LRU evictor** | Eager `tar.gz` pull by default (lazy pulls require eStargz/Nydus add-ons) | Manual block/rootfs setup | Proprietary image caching / snapshots | Depends on containerd snapshotter plugins |
| **Density, Forking & Idle RAM Reclamation** | **Built-in**: `~13 MiB`/container (`40,000` live), `~19 MiB`/cloned `MicroVm` (`4,535` live), `sandbox.fork(1..128)`, `idle_auto_pause_ms`, O(1/N) shared PSS, `virtio-pmem` DAX, `100%` RAM freed on Firecracker `pause()` | Manual `docker pause` (keeps RAM resident unless swapped) | Manual snapshot/restore plumbing (~138 MiB/VM with generic guest kernels) | Platform pause/hibernate (usage-billed) | Ballooning / KSM (varies by runtime config) |
| **Anti-Reward-Hacking & L7 Time-Machine** | **First-class**: 1 global pair of cgroup v2 eBPF programs (`connect4`/`connect6` + `udp4`/`udp6` `HASH_OF_MAPS`), **L7 Time-Machine** (`knowledge_cutoff` & `blocked_repos`), Landlock v8, AppArmor, dual-arch Seccomp (`XFS_IOC_SWAPEXT`), hidden `--listen-fd 3`, scrubbed `pack_diff` | Manual iptables/Cilium + custom Seccomp/AppArmor profiles | VM boundary helps, but egress/grading hygiene & cutoff filtering are DIY | Basic egress controls; no temporal registry rollback or `pack_diff` scrubbing | Strong isolation boundary; grading-stage firewall/cutoff/scrubbing is DIY |
| **Zero-State Control Plane, Streaming & Hot Upgrade** | **Built-in**: stateless O(1) `SandboxId` proxy, **O(1) Preview URL proxy** (`https://{port}-{id}.{domain}`), **WebSocket PTY & `stratabox ssh`**, **8-byte binary trailer RPC + Direct-Edge HMAC tickets**, **SQLite WAL `IAM`**, and **`containerd-shim` live `EdgeDaemon` hot upgrade** | Single-host daemon or stateful Kubernetes/etcd | None (bring your own scheduler) | Managed SaaS (limited on-prem / data-residency control) | Requires Kubernetes / containerd control plane |
| **Prerequisites & Trade-Offs** | **Linux `x86_64` & `aarch64`** (Intel/AMD, Grace, Graviton4, Apple Silicon Linux VMs); requires `root` / `CAP_SYS_ADMIN`, modern kernel (`6.12+` / `7.0+` recommended), `/dev/kvm` for VMs; not a native macOS/Windows kernel runtime | Ubiquitous cross-platform tooling & ecosystem | Minimal footprint, but high engineering effort to assemble a platform | Zero ops setup, but recurring cloud costs, egress latency, and vendor lock-in | Drop-in K8s runtime, but higher syscall (gVisor) or memory (Kata) overhead without RL-specific paging |

---

## Ecosystem Integrations & Official SDKs

### Harbor Framework (Zero-Fork Backend)

[`integrations/harbor`](integrations/harbor/README.md) (`stratabox-harbor`) plugs StrataBox directly into [`harbor-framework/harbor`](https://github.com/harbor-framework/harbor) via Harbor's `--env module.path:ClassName` loader — zero fork required, supporting all four StrataBox backends (`container`, `microvm`, `fullvm`, and `fncall` with GPU/MIG), dynamic network policies, custom OCI/Dockerfile EROFS builds, and fractional CPUs.

```bash
# Editable install from sibling local checkouts (recommended for development; also available via `make install-harbor`)
uv pip install -e ../stratabox-sdk-python -e ./integrations/harbor
# Or directly from GitHub:
# uv pip install "git+https://github.com/stratabox/stratabox.git#subdirectory=integrations/harbor"

# Run a local Harbor task directory against StrataBox Container (default) or Firecracker MicroVM
# (use -p/--path for local directories; -t/--task is reserved for Harbor registry org/name tasks)
export STRATABOX_ENDPOINT=http://127.0.0.1:18080
export STRATABOX_TOKEN=stratabox-root-token

harbor run \
  -p path/to/task \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment

harbor run \
  -p path/to/task \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=microvm \
  --ek endpoint=http://127.0.0.1:18080
```

See [`integrations/harbor/README.md`](integrations/harbor/README.md) for `fullvm`, `fncall` (`gpu_mode=shared`), stateful `container` GPU/MIG, and JSON options schema inspection (`harbor environment schema stratabox_harbor:StrataBoxEnvironment`).

### ByteDance `verl` / Ray / OpenRLHF / slime Adapter (`stratabox-verl`)

[`integrations/verl`](integrations/verl/README.md) (`stratabox-verl`) is the official distributed multi-turn RL adapter for **ByteDance `verl`** (`StrataBoxVerlTool` subclassing `verl.tools.base_tool.BaseTool` when `verl` is installed, with zero-hard-dependency fallback for OpenRLHF, slime, and custom async GRPO loops):

- **Step-Level GRPO / Tree-of-Thought Branching (`branch_trajectory`)**: Calls `await sandbox.fork(count=8)` (`POST /v1/sandboxes/{id}/fork`) to clone 8 live sandboxes with memory and filesystem state in milliseconds.
- **Zero-Wake Frozen-Container Reward Extraction**: Reads `/workspace/patch.diff` during `calc_reward()` via StrataBox's host `openat2(..., RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` fast path (`~0.1 ms`, `x-stratabox-auto-resumed: false`) without unfreezing paused containers or paging in swap.
- **Contamination-Free SWE & GPU Kernel RL**: Enforces `knowledge_cutoff` (PyPI/npm temporal rollback) + `blocked_repos` (Git/HTTP/SNI guard) and stateful container `gpu_mode` (`"shared" | "exclusive_mig"`).

```bash
pip install -e ../stratabox-sdk-python -e ./integrations/verl
```

### Agentic RL & HuggingFace TRL

[`examples/02_multiturn_swe_rl`](examples/02_multiturn_swe_rl/README.md) provides a complete, runnable **Action-Masked Multi-Turn SWE GRPO + PEFT LoRA** pipeline alongside [`trl_sync_reward.py`](examples/02_multiturn_swe_rl/trl_sync_reward.py) — a drop-in synchronous HuggingFace TRL `GRPOTrainer` / OpenRLHF / Jupyter reward callback powered by event-loop-safe `SyncStrataBoxClient`.

Verified end-to-end over **160 GRPO steps** (`group_size = 4`, `668` WAL trajectories, `45.29 min` wall-clock) training **`Qwen2.5-7B-Instruct`** (LoRA `r=16`, BF16, `14.4 GiB` VRAM on `NVIDIA A100-SXM4-40GB`) against a 4-node StrataBox cluster:

| Category | Verified Empirical Result | Notes |
| :--- | :--- | :--- |
| **Full-Repo Fix Rate (10 Train Repos)** | **`10.0% → 60.0%`** (`1/10 → 6/10`, **+50.0 pp**) | Hidden test pass rate rose **`57.5% → 77.5%`** (+20.0 pp) |
| **Automatic Idle Reclamation** | **`1,280 / 1,280`** auto-pauses (`100%`) | `idle_auto_pause_ms` during Turn-1/2 GPU inference; **`11.95 ms`** transparent auto-wake |
| **Two-Stage Verifier Funnel** | **`4.10 ms`** `FnCall` AST gate (`640/640` warm hits) | **`23.03 ms`** avg container create; **`0.23 s`** 15-layer direct EROFS upload; **0 leaked sandboxes** |

```bash
# Run the full multi-edge RL loop on CPU in < 15 seconds (no GPU or PyTorch required)
python3 examples/02_multiturn_swe_rl/train_grpo.py --mode dry-run --steps 3 --group-size 2

# Verify the HuggingFace TRL synchronous reward callback (built-in self-test, no trl install required)
python3 examples/02_multiturn_swe_rl/trl_sync_reward.py
```

### Official SDKs

All four official StrataBox client SDKs maintain **full wire-protocol parity** across `FnCall`, `Container`, `MicroVm`, and `FullVm` — including multi-branch **`fork(1..128)`**, interactive full-duplex **WebSocket PTY (`connect_pty`)**, stateless **`preview_url(port)`**, stateful container & `FnCall` **`gpu_mode` / `gpu_count` / `allocated_gpus`**, L7 Time-Machine **`knowledge_cutoff` & `blocked_repos`**, zero-copy raw binary/tar streaming (**`/files/raw`**, **`/files/tar_stream`**) with **Direct-Edge HMAC-SHA256 transfer tickets (`direct_edge`)**, `429`/`503` equal-jitter retry backoff (`Retry-After`), `SandboxGroup`, layer catalog/upload, `pause`/`resume`, live firewall updates, `pack_diff`, IAM, and Fleet APIs:

| Language | Repository | Package / Install | Highlights |
| :--- | :--- | :--- | :--- |
| **Rust** | [`stratabox/stratabox-sdk-rust`](https://github.com/stratabox/stratabox-sdk-rust) | `cargo add stratabox-sdk` | Async `tokio` + `reqwest` (`rustls`), native RFC 6455 WebSocket `PtySession`, `fork`, `preview_url`, Direct-Edge streaming (`upload_file_stream` / `download_file_stream`), `SandboxGroup` |
| **Python** | [`stratabox/stratabox-sdk-python`](https://github.com/stratabox/stratabox-sdk-python) | `pip install stratabox` | Async `StrataBoxClient` + event-loop-safe `SyncStrataBoxClient` (Jupyter / TRL / `verl` / OpenRLHF), WebSocket `connect_pty`, `fork`, `preview_url`, Direct-Edge raw streams, PEP 561 typed |
| **Go** | [`stratabox/stratabox-sdk-go`](https://github.com/stratabox/stratabox-sdk-go) | `go get github.com/stratabox/stratabox-sdk-go` | Zero external dependencies (Go 1.22+ stdlib), `context.Context` everywhere, `-race`-verified `PtySession` & `SandboxGroup`, `Fork`, `PreviewURL`, `DirectEdge` `io.Reader` streaming |
| **TypeScript / JS** | [`stratabox/stratabox-sdk-js`](https://github.com/stratabox/stratabox-sdk-js) | `npm install @stratabox/sdk` | Zero runtime dependencies (Node.js 20+), dual ESM/CJS + `.d.ts`, `connectPty` (`AsyncIterable`), `fork`, `previewUrl`, `ReadableStream` `directEdge` transfers, `await using` |

---

## Architecture, Backends & Capabilities

### End-to-End Topology

```mermaid
flowchart TB
    subgraph ClientTier["Training & Evaluation Client Tier"]
        SDK["Official SDKs (Rust / Python stratabox / Go / TypeScript)"]
    end

    subgraph ControlTier["Stateless Cluster Control Plane (stratabox-control)"]
        IAM["IAM Hierarchical Auth & Quotas (SQLite WAL)"]
        API["ApiServer Zero-State Proxy (O(1) SandboxId + Zero-Copy Stream + Preview Proxy)"]
        PE["PlacementEngine (Power-of-k + In-Flight Overlay + GPU/Snapshot Affinity)"]
        Watcher["Watcher Periodic Heartbeat Poller"]
        Watcher -->|"Fleet Load & Snapshot Map"| PE
        Watcher -->|"Edge Membership Map"| API
    end

    subgraph NodeTier["Compute Node Runtime (stratabox-edge + stratabox-sandbox, x86_64 & aarch64)"]
        Edge["Edge Daemon (Admission / Shim Hot-Upgrade / Frozen openat2 / L7 Time-Machine / Fork)"]
        FnPool["FnCall Slots + Warm Python + GPU/MIG Allocator + CompilerCachePool (sccache)"]
        Ctr["Container Backend (Namespaces / GPU & MIG / Global eBPF HASH_OF_MAPS / Landlock v8)"]
        MicroVM["MicroVm Backend (Firecracker v1.18+ / 15.75M Slim Kernel / Cross-Node UFFD->File Clone)"]
        FullVM["FullVm Backend (QEMU/KVM x86_64 & aarch64 virt / 16k-CID GuestCidLease / AF_VSOCK)"]
        Agent["In-Sandbox stratabox-agent (8-Byte Binary Trailer RPC / WebSocket PTY / TcpTunnel / Chronus)"]
    end

    subgraph StorageTier["Composable On-Demand Storage Engine (stratabox-storage)"]
        EROFS["Native File-Backed EROFS + OverlayFS + Singleflight Auto OCI-to-EROFS Cache"]
        FUSE["Pure-Rust /dev/fuse + hf:// & AWS SigV4 S3 HTTP Range 256 KiB Pager + 85%->70% L2 LRU Evictor"]
        CoW["OverlayBD (ZFile + LSM-Tree + WAL ActiveRwLayer) + ublk (io_uring / LoopFuse) + Dirty-Range Sparse Snapshots"]
    end

    SDK -->|"REST / Bearer Token"| IAM
    IAM --> API
    API -->|"Placement Request"| PE
    API -->|"Direct Lifecycle & Data-Plane Proxy"| Edge
    Edge --> FnPool
    Edge <-->|"Hidden UDS (--listen-fd 3)"| Ctr
    Edge <-->|"vsock UDS Multiplexing"| MicroVM
    Edge <-->|"AF_VSOCK"| FullVM
    Ctr --- Agent
    MicroVM --- Agent
    FullVM --- Agent
    Edge --- EROFS
    EROFS --- FUSE
    MicroVM --- CoW
    FullVM --- CoW
```

### Execution Backend Comparison

| Dimension | `FnCall` (`run_fncall`) | `Container` (`run_container`) | `MicroVm` (`run_microvm`) | `FullVm` (`run_vm`) |
| :--- | :--- | :--- | :--- | :--- |
| **Isolation Boundary (`x86_64` & `aarch64`)** | Isolated container slot + warm Python pool + GPU/MIG lease + `CompilerCachePool` | Linux namespaces + `pivot_root` + stateful GPU/MIG + AppArmor + Landlock v8 + dual-arch Seccomp + global eBPF | Firecracker `v1.18+` KVM microVM + `15.75 MiB` `7.0.0-stratabox-microvm` kernel + `virtio-pmem` DAX | QEMU/KVM (`q35` / `virt,gic-version=max`) + `virtio-pmem` DAX + `virtio-gpu-pci` DRM |
| **Rootfs & Storage** | Read-only base rootfs + ephemeral `tmpfs` scratch + node-shared `sccache` | Composable `EROFS` (S3 `Range` / `fuse.stratabox` 256 KiB paging) + `OverlayFS` + frozen `openat2` I/O | Shared `EROFS`/`virtio-pmem` DAX + **OverlayBD (`ZFile` + `LSM-Tree`) + `ublk`** CoW disk + cross-node `UFFD`$\rightarrow$`file` snapshots & `fork(n)` | Composable rootfs layers or whitelisted `qcow2` OS disk + **OverlayBD + `ublk`** CoW block snapshots |
| **Host Control Channel** | Private anonymous pipes (bypasses `aether` / `chronus`) | Pre-`pivot_root` hidden `AF_UNIX` socket (`--listen-fd 3`) | Firecracker `vsock` UDS multiplexed handshake | Native kernel `/dev/vhost-vsock` (`AF_VSOCK`, 16,384-CID RAII `GuestCidLease`) |
| **Cluster Burst & Wake Latency** | **`56,104 QPS`** (`< 5 ms` warm server; `6.18 ms` E2E p50 @ `c=512`; `4.10 ms` avg in RL) | **`1,068.7 /s`** 10-Edge burst (`23.03 ms` avg in RL; **`2.0 ms`** auto-resume p50) | **`189.5 /s`** 10-Edge clone (`567 ms` 4k p50) · **`131.7 /s`** slim cold (`218.5 ms` auto-resume p50) | **`39.8 /s`** 10-Edge burst (`167.6 ms` 1.6k exec p99; **`241.5 ms`** auto-resume p50) |
| **Cluster Scale & Host RAM** | **`105,000` calls** (`2,048` conc., `100%` warm hit, `1.00x` skew, constant pool) | **`40,000 / 40,000` live** (`4,000`/node, `1.00x` skew, **`~13 MiB`** physical RAM/ctr) | **`4,535` live** clones (**`~19 MiB`** RAM/VM, `7.3x` lower) · **`4,155` live** slim cold (**`~63 MiB`** RAM/VM) | **`1,600 / 1,600` live** (`512 MiB` spec, **`~265 MiB`** physical RAM/VM, `8.56 GiB` freed on pause) |
| **Memory Reclamation & Pause** | Immediate stateless reset on completion | Cold file-page eviction + `cgroup.freeze` + `MADV_PAGEOUT` + `memory.reclaim` | Guest `DAMON` + Balloon Order-9 FPR; `pause()` snapshots state & exits VMM (**100% RAM freed**) | Guest `DAMON` + Balloon FPR; QMP `stop` + state migration snapshot to disk |
| **Target Workloads** | Competitive programming judges, single-file snippets, GPU kernel benchmarks | SWE-bench repo repair, multi-turn terminal agents, toolchain builds | Untrusted root/kernel security tasks, high-risk code, Docker-in-VM | OSWorld / WebArena GUI agents, custom OS kernels, DRM graphics rendering |

### Deep Kernel & Storage Capabilities

StrataBox co-designs every layer of the Linux sandbox stack from `clone`/`pivot_root` to `EROFS` paging and eBPF firewalls. Expand any subsystem below for kernel-level implementation details:

<details>
<summary><strong>1. Four Execution Backends, GPU/MIG Leasing, Compiler Cache & Multi-Arch (`x86_64` + `aarch64`)</strong></summary>

- **`FnCall` (Stateless Fast Path & Shared Compiler Cache)**: Container-isolated worker slots paired with a pre-warmed Python 3 worker pool deliver **`< 5 ms`** end-to-end warm invocation latency (`warm_hit`, **`56,104 QPS`** across 10 Edges), bypassing session multiplexer overhead. Includes a node-shared C++/CUDA/Rust **`CompilerCachePool` (`sccache`)** and lease-based NVIDIA GPU / MIG slice allocation (`none`, `shared`, `exclusive_mig`).
- **`Container` (Stateful Sandboxes, GPU/MIG & Frozen `openat2` I/O)**: Built directly on Linux namespaces (`mnt`, `pid`, `uts`, `ipc`, `net`, `cgroup`), `MS_REC | MS_PRIVATE` mount-propagation barriers, `pivot_root`, and optional stateful GPU / `ExclusiveMig` device leasing (`gpu_mode`, `gpu_count`, `allocated_gpus`). Post-`clone` child setup is **strictly zero-allocation**, verified at **`40,000` concurrent live containers** (`~13 MiB` RAM/ctr, `1,068.7 /s` burst). Host file operations on `Paused` containers run directly via **`openat2(..., RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`** in `~0.1 ms` (`auto_resumed = false`) with zero cgroup unfreezes or swap page-ins.
- **`MicroVm` (Cross-Node `UFFD` $\rightarrow$ `file` Snapshots & `sandbox.fork(n)`)**: Integrates **Firecracker `v1.18+`** (`vmlinux` on `x86_64`, `Image` + `keep_bootcon` on `aarch64`) and the reproducible **`15.75 MiB` `7.0.0-stratabox-microvm` kernel** (`~63 MiB` cold RAM/VM, **`~19 MiB`** cloned RAM/VM across `4,535` live VMs). Snapshots export 256 KiB sparse `SEEK_DATA`/`SEEK_HOLE` chunks to SharedDir, Peer-Edge HTTP `Range`, or S3 `Range`: a cold Edge boots the **1st clone instantly via `UFFD`** demand paging while background-materializing sparse `vm.mem` so **2nd..Nth clones share host Page Cache via `file` (`MAP_PRIVATE`)**. First-class `POST /v1/sandboxes/{id}/fork` (`count = 1..128`) forks parallel-universe clones in one call, bounded per node by `max_concurrent_snapshots`.
- **`FullVm` (Multi-Arch QEMU/KVM & 16,384-CID `GuestCidLease`)**: Powered by **QEMU/KVM** (`q35,accel=kvm` on `x86_64`, `virt,gic-version=max,accel=kvm` on `aarch64`), booting composable rootfs layers or whitelisted `qcow2` OS images over `vhost-vsock-pci` (`AF_VSOCK`) with a collision-free **16,384-CID RAII `GuestCidLease`** — verified up to **`1,600 / 1,600` concurrent live 512-MiB VMs**.

</details>

<details>
<summary><strong>2. Zero-Config `hf://` & Cloud S3 `Range` 256 KiB Paging, `85%->70%` L2 Evictor, 8-Byte Binary Trailer RPC & Static `musl` Agent</strong></summary>

- **Loop-free native mounts & Auto OCI-to-EROFS cache**: Mounts immutable layers via native file-backed Linux `EROFS` (consuming zero `/dev/loop` devices), deduplicates concurrent mounts per node, stacks `Base + Workspace + Toolkit` under `overlayfs`, and converts uncached OCI images on the fly via singleflight **Auto OCI-to-EROFS Remote Cache**.
- **Pure-Rust `/dev/fuse`, Zero-Config `hf://` & AWS SigV4 S3 HTTP `Range`, and `85%->70%` L2 Evictor**: Fetches 256 KiB chunks on demand from SharedDir/3FS, anonymous Hugging Face Hub datasets (`STRATABOX_REMOTE_URI="hf://datasets/<org>/<repo>"` + optional `HF_ENDPOINT="https://hf-mirror.com"`, cleanly handling cross-origin `302` CDN redirects and `HEAD 403` $\rightarrow$ `GET Range: bytes=0-0` probes), generic `http(s)://` gateways, or native **S3 HTTP `Range: bytes=offset-end` (`206 Partial Content`)** with zero external cloud SDK bloat, deduplicating concurrent reads via singleflight into a refcount-pinned **`85% -> 70%` high/low watermark L2 LRU cache** (`L2ChunkEvictor`). Metadata `stat()` walks hit prefetched local `meta.erofs` with **zero remote data chunk reads**.
- **Native OverlayBD (`ZFile` + `LSM-Tree`) & `ublk` (`io_uring`) VM Block Storage**: For `MicroVm` and `FullVm`, StrataBox combines shared `EROFS` `virtio-pmem` DAX layers with a pure-Rust **OverlayBD** CoW block engine (32 KiB random-access zstd `ZFile` frames coalesced into 256 KiB L2-cached chunks, 4 KiB `LsmBlockIndex` data extents & discard tombstones, WAL-persisted `ActiveRwLayer` dirty-byte `ENOSPC` quotas, `OverlayBdSandboxSidecar` zero-cold-read sparse VM snapshot export, and `O(dirty_blocks)` incremental layer commits) exposed as `/dev/ublkbN` via Linux `ublk` (`io_uring` `IORING_OP_URING_CMD` + `UBLK_F_USER_RECOVERY` hot-upgrade reattachment, with automatic `/dev/loopN` + `/dev/fuse` fallback when `ublk_drv` is unavailable).
- **8-Byte Dual-Length Aether Wire Framing & Direct-Edge Streaming**: Every `edge <-> aether <-> chronus` frame starts with an **8-byte big-endian header `[json_len: u32][bin_len: u32]`** plus `BIN_LEN_CHUNKED = u32::MAX` (`64 KiB` binary chunks with `CHUNK_ABORT_BIT`), eliminating Base64 33% inflation and the 64 MiB single-frame ceiling. Paired with `ApiServer` $O(1)$-memory byte-stream passthrough (`/files/raw`, `/files/tar_stream`) and short-lived **Direct-Edge HMAC-SHA256 Transfer Tickets** (`POST /v1/sandboxes/{id}/transfer_ticket` + `x-stratabox-transfer-ticket`).
- **Full-Duplex WebSocket PTY, `stratabox ssh` & Multi-Arch Static `musl` Agent**: `GET /v1/sandboxes/{id}/pty` exposes native RFC 6455 WebSocket PTY streaming (`openpty` + `TIOCSWINSZ` resize, powering `stratabox ssh <id>`). `stratabox-agent` compiles to a **100% statically linked `{x86_64,aarch64}-unknown-linux-musl` binary** (`PT_INTERP == None`), running unmodified inside Alpine and `FROM scratch` root filesystems.

</details>

<details>
<summary><strong>3. High-Density Memory Sharing, Cooperative Reclamation & Two-Layer CPU QoS</strong></summary>

- **Cross-VM DAX page-cache sharing**: `Firecracker` and `QEMU` guests attach `virtio-pmem` devices mounted with `-o dax` (Direct Access), bypassing the guest page cache to share host physical pages directly across co-located VMs.
- **Cooperative memory reclamation**: Guests run `DAMON` cold-region reclamation alongside `virtio-balloon` **Order-9 (2 MiB) Free-Page Reporting (FPR)**; containers combine cold file-page eviction (`mincore` + `POSIX_FADV_DONTNEED`) with preemptive `cgroup.freeze` + `process_madvise(MADV_PAGEOUT / MADV_WILLNEED)` + `memory.reclaim` and transparent auto-resume.
- **SMT-isolated core scheduling**: Best-Effort (`BE`) sandboxes run under `SCHED_IDLE` and `cpu.idle = 1`, while Latency-Sensitive (`LS`) sandboxes acquire per-sandbox Linux `prctl(PR_SCHED_CORE)` cookies — forcing sibling hyperthreads on the same physical core to expel `BE` tasks whenever `LS` threads execute.

</details>

<details>
<summary><strong>4. Global Cgroup eBPF, L7 Time-Machine, SQLite WAL `IAM`, Preview Proxy & Shim Hot Upgrade</strong></summary>

- **Pure-Rust `AF_NETLINK` & 1 Global Pair of Cgroup v2 eBPF Programs**: Container `veth` pairs, IPs, and routes are configured directly over `AF_NETLINK (NETLINK_ROUTE)` (zero `ip` subprocesses) with once-per-node NAT bootstrap (zero per-container `nft` subprocesses). Each Edge loads **1 global pair of cgroup v2 eBPF programs** (`connect4`/`connect6` + `udp4`/`udp6`) keyed by `bpf_get_current_cgroup_id()` over `BPF_MAP_TYPE_HASH_OF_MAPS` (`LPM_TRIE` inner maps + `::ffff:a.b.c.d` IPv4-mapped IPv6 bypass protection; **zero per-sandbox `BPF_PROG_LOAD`**).
- **L7 Time-Machine Anti-Contamination Gateway & Kernel Confinement**: Enforces `knowledge_cutoff` (PyPI PEP 691/503 + npm packument temporal rollback) and `blocked_repos` (Git smart HTTP, HTTPS `CONNECT` TLS SNI, GitHub API/raw/tarball guard) alongside AppArmor (`stratabox-sandbox`), Landlock ABI v8, dual-arch Seccomp-BPF (`AUDIT_ARCH_X86_64` & `AUDIT_ARCH_AARCH64`, blocking `XFS_IOC_SWAPEXT` `0x586d`), masked `/proc` & `/sys`, and hidden pre-`pivot_root` control sockets.
- **Zero-Sandbox-State Control Plane, O(1) Preview Proxy, SQLite WAL `IAM` & `EdgeDaemon` Hot Upgrade**: `ApiServer` routes `stratabox-<edge_id>-<code>-<uid>` AND wildcard subdomain preview traffic (`https://{port}-{sandbox_id}.{preview_domain}` $\rightarrow$ `Aether TcpTunnel` for HTTP & WebSocket HMR/CDP/VNC) in $O(1)$ with `resting_sandbox_state_len() == 0`. `IamService` pairs $O(1)$ SHA-256 `DashMap` hot-path auth with write-through **embedded SQLite WAL** durability (`STRATABOX_IAM_DB_PATH`). On compute nodes, `containerd-shim`-style decoupling (no `PR_SET_PDEATHSIG` on stateful sandboxes + atomic `state.json` + startup `recover_sandboxes()` live `Ping` re-attach) enables zero-downtime `EdgeDaemon` hot upgrades.

</details>

### Workspace Crate & Module Map

The repository is organized as an acyclic Cargo workspace ([`Cargo.toml`](Cargo.toml)) paired with reproducible VM kernel/cluster toolkits, a full-stack multi-edge E2E test suite, and the Harbor + `verl` integrations (official client SDKs live in standalone repositories — see [Official SDKs](#official-sdks)):

| Path | Component | Core Responsibilities |
| :--- | :--- | :--- |
| [`crates/stratabox-proto`](crates/stratabox-proto/src/lib.rs) | `stratabox-proto` | Shared wire DTOs, `SandboxId` codec, **8-byte dual-length `[json_len: u32][bin_len: u32]` + `BIN_LEN_CHUNKED` RPC framing** (`rpc/`), shared zero-bloat primitives (`crypto`, `time_util`, `sigv4`, `ws`), and core traits (`StorageProvider`, `SandboxRuntime`). |
| [`crates/stratabox-agent`](crates/stratabox-agent/src/lib.rs) | `stratabox-agent` | Static musl in-sandbox daemon: `aether` UDS/`AF_VSOCK` multiplexer, binary trailer file/tar streaming, `openpty` + `TIOCSWINSZ` WebSocket PTY, `TcpTunnel` port splice, `chronus` stateful sessions, and static POSIX `sh` fallback. |
| [`crates/stratabox-storage`](crates/stratabox-storage/src/lib.rs) | `stratabox-storage` | Composable `EROFS` / `OverlayFS`, native **OverlayBD (`ZFile` + `LSM-Tree` + WAL `ActiveRwLayer`)** + **`ublk` (`io_uring` / `LoopFuse`)** VM CoW disks, singleflight **Auto OCI-to-EROFS cache**, `/dev/fuse` + **AWS SigV4 S3 HTTP `Range`** 256 KiB pager, refcount-pinned **`85%->70%` L2 LRU evictor**, `pquota` scratch limits, and scrubbed `pack_diff`. |
| [`crates/stratabox-sandbox`](crates/stratabox-sandbox/src/lib.rs) | `stratabox-sandbox` | Four backends on **`x86_64` & `aarch64`** (`fncall` + `CompilerCachePool`, `container` + stateful GPU/MIG, `firecracker` + cross-node `UFFD`$\rightarrow$`file` snapshots, `vm` + 16k-CID `GuestCidLease`), pure-Rust `AF_NETLINK`, **global cgroup v2 eBPF `HASH_OF_MAPS`**, dual-arch Seccomp/Landlock/AppArmor, and live sandbox `reattach`. |
| [`crates/stratabox-edge`](crates/stratabox-edge/src/lib.rs) | `stratabox-edge` | Node daemon: 5D host watermark admission, native Prometheus `/metrics` (lifecycle, L2 cache, `ublk`/OverlayBD block I/O, and UFFD demand paging), `containerd-shim` atomic `state.json` hot upgrade, zero-wake frozen `openat2` file I/O, **L7 Time-Machine gateway** (`knowledge_cutoff` & `blocked_repos`), `sandbox.fork(1..128)`, `max_concurrent_snapshots` semaphore, and HMAC transfer ticket verification. |
| [`crates/stratabox-control`](crates/stratabox-control/src/lib.rs) | `stratabox-control` | Cluster control plane: nested `IAM` with write-through **embedded SQLite WAL** (`STRATABOX_IAM_DB_PATH`), `Watcher`, Power-of-k `PlacementEngine` (`"gpu"`/`"mig"` & `cached_snapshots` affinity), and zero-state `ApiServer` ($O(1)$ zero-copy streaming + **Stateless Wildcard Subdomain Preview Proxy**). |
| [`crates/stratabox-daemon`](crates/stratabox-daemon/src/lib.rs) | `stratabox-daemon` | Composition root & CLI (`stratabox` & `stratabox-daemon`: **`ssh`**, `create`, `run`, `completion`, `cluster`, `control`, `edge`, `doctor`, `fleet`/`status`, `layer`, `ps`, `exec`, `rm`, `bench`). |
| [`deploy/firecracker-kernel`](deploy/firecracker-kernel/microvm.config) | `firecracker-kernel` | Reproducible out-of-tree builder (`build-vmlinux.sh`) and config (`microvm.config`) for the `15.75 MiB` `7.0.0-stratabox-microvm` slim guest kernel (`46` built-in drivers, `0` `.ko` modules). |
| [`deploy/gcp-loadtest`](deploy/gcp-loadtest/README.md) | `gcp-loadtest` | Automated multi-node GCP Spot nested-KVM provisioning, binary/slim-kernel rollout, 2-second Prometheus + `node_exporter` observability, and 4-backend burst load-testing harness. |
| [`integrations/harbor`](integrations/harbor/README.md) | `stratabox-harbor` | Zero-fork Harbor Framework environment plugin (`stratabox_harbor:StrataBoxEnvironment`) exposing all 4 StrataBox backends, dynamic egress policies, OCI/Dockerfile EROFS builds, and GPU/MIG allocation. |
| [`integrations/verl`](integrations/verl/README.md) | `stratabox-verl` | Official ByteDance `verl` / Ray / OpenRLHF / slime multi-turn RL tool & rollout environment (`StrataBoxVerlTool`, `StrataBoxRolloutEnv`, `branch_trajectory` via `sandbox.fork`, zero-wake `openat2` reward reads, and L7 anti-contamination). |
| [`tests/e2e`](tests/e2e/) | `e2e` | Multi-edge end-to-end cluster test suite verifying all 4 backends, layer CRUD/upload, sandbox listing & `ps`/`rm` CLI, `SyncStrataBoxClient` inside active event loops, batch file ops & upperdir diff, unified `run_sandbox`, `idle_auto_pause_ms` auto-pause/auto-resume, control-plane `SIGKILL` recovery, and all six anti-reward-hacking red-team defenses. |

---

## System Requirements & Installation

### Host & Kernel Prerequisites

- **OS & Architecture**: Linux **`x86_64` or `aarch64`** (Intel/AMD servers, NVIDIA Grace, AWS Graviton4, or Apple Silicon Linux VMs; kernel `6.12+` or `7.0+` recommended), running with `CAP_SYS_ADMIN` / `root` privileges for real kernel mounts, namespaces, cgroups v2, Netlink, and eBPF attachment.
- **Kernel Subsystems**: Native file-backed `erofs`, `overlayfs`, `openat2(2)` (`RESOLVE_IN_ROOT`), `cgroups v2` (`memory`, `cpu`, `pids`, `cgroup.freeze`), `/dev/fuse`, `AF_NETLINK (NETLINK_ROUTE)`, `bpf(2)` (`connect4`/`connect6` + `udp4`/`udp6` over `BPF_MAP_TYPE_HASH_OF_MAPS`), `PR_SCHED_CORE`, Landlock, and `/dev/kvm` + `/dev/vhost-vsock`.
- **Userspace Toolchain**:
  - Rust `1.80+` (2021 Edition; `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl` target + `musl-tools` recommended for building the 100% static guest agent)
  - Python `3.11+`
  - `erofs-utils` (`mkfs.erofs`, `1.7+` recommended for `--blobdev` and `--chunksize`) and `nftables` (`nft`)
  - Optional hypervisor, GPU & MAC binaries: `firecracker` (`v1.18+` for `MicroVm`), `qemu-system-x86_64` / `qemu-system-aarch64` (for `FullVm`), `sccache` (for `FnCall` `CompilerCachePool`), `apparmor_parser`

### Kernel & Backend Compatibility Matrix

| Backend / Capability | Minimum Requirement | Recommended Setup | Fallback Behavior |
| :--- | :--- | :--- | :--- |
| **`FnCall` / `Container`** | Linux `x86_64` or `aarch64` + `root` / `CAP_SYS_ADMIN` + `overlayfs` + `cgroups v2` + `erofs-utils` | Linux `6.12+` / `7.0+` (loop-free native file-backed `EROFS` + `openat2` frozen I/O) | `PR_SCHED_CORE` requires `5.14+`; Landlock / AppArmor negotiate automatically to host ABI |
| **On-Demand 256 KiB EROFS & Cloud Paging** | `/dev/fuse` + `mkfs.erofs 1.7+` (`--blobdev`, `--chunksize`) | Same + SharedDir/3FS or AWS SigV4 S3 HTTP `Range` + local NVMe (`85%->70%` L2 LRU evictor) | Single-file `.erofs` layers mount natively without `/dev/fuse` |
| **`MicroVm` (Firecracker)** | Host `/dev/kvm` + `firecracker v1.18+` + `vmlinux` (`x86_64`) / `Image` (`aarch64`) | Custom `15.75 MiB` `7.0.0-stratabox-microvm` kernel ([`deploy/firecracker-kernel/`](deploy/firecracker-kernel/build-vmlinux.sh): built-in `VIRTIO_PMEM` DAX, `DAMON`, `VIRTIO_BALLOON` FPR) | Missing `/dev/kvm` or `firecracker` leaves `FnCall` and `Container` unaffected |
| **`FullVm` (QEMU/KVM)** | Host `/dev/kvm` + `/dev/vhost-vsock` + `qemu-system-{x86_64,aarch64}` | QEMU `8.2+` (`q35,accel=kvm` on `x86_64`, `virt,gic-version=max,accel=kvm` on `aarch64`) | Required only when requesting `backend="fullvm"` |

### Build & Install

Building from source outputs `./target/release/stratabox`, `./target/release/stratabox-daemon`, and the static musl `stratabox-agent` (for prebuilt Linux binaries on `PATH`, see [Quick Start](#quick-start)):

```bash
# 1. One-command release build: compiles `stratabox` (short CLI), `stratabox-daemon`,
#    AND the 100% static musl `stratabox-agent` (with automatic static ELF verification)
#    (First time only: rustup target add x86_64-unknown-linux-musl)
make build

#    Equivalent raw Cargo commands:
#      cargo build --locked --release -p stratabox-daemon
#      CC_x86_64_unknown_linux_musl=gcc cargo build --locked --release \
#        --target x86_64-unknown-linux-musl -p stratabox-agent

# 2. Verify host prerequisites in < 1 second (kernel/cgroup v2, KVM, musl agent, Firecracker/jailer/modules, QEMU, Docker)
make doctor
# or: ./target/release/stratabox doctor

# 3. Install the official Python SDK from PyPI
pip install stratabox
# Or sibling editable install together with Harbor integration:
# make install-harbor   # uv pip install -e ../stratabox-sdk-python -e ./integrations/harbor
```

To run the full-stack multi-edge E2E test suite (`tests/e2e/`), install the Python SDK with `dev` dependencies (`pytest`, `pytest-asyncio`):

```bash
pip install "stratabox[dev]"
# Or from a sibling local checkout:
# pip install -e "../stratabox-sdk-python[dev]"
```

For **Rust**, **Go**, and **TypeScript/JavaScript** client setup, see [Official SDKs](#official-sdks).

---

## Quick Start

### 0. Install Prebuilt Binaries (Linux x86_64 & aarch64)

Install prebuilt `stratabox`, `stratabox-daemon`, and static musl `stratabox-agent` release binaries (SHA-256 verified) into `/usr/local/bin` (root) or `~/.local/bin` (non-root), or build from source via `make build` (`./target/release/stratabox`):

```bash
curl -fsSL https://stratabox.github.io/install.sh | sh
stratabox doctor
```

> **Apple Silicon / macOS users**: StrataBox uses Linux 6.12+ kernel primitives (`erofs`, cgroups v2, eBPF, KVM). Create an Ubuntu 24.04 Linux VM via **OrbStack** (`orb create ubuntu:noble stratabox`) or **Lima** (`limactl start template://ubuntu-24.04`) and run the same `install.sh` one-liner inside the VM, or use a `docker run --privileged` Linux container.

### 1. Start a Local Cluster or Standalone Services

`stratabox-daemon cluster` bootstraps a default `base:default` `EROFS` image on the fly and launches a complete local cluster (`ControlPlane` + multiple real `Edge` nodes) in a single process:

```bash
./target/release/stratabox-daemon cluster \
  --listen 127.0.0.1:18080 \
  --edges 2 \
  --include-tight-edge
```

For multi-process or multi-host deployments, start `Edge` nodes and the stateless `ControlPlane` independently, sharing immutable layer artifacts via `--shared-3fs-dir`:

```bash
# Start a standalone Edge compute node
./target/release/stratabox-daemon edge \
  --edge-id edge-01 \
  --listen 127.0.0.1:19001 \
  --shared-3fs-dir /var/tmp/stratabox-shared

# Start a standalone stateless ControlPlane and register seed Edge endpoints
./target/release/stratabox-daemon control \
  --listen 127.0.0.1:18080 \
  --seed-edge http://127.0.0.1:19001
```

### 2. Import OCI/Docker Images & Build Composable Layers

`stratabox-daemon layer` provides an offline toolchain for converting external OCI/Docker images, compiling custom workspace/toolkit directories, and compacting consecutive base layers:

```bash
# 1. Convert a local Docker image (also accepts OCI Image Layout dirs or docker save .tar/.tar.gz/.tar.zst)
#    into <= 3 GiB compacted, multi-device 256 KiB-chunked EROFS base layers (meta.erofs + data.blob)
./target/release/stratabox-daemon layer import-oci \
  --source docker:python:3.12-slim \
  --output-dir /var/tmp/stratabox-layers/python312 \
  --layer-id base/python:3.12-slim \
  --multi-device

# 2. Compile a local toolkit or workspace directory into an immutable 256 KiB-chunked EROFS layer
#    (pass --blobdev <path> to split metadata and data chunks across separate files)
./target/release/stratabox-daemon layer build \
  --source ./my-toolkit-dir \
  --output /var/tmp/stratabox-layers/my-toolkit.erofs \
  --blobdev /var/tmp/stratabox-layers/my-toolkit.blob \
  --chunk-size 262144

# 3. Compact consecutive base layers offline (3 GiB default ceiling) while preserving overlayfs whiteouts
./target/release/stratabox-daemon layer compact \
  --output-dir /var/tmp/stratabox-layers/compacted \
  --threshold-bytes 3221225472 \
  --layer base/l1=/var/tmp/stratabox-layers/layer1 \
  --layer base/l2=/var/tmp/stratabox-layers/layer2

# 4. Export a directory, tarball, or OCI/Docker image into a contiguous 5-file remote layout
#    (blobs/<slug>/{data.blob,blob_manifest.json} + layers/<slug>/{meta.erofs,layer_id.txt,layer_manifest.json},
#    zero chunk_*.bin files) ready for Hugging Face Hub datasets or static HTTP Range hosting
./target/release/stratabox layer publish-dir \
  --source docker:python:3.12-slim \
  --layer-id swebench/base:ubuntu22 \
  --kind base \
  --out-remote-dir ./hf_export
hf upload-large-folder stratabox/swebench-verified-erofs ./hf_export --repo-type=dataset
```

### 3. Run Workloads with the Python SDK (`stratabox` — Async & Sync)

The standalone Python SDK ([`stratabox/stratabox-sdk-python`](https://github.com/stratabox/stratabox-sdk-python), package `stratabox`) provides both an async client (`StrataBoxClient`) and a drop-in synchronous client (`SyncStrataBoxClient`, backed by a private daemon event-loop thread so it works cleanly inside Jupyter Notebooks, TRL, and OpenRLHF even when an `asyncio` loop is already running). Every `run_*` and `run_*_group` method supports direct `async with client.run_container(...) as sbx:` without a redundant `await`.

#### Synchronous SDK (`SyncStrataBoxClient`) for Jupyter, TRL & OpenRLHF

```python
from stratabox import StrataBoxContainerRunArgs, SyncStrataBoxClient

with SyncStrataBoxClient(endpoint="http://127.0.0.1:18080", token="stratabox-root-token") as client:
    with client.run_container(StrataBoxContainerRunArgs(base_layer="base:default", memory_limit_mb=512)) as sbx:
        sbx.write_files({"/workspace/test.py": "print('sync ok')\n"})
        print(sbx.run_shell("python3 /workspace/test.py").stdout.strip())

    with client.run_container_group(StrataBoxContainerRunArgs(memory_limit_mb=256), count=4) as group:
        group.pause_all()
        group.resume_all()
```

<details>
<summary><strong>Expand Full Async Python SDK Walkthrough (FnCall, Layer Upload, Batch Files, Upperdir Diff, SandboxGroup, Multi-Backend & Fleet Cleanup)</strong></summary>

```python
import asyncio
from stratabox import (
    LayerKind,
    QoSClass,
    StrataBoxClient,
    StrataBoxContainerRunArgs,
    StrataBoxFnCallArgs,
    StrataBoxSandboxRunArgs,
)


async def main() -> None:
    async with StrataBoxClient(
        endpoint="http://127.0.0.1:18080",
        token="stratabox-root-token",
        max_retries=4,                # Equal-jitter exponential backoff on HTTP 429 / 503 (+ Retry-After)
        retry_base_delay=0.05,
        retry_max_delay=2.0,
        max_connections=1024,         # High-concurrency HTTP pool for 512+ rollout bursts
    ) as client:
        # 1. Sub-5 ms stateless FnCall hitting the containerized warm Python worker pool
        fn = await client.run_fncall(
            StrataBoxFnCallArgs(
                language="python",
                code="print(6 * 7)",
                use_warm_python=True,
            )
        )
        print(f"FnCall stdout={fn.stdout.strip()} warm_hit={fn.warm_hit}")

        # 2. HTTP Layer Catalog & Upload: push a local repo dir directly as an immutable EROFS layer
        if not await client.layer_exists("ws/my-repo:v1"):
            await client.upload_layer("ws/my-repo:v1", "./my-repo-dir", kind=LayerKind.WORKSPACE)
        layers = await client.list_layers(prefix="ws/my-repo")
        print("Available layers:", [l.layer_id for l in layers])

        # 3. Stateful Container: direct `async with` (no `await`), unified `base_layer`,
        #    `idle_auto_pause_ms`, batch file ops / upperdir diff, live firewall, & scrubbed `pack_diff`
        ctr_args = StrataBoxContainerRunArgs(
            base_layer="base:default",
            workspace_layers=["ws/my-repo:v1"],
            memory_limit_mb=1024,
            cpu_cores_limit=2,
            qos_class=QoSClass.LS,
            idle_auto_pause_ms=30_000,    # Rust edge auto-pauses after 30s idle; next RPC auto-resumes
            network_rules={"pypi": True, "npm": False},
        )
        async with client.run_container(ctr_args) as sandbox:
            res = await sandbox.run_shell("echo hello stratabox && python3 -V")
            print(res.stdout.strip())

            # Batch-write multiple files or stream a whole local directory tarball in one RPC
            await sandbox.write_files({
                "/workspace/a.py": "print('a')\n",
                "/workspace/sub/b.py": "print('b')\n",
            })
            await sandbox.upload_tar("./local-patch-dir", "/workspace/patches")

            # Inspect exact OverlayFS upperdir mutations (`added` / `modified` / `deleted` / `opaque_dir`)
            for entry in await sandbox.list_modified_files():
                print(f"{entry.change.value}: {entry.path} ({entry.size_bytes}B)")

            # Manual pause/resume also reports accurate physical cgroup delta vs scanned VMA bytes
            paused = await sandbox.pause()
            print(
                f"Paused: cgroup_reclaimed={paused.cgroup_reclaimed_bytes}B "
                f"advised_vma={paused.advised_vma_bytes}B"
            )
            resumed = await sandbox.run_shell("uname -srm")
            print("Auto-resumed container:", resumed.stdout.strip())

            # Atomically lock down cgroup eBPF / nftables egress rules before grading begins
            await sandbox.update_network_rules({"pypi": False, "npm": False})

            # Scrub sensitive build artifacts and seal a new read-only EROFS layer
            await sandbox.write_file("/tmp/build_secret.txt", "do_not_leak\n")
            packed = await sandbox.pack_diff(
                layer_id="ws/my-built-env:v1",
                scrub_paths=["/tmp/build_secret.txt"],
            )
            print("Packed EROFS layer:", packed.layer_id)

        # 4. Batch RL Rollout Group (`SandboxGroup`): direct `async with`, bounded concurrency & rollback
        async with client.run_container_group(
            ctr_args,
            count=8,                  # Or pass a heterogeneous sequence `[args_0, args_1, ...]`
            concurrency=8,
            cleanup_on_error=True,    # Stops already-created sandboxes if any item in the batch fails
        ) as group:
            await group.pause_all()
            await group.resume_all()

        # 5. Unified Backend Switching (`run_sandbox`): swap `container` <-> `microvm` <-> `fullvm`
        #    with identical `StrataBoxSandboxRunArgs` & unified `base_layer`
        for backend in ("container", "microvm"):
            async with client.run_sandbox(
                StrataBoxSandboxRunArgs(
                    backend=backend,
                    base_layer="base:default",
                    memory_limit_mb=256,
                )
            ) as sbx:
                out = await sbx.run_shell("uname -s")
                print(f"{sbx.backend.value}: {out.stdout.strip()}")

        # 6. Fleet Sandbox Listing, Project-Wide Cleanup & Layer Deletion
        active = await client.list_sandboxes(project_id="proj-rl-run-1")
        if active:
            stopped = await client.stop_project_sandboxes("proj-rl-run-1")
            print("Stopped project sandboxes:", stopped.stopped_ids)
        await client.delete_layer("ws/my-repo:v1")


if __name__ == "__main__":
    asyncio.run(main())
```

#### RL Rollout Batching, Idle Auto-Pause, Retries & Telemetry Notes (`stratabox`)

- **Batch Group Provisioning (`SandboxGroup`)**: `client.run_container_group(...)`, `client.run_microvm_group(...)`, `client.run_vm_group(...)`, and `client.run_sandbox_group(...)` accept either `(args, count=G)` for homogeneous GRPO/RL groups or `[args_0, args_1, ...]` for heterogeneous batches, bounding in-flight creations via `concurrency` while preserving `[0..G)` order. `SandboxGroup` subclasses `list[Sandbox]` and supports direct `async with client.run_*_group(...) as group:`, `pause_all()`, `resume_all()`, `stop_all()`, and automatic rollback when `cleanup_on_error=True`.
- **Automatic Idle Pause (`idle_auto_pause_ms`)**: Setting `idle_auto_pause_ms` on any run-args dataclass instructs `stratabox-edge` to automatically freeze and reclaim idle sandboxes once no in-flight RPCs have run for the configured threshold, transparently resuming them on the next shell, file, stream, or HTTP call.
- **Transient `503` / `429` Backoff & High-Concurrency Pool**: `StrataBoxClient` configures `httpx.Limits(max_connections=1024, max_keepalive_connections=256)` by default and automatically retries `retry_statuses=(429, 503)` (honoring `Retry-After`, otherwise equal-jitter exponential backoff controlled by `max_retries=4`, `retry_base_delay=0.05`, `retry_max_delay=2.0`) as well as transient connection-pool spikes on idempotent/creation calls.
- **Accurate Preemption Metrics (`PauseResult`)**: `PauseResult` reports true physical memory reduction in `reclaimed_bytes` and `cgroup_reclaimed_bytes` (actual cgroup v2 `memory.current` or VMM RSS delta, free of shared read-only VMA inflation), while separately exposing `advised_vma_bytes` for virtual address ranges scanned via `process_madvise(MADV_PAGEOUT)`.

</details>

### 4. Host Diagnostics & Live Cluster Ops via Short CLI (`stratabox`)

Both `./target/release/stratabox` (recommended short CLI) and `./target/release/stratabox-daemon` expose the full ops command tree — defaulting to `--endpoint http://127.0.0.1:18080` (`STRATABOX_ENDPOINT`) and `--token stratabox-root-token` (`STRATABOX_TOKEN`):

```bash
# 1-second host healthcheck (kernel, cgroup v2, /dev/kvm, musl agent ELF check, Firecracker/jailer/vermagic, QEMU, orphans)
./target/release/stratabox doctor

# Live Edge fleet dashboard (alias: `stratabox status`, supports --json)
./target/release/stratabox fleet

# Provision a sandbox directly or run one-shot / interactive / detached / daemonless workloads
./target/release/stratabox create -b container --base-layer base:default -w ws/my-repo:v1 -m 1024
./target/release/stratabox run --rm --base-layer base:default -w ws/my-repo:v1 pytest -q
./target/release/stratabox run --rm -i --base-layer base:default /bin/sh
./target/release/stratabox run --local --rm echo "daemonless local edge"

# List active sandboxes (supports --project-id, --state, --backend, -a/--all, and --json)
./target/release/stratabox ps --project-id proj-rl-run-1

# Open an interactive full-duplex WebSocket PTY / SSH session (with -e/--env and TIOCGWINSZ resize)
./target/release/stratabox ssh -e DEBUG=1 stratabox-edge-01-ctr-0123456789abcdef

# Pause, resume, inspect, fork, and manage reusable VM snapshots
./target/release/stratabox pause stratabox-edge-01-ctr-0123456789abcdef
./target/release/stratabox resume stratabox-edge-01-ctr-0123456789abcdef
./target/release/stratabox fork -n 4 stratabox-edge-01-ctr-0123456789abcdef
./target/release/stratabox snapshot ls

# Execute a command inside a running (or auto-resumed) sandbox with real exit-code forwarding
./target/release/stratabox exec stratabox-edge-01-ctr-0123456789abcdef --cwd /workspace -- pytest -q

# Inspect and remove immutable EROFS layers across the cluster
./target/release/stratabox layer ls
./target/release/stratabox layer rm ws/my-repo:v1

# Stop specific sandbox IDs (-f ignores already-stopped 404s) or sweep an entire IAM project
./target/release/stratabox rm -f stratabox-edge-01-ctr-0123456789abcdef
./target/release/stratabox rm --project-id proj-rl-run-1

# Enable static + live dynamic cluster ID shell completion (bash, zsh, fish, powershell)
source <(./target/release/stratabox completion bash)
```

---

## End-to-End Examples

Self-contained, runnable examples live under [`examples/`](examples/README.md) — every script auto-launches an ephemeral local multi-edge cluster when `--endpoint` / `STRATABOX_ENDPOINT` is unset and cleans up cleanly on exit:

| Example | Focus | Quick Command |
| :--- | :--- | :--- |
| **[`examples/01_quickstart/`](examples/01_quickstart/README.md)** | Async (`StrataBoxClient`) & event-loop-safe Sync (`SyncStrataBoxClient` / `SyncSandboxGroup`) tour covering warm `FnCall`, HTTP `EROFS` layer upload, `--microvm` backend switching, `write_files` / `upload_tar` / `list_modified_files()`, `idle_auto_pause_ms`, and fleet cleanup | `python3 examples/01_quickstart/quickstart_async.py`<br/>`python3 examples/01_quickstart/quickstart_sync.py` |
| **[`examples/02_multiturn_swe_rl/`](examples/02_multiturn_swe_rl/README.md)** | End-to-end Multi-Turn SWE Agentic RL (Action-Masked GRPO + PEFT LoRA), two-stage `FnCall` → isolated `TOOLKIT` verifier funnel, `update_network_rules` lockdown, `TrajectoryWAL`, and HuggingFace TRL `SyncStrataBoxClient` callback. Verified over 160 steps with `Qwen2.5-7B-Instruct` on A100 (`10.0%` → `60.0%` full-repo fix rate, `1,280/1,280` auto-pauses, `4.10 ms` `FnCall`) | `python3 examples/02_multiturn_swe_rl/train_grpo.py --mode dry-run --steps 3 --group-size 2`<br/>`python3 examples/02_multiturn_swe_rl/trl_sync_reward.py` |
| **[`examples/03_heterogeneous_4backend_rl/`](examples/03_heterogeneous_4backend_rl/README.md)** | High-concurrency 4-backend Clipped Grouped-GRPO across `fncall`, `container`, `microvm`, and `fullvm` (`36` concurrent stateful sandboxes + `12 fncall` per wave on `--edges 3`) with `idle_auto_pause_ms` RAM reclamation | `python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2` |
| **[`examples/04_harbor_4backend_rl/`](examples/04_harbor_4backend_rl/README.md)** | Zero-fork Harbor Framework (`stratabox_harbor:StrataBoxEnvironment` + `Verifier.verify()`) 4-backend concurrent RL waves and standalone `harbor run` task export | `python3 examples/04_harbor_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2` |
| **[`examples/05_frontier_27b_dapo_rl/`](examples/05_frontier_27b_dapo_rl/README.md)** | Frontier 27B 3-turn live self-debug + Dr.GRPO / DAPO across 4 backends with 2-cycle `idle_auto_pause_ms` (`92.02 GiB` reclaimed RAM) and `Avg@4` / `Pass@4` evaluation | `python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --mode dry-run --waves 1 --group-size 3 --eval-k 2` |

See [`examples/README.md`](examples/README.md) for the full learning path (CPU dry-run → local GPU GRPO → TRL integration) and verified empirical telemetry.

---

## Verification & Reproducible Benchmarks

### Multi-Node GCP Spot Cluster Burst Benchmarks

[`deploy/gcp-loadtest/`](deploy/gcp-loadtest/README.md) automates multi-node GCP Spot nested-KVM provisioning (`4 × n2-standard-32` Local NVMe or `10 × n2-standard-16` scale-out), custom `15.75 MiB` `7.0.0-stratabox-microvm` kernel deployment ([`deploy/firecracker-kernel/`](deploy/firecracker-kernel/build-vmlinux.sh)), 2-second Prometheus + `node_exporter` scraping, and progressive burst stress testing across `FnCall`, `Container`, `MicroVm`, and `FullVm` (full methodology and step progression tables in [`docs/gcp_loadtest_report.md`](docs/gcp_loadtest_report.md)):

```bash
# Optional: build the reproducible 15.75 MiB slim Firecracker guest kernel (46 built-in drivers, 0 .ko modules)
./deploy/firecracker-kernel/build-vmlinux.sh --install

# Provision GCP Spot nested-KVM fleet, roll out binaries + slim kernel, execute burst suite, and tear down
cd deploy/gcp-loadtest
cp config.env.example config.env          # Set GCP_PROJECT (and optional EDGE_COUNT / EDGE_MACHINE_TYPE)
./01-provision-gcp.sh
./02-build-and-deploy.sh
./03-run-loadtest.sh --profile smoke      # Or --profile medium / max (writes results/<run_id>/report.md)
./99-teardown-gcp.sh -y
```

### Unit, Kernel Integration & Red-Team E2E Suites

```bash
# Run all Rust workspace unit and Linux kernel integration tests
# (covers FUSE on-demand EROFS, CoW block snapshots, static musl agent, OCI import, virtio-pmem DAX, DAMON, eBPF, AppArmor/Landlock v8, etc.)
cargo test --locked --workspace

# Run full multi-process cluster E2E tests (including control-plane SIGKILL recovery & red-team security suite)
# Requires `stratabox[dev]` installed from stratabox/stratabox-sdk-python
pytest -v tests/e2e/

# SDK unit, mock-HTTP, and live cluster tests live in each standalone SDK repository:
#   stratabox-sdk-rust:   cargo test  (&& cargo test --test live_cluster -- --ignored)
#   stratabox-sdk-python: pytest -v tests
#   stratabox-sdk-go:     go test -race -v ./...
#   stratabox-sdk-js:     npm test    (&& npm run test:live)
```

### Local Functional & Ablation Runner (`stratabox-daemon bench`)

For single-host development and kernel subsystem ablation checks without provisioning cloud VMs, `stratabox-daemon bench` exercises on-demand 256 KiB `/dev/fuse` EROFS paging (`meta.erofs` zero-remote-read `stat()`), composable `Base + Workspace + Toolkit` mount deduplication, shared page-cache PSS & `pause()` reclamation, and `SCHED_IDLE + PR_SCHED_CORE` SMT core scheduling:

```bash
./target/release/stratabox-daemon bench \
  --output /var/tmp/stratabox-bench.md \
  --json-out /var/tmp/stratabox-bench.json
```

---

## Engineering Scope & Production Architecture Notes

StrataBox runs out of the box on single bare-metal `x86_64` / `aarch64` workstations and multi-node clusters with zero external middleware dependencies, while exposing clean cloud-scale extension points:

- **Cloud & Shared Storage Stack (`3FS` / `hf://` / S3 HTTP `Range` + `85%->70%` L2 Evictor)**: StrataBox supports shared POSIX/RDMA directories (`--shared-3fs-dir`), zero-config Hugging Face Hub datasets (`STRATABOX_REMOTE_URI="hf://datasets/<org>/<repo>"` + `HF_ENDPOINT`, exported via `stratabox layer publish-dir` in a contiguous 5-file `data.blob` layout with zero `chunk_*.bin` files), generic `http(s)://` endpoints, and native AWS SigV4 **S3 HTTP `Range: bytes=offset-end` (`206 Partial Content`)** (`STRATABOX_S3_*`) for 256 KiB on-demand chunk fetching, paired with singleflight **Auto OCI-to-EROFS Remote Cache** conversion, split `meta.erofs` metadata prefetching, `/dev/fuse` (`fuse.stratabox`) paging, and a refcount-pinned **`85% -> 70%` high/low watermark L2 LRU evictor** (`L2ChunkEvictor`). Cross-node VM snapshots (`SEEK_DATA`/`SEEK_HOLE` 256 KiB sparse chunks) boot the 1st cold-node clone instantly over **`UFFD`** while background-materializing sparse `vm.mem` so 2nd..Nth clones share host Page Cache via **`file` (`MAP_PRIVATE`)**. VM writable CoW disks run on native **OverlayBD (`ZFile` + `LSM-Tree` + WAL `ActiveRwLayer`) + `ublk` (`io_uring` / `LoopFuse`)**, with built-in Prometheus `/metrics` telemetry across L2 chunk paging, `ublk`/OverlayBD block I/O (`stratabox_storage_block_*`, `stratabox_storage_overlaybd_*`), and UFFD demand paging (`stratabox_uffd_*`).
- **Zero-State Data Plane, Embedded SQLite WAL `IAM` & Direct-Edge Streaming**: `ApiServer`, `Watcher`, and `PlacementEngine` hold zero per-sandbox state (`resting_sandbox_state_len() == 0`), forwarding `/files/raw` & `/files/tar_stream` with $O(1)$-memory zero-copy streaming, issuing short-lived **Direct-Edge HMAC-SHA256 Transfer Tickets** (`x-stratabox-transfer-ticket`), and routing wildcard subdomain Preview URLs (`https://{port}-{sandbox_id}.{preview_domain}`) in $O(1)$. `IamService` pairs $O(1)$ SHA-256 `DashMap` hot-path auth with write-through **embedded SQLite WAL** durability (`STRATABOX_IAM_DB_PATH`, defaulting to `{state_dir}/iam.sqlite3`); multi-master active-active control-plane deployments can extend `IamStore` to shared PostgreSQL HA.
- **Multi-Arch (`x86_64` + `aarch64`), Global eBPF & Live `EdgeDaemon` Hot Upgrade**: StrataBox natively supports `x86_64` and `aarch64` (Grace / Graviton4 / Apple Silicon Linux VMs), programs container networking via pure-Rust `AF_NETLINK` + **1 global pair of cgroup v2 eBPF programs** (`connect4`/`connect6` + `udp4`/`udp6` over `BPF_MAP_TYPE_HASH_OF_MAPS`, zero per-sandbox `BPF_PROG_LOAD`), and supports `containerd-shim`-style live `EdgeDaemon` hot upgrades (`preserve_sandboxes_on_shutdown` + `recover_on_startup` over atomic `state.json`).

---

## Documentation

- [StrataBox Website](https://stratabox.github.io/) — Interactive architecture explorer, backend comparison, and benchmark showcase
- [`examples/README.md`](examples/README.md) — Runnable Quickstart (`stratabox` Async/Sync), Multi-Turn SWE RL, High-Concurrency 4-Backend Native & Harbor RL, and Frontier 27B 3-Turn DAPO example index
- [`integrations/harbor/README.md`](integrations/harbor/README.md) — Zero-fork Harbor Framework (`stratabox-harbor`) integration across all 4 backends
- [`integrations/verl/README.md`](integrations/verl/README.md) — Official ByteDance `verl` / Ray / OpenRLHF / slime multi-turn RL adapter (`stratabox-verl`, `branch_trajectory` via `sandbox.fork`, L7 anti-contamination)
- [`docs/paper_spec.md`](docs/paper_spec.md) — Architectural breakdown, production parameters, and verification specification for `arXiv:2609.22978`
- [`docs/architecture.md`](docs/architecture.md) — Host kernel & virtualization requirements, workspace crate architecture, REST route contracts, and binary RPC framing
- [`docs/env_report.md`](docs/env_report.md) — Linux host kernel & runtime capability reference (namespaces, EROFS/OverlayFS, cgroups v2, LSMs/Seccomp/Landlock, KVM, and reference hardware)
- [`docs/firecracker_notes.md`](docs/firecracker_notes.md) — Firecracker `v1.18+` direct kernel boot, protocol & `vsock` UDS socket implementation notes, and snapshot restore
- [`docs/ops/README.md`](docs/ops/README.md) — Production cluster topology, host provisioning, storage lifecycle, observability, and Kubernetes deployment runbooks
- [`docs/gcp_loadtest_report.md`](docs/gcp_loadtest_report.md) — 10-Edge GCP Spot multi-node scale-out & burst stress report (`56,104 QPS` `FnCall`, `40,000` live containers, `4,535` cloned MicroVMs, `1,600` FullVMs; toolkit in [`deploy/gcp-loadtest/`](deploy/gcp-loadtest/README.md))
- [`docs/gcp_hf_rl_replay_report.md`](docs/gcp_hf_rl_replay_report.md) — Multi-track Hugging Face RL trajectory replay report across 9 public datasets and 24 Docker Hub OCI -> EROFS environments (`1,127 QPS` `FnCall` judge, `1,024` live `SWE-smith` containers at `42.0 MiB`/sandbox, `160/160` zero-wake `SYS_openat2` frozen diff reads, `3.12%` 256 KiB `EROFS+FUSE` sparse paging, `400` cloned `MicroVm`s, and `live-kbench` `FullVm` panic isolation; toolkit in [`deploy/gcp-hf-replay/`](deploy/gcp-hf-replay/README.md))
- [`CONTRIBUTING.md`](CONTRIBUTING.md) & [`SECURITY.md`](SECURITY.md) — Contributor workflow, verification commands, and security disclosure policy

---

## Citation

If StrataBox is useful in your systems research or agentic training infrastructure, please consider citing the foundational technical report that inspired its architecture:

```bibtex
@techreport{huang2026dsec,
  title       = {DeepSeek Elastic Compute (DSec): A Sandbox Infrastructure for Effective Agentic Training at Scale},
  author      = {Huang, Jialiang and Tang, Hongxuan and Chen, Jingchang and Liu, Yuxuan and Chen, Yixiao and Cheng, Yuan and Tao, Yi and Zhou, Jingli and Chen, Yupeng and Chen, Haoyu and others},
  institution = {DeepSeek-AI and Tsinghua University},
  year        = {2026},
  number      = {arXiv:2609.22978},
  url         = {https://arxiv.org/abs/2609.22978}
}
```

---

## License

Licensed under either of

- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))
- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository by you shall be dual-licensed as above, without any additional terms or conditions.
