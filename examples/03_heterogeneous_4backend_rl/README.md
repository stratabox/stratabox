# High-Concurrency Heterogeneous 4-Backend RL on StrataBox

[English](README.md) | [简体中文](README_CN.md) | [Back to Examples Index](../README.md)

**High-Concurrency 4-Backend Wave / Clipped Grouped-GRPO** reinforcement learning example built on the **StrataBox** Python SDK (`stratabox`).

Executes **all 12 heterogeneous training tasks concurrently in every wave (`G=4` → `48` trajectories/wave, `36` stateful sandboxes simultaneously)** across a 3-edge StrataBox cluster (`48` vCPU): stateless `FnCall` warm Python slots, EROFS-backed `Container` sandboxes, Firecracker `MicroVM`s, and QEMU KVM `FullVM`s. All four tiers share a normalized `[0.00, 1.30]` reward scale, isolation verification gates, concurrent `idle_auto_pause_ms` memory reclamation during batched GPU decode, `ExecResult.auto_resume_ms` wake telemetry, and per-wave `fsync` WAL persistence.

Run the concurrent 4-backend wave on a CPU-only host with `--mode dry-run` (no PyTorch or GPU required), verify all 16 tasks with `--oracle-preflight`, or train **`Qwen/Qwen3.5-9B`** (BF16 on A100-40GB, automatic 4-bit NF4 QLoRA on smaller GPUs) with `--mode local-gpu`.

> For the same 16-task 4-tier benchmark driven through the **Harbor Framework** (`stratabox_harbor:StrataBoxEnvironment` + `Verifier.verify()`), see [`../04_harbor_4backend_rl/README.md`](../04_harbor_4backend_rl/README.md).
>
> For **27B+ models (`Qwen/Qwen3.8-27B`)**, see [`../05_frontier_27b_dapo_rl/README.md`](../05_frontier_27b_dapo_rl/README.md) (12-task Frontier suite with 3-Turn self-debugging and Dr.GRPO + DAPO updates).

---

## Directory Layout

| File | Purpose |
| :--- | :--- |
| [`tasks.py`](tasks.py) (`_het_tasks_*.py`) | Shared 16-task 4-tier benchmark spec (3 train + 1 holdout per backend), `BACKEND_POLICIES` routing contract, reference `oracle_solution`s, isolation-checking `verify_py` harnesses, normalized `[0.00, 1.30]` `compute_unified_reward()`, `FnCall` syntax pre-gate payload builder, and `materialize_harbor_tasks()` (also imported by `04_harbor_4backend_rl/`). |
| [`router_env.py`](router_env.py) (`_het_router_*.py`) | `HeterogeneousFourBackendEnv.rollout_concurrent_wave()` & `evaluate_concurrent()`, `open_stratabox_client()` (`stratabox.local_cluster(edges=3)` + `StrataBoxClient()`), immutable EROFS workspace layer upload, bounded concurrent boot/exec/verify across up to 36 stateful sandboxes, cross-tier `FnCall` syntax pre-gate, `ExecResult.auto_resume_ms` collection, and `fsync` `TrajectoryWAL`. |
| [`train_grpo.py`](train_grpo.py) (`_het_grpo_*.py`) | CLI entrypoint supporting `--mode dry-run` (CPU-only, no GPU/PyTorch), `--oracle-preflight` (16/16 verifier check), and `--mode local-gpu` (lazy-imports `torch`/`transformers`/`peft`, `AutoModelForCausalLM → ImageTextToText → MultimodalLM` fallback for Qwen3.5/Qwen3.8, VRAM-adaptive BF16 vs 4-bit NF4 QLoRA for 7B/9B/27B, OOM chunk-halving `generate_actions(max_batch_size=48)`, and Clipped Grouped-GRPO `update_from_grouped_trajectories()`). |

---

## High-Concurrency 3-Edge / 36-Sandbox / `batch=48` Architecture

```mermaid
flowchart LR
    W["Wave Orchestrator (train_grpo.py)<br/>12 Train Tasks × G=4 = 48 Trajectories / Wave<br/>Batched GPU Decode (T1 batch=36 · T2+T0 batch=48)"] --> C["3-Edge StrataBox Cluster<br/>local_cluster(edges=3) · 48 vCPU"]

    C -->|"Tier 0: 12 fncall trajs (1-turn)<br/>+ 48 concurrent Syntax Pre-Gates"| T0["FnCall Warm Pool<br/>Landlock RO · eBPF no-network<br/>QoS LS · Zero VM Boot"]
    C -->|"Tier 1: 12 live Containers (2-turn)<br/>3 SWE tasks × G=4"| T1["Container (Linux NS + EROFS)<br/>OverlayFS upperdir · 512 MiB<br/>idle_auto_pause_ms=1500 · QoS LS"]
    C -->|"Tier 2: 12 live MicroVMs (2-turn)<br/>3 Security tasks × G=4"| T2["Firecracker MicroVM (KVM + Jailer)<br/>Guest vmlinux (pci=off) · no-network<br/>Diff Snapshot + UFFD · 384 MiB · QoS LS"]
    C -->|"Tier 3: 12 live FullVMs (2-turn)<br/>3 SysAdmin tasks × G=4"| T3["QEMU FullVM (KVM q35)<br/>Writable /proc/sys &amp; tmpfs · 512 MiB<br/>QMP Snapshot · QoS BE"]

    T0 --> G["Clipped Grouped-GRPO Update<br/>Per-Task G-Way Norm · ppo_epochs=2<br/>clip_eps=0.2 · mini_batch_size=16 · micro_bs=1<br/>kl_beta=0.04 · Cosine LR + fsync WAL"]
    T1 --> G
    T2 --> G
    T3 --> G
```

### Tier Isolation Boundaries

| Tier | Backend | RL Domain (3 Train + 1 Holdout) | Runtime & Isolation Profile | Isolation Requirement |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | `fncall` | Algorithmic synthesis (`fn-weighted-schedule`, `fn-cron-next`, `fn-expr-eval`, `fn-holdout-semver-sort`) + cross-tier syntax pre-gate | Pre-warmed stateless Python pool, Landlock RO rootfs, eBPF `no-network`, no sandbox boot/teardown | Single-turn algorithmic grading and AST/`bash -n` pre-gating before waking stateful VMs. |
| **Tier 1** | `container` | Multi-file SWE bug-fixing (`ctr-ledger-txn`, `ctr-dag-topo`, `ctr-http-router`, `ctr-holdout-circuit-breaker`) | Shared host kernel, 6 Linux namespaces + cgroups v2 + Seccomp + AppArmor, immutable EROFS `workspace_layers`, cgroup auto-pause (`1500 ms`) | Persistent multi-file workspace trees with container-density rollout concurrency. |
| **Tier 2** | `microvm` | Adversarial security hardening (`mvm-tar-extract-guard`, `mvm-ast-expr-sandbox`, `mvm-subproc-rlimit-runner`, `mvm-holdout-ssrf-url-guard`) | Firecracker KVM + Jailer (`pivot_root`, `uid=65534`, Seccomp L2), dedicated guest kernel (`pci=off`), `no-network`, diff snapshot + UFFD wake (`1500 ms`) | Verifiers execute tar symlink/decompression payloads, MRO RCE payloads, `320 MB` memory allocations, and exponentiation DoS inputs inside hardware KVM boundaries. |
| **Tier 3** | `fullvm` | Full-OS / SysAdmin / daemon ops (`fvm-sysctl-net-remediate`, `fvm-logrotate-sighup`, `fvm-daemon-supervise`, `fvm-holdout-tmpfs-uds`) | QEMU KVM `q35` (`stratabox.fullvm=1`, `virtio-pmem` DAX, `virtio-balloon`), writable `/proc/sys`, `ip addr add`, `mount -t tmpfs -o noexec,nosuid,nodev`, QMP auto-pause (`2000 ms`) | Mutates kernel `sysctl` (`somaxconn`, `ip_local_port_range`, `vm.swappiness`, `pipe-max-size`), mounts restricted `tmpfs`, and supervises `SIGHUP` daemons. |

---

## Prerequisites

From the repository root:

```bash
# 1. Build StrataBox release binaries (`stratabox`, `stratabox-daemon`, static musl `stratabox-agent`)
make build

# 2. Install the Python SDK (`stratabox`)
pip install "git+https://github.com/stratabox/stratabox-sdk-python.git"
# Or from a sibling local checkout:
# pip install -e ../stratabox-sdk-python

# 3. (Optional — only needed for `--mode local-gpu`)
pip install -U torch transformers peft accelerate bitsandbytes
```

> **Host Requirements**: Linux `x86_64` with `CAP_SYS_ADMIN` / `root` for `EROFS`, `OverlayFS`, namespaces, and `cgroups v2`. Running `microvm` and `fullvm` additionally requires `/dev/kvm`, `firecracker`, and `qemu-system-x86_64`. On hosts without `/dev/kvm`, pass `--backends fncall,container` to run Tiers 0–1.

---

## Quick Start & CLI Usage

### 1. CPU-Only Concurrent 4-Backend Dry Run (No GPU / PyTorch Required)

Launches an ephemeral 3-edge cluster via `stratabox.local_cluster(edges=3)`, uploads immutable EROFS workspace layers, executes a concurrent wave across all 4 backends (`12 tasks × G=2 = 24` trajectories, `18` concurrent stateful sandboxes), exercises `FnCall` syntax pre-gate rejects and `idle_auto_pause_ms` freezes/wakes with `ExecResult.auto_resume_ms` telemetry, and writes `trajectories.jsonl`, `wave_metrics.jsonl`, and `summary_report.json`:

```bash
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \
  --mode dry-run \
  --waves 1 \
  --group-size 2 \
  --out-dir /tmp/stratabox-ex03-dry
```

On a host without `/dev/kvm`, restrict to the non-KVM backend subset:

```bash
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \
  --mode dry-run \
  --backends fncall,container \
  --waves 1 \
  --group-size 2 \
  --out-dir /tmp/stratabox-ex03-dry-nokvm
```

### 2. 16-Task 4-Backend Oracle Preflight

Verifies on live backends that every task's buggy baseline scores `< 1.0`, every reference oracle scores `1.0`, and Tier 2/3 guest isolation checks (`hypervisor`, `pci=off` + blocked egress, `stratabox.fullvm=1`) pass (`16/16`):

```bash
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --oracle-preflight
```

### 3. Local GPU Training — `Qwen/Qwen3.5-9B` on A100-40GB (BF16 LoRA, 320 Trajectories)

Runs 6 concurrent waves (`6 × 12 × 4 = 288` train trajectories + `16` pre-eval + `16` post-eval = **`320`** WAL-persisted trajectories, `36` concurrent stateful sandboxes per wave, `batch=48` decode, native BF16 on `>= 28 GiB` VRAM and automatic 4-bit NF4 QLoRA on `< 28 GiB` GPUs):

```bash
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \
  --mode local-gpu \
  --model Qwen/Qwen3.5-9B \
  --waves 6 \
  --group-size 4 \
  --edges 3 \
  --code-max-tokens 1024 \
  --max-len 2048 \
  --ppo-epochs 2 \
  --mini-batch-size 16 \
  --clip-eps 0.2 \
  --kl-beta 0.04 \
  --lr-max 1.5e-5 \
  --lr-min 2e-6 \
  --max-gen-batch-size 48 \
  --out-dir ./runs/qwen35_9b_hc_native \
  --save-adapter ./runs/qwen35_9b_hc_native/lora_adapter
```

> **Note**: Pass `--skip-eval` to skip pre/post concurrent evaluation, `--enable-thinking` to activate model thinking tags, or `--endpoint http://127.0.0.1:18080` (or export `STRATABOX_ENDPOINT` / `STRATABOX_TOKEN`) to target an existing cluster. For 27B+ models (`Qwen/Qwen3.8-27B`), see [`../05_frontier_27b_dapo_rl/README.md`](../05_frontier_27b_dapo_rl/README.md).

---

## Benchmark Results (`Qwen/Qwen3.5-9B` BF16 on A100-40GB)

End-to-end 6-wave run (**6 waves × 12 train tasks × `G=4` = `288` train trajectories + `16` pre-eval + `16` post-eval = `320` WAL-persisted trajectories**). **Sandbox-Side** infrastructure metrics and **Training-Side** RL metrics are reported separately.

### Run Overview

| Dimension | `Qwen/Qwen3.5-9B` (A100-40GB) |
| :--- | :--- |
| **GPU / Precision** | `NVIDIA A100-SXM4-40GB` (`39.49 GiB`), BF16 LoRA `r=16` (`16.80 GiB` alloc) |
| **Vocab / Thinking** | `248,320` vocab, `enable_thinking=false`, `use_qlora=false` |
| **Cluster & Concurrency** | `3` edges (48 vCPU), `36` stateful sandboxes + `12` `fncall` (`batch=48`, zero OOM) |
| **Token & GRPO Config** | `code_max_tokens=1024`, `max_len=2048`, `ppo_epochs=2`, `mini_batch_size=16`, `kl_beta=0.04`, `lr=1.5e-5→2e-6` |
| **Total Wall Time & WAL** | **`42.64 min`** · `320` trajectories saved |

---

### 1. Sandbox-Side Infrastructure Telemetry (StrataBox 3-Edge Fleet, 216 Training Stateful Sandboxes)

| Backend | Created | Avg Boot (`p95`) | Avg T1 Exec | Avg Verify | Avg Stop | PreGate Warm / Calls (`Rej`, Avg) | Auto-Pause / Resume | Reclaimed RAM | Isolation | Timeouts / Errors | Edge Balance (`e1/e2/e3`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **T0 `fncall`** | `0` | — | — | `250.08 ms` | — | `72/72` (`15`, `80.08 ms`) | `0P / 0R` | `0.00 MB` | `57/57` (`100%`) | `0 / 0` | stateless |
| **T1 `container`** | `72` | `462.38 ms` (`638.17 ms`) | `545.59 ms` | `611.52 ms` | `209.35 ms` | `72/72` (`7`, `81.24 ms`) | `141P / 134R` | `247.41 MB` | `65/65` (`100%`) | `0 / 0` | `24 / 23 / 25` |
| **T2 `microvm`** | `72` | `936.88 ms` (`1351.70 ms`) | `1390.69 ms` | `1768.11 ms` | `400.30 ms` | `72/72` (`14`, `73.26 ms`) | `142P / 128R` | `13,552.71 MB` | `58/58` (`100%`) | `0 / 0` | `22 / 29 / 21` |
| **T3 `fullvm`** | `72` | `1443.99 ms` (`1886.60 ms`) | `1034.48 ms` | `3615.54 ms` | `397.09 ms` | `24/72`* (`0`, `100.98 ms`) | `144P / 144R` | `36,096.22 MB` | `72/72` (`100%`) | `0 / 0` | `20 / 14 / 38` |
| **6-Wave Train Total** | **`216`** | **36-sbx wall: `2.97–3.46 s`** (avg `3.13 s`) | — | avg `13.63 s` | avg `0.44 s` | `240/288` (`36` rejects) | **`427P / 406R`** | **`48.73 GiB`** (`49,896.34 MB`) | **`252/252` (`100%`)** | **`0 / 0`** | **`0` leftover** |

- **Full-Cluster Fleet Total (`fleet_final`, including pre/post eval + teardown pauses)**: **`608` auto-pauses**, **`406` auto-resumes**, **`65.624 GiB` reclaimed RAM**, **`0` leaked sandboxes**.
- **Boot Consistency**: Concurrent 36-sandbox boot wall time went from `3,459.3 ms` (Wave 1) → `3,065.2 ms` (Wave 6).
- **12-Way QEMU FullVM QMP Pause/Resume Stress Verification**: Verified `v0.1.0` QMP connect-until-ready retry with 12 simultaneous QEMU FullVMs × 5 back-to-back auto-pause/auto-resume cycles (**`60/60` simultaneous resumes**, **`0` errors**, `303–333 ms` 12-way wall wake, `253–269 ms` per-VM avg wake, `13.18 GiB` reclaimed, `0` leftover).
- **Wake Telemetry**: [`router_env.py`](router_env.py) records wake latencies from `ExecResult.auto_resume_ms` on Turn-1 and verification executions.
- \*On `fullvm`, 1 of 3 tasks is Python (`24/24` warm Python pool hits) and 2 of 3 are Bash (`48` `bash -n` calls, which do not use the Python warm pool).

---

### 2. Training-Side RL Metrics (`Qwen/Qwen3.5-9B`, Clipped Grouped-GRPO)

| Wave | LR | Mean Reward | Train Wave Fix% | Train Wave Pass% | Active Groups | Opt Steps | Loss | KL | Clipped Frac | Max Seq Len | Truncated (`/48`) | GPU Gen + Upd |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **W1** | `1.50e-5` | `0.4496` | `10.4%` | `29.2%` | `9/12` | `6` | `-0.000788` | `0.000419` | `0.0015` | `1839` | `17` | `129.0s + 192.9s` |
| **W2** | `1.38e-5` | `0.4600` | `10.4%` | `31.2%` | `11/12` | `6` | `-0.000337` | `0.000585` | `0.0022` | `1774` | `13` | `130.4s + 229.1s` |
| **W3** | `1.05e-5` | `0.4729` | `14.6%` | `30.4%` | `12/12` | `6` | `-0.000370` | `0.000929` | `0.0015` | `1861` | `13` | `130.3s + 246.0s` |
| **W4** | `6.49e-6` | `0.4512` | `8.3%` | `29.6%` | `11/12` | `6` | `-0.000395` | `0.001002` | `0.0010` | `1776` | `14` | `130.3s + 232.9s` |
| **W5** | `3.24e-6` | `0.4335` | `6.2%` | `29.2%` | `11/12` | `6` | `-0.000270` | `0.001280` | `0.0013` | `1825` | `17` | `130.0s + 233.1s` |
| **W6** | `2.00e-6` | **`0.4940`** | **`14.6%`** | **`32.9%`** | `10/12` | `6` | `+0.000051` | `0.001182` | `0.0014` | `1777` | `12` | `130.6s + 214.2s` |

- **Deterministic Pre → Post Eval (9B)**:
  - **Train (12 tasks)**: Solve **`2/12 (16.7%) → 3/12 (25.0%)` (+8.3 pp)**, Avg Pass **`40.0% → 45.0%` (+5.0 pp)** (`fncall` pass `33.3% → 66.7%` with `fn-weighted-schedule` newly solved; `container` solve `33.3% → 66.7%` with `ctr-ledger-txn` newly solved and pass `53.3% → 66.7%`; `fullvm` pass `40.0% → 46.7%`; `microvm` pass `33.3% → 0.0%`).
  - **Holdout (4 tasks)**: Solve `2/4 (50.0%) → 0/4 (0.0%)`, Avg Pass `65.0% → 30.0%` (eval truncations cut `4/16 → 2/16`, while `86/288` (`29.9%`) training rollouts truncated at `code_max_tokens=1024`, primarily on `fncall` `47/72` and `microvm` `23/72`).
