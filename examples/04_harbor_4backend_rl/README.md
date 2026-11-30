# 4-Backend Harbor Agentic RL on StrataBox

[English](README.md) | [简体中文](README_CN.md)

4-backend heterogeneous agentic reinforcement learning example built on the Harbor Framework (`harbor-framework/harbor`) plugin [`stratabox_harbor:StrataBoxEnvironment`](../../integrations/harbor/README.md).

Each training wave runs concurrently across a 3-edge StrataBox cluster (`48 vCPU / 192 max_sandboxes`), starting `36` stateful Harbor environments (`12 container + 12 microvm + 12 fullvm`) and `12` stateless `fncall` environments (`48` rollouts per wave), decoding all `48` code patches in a single GPU batch (`batch=48`), and updating one shared LoRA policy with Clipped Grouped-GRPO:

| Tier | Backend | Domain | Isolation & Runtime | Role |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | `fncall` | Algorithmic Synthesis + Syntax Pre-Gate | Pre-warmed stateless container slot + warm Python worker, Landlock RO rootfs, eBPF `no-network` | Single-turn grading and `ast.parse` / `bash -n` pre-filtering across all tiers before waking stateful VMs |
| **Tier 1** | `container` | Multi-File SWE Bug-Fixing (2-turn) | Linux Namespaces + cgroups v2 + Landlock + Seccomp + AppArmor, EROFS `base:default` + task `workspace_layers` | Fast startup and high concurrency density for multi-file stateful repositories |
| **Tier 2** | `microvm` | Untrusted Input & Resource-Guard Hardening (2-turn) | Firecracker KVM + Jailer (`pci=off`), independent guest kernel, `no-network`, UFFD snapshot/resume | Isolates path-traversal/symlink tar archives, AST payloads, and memory/fork stress tests inside hardware VMs |
| **Tier 3** | `fullvm` | Full-OS / Kernel `sysctl` / Mount / Daemon Ops (2-turn) | QEMU KVM `q35` (`stratabox.fullvm=1`), writable `/proc/sys`, `mount -t tmpfs`, QMP snapshot/resume | Supports kernel sysctl writes, `tmpfs` mounts with `noexec,nosuid,nodev`, and daemon supervision via `SIGHUP`/UDS |

Task definitions (`12 train + 4 holdout`, 4 tasks per tier) are imported directly from [`examples/03_heterogeneous_4backend_rl/tasks.py`](../03_heterogeneous_4backend_rl/tasks.py). Pass `--mode dry-run` to exercise the Harbor 4-backend wave pipeline on CPU without PyTorch or a GPU.

---

## Wave Architecture

```mermaid
flowchart TB
    W["Wave Loop (6 Waves x 12 Tasks x G=4 = 48 Harbor Envs/Wave)"] --> HF["Harbor EnvironmentFactory\n(stratabox_harbor:StrataBoxEnvironment)"]

    subgraph C["3-Edge StrataBox Cluster (48 vCPU / 192 Sandbox Capacity)"]
        HF -->|"12 envs"| B0["Tier 0: FnCall Warm Pool\nStateless Slot + Warm Python"]
        HF -->|"12 live envs"| B1["Tier 1: Container\nNamespaces + EROFS Layers"]
        HF -->|"12 live envs"| B2["Tier 2: Firecracker MicroVM\nKVM + Jailer + UFFD Auto-Pause"]
        HF -->|"12 live envs"| B3["Tier 3: QEMU FullVM (q35)\nFull Kernel + QMP Auto-Pause"]
    end

    B1 & B2 & B3 -->|"Turn-1 batch=36\n140 tok + concurrent exec()"| G2["Combined GPU Decode\nbatch=48 (36 Turn-2 + 12 FnCall)\n36 Stateful Envs Auto-Pause & Reclaim RAM"]
    B0 --> G2

    G2 --> PG["Concurrent Tier-0 FnCall Pre-Gate\n(ast.parse / bash -n)"]
    PG -->|"Valid Patches"| VF["Concurrent Harbor Verifier.verify()\n+ download_file() Parity Check\n(Auto-Resume)"]
    PG -->|"Syntax Errors"| SKIP["Skip Verifier Wakeup\n(Reward Penalty Only)"]

    VF & SKIP --> GRPO["Clipped Grouped-GRPO Update\nPer-Task G-Way Norm | ppo_epochs=2\nclip_eps=0.2 | mini_batch=16 | micro_bs=1 | kl_beta=0.04"]
    GRPO --> WAL["TrajectoryWAL (fsync JSONL)\n+ summary_report.json"]
```

---

## Directory Layout

| File | Purpose |
| :--- | :--- |
| [`harbor_tasks.py`](harbor_tasks.py) | Bridge importing the shared 16-task 4-tier spec from [`../03_heterogeneous_4backend_rl/tasks.py`](../03_heterogeneous_4backend_rl/tasks.py), wrapping `materialize_harbor_tasks()`, and providing a CLI to export Harbor task directories and print `harbor run` commands. |
| [`harbor_env.py`](harbor_env.py) | Public `HarborFourBackendEnv` interface and re-exports, backed by [`_hbr_env_telemetry.py`](_hbr_env_telemetry.py) (`TrajectoryWAL`, `open_stratabox_cluster`, telemetry aggregators), [`_hbr_env_rollout.py`](_hbr_env_rollout.py) (`execute_rollout_wave`), [`_hbr_env_verify.py`](_hbr_env_verify.py) (Turn-1 execution and `Verifier` grading), and [`_hbr_env_preflight.py`](_hbr_env_preflight.py) (`run_harbor_oracle_preflight`). |
| [`train_grpo.py`](train_grpo.py) | CLI entry point supporting `--mode dry-run`, `--oracle-preflight`, and `--mode local-gpu`, backed by [`_hbr_grpo_dryrun.py`](_hbr_grpo_dryrun.py), [`_hbr_grpo_model.py`](_hbr_grpo_model.py), [`_hbr_grpo_engine.py`](_hbr_grpo_engine.py), and [`_hbr_grpo_runner.py`](_hbr_grpo_runner.py). |
| [`README.md`](README.md) / [`README_CN.md`](README_CN.md) | Architecture overview, Harbor CLI commands, training recipes, and benchmark metrics. |

---

## Prerequisites

1. **Build StrataBox release binaries** (from the repository root):
   ```bash
   make build
   ```
2. **Install the Python SDK (`stratabox`) and Harbor plugin (`stratabox-harbor`) into one Python 3.12 virtualenv**:
   ```bash
   uv venv --python 3.12 ./integrations/harbor/.venv
   uv pip install --python ./integrations/harbor/.venv/bin/python \
     -e ../stratabox-sdk-python \
     -e ./integrations/harbor
   ```
3. *(Optional, for `--mode local-gpu`)* Install PyTorch, Transformers, PEFT, and BitsAndBytes in the same environment:
   ```bash
   uv pip install -U --python ./integrations/harbor/.venv/bin/python \
     torch transformers peft accelerate bitsandbytes
   ```

> **Host Environment:** `microvm` and `fullvm` require `/dev/kvm`, `firecracker` (`v1.18+`), and `qemu-system-x86_64`. On hosts without `/dev/kvm`, pass `--backends fncall,container` to run Tier 0 and Tier 1.

---

## Quick Start

### 1. CPU-Only Wave Dry Run

Launches an ephemeral 3-edge cluster via `stratabox.local_cluster(edges=3)`, stages EROFS workspace layers, executes a concurrent multi-task Harbor wave (`12 tasks x G=2 = 24` Harbor environments across all 4 tiers), exercises the `FnCall` syntax pre-gate, Harbor `Verifier.verify()`, grouped advantage normalization, and writes WAL logs (`trajectories.jsonl`, `wave_metrics.jsonl`, `summary_report.json`):

```bash
./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/train_grpo.py \
  --mode dry-run \
  --waves 1 \
  --group-size 2 \
  --out-dir /tmp/harbor-4b-dry-run
```

> **Inspecting `idle_auto_pause_ms` on CPU:** Add `--simulated-think-sec 2.0 --idle-auto-pause-ms 1000` so stateful `container` / `microvm` / `fullvm` Harbor environments pause and reclaim host memory during the simulated decode window, then auto-resume on `Verifier.verify()`.

### 2. 16/16 Harbor Oracle Preflight

Verifies that every task's buggy baseline scores `< 1.0`, every oracle solution scores `1.0` through Harbor's `Verifier.verify()` with backend isolation checks (`firecracker_kvm_no_network_ok` / `qemu_fullvm_kernel_ok`), and `download_file("/logs/verifier/reward.txt", ...)` matches `reward.json`:

```bash
./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/train_grpo.py \
  --oracle-preflight
```

### 3. Export Harbor Tasks & Run Standalone `harbor run` CLI

Export all 16 tasks (`task.toml`, `instruction.md`, `environment/`, `solution/solve.sh`, `tests/test.sh`) and print CLI commands per tier:

```bash
./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/harbor_tasks.py \
  --export-dir /tmp/stratabox-harbor-tasks
```

With a running StrataBox cluster (`./target/release/stratabox-daemon cluster --listen 127.0.0.1:18080 --edges 3`):

```bash
export STRATABOX_ENDPOINT=http://127.0.0.1:18080
export STRATABOX_TOKEN=stratabox-root-token

# Tier 0: FnCall (stateless warm Python slot)
./integrations/harbor/.venv/bin/harbor run \
  -p /tmp/stratabox-harbor-tasks/fn-weighted-schedule \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=fncall \
  --ek fncall_use_warm_python=true

# Tier 1: Container (Linux namespaces + EROFS)
./integrations/harbor/.venv/bin/harbor run \
  -p /tmp/stratabox-harbor-tasks/ctr-ledger-txn \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=container \
  --ek base_layer=base:default \
  --ek idle_auto_pause_ms=5000

# Tier 2: Firecracker MicroVM (KVM + Jailer + no-network)
./integrations/harbor/.venv/bin/harbor run \
  -p /tmp/stratabox-harbor-tasks/mvm-tar-extract-guard \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=microvm \
  --ek base_layer=base:default \
  --ek idle_auto_pause_ms=5000

# Tier 3: QEMU FullVM (Linux kernel + writable /proc/sys)
./integrations/harbor/.venv/bin/harbor run \
  -p /tmp/stratabox-harbor-tasks/fvm-sysctl-net-remediate \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=fullvm \
  --ek base_layer=base:default \
  --ek idle_auto_pause_ms=5000
```

> Exported `solution/solve.sh` scripts include an auxiliary-file fallback so standalone `harbor run -p ... -a oracle` commands work even before EROFS `workspace_layers` are uploaded.

### 4. GPU Training (`--mode local-gpu`, `Qwen/Qwen3.5-9B` BF16 on A100-40GB)

Runs Pre-RL concurrent 16-task eval (`batch=16`), 6 waves (`6 x 48 = 288` train trajectories, `36` concurrent stateful Harbor environments/wave), and Post-RL concurrent 16-task eval (`320` total WAL trajectories):

```bash
./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/train_grpo.py \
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
  --out-dir ./runs/harbor_hc_9b \
  --save-adapter ./runs/harbor_hc_9b/lora_adapter
```

Pass `--endpoint http://127.0.0.1:18080` (or `STRATABOX_ENDPOINT`) to attach to an existing StrataBox cluster, or `--skip-eval` to skip Pre-RL / Post-RL greedy evaluation sweeps. For 27B+ models (`Qwen/Qwen3.8-27B`), see [`../05_frontier_27b_dapo_rl/README.md`](../05_frontier_27b_dapo_rl/README.md).

---

## Benchmark Results (`Qwen/Qwen3.5-9B` BF16 on A100-40GB)

End-to-end 6-wave run (`NVIDIA A100-SXM4-40GB`, `39.49 GiB` VRAM, BF16 `16.80 GiB` allocated, `3` StrataBox edges, `36` concurrent stateful Harbor `StrataBoxEnvironment`s + `12` `fncall` envs per wave, `320` WAL trajectories in `44.43 min`).

### 1. Sandbox Metrics

| Metric | Result | Notes |
| :--- | :--- | :--- |
| **Total Wall Time / Saved Trajectories** | **`44.43 min`** / **`320` trajs** | 16 Pre-RL eval + `6 x 48` train + 16 Post-RL eval |
| **Timeouts / Sandbox Errors** | **`0` timeouts / `0` errors** | Across all 4 tiers and all 320 trajectories |
| **Leftover Sandboxes** | **`0`** | Clean teardown after every wave and eval sweep |
| **Isolation Checks** | **`245 / 245` (100%)** | `53/53` fncall, `67/67` container, `55/55` microvm, `70/70` fullvm |
| **Concurrent `Start48` Wall Time (Waves 1–6)** | **`~3.15 s`** (`3056–3258 ms`) | 48 Harbor envs (36 Container/MicroVM/FullVM) started concurrently |
| **Concurrent `Stop48` Wall Time (Waves 1–6)** | **`~0.44 s`** (`380–491 ms`) | 48 Harbor envs deleted concurrently |
| **Fleet Auto-Pause / Auto-Resume** | **`602` P / `400` R** | Triggered during `batch=48` GPU decoding |
| **Host RAM Reclaimed (`idle_auto_pause_ms`)** | **`64.82 GiB`** (`64.817 GiB`) | `~8.1–8.3 GiB` reclaimed per wave across stateful sandboxes |
| **Tier-0 `FnCall` Syntax Pre-Gate** | **`287` calls / `42` rejected** | `239` warm hits; syntax errors rejected before waking paused VMs |

Per-backend train-wave breakdown (`72` train trajectories / `72` Harbor environments per tier):

| Backend | Avg Start | P95 Start | Avg T1 Exec | Avg Harbor Verify | Avg Stop | Auto-Pause / Resume | Reclaimed RAM | Isolation | Timeouts / Err |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`fncall`** | `0.45 ms` | `3.33 ms` | — | `874.10 ms` | `0.16 ms` | `0 / 0` | `0.00 MiB` | `53/53` | `0 / 0` |
| **`container`** | `916.92 ms` | `1070.05 ms` | `550.61 ms` | `754.23 ms` | `261.46 ms` | `138 / 133` | `273.65 MiB` | `67/67` | `0 / 0` |
| **`microvm`** | `947.43 ms` | `1412.14 ms` | `1378.20 ms` | `1379.58 ms` | `396.87 ms` | `144 / 127` | `13,635.75 MiB` | `55/55` | `0 / 0` |
| **`fullvm`** | `1490.25 ms` | `2037.50 ms` | `1069.17 ms` | `3837.49 ms` | `398.64 ms` | `142 / 140` | `35,710.09 MiB` | `70/70` | `0 / 0` |

### 2. Training Metrics

| Evaluation Split / Metric | Pre-RL Baseline | Post-RL (6 Waves) | Delta |
| :--- | ---: | ---: | ---: |
| **Train-12 Full Fix Rate** | **`2 / 12` (`16.7%`)** | **`4 / 12` (`33.3%`)** | **`+16.6 pp`** (2.0x) |
| **Train-12 Mean Test Pass Rate** | **`41.7%`** | **`55.0%`** | **`+13.3 pp`** |
| **Holdout-4 Full Fix Rate** | `2 / 4` (`50.0%`) | `1 / 4` (`25.0%`) | `-25.0 pp` |
| **Holdout-4 Mean Test Pass Rate** | `65.0%` | `55.0%` | `-10.0 pp` |
| **Combined 16-Task Eval Truncation** | **`4 / 16`** (`3` train + `1` holdout) | **`1 / 16`** (`1` train + `0` holdout) | **`-75%`** (`-3` tasks) |
| **Effective Decode Batch (`batch=48`)** | `48` | `48` (all 6 waves) | `0` OOM chunk halvings |
| **Clipped GRPO KL / Clipped Frac** | `0.000363` / `0.26%` (W1) | `0.001466` / `0.12%` (W6) | `max KL = 0.002400` |

Per-tier Train-12 progression:
- **`fncall`**: Fix `1/3 (33.3%) -> 2/3 (66.7%)`, Pass `33.3% -> 80.0%` (`+46.7 pp`). Both `fn-weighted-schedule` and `fn-expr-eval` converged from `1024`-token truncated outputs to `441`/`488`-token full solves.
- **`container`**: Fix `1/3 (33.3%) -> 1/3 (33.3%)`, Pass `53.3% -> 53.3%`.
- **`microvm`**: Fix `0/3 (0.0%) -> 1/3 (33.3%)`, Pass `33.3% -> 40.0%` (`mvm-tar-extract-guard` improved `0.8 -> 1.0`).
- **`fullvm`**: Fix `0/3 (0.0%) -> 0/3 (0.0%)`, Pass `46.7% -> 46.7%` (`fvm-sysctl-net-remediate` improved `0.6 -> 0.8`).

### 3. Comparison vs. Native SDK (Example 03)

On the same hardware and hyperparameters (`A100-SXM4-40GB`, `Qwen/Qwen3.5-9B`, `3` edges, `6` waves, `320` trajectories):
- **Native SDK ([Example 03](../03_heterogeneous_4backend_rl/README.md))**: `42.64 min`, `0` timeouts / `0` errors, `608` P / `406` R, `65.62 GiB` reclaimed, Train Fix `16.7% -> 25.0%` (`Pass 40.0% -> 45.0%`).
- **Harbor Plugin (Example 04)**: `44.43 min`, `0` timeouts / `0` errors, `602` P / `400` R, `64.82 GiB` reclaimed, Train Fix `16.7% -> 33.3%` (`Pass 41.7% -> 55.0%`).

Running through Harbor's `EnvironmentFactory` + `TrialPaths` + `Verifier.verify()` + `download_file` adds `+1.79 min` (`+4.2%`) across 320 trajectories.

---

## Implementation Notes

1. **Numeric `reward.json` Schema + `verifier_meta.json`**:
   - Harbor's `Verifier._parse_reward_json()` requires every value in `/logs/verifier/reward.json` to be an `int` or `float`. `tests/test.sh` writes numeric metrics (`reward`, `raw_pass_ratio`, `passed`, `total`, `all_passed`, `isolation_ok`, `err_code`) to `reward.json` and scalar `reward.txt`, and writes string diagnostics (`isolation_note`, `details`) to `verifier_meta.json`.
2. **`default_exec_timeout_sec` Sizing for `Verifier.verify()`**:
   - Harbor's `Verifier.verify()` calls `environment.exec(test_command)` with `timeout_sec=None`, falling back to `StrataBoxEnvironment`'s `default_exec_timeout_sec`. `create_routed_env()` sets `default_exec_timeout_sec = max(exec_timeout_sec, verifier_timeout_sec) + 8` so MicroVM and FullVM verifiers have headroom for auto-resume and execution.
3. **`idle_auto_pause_ms` During Batched Decoding**:
   - During `batch=48` GPU decoding, StrataBox edges freeze containers, snapshot Firecracker MicroVMs (UFFD), and suspend QEMU FullVMs (QMP), reclaiming `~8.3 GiB` per wave and auto-resuming on `Verifier.verify()`.
4. **Tier-0 `FnCall` Syntax Pre-Gate**:
   - Patches failing `ast.parse` or `bash -n` are rejected via Tier-0 `FnCall` without waking paused MicroVMs/FullVMs.
5. **Backend Isolation Verification & `[0.00, 1.30]` Reward Scale**:
   - Tier 2 (`microvm`) checks `/proc/cpuinfo` `hypervisor`, `/proc/cmdline` `stratabox.layers=` + `pci=off`, and blocked egress to `1.1.1.1:443`. Tier 3 (`fullvm`) checks `hypervisor` + `stratabox.fullvm=1` along with kernel, mount, and daemon state.
