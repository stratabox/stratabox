# StrataBox Examples & Tutorials

**Runnable, end-to-end tutorials covering StrataBox's Python SDK (`stratabox`), composable `EROFS` layers, automatic idle memory reclamation, Firecracker MicroVMs, QEMU FullVMs, multi-turn SWE Agentic RL (GRPO + TRL), High-Concurrency 36-Sandbox / `batch=48` 4-Backend Clipped Grouped-GRPO, Harbor Framework integration, and Frontier 27B 3-Turn Iterative Self-Debug + Dr.GRPO / DAPO RL.**

[English](README.md) | [简体中文](README_CN.md) | [Back to StrataBox README](../README.md)

---

## Overview

Every example in this directory runs **out of the box in self-contained mode**: if `--endpoint` / `STRATABOX_ENDPOINT` is not provided, each script locates `./target/release/stratabox-daemon` (or `PATH` / `STRATABOX_DAEMON_BIN`), launches an ephemeral local multi-edge StrataBox cluster via `stratabox.local_cluster()`, executes the full workflow, and tears down all processes, mounts, and temp directories cleanly on exit.

| Example | StrataBox Capabilities Demonstrated | Prerequisites | Exact Run Commands |
| :--- | :--- | :--- | :--- |
| **[`01_quickstart/`](01_quickstart/README.md)**<br/>Quickstart & DX Showcase | • Stateless `< 5 ms` `FnCall` warm Python pool (`use_warm_python=True`)<br/>• Direct HTTP `EROFS` layer lifecycle (`upload_layer`, `layer_exists`, `list_layers`, `delete_layer`)<br/>• Unified `StrataBoxSandboxRunArgs` & direct `async with client.run_sandbox(...)` (zero double `await`)<br/>• One-flag backend switch (`Container` ↔ `MicroVM` via `--microvm`)<br/>• Batch `write_files` + `upload_tar` + OverlayFS `list_modified_files()` audit<br/>• `idle_auto_pause_ms` automatic freeze & transparent wake<br/>• Fleet `list_sandboxes` + `stop_project_sandboxes`<br/>• Event-loop-safe `SyncStrataBoxClient`, `SyncSandbox`, & `SyncSandboxGroup` | Built `stratabox-daemon` & `stratabox-agent` + `stratabox` (`httpx`)<br/>*(optional: `/dev/kvm` + `firecracker` for `--microvm`)* | `python3 examples/01_quickstart/quickstart_async.py`<br/>`python3 examples/01_quickstart/quickstart_async.py --microvm`<br/>`python3 examples/01_quickstart/quickstart_sync.py` |
| **[`02_multiturn_swe_rl/`](02_multiturn_swe_rl/README.md)**<br/>Multi-Turn SWE Agentic RL | • 14-repo SWE bug-fixing benchmark (10 train + 4 unseen holdout) + isolated `TOOLKIT` verifier<br/>• Parallel `SandboxGroup` rollout with `idle_auto_pause_ms` during LLM inference<br/>• Turn-1 `<bash>` exploration (`session_id`, `timeout`, `max_output_bytes`, `idempotency_key`)<br/>• Two-stage verification funnel: `FnCall` warm Python AST gate → `write_files` → `update_network_rules` eBPF/nftables lockdown → `python3 -I` isolated verifier → `list_modified_files()` audit<br/>• Crash-safe `fsync` `TrajectoryWAL` (`trajectories.jsonl` + `step_metrics.jsonl`)<br/>• Action-Masked Multi-Turn GRPO (PyTorch + PEFT LoRA) & HuggingFace TRL `SyncStrataBoxClient` callback | CPU dry-run & TRL self-test: `stratabox` only (zero GPU)<br/>`--mode local-gpu`: `torch`, `transformers`, `peft`, `accelerate`, `bitsandbytes` | `python3 examples/02_multiturn_swe_rl/train_grpo.py --mode dry-run --steps 3 --group-size 2`<br/>`python3 examples/02_multiturn_swe_rl/train_grpo.py --mode local-gpu --model Qwen/Qwen3.5-9B --steps 160 --group-size 4`<br/>`python3 examples/02_multiturn_swe_rl/trl_sync_reward.py` |
| **[`03_heterogeneous_4backend_rl/`](03_heterogeneous_4backend_rl/README.md)**<br/>High-Concurrency 4-Backend Native RL | • 16-task 4-tier benchmark (3 train + 1 holdout per tier) routing across **`fncall`**, **`container`**, **`microvm`** (Firecracker KVM), and **`fullvm`** (QEMU KVM `q35`)<br/>• **High-Concurrency 3-Edge / 36-Sandbox / `batch=48` Waves**: `stratabox.local_cluster(edges=3)` runs all 12 train tasks × `G=4` concurrently per wave (`36` live stateful sandboxes + `12 fncall`) with OOM-safe chunk-halving batched GPU decode<br/>• **Clipped Grouped-GRPO**: per-task G-way advantage normalization, `ppo_epochs=2`, `clip_eps=0.2`, `mini_batch_size=16`, `micro_bs=1`, `kl_beta=0.04`, cosine wave LR (calibrated for **`Qwen/Qwen3.5-9B`**)<br/>• Cross-tier `FnCall` syntax pre-gate, simultaneous `idle_auto_pause_ms` RAM reclamation, `ExecResult.auto_resume_ms` telemetry, `--oracle-preflight`, `--backends` subset selector, and `fsync` `TrajectoryWAL` (`wave_metrics.jsonl`) | CPU dry-run & preflight: `stratabox` only<br/>*(`/dev/kvm`, `firecracker`, `qemu-system-x86_64` for `microvm`/`fullvm`; or `--backends fncall,container`)*<br/>`--mode local-gpu`: `torch`, `transformers`, `peft`, `accelerate`, `bitsandbytes` | `python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2`<br/>`python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --oracle-preflight`<br/>`python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode local-gpu --model Qwen/Qwen3.5-9B --waves 6 --group-size 4 --edges 3 --code-max-tokens 1024 --max-len 2048` |
| **[`04_harbor_4backend_rl/`](04_harbor_4backend_rl/README.md)**<br/>High-Concurrency 4-Backend Harbor RL | • Identical 16-task 4-tier benchmark materialized as standard Harbor task dirs (`task.toml`, `instruction.md`, `solution/solve.sh`, `tests/test.sh` with numeric `reward.json`)<br/>• Zero-fork **High-Concurrency 36-Harbor-Env / `batch=48` Waves** via `EnvironmentFactory.create_environment_from_import_path("stratabox_harbor:StrataBoxEnvironment")` + real Harbor `Verifier.verify()` + `download_file()` parity across all 4 backends on `--edges 3`<br/>• Runnable `harbor run -p ... -a oracle -e stratabox_harbor:StrataBoxEnvironment` CLI workflows for every tier<br/>• Unified `--mode dry-run`, `--oracle-preflight`, and `--mode local-gpu` Clipped Grouped-GRPO trainer (`Qwen/Qwen3.5-9B`) with `TrajectoryWAL` | `stratabox` + `stratabox-harbor` (`integrations/harbor`)<br/>*(optional: `/dev/kvm` + `firecracker` + `qemu-system-x86_64`, or `--backends fncall,container`)*<br/>`--mode local-gpu`: `torch`, `transformers`, `peft`, `accelerate`, `bitsandbytes` | `python3 examples/04_harbor_4backend_rl/harbor_tasks.py --export-dir /tmp/stratabox-harbor-tasks`<br/>`harbor run -p /tmp/stratabox-harbor-tasks/fn-weighted-schedule -a oracle -e stratabox_harbor:StrataBoxEnvironment --ek backend=fncall`<br/>`python3 examples/04_harbor_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2`<br/>`python3 examples/04_harbor_4backend_rl/train_grpo.py --oracle-preflight`<br/>`python3 examples/04_harbor_4backend_rl/train_grpo.py --mode local-gpu --model Qwen/Qwen3.5-9B --waves 6 --group-size 4 --edges 3 --code-max-tokens 1024 --max-len 2048` |
| **[`05_frontier_27b_dapo_rl/`](05_frontier_27b_dapo_rl/README.md)**<br/>Frontier 27B 3-Turn Self-Debug + Dr.GRPO / DAPO | • 12-task Frontier 27B hard 4-backend suite (8 train + 4 holdout: MVCC+SSI, Raft Fig. 2/8, B+ Tree, Segmented CRC32 WAL, Firecracker security, QEMU Linux VIP policy routing & `tmpfs`/`SIGHUP` UDS ops)<br/>• **True 3-Turn Live Self-Debug** driving **2-Cycle `idle_auto_pause_ms`** across 36 concurrent live stateful sandboxes (`batch=48`, `948` auto-pauses, **`92.023 GiB`** reclaimed RAM)<br/>• **Dr.GRPO + DAPO**: un-normalized `r - mean(r)`, global mini-batch token-level loss norm, Clip-Higher `[0.80, 1.28]`, positive-anchored dynamic filtering (skips all-solved & all-zero groups), outcome-dominated anti-reward-hacking reward, and low-variance **`Avg@4` / `Pass@4`** + Greedy evaluation | CPU dry-run & preflight: `stratabox` only<br/>*(`/dev/kvm`, `firecracker`, `qemu-system-x86_64` for `microvm`/`fullvm`; or `--backends fncall,container`)*<br/>`--mode local-gpu`: `torch`, `transformers`, `peft`, `accelerate`, `bitsandbytes` | `python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --mode dry-run --waves 1 --group-size 3 --eval-k 2`<br/>`python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --oracle-preflight`<br/>`python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --mode local-gpu --model Qwen/Qwen3.8-27B --waves 6 --group-size 6 --eval-k 4 --edges 3 --code-max-tokens 1536 --max-len 3584` |

---

## Official Hugging Face `hf://` EROFS Dataset Packers & Boot Demos

All five official Hugging Face EROFS benchmark repositories (`2,675` total tasks, `3,878` contiguous 5-file layers) have reproducible packers and live `hf://` HTTP Range boot verification scripts directly under `examples/`:

| Public HF EROFS Repo | Tasks | Logical -> EROFS | Cold-Boot Saved | Packer Script | Live `hf://` Boot Demo |
| :--- | ---: | :---: | :---: | :--- | :--- |
| [`stratabox/swebench-verified-erofs`](https://huggingface.co/datasets/stratabox/swebench-verified-erofs) | **500** | `1,278.6 -> 105.5 GiB` (`12.12x`) | `99.64%` (`50` sbxs) | [`swebench_pack_3layer.py`](swebench_pack_3layer.py) | [`swebench_50_boot_demo.py`](swebench_50_boot_demo.py) |
| [`stratabox/swebench-multilingual-erofs`](https://huggingface.co/datasets/stratabox/swebench-multilingual-erofs) | **300** | `481.7 -> 457.2 GiB` (`1.05x`) | `98.10%` (`32` sbxs) | [`swebench_multilingual_pack.py`](swebench_multilingual_pack.py) | [`swebench_multilingual_boot_demo.py`](swebench_multilingual_boot_demo.py) |
| [`stratabox/swebench-pro-erofs`](https://huggingface.co/datasets/stratabox/swebench-pro-erofs) | **731** | `2,078.4 -> 2,072.2 GiB` (`1.003x`) | `98.86%` (`30` sbxs) | [`swebench_pro_pack.py`](swebench_pro_pack.py) | [`swebench_pro_boot_demo.py`](swebench_pro_boot_demo.py) |
| [`stratabox/livecodebench-erofs`](https://huggingface.co/datasets/stratabox/livecodebench-erofs) | **1,055** | `1,409.5 -> 9.72 GiB` (`144.95x`) | `99.90%` (`50` sbxs) | [`livecodebench_pack.py`](livecodebench_pack.py) | [`livecodebench_boot_demo.py`](livecodebench_boot_demo.py) |
| [`stratabox/terminal-bench-erofs`](https://huggingface.co/datasets/stratabox/terminal-bench-erofs) | **89** | `81.6 -> 80.0 GiB` (`1.02x`) | `99.08%` (`25` sbxs) | [`terminal_bench_pack.py`](terminal_bench_pack.py) | [`terminal_bench_boot_demo.py`](terminal_bench_boot_demo.py) |

Run any boot demo against a local `stratabox cluster --edges 1` launched with `STRATABOX_REMOTE_URI="hf://datasets/stratabox/<repo>"` (and optional `HF_ENDPOINT="https://hf-mirror.com"`).

---

## Prerequisites

From the repository root:

```bash
# 1. Build StrataBox release binaries (`stratabox`, `stratabox-daemon`, & 100% static musl `stratabox-agent`)
make build

# 2. Install the official Python SDK (`stratabox`) from PyPI
pip install stratabox
# Or from a sibling local checkout:
# pip install -e ../stratabox-sdk-python

# 3. (Optional — for `04_harbor_4backend_rl/`) Install the Harbor plugin alongside the SDK
uv pip install -e ../stratabox-sdk-python -e ./integrations/harbor

# 4. (Optional — only needed for `train_grpo.py --mode local-gpu`)
pip install -U torch transformers peft accelerate bitsandbytes
```

> **Host Environment**: Linux `x86_64` (kernel `6.12+` / `7.0+` recommended) with `CAP_SYS_ADMIN` / `root` privileges for native `EROFS`, `OverlayFS`, namespaces, `cgroups v2`, and eBPF firewalls. MicroVM runs additionally require `/dev/kvm` and `firecracker` (`v1.18+`); FullVM runs additionally require `/dev/kvm` and `qemu-system-x86_64`.

---

## Recommended Learning Path

```mermaid
flowchart LR
    S1["Step 1: Async & Sync SDK<br/>01_quickstart/quickstart_async.py<br/>01_quickstart/quickstart_sync.py"]
    S2["Step 2: Multi-Turn SWE RL<br/>02_multiturn_swe_rl/train_grpo.py<br/>--mode dry-run &amp; TRL callback"]
    S3["Step 3: HC 4-Backend Native RL<br/>03_heterogeneous_4backend_rl/train_grpo.py<br/>36 Sandboxes · batch=48 · Qwen3.5-9B"]
    S4["Step 4: HC 4-Backend Harbor RL<br/>04_harbor_4backend_rl/harbor_tasks.py<br/>harbor run + 36-Env Harbor Waves"]
    S5["Step 5: Frontier 27B 3-Turn DAPO<br/>05_frontier_27b_dapo_rl/train_dapo.py<br/>2-Cycle Auto-Pause · Dr.GRPO + DAPO"]

    S1 --> S2 --> S3 --> S4 --> S5
```

### Step 1 · Master the Async & Sync SDK Primitives (`01_quickstart/`)

Start with [`01_quickstart/README.md`](01_quickstart/README.md) to walk through every core `stratabox` primitive in isolation:

```bash
# Async tour on Container backend (FnCall, EROFS layers, batch files, auto-pause, fleet cleanup)
python3 examples/01_quickstart/quickstart_async.py

# Re-run the exact same workload on Firecracker KVM MicroVMs
python3 examples/01_quickstart/quickstart_async.py --microvm

# Synchronous SDK tour (SyncStrataBoxClient, SyncSandboxGroup, & safe calls inside a running asyncio loop)
python3 examples/01_quickstart/quickstart_sync.py
```

### Step 2 · Run Multi-Turn SWE Agentic RL & TRL Integration (`02_multiturn_swe_rl/`)

Move to [`02_multiturn_swe_rl/README.md`](02_multiturn_swe_rl/README.md) to run a deterministic CPU dry run in under 15 seconds, then optionally scale to GPU GRPO or inspect the synchronous HuggingFace TRL reward callback:

```bash
# Fast CPU-only dry run (zero GPU/PyTorch required)
python3 examples/02_multiturn_swe_rl/train_grpo.py --mode dry-run --steps 3 --group-size 2

# Real local GPU Action-Masked Multi-Turn GRPO (default: Qwen/Qwen3.5-9B)
python3 examples/02_multiturn_swe_rl/train_grpo.py \
  --mode local-gpu --model Qwen/Qwen3.5-9B --steps 160 --group-size 4

# Event-loop-safe synchronous TRL reward_func self-test
python3 examples/02_multiturn_swe_rl/trl_sync_reward.py
```

### Step 3 · High-Concurrency 36-Sandbox / `batch=48` 4-Backend Native RL (`03_heterogeneous_4backend_rl/`)

Move to [`03_heterogeneous_4backend_rl/README.md`](03_heterogeneous_4backend_rl/README.md) to run concurrent multi-task waves across `fncall`, `container`, Firecracker `microvm`, and QEMU `fullvm` on a 3-edge cluster (`36` live stateful sandboxes + `12` stateless `fncall` = `48` trajectories per wave) with Clipped Grouped-GRPO:

```bash
# Fast CPU-only concurrent 4-backend wave dry run (hits all 4 tiers + FnCall pre-gate + auto-pause + WAL)
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2

# Verify all 16 tasks live (buggy < 1.0, oracle == 1.0, KVM isolation verified)
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --oracle-preflight

# High-Concurrency 6-wave Clipped Grouped-GRPO — Qwen/Qwen3.5-9B BF16 on A100-40GB (320 WAL trajectories)
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \
  --mode local-gpu --model Qwen/Qwen3.5-9B \
  --waves 6 --group-size 4 --edges 3 --code-max-tokens 1024 --max-len 2048
```

### Step 4 · Run the Same High-Concurrency 4-Backend Waves Through Harbor (`04_harbor_4backend_rl/`)

Move to [`04_harbor_4backend_rl/README.md`](04_harbor_4backend_rl/README.md) to export standard Harbor task directories, run `harbor run` against any tier, or train `36` concurrent stateful Harbor `StrataBoxEnvironment`s per wave via Harbor's `EnvironmentFactory` and `Verifier.verify()`:

```bash
# Export all 16 standard Harbor task directories and print per-tier `harbor run` commands
python3 examples/04_harbor_4backend_rl/harbor_tasks.py --export-dir /tmp/stratabox-harbor-tasks

# Run Harbor's official CLI oracle against a live StrataBox cluster (e.g. Tier 0 FnCall)
harbor run \
  -p /tmp/stratabox-harbor-tasks/fn-weighted-schedule \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=fncall

# CPU-only concurrent 4-backend Harbor wave dry run & 16/16 oracle preflight
python3 examples/04_harbor_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2
python3 examples/04_harbor_4backend_rl/train_grpo.py --oracle-preflight

# High-Concurrency 6-wave Harbor Clipped Grouped-GRPO (Qwen/Qwen3.5-9B BF16 on A100-40GB)
python3 examples/04_harbor_4backend_rl/train_grpo.py \
  --mode local-gpu --model Qwen/Qwen3.5-9B \
  --waves 6 --group-size 4 --edges 3 --code-max-tokens 1024 --max-len 2048
```

### Step 5 · Frontier 27B 3-Turn Iterative Self-Debug + Dr.GRPO / DAPO (`05_frontier_27b_dapo_rl/`)

Move to [`05_frontier_27b_dapo_rl/README.md`](05_frontier_27b_dapo_rl/README.md) for a 27B-calibrated 12-task hard benchmark (MVCC+SSI, Raft Fig. 2/8, B+ Tree, Segmented CRC32 WAL, Firecracker KVM security, QEMU Linux VIP policy routing & `tmpfs`/`SIGHUP` UDS ops) featuring true 3-Turn live self-debugging (2-cycle `idle_auto_pause_ms`, **`92.023 GiB`** reclaimed RAM), Dr.GRPO + DAPO updates, and low-variance `Avg@4` / `Pass@4` evaluation:

```bash
# Fast CPU-only 3-turn self-debug dry run (exercises Turn-3 recovery, FnCall pre-gate, 2-cycle auto-pause & WAL)
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --mode dry-run --waves 1 --group-size 3 --eval-k 2

# Live 12/12 Oracle + Turn-2 Public Self-Test + KVM Isolation preflight
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --oracle-preflight

# Production 6-wave Dr.GRPO + DAPO — Qwen/Qwen3.8-27B BF16 on 96GB GPU (408 multi-turn WAL trajectories)
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \
  --mode local-gpu --model Qwen/Qwen3.8-27B \
  --waves 6 --group-size 6 --eval-k 4 --edges 3 \
  --code-max-tokens 1536 --max-len 3584 \
  --clip-eps-low 0.20 --clip-eps-high 0.28 --kl-beta 0.04 --lr-max 8e-6 --lr-min 2e-6
```

### Connecting to an Existing Cluster

All scripts accept `--endpoint` / `--token` (or environment variables `STRATABOX_ENDPOINT` / `STRATABOX_TOKEN`) to target an already-running `stratabox-daemon cluster` or standalone `stratabox-daemon control` endpoint instead of booting a temporary cluster:

```bash
./target/release/stratabox-daemon cluster --listen 127.0.0.1:18080 --edges 3

export STRATABOX_ENDPOINT=http://127.0.0.1:18080
export STRATABOX_TOKEN=stratabox-root-token
python3 examples/01_quickstart/quickstart_async.py
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2
```

In self-contained mode, set `STRATABOX_DAEMON_BIN` and `STRATABOX_AGENT_BIN` if your binaries live outside `./target/release/`. On hosts without `/dev/kvm`, pass `--backends fncall,container` to Examples 03 and 04.

---

## Verified High-Concurrency RL Benchmark Summary

All three High-Concurrency 4-Backend RL runs below were executed end-to-end on a **3-Edge StrataBox cluster** (`--edges 3`, **`36` concurrent live stateful sandboxes + `12 fncall` = `batch=48` per wave**): Examples `03` & `04` run 6 waves of 2-turn Clipped Grouped-GRPO (`320` WAL trajectories each on `Qwen/Qwen3.5-9B`), and Example `05` runs 6 waves of 3-Turn live self-debug Dr.GRPO + DAPO (`408` WAL trajectories on `Qwen/Qwen3.8-27B`). **Sandbox-Side** infrastructure metrics and **Training-Side** policy metrics are reported strictly separately.

### 1. Sandbox-Side Infrastructure Metrics (`03`, `04` & `05`, 3-Edge / 36-Sandbox Waves)

| Verified Run | Hardware & Wall Time | Wave Boot / Verify / Stop Wall Avg | Auto-Pause / Resume & Reclaimed RAM | Isolation, Pre-Gate & Reliability | Leftover |
| :--- | :--- | :---: | :---: | :--- | :---: |
| **Native 4-Backend (`03`)**<br/>`Qwen/Qwen3.5-9B` BF16 | `NVIDIA A100-SXM4-40GB`<br/>`16.8 GiB` VRAM · `42.64 min` (`320` trajs) | **`3.13 s`** / `13.63 s` / `0.44 s`<br/>*(~5.0% of wave wall time)* | **`427 P / 406 R` · `48.73 GiB`** (6 train waves)<br/>**`608 P / 406 R` · `65.62 GiB`** (full-run fleet) | **`252/252`** isolation (`100%`) · `36/288` FnCall rejects<br/>**`0`** timeouts · **`0`** sandbox errors | **`0`** |
| **Harbor 4-Backend (`04`)**<br/>`Qwen/Qwen3.5-9B` BF16 | `NVIDIA A100-SXM4-40GB`<br/>`16.8 GiB` VRAM · `44.43 min` (`320` trajs) | **`3.15 s`** / `12.93 s` / `0.44 s`<br/>*(~4.5% of wave wall time; +0.02 s vs Native)* | **`424 P / 400 R` · `48.46 GiB`** (6 train waves)<br/>**`602 P / 400 R` · `64.82 GiB`** (full-run fleet) | **`245/245`** isolation (`100%`) · `42/287` FnCall rejects<br/>**`0`** timeouts · **`0`** sandbox errors | **`0`** |
| **Frontier 3-Turn DAPO (`05`)**<br/>`Qwen/Qwen3.8-27B` BF16 (`v0.1.0`) | `RTX PRO 6000 Blackwell 96GB`<br/>`50.41 GiB` VRAM · `172.0 min` (`408` trajs) | **`3.11 s`** / `12.63 s` / `0.52 s`<br/>*(+ `5.36 s` Turn-2 live self-test)* | **`564 P / 505 R` · `55.14 GiB`** (6 train waves, 2-cycle)<br/>**`948 P / 670 R` · `92.02 GiB`** (full-run fleet) | **`210/210`** train isolation (`100%`) · `128/446` FnCall rejects<br/>**`0`** train timeouts · **`0`** train errors | **`0`** |

> **Infrastructure Takeaways**: Across all three high-concurrency runs (`1,048` total WAL trajectories, `648` stateful container/MicroVM/FullVM lifecycles in training waves alone), StrataBox achieved **`0` training timeouts, `0` training sandbox errors, `100%` isolation (`707/707`), and `0` leftover sandboxes**. Sandbox orchestration accounted for only **`~2%–5%`** of wave wall time (`95%+` GPU-bound), Harbor added virtually zero orchestration overhead (`3.15 s` vs `3.13 s` wave start), and `idle_auto_pause_ms` reclaimed **`64.8–65.6 GiB`** on 2-turn runs and **`92.02 GiB`** on the 2-cycle 3-turn 27B run. An independent 12-way QEMU FullVM QMP stress check on `v0.1.0` also passed **`60/60`** simultaneous pause/resume cycles with **`0` errors** (`303–333 ms` 12-way wall wake).

### 2. Training-Side Policy & RL Metrics (`03`, `04` & `05`, Pre/Post Eval + 6 Waves)

| Verified Run | Token Budget & Config | Train Solve | Train Avg Hidden Pass | Holdout (`4` Tasks)<br/>Solve · Pass | Eval Truncation | Wave Rollout Highlights |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Native 4-Backend (`03`)**<br/>`Qwen/Qwen3.5-9B` BF16 | `code_max=1024`, `max_len=2048`<br/>`lr=1.5e-5→2e-6`, `kl=0.04` | **`16.7% → 25.0%`**<br/>(`2/12 → 3/12`, **+8.3 pp**) | **`40.0% → 45.0%`**<br/>(**+5.0 pp**; `fncall` `+33.4 pp`, `container` `+13.4 pp`, `fullvm` `+6.7 pp`) | `50.0% → 0.0%` (`2/4 → 0/4`)<br/>`65.0% → 30.0%` | **`4/16 → 2/16`**<br/>(`-50%`) | Wave 1→6 reward `0.450 → 0.494`; peak wave solve **`14.6%`** (Waves 3 & 6) |
| **Harbor 4-Backend (`04`)**<br/>`Qwen/Qwen3.5-9B` BF16 | `code_max=1024`, `max_len=2048`<br/>`lr=1.5e-5→2e-6`, `kl=0.04` | **`16.7% → 33.3%`**<br/>(`2/12 → 4/12`, **+16.6 pp**) | **`41.7% → 55.0%`**<br/>(**+13.3 pp**; `fncall` `+46.7 pp`, `microvm` `+6.7 pp`) | `50.0% → 25.0%` (`2/4 → 1/4`)<br/>`65.0% → 55.0%` | **`4/16 → 1/16`**<br/>(`-75%`) | Peak wave reward `0.491` (Wave 4); peak wave solve **`14.6%`** (Wave 1); Train Fix **2×** |
| **Frontier 3-Turn DAPO (`05`)**<br/>`Qwen/Qwen3.8-27B` BF16 (`v0.1.0`) | `code_max=1536`, `max_len=3584`<br/>Dr.GRPO + DAPO `[0.80,1.28]`<br/>`lr=8e-6→2e-6`, `kl=0.04` | **`25.0% → 28.1%`** (`Avg@4`, **+3.1 pp**)<br/>`Pass@4`: `5/8 → 5/8` (`microvm` `1/2 → 2/2`) | **`49.4% → 50.6%`** (`Avg@4`, **+1.2 pp**)<br/>(`microvm` **`+35.0 pp`**, `fn-raft` **`+20.0 pp`**) | `0.0% → 0.0%` (`Avg@4`)<br/>`11.2% → 8.8%` (`68.8–81.3%` truncated) | `24/48 → 23/48` (`Avg@4`)<br/>(`41.3%` in train waves) | Wave 1→6 **`Fix 10.4% → 29.2%`** (~2.8×), **`R 0.367 → 0.589`**, `KL=0.0002–0.0003`, **`17`** Turn-3 self-debug rescues |

> **Honest RL Takeaways**: All three runs improved training-set solve and hidden-pass rates with tight KL: `Qwen/Qwen3.5-9B` gained `+8.3 pp` (Native `03`) and `+16.6 pp` (Harbor `04`, 2× solve rate) while cutting eval truncations by `50%–75%`; on `Qwen/Qwen3.8-27B` (`05`), pairing the harder 12-task Frontier suite with 3-Turn live self-debugging and Dr.GRPO + DAPO nearly tripled wave solve rate (`10.4% → 29.2%`, `R 0.367 → 0.589`), lifted Train `Avg@4` (`25.0% → 28.1%`, `microvm +25.0 pp`), and rescued `17` failing rollouts via live sandbox tracebacks — with `1536`-token full-file truncation identified as the next lever to unlock Holdout (see [`05_frontier_27b_dapo_rl/README.md`](05_frontier_27b_dapo_rl/README.md)).

### 3. 160-Step Multi-Turn SWE RL Reference (`02_multiturn_swe_rl/`)

Benchmarked end-to-end on **`NVIDIA A100-SXM4-40GB`** (7B BF16 LoRA `r=16`, `14.4 GiB` VRAM; `train_grpo.py` now defaults to `Qwen/Qwen3.5-9B`) over a 4-node StrataBox cluster (`160` GRPO steps, `G=4`, `668` WAL trajectories, `45.29 min`):

| Metric | Verified Result | Highlights |
| :--- | :---: | :--- |
| **10 Training Repos — Full-Repo Fix Rate** | **`10.0%` → `60.0%`** | `1/10` → `6/10` fully solved (**+50.0 pp**); hidden pass `57.5% → 77.5%` |
| **15-Layer Direct EROFS Upload (`upload_layer`)** | **`0.23 s`** | 14 repo workspaces + 1 toolkit verifier; zero builder containers |
| **Container Create / `FnCall` AST / Auto-Wake** | **`23.03 ms` / `4.10 ms` / `11.95 ms`** | `640/640` warm FnCall hits; `1,280/1,280` `idle_auto_pause_ms` freezes; **0 leaks** |
