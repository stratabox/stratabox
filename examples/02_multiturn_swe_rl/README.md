# Multi-Turn SWE Agentic RL on StrataBox

[English](README.md) | [简体中文](README_CN.md)

Multi-turn Software Engineering (SWE) reinforcement learning example built on **StrataBox** and the `stratabox` Python SDK.

This pipeline pairs a two-turn GRPO policy loop with StrataBox composable `EROFS` layers, `idle_auto_pause_ms` memory reclamation, stateless `FnCall` syntax pre-filtering, cgroup v2 eBPF egress lockdown, OverlayFS upperdir mutation auditing, and synchronous HuggingFace TRL reward callbacks. `--mode dry-run` validates the full loop against a live local cluster on CPU in under 15 seconds.

---

## Directory Layout

| File | Purpose |
| :--- | :--- |
| [`tasks.py`](tasks.py) | Public task registry, prompt parsers, and isolated `TOOLKIT_VERIFIER_SCRIPT` (`_swe_repo_bank_a.py` and `_swe_repo_bank_b.py` store the 10 training and 4 holdout repositories). |
| [`env_runner.py`](env_runner.py) | `StrataBoxSweEnv` two-turn rollout and verification funnel (`_swe_cluster.py` implements `LocalStrataBoxCluster`, binary discovery, and `fsync` `TrajectoryWAL`). |
| [`train_grpo.py`](train_grpo.py) | CLI entrypoint supporting `--mode dry-run` (`_swe_dryrun.py`) and `--mode local-gpu` PyTorch + PEFT LoRA action-masked GRPO (`_swe_grpo_core.py`). |
| [`trl_sync_reward.py`](trl_sync_reward.py) | Synchronous HuggingFace TRL `GRPOTrainer` `reward_func(prompts, completions)` callback backed by `SyncStrataBoxClient`, including a standalone self-test. |

---

## Multi-Turn Rollout & Verification Architecture

```mermaid
flowchart LR
    subgraph Layers["0. Direct EROFS Upload"]
        UL["upload_layer() + layer_exists()<br/>14 Workspace Repos + 1 Toolkit Verifier"]
    end

    subgraph Group["1. GRPO Sandbox Group (count = G)"]
        SG["run_sandbox_group(StrataBoxSandboxRunArgs,<br/>idle_auto_pause_ms=1500)"]
    end

    subgraph Turn1["2. Turn-1 Exploration"]
        G1["LLM Policy Turn 1<br/>(Edges Auto-Pause Idle Sandboxes)"]
        B1["run_shell(&lt;bash&gt;, session_id='swe_main',<br/>timeout=3s, idempotency_key=...)"]
        G1 -->|"Auto-Resume"| B1
    end

    subgraph Turn2["3. Turn-2 Patch & Two-Stage Funnel"]
        G2["LLM Policy Turn 2<br/>(Edges Auto-Pause Idle Sandboxes)"]
        FN["Stage 1: Stateless FnCall<br/>Warm Python AST Gate (~4.1 ms)"]
        WF["Stage 2a: write_files(app.py)<br/>+ update_network_rules(egress=off)"]
        VR["Stage 2b: verifier_isolated<br/>python3 -I /opt/harness/hidden_verifier.py"]
        AU["Stage 2c: list_modified_files()<br/>OverlayFS Upperdir Audit"]
        G2 --> FN -->|"AST_OK"| WF --> VR --> AU
    end

    subgraph Update["4. Action-Masked GRPO + WAL"]
        GRPO["Normalize Group Rewards<br/>Mask Out User/Sandbox Tokens<br/>LoRA Update + KL Anchor"]
        WAL["TrajectoryWAL (fsync)<br/>trajectories.jsonl + step_metrics.jsonl"]
        GRPO --> WAL
    end

    UL --> SG --> G1
    B1 -->|"Stdout/Stderr Obs"| G2
    AU -->|"Reward + Audit"| GRPO
```

---

## Prerequisites

1. **Build StrataBox release binaries** (from the repository root):
   ```bash
   cargo build --locked --release -p stratabox-agent -p stratabox-daemon
   ```
2. **Install the Python SDK (`stratabox`)**:
   ```bash
   pip install "git+https://github.com/stratabox/stratabox-sdk-python.git"
   ```
3. *(Optional, for `--mode local-gpu`)* Install PyTorch, Transformers, PEFT, and BitsAndBytes:
   ```bash
   pip install -U torch transformers peft accelerate bitsandbytes
   ```

---

## Quick Start

### 1. CPU-Only End-to-End Dry Run

Launches a local multi-edge StrataBox cluster, uploads 15 EROFS layers, executes Turn-1 `<bash>` exploration and Turn-2 two-stage verification across parallel `SandboxGroup` rollouts, exercises `idle_auto_pause_ms`, audits `list_modified_files()`, and writes `trajectories.jsonl` and `step_metrics.jsonl`:

```bash
python examples/02_multiturn_swe_rl/train_grpo.py \
  --mode dry-run \
  --steps 3 \
  --group-size 2
```

By default, WAL artifacts are written under `/tmp/stratabox-swe-rl-run/`. Pass `--output-dir ./my_run` to customize the output directory, or `--endpoint http://127.0.0.1:18080` (`STRATABOX_ENDPOINT`) to connect to an existing cluster.

Inspect the generated WAL outputs:

```bash
head -n 1 /tmp/stratabox-swe-rl-run/trajectories.jsonl | python3 -m json.tool
cat /tmp/stratabox-swe-rl-run/step_metrics.jsonl
```

### 2. Local GPU Multi-Turn GRPO Training

Switch to `--mode local-gpu` to train **`Qwen/Qwen3.5-9B`** with action-masked multi-turn GRPO and PEFT LoRA (uses BF16 + SDPA with a 248k-vocab `micro_bs` guard on `28–46 GiB` GPUs, full batch on `>= 46 GiB` GPUs, and 4-bit NF4 QLoRA on `< 28 GiB` GPUs; pass `--enable-thinking` to opt into thinking blocks):

```bash
python examples/02_multiturn_swe_rl/train_grpo.py \
  --mode local-gpu \
  --model Qwen/Qwen3.5-9B \
  --steps 160 \
  --group-size 4 \
  --lr 1.8e-5 \
  --kl-beta 0.02 \
  --output-dir ./runs/qwen35_9b_swe_grpo \
  --save-adapter ./runs/qwen35_9b_swe_grpo/lora_adapter
```

### 3. Synchronous HuggingFace TRL `GRPOTrainer` Integration

Run the `SyncStrataBoxClient` reward callback self-test (no `trl` package required; tests both plain synchronous calls and calls inside an active `asyncio` event loop):

```bash
python examples/02_multiturn_swe_rl/trl_sync_reward.py
```

---

## Key Design Invariants

1. **Action Masking (`encode_trajectory_with_action_mask`)**: Multi-turn trajectories interleave `assistant` actions with `user` observations (sandbox stdout, Python tracebacks, file contents). Masking strictly `role == "assistant"` tokens prevents policy gradients from reinforcing or penalizing environment output.
2. **Idle Auto-Pause (`idle_auto_pause_ms`)**: Sandboxes sit idle during batched LLM generation. Configuring `idle_auto_pause_ms` lets edge nodes freeze idle sandboxes and reclaim host memory automatically, resuming on the next RPC without manual `pause()`/`resume()` calls.
3. **Two-Stage Verification Funnel (`FnCall` -> Stateful Sandbox)**: Running `ast.parse()` on the pre-warmed stateless `FnCall` Python pool (~4 ms) filters malformed patches before waking containers, writing files, or spawning isolated test processes.
4. **Verifier Isolation (`Toolkit` Layer + `python3 -I` + `update_network_rules`)**:
   - `hidden_verifier.py` resides in a read-only `TOOLKIT` layer separate from `WORKSPACE`, while expected outputs remain on the host trainer.
   - `update_network_rules({"pypi": False, "npm": False})` disables egress via cgroup v2 eBPF and `nftables` prior to grading.
   - Verification runs in a dedicated `verifier_isolated` session under `python3 -I` (ignoring `PYTHONPATH` and user site-packages) with a per-rollout random `secret_marker`.
   - `list_modified_files()` records OverlayFS upperdir mutations into the WAL.
5. **Event-Loop-Safe `SyncStrataBoxClient`**: `SyncStrataBoxClient` owns a dedicated background event-loop thread so synchronous `SyncSandboxGroup` callbacks work from standard worker threads and active `asyncio` loops alike.

---

## Empirical Benchmark (160-Step 7B BF16 LoRA Reference on A100-40GB)

> Default model configuration targets **`Qwen/Qwen3.5-9B`** with `< 28 GiB` QLoRA fallback and 248k-vocab `micro_bs` sizing. Below is the 160-step reference run on the 10-train / 4-holdout SWE suite using a 7B BF16 LoRA `r=16` policy (`14.4 GiB` allocated on `NVIDIA A100-SXM4-40GB`) over a 4-node StrataBox cluster (`160` GRPO steps, `group_size = 4`, `668` WAL trajectories, `45.29 min` wall-clock):

### Policy Metrics

| Evaluation Split | Pre-RL (Zero-Shot 7B) | Post-RL (160 Steps) | Delta |
| :--- | :---: | :---: | :---: |
| **10 Training Repos — Full-Repo Fix Rate** | `10.0%` (1/10) | **`60.0%` (6/10)** | **+50.0 pp** |
| **10 Training Repos — Hidden Test Pass Rate** | `57.5%` | **`77.5%`** | **+20.0 pp** |
| **4 Holdout Repos — Full-Repo Fix Rate** | `25.0%` (1/4) | `25.0%` (1/4) | 0.0 pp |

### StrataBox Infrastructure Telemetry

| Metric | Result | Notes |
| :--- | :---: | :--- |
| **15-Layer Direct EROFS Upload** | **`0.23 s`** (`0.229 s`) | `upload_layer()` from local directories without builder containers |
| **Avg Container Create Latency** | **`23.03 ms`** | Composable `Base + Workspace + Toolkit` OverlayFS + namespaces |
| **`FnCall` Warm Python AST Check** | **`4.10 ms`** | `640 / 640` warm worker pool hits (`100%`) |
| **`idle_auto_pause_ms` Auto-Pauses** | **`1,280 / 1,280`** | `100%` freeze rate across Turn-1 and Turn-2 LLM inference windows |
| **Auto-Wake Exec Latency** | **`11.95 ms`** | Automatic resume on next RPC with filesystem and session state preserved |
| **4-Node Fleet Placement & Cleanup** | `166 / 175 / 161 / 138` | Balanced across `edge-01`, `edge-02`, `edge-03`, `edge-tight`; **0 leaked sandboxes** |
