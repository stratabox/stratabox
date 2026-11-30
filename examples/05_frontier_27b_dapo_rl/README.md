# Frontier 27B 3-Turn Self-Debug + Dr.GRPO / DAPO RL on StrataBox

[English](README.md) | [简体中文](README_CN.md) | [Back to Examples Index](../README.md)

A **3-Turn Self-Debug + Dr.GRPO / DAPO** reinforcement learning example calibrated for 27B-class models (`Qwen/Qwen3.8-27B`) on the **StrataBox** Python SDK (`stratabox`).

While [`03_heterogeneous_4backend_rl/`](../03_heterogeneous_4backend_rl/README.md) targets 2-turn Clipped Grouped-GRPO on 9B models (where 27B starts near `~70–80%` and encounters easy-task saturation plus `/std` and length-shortening bias), this example pairs a harder 12-task suite with a 3-turn self-debug loop and Dr.GRPO + DAPO updates:

- **12-Task 4-Backend Suite** (`8` train + `4` holdout, 2+1 per backend): MVCC + Serializable Snapshot Isolation, Raft Figure 2 / Figure 8 log replication, B+ Tree delete/merge/range queries, Segmented CRC32 WAL compaction, Firecracker KVM AST/rlimit/SSRF security hardening, and QEMU KVM Linux VIP policy routing + `tmpfs`/`SIGHUP` UDS daemon management.
- **3-Turn Live Self-Debug Loop**: Turn 1 stateful `<bash>` inspection → Turn 2 candidate patch + `FnCall` syntax pre-gate + live public self-test inside the sandbox (passing rollouts fast-path to hidden verification) → Turn 3 targeted self-repair conditioned on `stderr`/traceback, driving two `idle_auto_pause_ms` / Auto-Resume cycles per wave across 36 concurrent stateful sandboxes (`12 container + 12 microvm + 12 fullvm`) + `12 fncall` (`48` trajectories/wave).
- **Dr.GRPO + DAPO Optimization**: Un-normalized mean-centered advantages `adv = r - mean(r)` (no `/std` variance scaling), global mini-batch token-level loss normalization, DAPO Clip-Higher `[0.80, 1.28]`, positive-anchored dynamic group filtering (skipping all-solved and all-zero groups), and an outcome-dominated reward (`0.0` whenever `pass_ratio == 0.0`).
- **`Avg@K` / `Pass@K` + Greedy Evaluation**: Pre-RL and Post-RL evaluate both sampled `Avg@4` / `Pass@4` (`48` concurrent 3-turn rollouts) and deterministic Greedy `Pass@1`.

---

## Directory Layout

| File | Purpose |
| :--- | :--- |
| [`frontier_tasks.py`](frontier_tasks.py) | Public entrypoint re-exporting the 12-task 4-tier suite (`8` train + `4` holdout), `PUBLIC_TEST_CMDS` / `FNCALL_PUBLIC_TESTS`, 3-turn prompt builders, Harbor materializer, and `compute_frontier_reward()`. |
| `_f27_tasks_*.py` | Modular task implementation: `_f27_tasks_spec.py` (shared spec loader & reward), `_f27_tasks_t0_ssi_raft.py`, `_f27_tasks_t0_bplus.py`, `_f27_tasks_t1_t2.py`, `_f27_tasks_t3.py`, and `_f27_tasks_prompts.py` (catalog, English prompts & Harbor materializer). |
| [`dapo_env.py`](dapo_env.py) | Public entrypoint re-exporting `Frontier3TurnEnv`, `open_stratabox_client()`, `TrajectoryWAL`, and telemetry/evaluation summarizers. |
| `_f27_env_*.py` | Environment submodules: `_f27_env_wal.py` (WAL & telemetry summaries), `_f27_env_preflight.py` (EROFS layer upload & oracle preflight), `_f27_env_verify.py` (hidden verification & teardown), and `_f27_env_rollout.py` (3-turn wave orchestrator). |
| [`train_dapo.py`](train_dapo.py) | CLI entrypoint supporting `--mode dry-run`, `--oracle-preflight`, and `--mode local-gpu`. |
| `_f27_dapo_*.py` | Trainer submodules: `_f27_dapo_dryrun.py` (`DryRun3TurnPolicyEngine`), `_f27_dapo_loss.py` (action-mask alignment & Dr.GRPO/DAPO update), `_f27_dapo_gpu.py` (`LocalDAPOEngine`), and `_f27_dapo_runner.py` (end-to-end pipeline). |

---

## 3-Turn Self-Debug & 2-Cycle Auto-Pause Architecture

```mermaid
flowchart LR
    W["Wave Orchestrator (train_dapo.py)<br/>8 Train Tasks × G=6 = 48 Trajectories / Wave<br/>36 Stateful Sandboxes + 12 FnCall"] --> T1["Turn 1: Stateful Explore<br/>36 Sandboxes Boot (~3.1s) + &lt;bash&gt; Inspect"]

    T1 -->|"GPU Batch Decode #1<br/>(Auto-Pause Cycle #1)"| T2["Turn 2: Candidate Patch + Live Self-Test<br/>FnCall Syntax Gate → Public Test inside Sandbox"]

    T2 -->|"Public PASS (Fast-Path)"| V["Final Hidden Verification (All 48 Trajs)<br/>Anti-Spoofing Isolation + Outcome Reward [0, 1.55]"]
    T2 -->|"Public FAIL / Syntax Err<br/>GPU Batch Decode #2 (Auto-Pause Cycle #2)"| T3["Turn 3: Targeted Self-Repair<br/>Conditioned on Sandbox stderr/traceback"]
    T3 -->|"Re-Gate Syntax"| V

    V --> U["Dr.GRPO + DAPO Update<br/>adv = r - mean(r) · Global Token Norm<br/>Clip-Higher [0.80, 1.28] · Skip All-Solved &amp; All-Zero<br/>fsync TrajectoryWAL + Avg@K / Pass@K Eval"]
```

### 12-Task 4-Backend Suite

| Tier | Backend | Train Tasks (`2` per tier) | Holdout Task (`1` per tier) |
| :--- | :--- | :--- | :--- |
| **Tier 0** | `fncall` | `fn-mvcc-ssi-engine` (MVCC + Serializable Snapshot Isolation + write-skew / 3-tx cycle detection)<br/>`fn-raft-log-replicator` (Raft RequestVote + Fig. 2 non-truncating stale AppendEntries + Fig. 8 commit safety) | `fn-holdout-bplus-range` (B+ Tree `order=4` with split, delete borrow/merge/root-collapse & leaf-linked range query) |
| **Tier 1** | `container` | `ctr-ledger-txn` (Multi-file ACID ledger & rollback)<br/>`ctr-http-router` (Multi-file radix/middleware HTTP router) | `ctr-holdout-event-wal` (Multi-file Segmented CRC32 WAL with torn-tail truncation, rotation & compaction) |
| **Tier 2** | `microvm` | `mvm-ast-expr-sandbox` (AST evaluator hardened against MRO RCE & exponentiation DoS)<br/>`mvm-subproc-rlimit-runner` (RLIMIT memory/CPU/timeout isolated subprocess runner) | `mvm-holdout-ssrf-url-guard` (SSRF defense blocking private/loopback/IPv6-mapped CIDRs & redirects) |
| **Tier 3** | `fullvm` | `fvm-daemon-supervise` (HTTP daemon supervision & crash recovery)<br/>`fvm-policy-route-vip` (Linux loopback VIP `10.200.10.1/32` + `ip rule`/`table 100` policy routing + sysctl + TCP service + `--cleanup`) | `fvm-holdout-tmpfs-quota-svc` (`tmpfs` `remount,noexec,nosuid,nodev` + `pipe-max-size`/`somaxconn` + `0660` UDS + `SIGHUP` reload) |

---

## CLI Recipes

### 1. CPU-Only 3-Turn Dry Run

Launches a 3-edge StrataBox cluster and exercises all 4 backends with scripted Turn-2 failure → Turn-3 self-debug recovery, `FnCall` syntax pre-gate rejections, 2-cycle `idle_auto_pause_ms`, Dr.GRPO/DAPO group filtering, and `TrajectoryWAL` persistence:

```bash
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \
  --mode dry-run \
  --waves 1 \
  --group-size 3 \
  --eval-k 2 \
  --out-dir /tmp/stratabox-ex05-dry
```

On a host without `/dev/kvm`, pass `--backends fncall,container`:

```bash
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \
  --mode dry-run --backends fncall,container --waves 1 --group-size 3 --eval-k 2
```

### 2. 12/12 Oracle + Public Self-Test + KVM Isolation Preflight

Verifies across live backends that each stateful buggy baseline scores `< 1.0`, each Turn-2 public self-test exits `0`, each oracle solution scores `1.0`, and all 4 tiers pass isolation checks:

```bash
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --oracle-preflight
```

### 3. Local GPU Training — `Qwen/Qwen3.8-27B` BF16 on 96GB GPU (408 WAL Trajectories)

Runs Pre-RL `Avg@4` + Greedy evaluation (`60` trajectories), 6 concurrent 3-turn waves (`6 × 8 × 6 = 288` trajectories, `36` stateful sandboxes per wave), and Post-RL `Avg@4` + Greedy evaluation (`60` trajectories):

```bash
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \
  --mode local-gpu \
  --model Qwen/Qwen3.8-27B \
  --waves 6 \
  --group-size 6 \
  --eval-k 4 \
  --edges 3 \
  --code-max-tokens 1536 \
  --max-len 3584 \
  --ppo-epochs 2 \
  --mini-batch-size 16 \
  --clip-eps-low 0.20 \
  --clip-eps-high 0.28 \
  --kl-beta 0.04 \
  --lr-max 8e-6 \
  --lr-min 2e-6 \
  --out-dir ./runs/frontier_27b_dapo \
  --save-adapter ./runs/frontier_27b_dapo/lora_adapter
```

---

## Benchmark Results (`Qwen/Qwen3.8-27B` BF16 on RTX PRO 6000 Blackwell 96GB)

Executed on StrataBox `v0.1.0` (`3` edges, `48` vCPU) + `NVIDIA RTX PRO 6000 Blackwell Server Edition` (`94.97 GiB` VRAM, BF16 LoRA `r=16`, `79.69M` trainable params, `50.41 GiB` allocated, `enable_thinking=False`) in `172.0 min` (`408` WAL trajectories saved). Sandbox-side and training-side metrics are reported separately below.

### 1. Sandbox-Side Infrastructure Telemetry (2-Cycle Auto-Pause Across 36 Concurrent Sandboxes)

| Backend | Created (Train) | Avg Boot (`p95`) | Avg T1 Exec | Avg SelfTest | Avg Verify | Avg Stop | PreGate Calls (`Rej`, Avg) | Auto-Pause / Resume | Reclaimed RAM | Isolation | Timeouts / Errors | Edge Balance (`e1/e2/e3`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **T0 `fncall`** | `0` | — | — | `129.56 ms` | `157.93 ms` | — | `132` (`42`, `65.58 ms`) | `0P / 0R` | `0.00 MB` | `53/53` (`100%`) | `0 / 0` | stateless |
| **T1 `container`** | `72` | `587.20 ms` (`803.42 ms`) | `535.73 ms` | `236.10 ms` | `520.79 ms` | `193.50 ms` | `79` (`0`, `45.63 ms`) | `215P / 210R` | `500.66 MB` | `67/67` (`100%`) | `0 / 0` | `29 / 25 / 18` |
| **T2 `microvm`** | `72` | `1029.26 ms` (`1495.50 ms`) | `997.86 ms` | `755.29 ms` | `747.38 ms` | `388.17 ms` | `124` (`59`, `84.48 ms`) | `185P / 149R` | `14,855.54 MB` | `36/36` (`100%`) | `0 / 0` | `22 / 18 / 32` |
| **T3 `fullvm`** | `72` | `1473.76 ms` (`2060.52 ms`) | `918.41 ms` | `1679.86 ms` | `3129.93 ms` | `395.89 ms` | `111` (`27`, `115.50 ms`) | `164P / 146R` | `41,110.80 MB` | `54/54` (`100%`) | `0 / 0` | `25 / 28 / 19` |
| **6-Wave Train Total** | `216` | 36-sbx wall: `3.03–3.22 s` | avg `1.18 s` | avg `5.36 s` | avg `12.63 s` | avg `0.52 s` | `446` (`128` rej) | `564P / 505R` | `55.14 GiB` | `210/210` (`100%`) | `0 / 0` | `0` leftover |

- **Cluster Fleet Totals (`fleet_final`, all 408 trajectories)**: `948` auto-pauses, `670` auto-resumes, `92.023 GiB` cumulative reclaimed host RAM (`~8.8–10.1 GiB` per 36-sandbox wave), `0` leftover sandboxes, and `0` leaked cgroups (`stratabox doctor`: `8 passed, 0 failed`).
- **Greedy Evaluation TTL Handling**: In the initial benchmark run, `2` post-eval Greedy holdout sandboxes ran with `idle_auto_pause_ms_override=0` and hit the default `300 s` active sandbox TTL (`341.6 s` eval wall time). `_f27_env_rollout.py` keeps `idle_auto_pause_ms` enabled during Greedy evaluation so idle sandboxes pause instead of reaching the active TTL.

### 2. Training-Side RL Metrics (Dr.GRPO + DAPO + 3-Turn Self-Debug)

| Wave | LR | Mean Reward | Wave Fix% | Wave Pass% | Active Groups (`skip0`) | Opt Steps | KL | Clipped Frac | Turn-3 Recov | Truncated (`/48`) | GPU Gen + Upd |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **W1** | `8.00e-6` | `0.3667` | `10.4%` | `31.2%` | `6/8` (`2`) | `6` | `0.000151` | `0.0002` | `2/32` | `20` | `745.4s + 370.6s` |
| **W2** | `7.43e-6` | `0.5281` | `20.8%` | `41.7%` | `6/8` (`2`) | `6` | `0.000204` | `0.0004` | `2/27` | `19` | `801.7s + 355.5s` |
| **W3** | `5.93e-6` | `0.5385` | `25.0%` | `40.4%` | `7/8` (`1`) | `6` | `0.000237` | `0.0004` | `3/31` | `24` | `842.0s + 463.5s` |
| **W4** | `4.07e-6` | `0.5115` | `25.0%` | `37.5%` | `7/8` (`1`) | `6` | `0.000254` | `0.0004` | `2/27` | `16` | `824.4s + 438.7s` |
| **W5** | `2.57e-6` | `0.5354` | `25.0%` | `40.4%` | `8/8` (`0`) | `6` | `0.000251` | `0.0003` | `2/31` | `21` | `892.7s + 575.5s` |
| **W6** | `2.00e-6` | `0.5885` | `29.2%` | `42.9%` | `7/8` (`1`) | `6` | `0.000307` | `0.0005` | `0/28` | `19` | `814.3s + 416.9s` |

- **Training Progression**: Across 6 waves, mean reward rose `0.367 → 0.589` (+60.5%), wave full-solve rate increased `10.4% → 29.2%`, hidden pass rate increased `31.2% → 42.9%` (+11.7 pp), KL stayed bounded (`0.00015 → 0.00031`), and `17` rollouts across all 4 tiers recovered from Turn-2 failure to `100%` pass via Turn-3 traceback repair.
- **Pre → Post `Avg@4` / `Pass@4` Evaluation**:
  - **Train `Avg@4` (32 rollouts)**: `25.0% → 28.1%` (+3.1 pp), Avg Hidden Pass `49.4% → 50.6%` (+1.2 pp), Mean Reward `0.6281 → 0.6547`, `Pass@4` `5/8 (62.5%)`.
  - **Per-Tier & Task Breakdown**: `microvm` improved `37.5% → 62.5%` (+25.0 pp, `Pass@4 1/2 → 2/2`, `mvm-subproc-rlimit-runner` `75% → 100%`, `mvm-ast-expr-sandbox` `0% → 25%` via Turn-3 repair); `fn-raft-log-replicator` hidden pass rose `65% → 85%` (+20.0 pp); `ctr-ledger-txn` rose from W1 `1/6 (63%)` to W6 `4/6 (90%)`; `ctr-http-router` rose from W1 `2/6 (60%)` to W5 `5/6 (97%)` / W6 `4/6 (80%)`.
  - **Single-Shot Greedy `Pass@1` (8 train tasks)**: `2/8 (25.0%) → 1/8 (12.5%)` (`ctr-http-router` `100% → 80%`), illustrating why multi-sample `Avg@K` is needed on small task suites.
- **Bottleneck Analysis — `1536`-Token Full-File Rewrite Truncation**:
  - Across 288 training trajectories, truncated rollouts (`119/288 = 41.3%`) solved `1.7%` (`avg_pass 6.7%`), whereas non-truncated rollouts (`169/288 = 58.7%`) solved `37.3%` (`avg_pass 61.8%`); `94/96` (`97.9%`) of all syntax errors across the 408 trajectories stemmed from truncation at `code_max_tokens=1536`.
  - `container` tasks (compact edits, `avg 745 tok`, `9.8%` truncated) improved steadily while Holdout tasks (`13/16 = 81.3%` Pre-RL and `11/16 = 68.8%` Post-RL truncated on full-file rewrites such as B+ Tree and Segmented WAL) remained at `0%`.
  - **Production Follow-Up**: Switching patch actions from full-file rewrites to `SEARCH / REPLACE` diff blocks (or pairing `--code-max-tokens 2560–3072` with a `vLLM`/`SGLang` rollout server) eliminates mid-file truncation while reducing generation wall time.
