#!/usr/bin/env python3
"""High-Concurrency 4-Backend Wave / Clipped Grouped-GRPO Trainer on StrataBox.

Routes one policy loop concurrently across all four StrataBox execution backends:
  - Tier 0 (`fncall`)   : Stateless warm Python pool and cross-tier syntax pre-gate
  - Tier 1 (`container`): Multi-turn multi-file SWE repos over immutable EROFS workspace layers
  - Tier 2 (`microvm`)  : Firecracker KVM + Jailer + `no-network` security hardening
  - Tier 3 (`fullvm`)   : QEMU KVM `q35` dedicated Linux kernel for sysctl, `tmpfs`, and daemons

Examples:
    python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \\
      --mode dry-run --waves 1 --group-size 2 --out-dir /tmp/stratabox-ex03-dry

    python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --oracle-preflight

    python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \\
      --mode dry-run --backends fncall,container --waves 1 --group-size 2

    python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \\
      --mode local-gpu --model Qwen/Qwen3.5-9B --waves 6 --group-size 4 --edges 3 \\
      --code-max-tokens 1024 --max-len 2048 --out-dir ./runs/qwen35_9b_hc_native
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import tempfile
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _het_grpo_dryrun import DryRunPolicyEngine, cosine_lr  # noqa: E402
from _het_grpo_engine import LocalMultiTurnGRPOEngine  # noqa: E402
from _het_grpo_mask import _infer_model_size_b  # noqa: E402
from _het_grpo_runner import run_pipeline  # noqa: E402
from router_env import (  # noqa: E402
    HeterogeneousFourBackendEnv,
    TrajectoryWAL,
    create_empty_telemetry,
    open_stratabox_client,
    summarize_backend_telemetry,
)
from tasks import (  # noqa: E402
    ALL_TASKS,
    BACKEND_ORDER,
    TASKS_BY_ID,
    TRAIN_TASKS,
    TaskSpec,
    filter_tasks_by_backends,
    parse_backends_arg,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_out = Path(tempfile.gettempdir()) / "stratabox-4backend-rl-run"
    p = argparse.ArgumentParser(
        description="High-Concurrency 4-Backend Wave / Clipped Grouped-GRPO Trainer on StrataBox",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument(
        "--mode",
        choices=("dry-run", "local-gpu"),
        default="dry-run",
        help="`dry-run` runs a deterministic CPU policy (no PyTorch/GPU); `local-gpu` trains with PyTorch+LoRA.",
    )
    p.add_argument(
        "--oracle-preflight",
        action="store_true",
        help="Verify buggy baseline < 1.0 and oracle == 1.0 (+ isolation checks) across selected backends, then exit.",
    )
    p.add_argument(
        "--waves",
        type=int,
        default=6,
        help="Number of concurrent multi-task training waves (6 waves x 12 tasks x G=4 = 288 train trajs).",
    )
    p.add_argument(
        "--steps",
        type=int,
        default=None,
        help="Deprecated alias for `--waves`.",
    )
    p.add_argument(
        "--group-size",
        type=int,
        default=4,
        help="Parallel rollouts per task group (G) within each concurrent wave.",
    )
    p.add_argument(
        "--edges",
        type=int,
        default=3,
        help="Number of local edge nodes when launching via `stratabox.local_cluster()` (3 edges = 48 vCPU).",
    )
    p.add_argument(
        "--backends",
        type=str,
        default=",".join(BACKEND_ORDER),
        help="Comma-separated backend subset (e.g. `fncall,container` on hosts without /dev/kvm).",
    )
    p.add_argument(
        "--endpoint",
        type=str,
        default=None,
        help="Existing StrataBox control-plane URL (defaults to STRATABOX_ENDPOINT, or launches local_cluster).",
    )
    p.add_argument(
        "--token",
        type=str,
        default=None,
        help="StrataBox bearer token (defaults to STRATABOX_TOKEN or cluster root token).",
    )
    p.add_argument(
        "--out-dir",
        "--output-dir",
        dest="out_dir",
        type=Path,
        default=default_out,
        help="Directory for WAL artifacts (`trajectories.jsonl`, `wave_metrics.jsonl`, `summary_report.json`).",
    )
    p.add_argument(
        "--model",
        type=str,
        default="Qwen/Qwen3.5-9B",
        help="HuggingFace model ID (`local-gpu` mode; e.g. `Qwen/Qwen3.5-9B` or `Qwen/Qwen3.8-27B`).",
    )
    p.add_argument(
        "--turn1-max-tokens",
        type=int,
        default=140,
        help="Max new tokens for Turn-1 bash inspection commands.",
    )
    p.add_argument(
        "--code-max-tokens",
        type=int,
        default=1024,
        help="Max new tokens for code patch generation (`1024` for 9B; `1536` for 27B on 96GB).",
    )
    p.add_argument(
        "--max-len",
        type=int,
        default=2048,
        help="Max trajectory token context length for Clipped GRPO updates (`2048` for 9B; `2560` for 27B).",
    )
    p.add_argument(
        "--ppo-epochs",
        type=int,
        default=2,
        help="Clipped GRPO optimization epochs per wave.",
    )
    p.add_argument(
        "--mini-batch-size",
        type=int,
        default=16,
        help="Trajectories accumulated per optimizer step inside Clipped Grouped-GRPO.",
    )
    p.add_argument(
        "--clip-eps",
        type=float,
        default=0.2,
        help="PPO/GRPO importance-ratio clip epsilon.",
    )
    p.add_argument(
        "--kl-beta",
        type=float,
        default=0.04,
        help="KL regularization coefficient against frozen base model (`disable_adapter()`).",
    )
    p.add_argument(
        "--lr-max",
        "--lr",
        dest="lr_max",
        type=float,
        default=1.5e-5,
        help="Initial AdamW learning rate at Wave 1 (`local-gpu`).",
    )
    p.add_argument(
        "--lr-min",
        "--min-lr",
        dest="lr_min",
        type=float,
        default=2.0e-6,
        help="Final cosine learning rate floor (`local-gpu`).",
    )
    p.add_argument(
        "--lr-schedule",
        choices=("cosine", "constant"),
        default="cosine",
        help="Learning-rate schedule across waves (`local-gpu`).",
    )
    p.add_argument(
        "--max-gen-batch-size",
        type=int,
        default=48,
        help="Max concurrent prompts per batched GPU decode call (halves automatically on CUDA OOM).",
    )
    p.add_argument("--lora-r", type=int, default=16, help="PEFT LoRA rank (`local-gpu`).")
    p.add_argument(
        "--temperature",
        type=float,
        default=0.85,
        help="Sampling temperature for training wave rollouts.",
    )
    p.add_argument(
        "--enable-thinking",
        action="store_true",
        help="Enable model thinking blocks in `apply_chat_template` when supported (`local-gpu`).",
    )
    p.add_argument(
        "--save-adapter",
        type=Path,
        default=None,
        help="Optional directory to export trained LoRA adapter (`local-gpu`).",
    )
    p.add_argument(
        "--skip-eval",
        action="store_true",
        help="Skip pre/post concurrent deterministic evaluation across selected train and holdout tasks.",
    )
    p.add_argument(
        "--eval-suite",
        action="store_true",
        help="Run pre/post concurrent evaluation in `dry-run` mode (enabled by default in `local-gpu`).",
    )
    p.add_argument(
        "--simulated-think-sec",
        type=float,
        default=0.55,
        help="Simulated LLM decode latency per turn in `dry-run` mode (triggers `idle_auto_pause_ms`).",
    )
    p.add_argument(
        "--idle-auto-pause-ms",
        type=int,
        default=None,
        help="Override idle auto-pause threshold in ms (0 disables; defaults to 300 in dry-run, tier policy in local-gpu).",
    )
    p.add_argument("--seed", type=int, default=42, help="Random seed for dry-run policy.")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    asyncio.run(run_pipeline(args))


__all__ = [
    "ALL_TASKS",
    "BACKEND_ORDER",
    "DryRunPolicyEngine",
    "HeterogeneousFourBackendEnv",
    "LocalMultiTurnGRPOEngine",
    "TASKS_BY_ID",
    "TRAIN_TASKS",
    "TaskSpec",
    "TrajectoryWAL",
    "_THIS_DIR",
    "_infer_model_size_b",
    "cosine_lr",
    "create_empty_telemetry",
    "filter_tasks_by_backends",
    "main",
    "open_stratabox_client",
    "parse_args",
    "parse_backends_arg",
    "run_pipeline",
    "summarize_backend_telemetry",
]


if __name__ == "__main__":
    main()
