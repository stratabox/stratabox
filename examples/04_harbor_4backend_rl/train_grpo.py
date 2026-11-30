#!/usr/bin/env python3
"""4-Backend Heterogeneous Harbor Clipped Grouped-GRPO Trainer.

Wave-based RL trainer built on `stratabox_harbor:StrataBoxEnvironment` and Harbor `Verifier`:
- Launches a 3-edge StrataBox cluster (`--edges 3`) when `--endpoint` is not set.
- Executes selected training tasks concurrently per wave (`len(train_tasks) * G`), with
  batched policy decoding, `idle_auto_pause_ms` memory reclamation, Tier-0 `FnCall` syntax
  pre-checks, and Clipped Grouped-GRPO updates.

Supported CLI workflows:
- `--mode dry-run` (default): CPU-only scripted/noisy policy without PyTorch or GPU deps.
- `--oracle-preflight`: Verifies buggy baselines score `< 1.0` and oracle solutions score
  `1.0` with backend isolation checks across selected tasks.
- `--mode local-gpu`: Lazy-imports `torch`, `transformers`, and `peft` for LoRA / QLoRA
  Clipped Grouped-GRPO training.

Examples:
    ./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/train_grpo.py \\
      --mode dry-run --waves 1 --group-size 2

    ./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/train_grpo.py \\
      --oracle-preflight

    ./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/train_grpo.py \\
      --mode local-gpu --model Qwen/Qwen3.5-9B --waves 6 --group-size 4 --edges 3 \\
      --code-max-tokens 1024 --max-len 2048 --ppo-epochs 2 --mini-batch-size 16 \\
      --clip-eps 0.2 --kl-beta 0.04 --lr-max 1.5e-5 --lr-min 2e-6 \\
      --out-dir ./runs/harbor_hc_9b --save-adapter ./runs/harbor_hc_9b/lora_adapter
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import tempfile
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _hbr_grpo_dryrun import DryRunPolicyEngine, cosine_lr, interleave_tasks_by_backend
from _hbr_grpo_engine import LocalMultiTurnGRPOEngine, _infer_model_size_b
from _hbr_grpo_runner import run_cli
from harbor_env import (
    DEFAULT_CODE_MAX_TOKENS,
    DEFAULT_TURN1_MAX_TOKENS,
    HarborFourBackendEnv,
    TrajectoryWAL,
    create_empty_telemetry,
    open_stratabox_cluster,
    summarize_eval,
    summarize_telemetry,
)
from harbor_tasks import (
    ALL_TASKS,
    BACKEND_ORDER,
    TASKS_BY_ID,
    TRAIN_TASKS,
    BackendName,
    TaskSpec,
    filter_tasks_by_backends,
    parse_backends_arg,
)
from stratabox import DEFAULT_ROOT_TOKEN, StrataBoxClient
from stratabox_harbor.environment import _LoopClientPool


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_out = Path(tempfile.gettempdir()) / "stratabox-harbor-4backend-rl"
    p = argparse.ArgumentParser(
        description="4-Backend Heterogeneous Harbor Clipped Grouped-GRPO Trainer",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument(
        "--mode",
        choices=("dry-run", "local-gpu"),
        default="dry-run",
        help="`dry-run` runs a deterministic CPU policy; `local-gpu` trains with PyTorch+LoRA.",
    )
    p.add_argument(
        "--oracle-preflight",
        action="store_true",
        help="Run Harbor Oracle preflight across selected backends and exit.",
    )
    p.add_argument(
        "--waves",
        type=int,
        default=6,
        help="Number of concurrent multi-task training waves.",
    )
    p.add_argument(
        "--group-size",
        type=int,
        default=4,
        help="Parallel Harbor rollouts per task inside each wave (G).",
    )
    p.add_argument(
        "--edges",
        type=int,
        default=3,
        help="Number of local edge nodes when auto-launching an ephemeral cluster.",
    )
    p.add_argument(
        "--backends",
        type=str,
        default=",".join(BACKEND_ORDER),
        help="Comma-separated subset of StrataBox backends (fncall,container,microvm,fullvm).",
    )
    p.add_argument(
        "--endpoint",
        type=str,
        default=os.environ.get("STRATABOX_ENDPOINT"),
        help="Existing StrataBox control-plane URL. If omitted, launches an ephemeral local cluster.",
    )
    p.add_argument(
        "--token",
        type=str,
        default=os.environ.get("STRATABOX_TOKEN", DEFAULT_ROOT_TOKEN),
        help="StrataBox root bearer token.",
    )
    p.add_argument(
        "--out-dir",
        "--output-dir",
        dest="out_dir",
        type=Path,
        default=default_out,
        help="Directory for WAL files (`trajectories.jsonl`, `wave_metrics.jsonl`, `summary_report.json`).",
    )
    p.add_argument(
        "--code-max-tokens",
        type=int,
        default=DEFAULT_CODE_MAX_TOKENS,
        help="Max new tokens for final code generation (Turn-2 stateful + Turn-1 FnCall).",
    )
    p.add_argument(
        "--turn1-max-tokens",
        type=int,
        default=DEFAULT_TURN1_MAX_TOKENS,
        help="Max new tokens for Turn-1 `<bash>` inspection on stateful tiers.",
    )
    p.add_argument(
        "--max-len",
        type=int,
        default=2048,
        help="Max total token length for Clipped GRPO backward pass.",
    )
    p.add_argument(
        "--ppo-epochs",
        type=int,
        default=2,
        help="Number of Clipped GRPO epochs per wave.",
    )
    p.add_argument(
        "--mini-batch-size",
        type=int,
        default=16,
        help="Trajectories accumulated per optimizer step inside Clipped GRPO.",
    )
    p.add_argument(
        "--clip-eps",
        type=float,
        default=0.2,
        help="PPO/GRPO probability ratio clipping epsilon.",
    )
    p.add_argument(
        "--kl-beta",
        type=float,
        default=0.04,
        help="KL regularization coefficient against reference base model.",
    )
    p.add_argument(
        "--lr-max",
        type=float,
        default=1.5e-5,
        help="Initial cosine peak learning rate (`--mode local-gpu`).",
    )
    p.add_argument(
        "--lr-min",
        type=float,
        default=2.0e-6,
        help="Final cosine minimum learning rate (`--mode local-gpu`).",
    )
    p.add_argument(
        "--max-gen-batch-size",
        type=int,
        default=48,
        help="Maximum prompt batch size per `model.generate()` call (halves on CUDA OOM).",
    )
    p.add_argument(
        "--model",
        type=str,
        default="Qwen/Qwen3.5-9B",
        help="HuggingFace model ID (`--mode local-gpu`).",
    )
    p.add_argument(
        "--lora-r",
        type=int,
        default=16,
        help="LoRA rank (`--mode local-gpu`).",
    )
    p.add_argument(
        "--enable-thinking",
        action="store_true",
        help="Enable model thinking blocks in `apply_chat_template` when supported.",
    )
    p.add_argument(
        "--temperature",
        type=float,
        default=0.85,
        help="Sampling temperature for training waves.",
    )
    p.add_argument(
        "--idle-auto-pause-ms",
        type=int,
        default=None,
        help="Optional override for stateful backends' `idle_auto_pause_ms`.",
    )
    p.add_argument(
        "--simulated-think-sec",
        type=float,
        default=0.0,
        help="Simulated LLM generation latency per turn in `--mode dry-run`.",
    )
    p.add_argument(
        "--skip-eval",
        action="store_true",
        help="Skip Pre-RL and Post-RL concurrent greedy evaluation waves.",
    )
    p.add_argument(
        "--eval-suite",
        action="store_true",
        help="Run Pre-RL and Post-RL concurrent greedy evaluation in `--mode dry-run` too.",
    )
    p.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for `--mode dry-run`.",
    )
    p.add_argument(
        "--save-adapter",
        type=Path,
        default=None,
        help="Optional directory to export trained PEFT LoRA adapter (`--mode local-gpu`).",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    asyncio.run(run_cli(args))
    return 0


__all__ = [
    "ALL_TASKS",
    "BACKEND_ORDER",
    "BackendName",
    "DEFAULT_CODE_MAX_TOKENS",
    "DEFAULT_ROOT_TOKEN",
    "DEFAULT_TURN1_MAX_TOKENS",
    "DryRunPolicyEngine",
    "HarborFourBackendEnv",
    "LocalMultiTurnGRPOEngine",
    "StrataBoxClient",
    "TASKS_BY_ID",
    "TRAIN_TASKS",
    "TaskSpec",
    "TrajectoryWAL",
    "_LoopClientPool",
    "_infer_model_size_b",
    "cosine_lr",
    "create_empty_telemetry",
    "filter_tasks_by_backends",
    "interleave_tasks_by_backend",
    "main",
    "open_stratabox_cluster",
    "parse_args",
    "parse_backends_arg",
    "run_cli",
    "summarize_eval",
    "summarize_telemetry",
]


if __name__ == "__main__":
    raise SystemExit(main())
