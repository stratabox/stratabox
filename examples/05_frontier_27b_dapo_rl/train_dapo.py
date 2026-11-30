#!/usr/bin/env python3
"""Frontier 27B 3-Turn Self-Debug + Dr.GRPO / DAPO Trainer on StrataBox.

Runs 3-turn self-debugging and Dr.GRPO + DAPO policy updates across StrataBox's four
execution backends (`fncall`, `container`, Firecracker `microvm`, QEMU `fullvm`):
  1. 12-task 4-backend suite (`frontier_tasks.py`: 8 train + 4 holdout)
  2. 3-turn rollout loop with Turn-2 live public self-tests (`dapo_env.py`)
  3. Dr.GRPO + DAPO updates (`LocalDAPOEngine.update_from_dapo_groups`)
  4. Sampled `Avg@K` / `Pass@K` and greedy `Pass@1` evaluation

CLI examples:
    python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \\
      --mode dry-run --waves 1 --group-size 3 --eval-k 2 --out-dir /tmp/stratabox-ex05-dry

    python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --oracle-preflight

    python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \\
      --mode local-gpu --model Qwen/Qwen3.8-27B \\
      --waves 6 --group-size 6 --eval-k 4 --edges 3 \\
      --code-max-tokens 1536 --max-len 3584 \\
      --ppo-epochs 2 --mini-batch-size 16 \\
      --clip-eps-low 0.20 --clip-eps-high 0.28 --kl-beta 0.04 \\
      --lr-max 8e-6 --lr-min 2e-6 \\
      --out-dir ./runs/frontier_27b_dapo \\
      --save-adapter ./runs/frontier_27b_dapo/lora_adapter
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import difflib
import gc
import json
import math
import os
import re
import sys
import time
from collections import defaultdict
from contextlib import suppress
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _f27_dapo_dryrun import DryRun3TurnPolicyEngine, cosine_lr  # noqa: E402
from _f27_dapo_gpu import LocalDAPOEngine, _infer_model_size_b  # noqa: E402
from _f27_dapo_loss import _DAPOUpdateMixin  # noqa: E402
from _f27_dapo_runner import (  # noqa: E402
    _persist_entries,
    _run_pipeline_inner,
    main,
    parse_args,
    run_pipeline,
)
from dapo_env import (  # noqa: E402
    Frontier3TurnEnv,
    TrajectoryWAL,
    create_empty_3turn_telemetry,
    open_stratabox_client,
    summarize_3turn_telemetry,
    summarize_multi_eval,
)
from frontier_tasks import (  # noqa: E402
    ALL_FRONTIER_TASKS,
    ALL_TASKS,
    BACKEND_ORDER,
    FRONTIER_TASKS_BY_ID,
    HOLDOUT_FRONTIER_TASKS,
    HOLDOUT_TASKS,
    TASKS_BY_ID,
    TRAIN_FRONTIER_TASKS,
    TRAIN_TASKS,
    TaskSpec,
    filter_tasks_by_backends,
    parse_backends_arg,
)

__all__ = [
    "ALL_FRONTIER_TASKS",
    "ALL_TASKS",
    "Any",
    "BACKEND_ORDER",
    "DryRun3TurnPolicyEngine",
    "FRONTIER_TASKS_BY_ID",
    "Frontier3TurnEnv",
    "HOLDOUT_FRONTIER_TASKS",
    "HOLDOUT_TASKS",
    "LocalDAPOEngine",
    "Path",
    "TASKS_BY_ID",
    "TRAIN_FRONTIER_TASKS",
    "TRAIN_TASKS",
    "TaskSpec",
    "TrajectoryWAL",
    "_DAPOUpdateMixin",
    "_THIS_DIR",
    "_infer_model_size_b",
    "_persist_entries",
    "_run_pipeline_inner",
    "argparse",
    "asyncio",
    "cosine_lr",
    "create_empty_3turn_telemetry",
    "datetime",
    "defaultdict",
    "difflib",
    "filter_tasks_by_backends",
    "gc",
    "json",
    "main",
    "math",
    "open_stratabox_client",
    "os",
    "parse_args",
    "parse_backends_arg",
    "re",
    "run_pipeline",
    "summarize_3turn_telemetry",
    "summarize_multi_eval",
    "suppress",
    "sys",
    "time",
]

if __name__ == "__main__":
    main()
