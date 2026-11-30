"""Cosine learning-rate schedule and deterministic CPU dry-run policy engine."""

from __future__ import annotations

import asyncio
import math
import re
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from tasks import (  # noqa: E402
    TASKS_BY_ID,
    TRAIN_TASKS,
    TaskSpec,
)


def cosine_lr(wave_idx: int, num_waves: int, lr_max: float, lr_min: float) -> float:
    """Cosine decay from `lr_max` (wave 1) to `lr_min` (final wave)."""
    if num_waves <= 1:
        return float(lr_max)
    progress = min(1.0, max(0.0, (wave_idx - 1) / (num_waves - 1)))
    return float(lr_min + 0.5 * (lr_max - lr_min) * (1.0 + math.cos(math.pi * progress)))


class DryRunPolicyEngine:
    """Deterministic scripted policy for CPU-only concurrent 4-backend RL verification.

    Mixes oracle solutions, buggy baselines, and syntax errors across rollouts in each
    task group so selected backends, the `FnCall` syntax pre-gate, `idle_auto_pause_ms`,
    per-task GRPO advantage normalization, and `TrajectoryWAL` execute end to end.
    """

    def __init__(self, *, seed: int = 42, simulated_think_sec: float = 0.55) -> None:
        self.seed = int(seed)
        self._wave_idx = 0
        self.simulated_think_sec = float(simulated_think_sec)
        self._lr = 0.0

    def info(self) -> dict[str, Any]:
        return {
            "mode": "dry-run",
            "model_name": "scripted-noisy-policy",
            "device": "cpu",
            "vram_gb": 0.0,
        }

    def set_lr(self, lr: float) -> float:
        self._lr = float(lr)
        return self._lr

    @staticmethod
    def _extract_task(conv: list[dict[str, str]]) -> TaskSpec:
        user_msg = conv[1]["content"] if len(conv) > 1 else ""
        m = re.search(r"Task \(([^|\s)]+)", user_msg)
        if m and m.group(1) in TASKS_BY_ID:
            return TASKS_BY_ID[m.group(1)]
        return TRAIN_TASKS[0]

    @staticmethod
    def _buggy_baseline(task: TaskSpec) -> str:
        rel_key = task.target_file.lstrip("/")
        if rel_key in task.files:
            return task.files[rel_key]
        if task.patch_lang == "bash":
            return "#!/bin/bash\nexit 1\n"
        return "def placeholder(*args, **kwargs):\n    return 0\n"

    @staticmethod
    def _syntax_error_patch(task: TaskSpec) -> str:
        if task.patch_lang == "bash":
            return "#!/bin/bash\nif [ ; then\n  echo broken\n"
        return "def broken_patch(:\n    return None\n"

    async def generate_actions(
        self,
        conversations: list[list[dict[str, str]]],
        max_new_tokens: int = 1024,
        temperature: float = 0.85,
        greedy: bool = False,
        max_batch_size: int = 48,
    ) -> dict[str, Any]:
        del max_new_tokens, temperature
        t0 = time.perf_counter()
        if self.simulated_think_sec > 0 and not greedy:
            await asyncio.sleep(self.simulated_think_sec)

        replies: list[str] = []
        token_counts: list[int] = []
        truncated_flags: list[bool] = []
        task_slot_counts: dict[str, int] = defaultdict(int)
        task_totals: dict[str, int] = defaultdict(int)
        for conv in conversations:
            task_totals[self._extract_task(conv).task_id] += 1

        for conv in conversations:
            task = self._extract_task(conv)
            slot = task_slot_counts[task.task_id]
            task_slot_counts[task.task_id] += 1
            lang = task.patch_lang
            is_turn2 = len(conv) > 2

            if task.turns == 2 and not is_turn2:
                reply = (
                    "<think>Inspect target source files and run public checks first.</think>\n"
                    f"<bash>{task.inspect_hint}</bash>"
                )
            elif greedy:
                reply = (
                    "<think>Apply verified fix addressing all edge cases.</think>\n"
                    f"```{lang}\n{task.oracle_solution.rstrip()}\n```"
                )
            else:
                # Ensure non-zero reward variance per task group and trigger FnCall syntax
                # pre-gate rejections even when G=2.
                g_for_task = task_totals[task.task_id]
                task_hash = (sum(ord(c) for c in task.task_id) + self._wave_idx) % 3
                if slot == 0:
                    code = task.oracle_solution.rstrip()
                    thought = "Fix root cause identified during sandbox inspection."
                elif slot == 2 or (g_for_task == 2 and slot == 1 and task_hash == 0):
                    code = self._syntax_error_patch(task).rstrip()
                    thought = "Draft candidate patch with syntax error to exercise FnCall gate."
                else:
                    code = self._buggy_baseline(task).rstrip()
                    thought = "Attempt conservative baseline patch."
                reply = f"<think>{thought}</think>\n```{lang}\n{code}\n```"

            replies.append(reply)
            token_counts.append(max(1, len(reply.split())))
            truncated_flags.append(False)

        return {
            "replies": replies,
            "gen_token_counts": token_counts,
            "truncated_flags": truncated_flags,
            "gpu_gen_sec": time.perf_counter() - t0,
            "effective_batch_size": min(max(1, int(max_batch_size)), max(1, len(conversations))),
        }

    def update_from_grouped_trajectories(
        self,
        groups: list[dict[str, Any]],
        *,
        kl_beta: float = 0.04,
        max_len: int = 2048,
        ppo_epochs: int = 2,
        clip_eps: float = 0.2,
        mini_batch_size: int = 16,
    ) -> dict[str, Any]:
        del kl_beta, clip_eps
        t0 = time.perf_counter()
        self._wave_idx += 1

        all_group_advs: list[list[float]] = []
        all_group_act_counts: list[list[int]] = []
        active_groups = 0
        active_trajs = 0
        seq_max_len = 0
        loss_terms: list[float] = []

        for grp in groups:
            trajs = grp["trajectories"]
            rewards = [float(r) for r in grp["rewards"]]
            act_counts = [
                sum(len(m["content"].split()) for m in tr if m.get("role") == "assistant")
                for tr in trajs
            ]
            all_group_act_counts.append(act_counts)
            for tr in trajs:
                tok_est = sum(len(m["content"].split()) for m in tr)
                seq_max_len = max(seq_max_len, min(int(max_len), tok_est))

            n = len(rewards)
            if n <= 1:
                all_group_advs.append([0.0 for _ in rewards])
                continue
            mean_r = sum(rewards) / n
            var_r = sum((r - mean_r) ** 2 for r in rewards) / (n - 1)
            std_r = math.sqrt(var_r)
            if std_r < 1e-6:
                all_group_advs.append([0.0 for _ in rewards])
                continue
            advs = [round((r - mean_r) / (std_r + 1e-8), 4) for r in rewards]
            all_group_advs.append(advs)
            active_groups += 1
            active_trajs += n
            loss_terms.append(-sum(a * r for a, r in zip(advs, rewards)) / n)

        if active_trajs == 0:
            return {
                "skipped": True,
                "active_groups": 0,
                "total_groups": len(groups),
                "active_trajectories": 0,
                "optimizer_steps": 0,
                "loss": 0.0,
                "kl": 0.0,
                "clipped_frac": 0.0,
                "group_advantages": all_group_advs,
                "group_action_token_counts": all_group_act_counts,
                "seq_max_len": seq_max_len,
                "micro_bs": 1,
                "truncated_trajectories": 0,
                "gpu_update_sec": time.perf_counter() - t0,
            }

        mb_sz = max(1, int(mini_batch_size))
        opt_steps = max(1, int(ppo_epochs)) * math.ceil(active_trajs / mb_sz)
        return {
            "skipped": False,
            "active_groups": active_groups,
            "total_groups": len(groups),
            "active_trajectories": active_trajs,
            "optimizer_steps": opt_steps,
            "loss": round(sum(loss_terms) / max(1, len(loss_terms)), 6),
            "kl": 0.0,
            "clipped_frac": 0.0,
            "group_advantages": all_group_advs,
            "group_action_token_counts": all_group_act_counts,
            "seq_max_len": seq_max_len,
            "micro_bs": 1,
            "truncated_trajectories": 0,
            "gpu_update_sec": time.perf_counter() - t0,
        }
