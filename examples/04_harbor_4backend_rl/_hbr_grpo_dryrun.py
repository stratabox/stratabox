"""Curriculum scheduling and deterministic CPU dry-run policy for Harbor GRPO."""

from __future__ import annotations

import asyncio
import math
import random
import time
from collections.abc import Sequence
from typing import Any

from harbor_env import DEFAULT_CODE_MAX_TOKENS
from harbor_tasks import ALL_TASKS, TASKS_BY_ID, TRAIN_TASKS, BackendName, TaskSpec


def cosine_lr(
    wave_idx: int,
    num_waves: int,
    lr_max: float = 1.5e-5,
    lr_min: float = 2.0e-6,
) -> float:
    """Cosine decay from `lr_max` (wave 1) down to `lr_min` (final wave)."""
    if num_waves <= 1:
        return float(lr_max)
    progress = min(1.0, max(0.0, (wave_idx - 1) / (num_waves - 1)))
    return float(lr_min + 0.5 * (lr_max - lr_min) * (1.0 + math.cos(math.pi * progress)))


def interleave_tasks_by_backend(
    tasks: Sequence[TaskSpec],
    backends: Sequence[BackendName],
) -> list[TaskSpec]:
    """Interleave tasks across selected backends so mini-batches mix all active tiers."""
    by_b: dict[BackendName, list[TaskSpec]] = {
        b: [t for t in tasks if t.backend == b] for b in backends
    }
    max_per_b = max((len(v) for v in by_b.values()), default=0)
    interleaved: list[TaskSpec] = []
    for idx in range(max_per_b):
        for b in backends:
            if idx < len(by_b[b]):
                interleaved.append(by_b[b][idx])
    return interleaved


class DryRunPolicyEngine:
    """Deterministic scripted/noisy policy for CPU-only 4-backend Harbor RL verification.

    Produces controlled per-task reward variance across multi-task waves so the FnCall
    syntax pre-gate, Harbor `Verifier.verify()`, `idle_auto_pause_ms`, grouped GRPO
    advantage normalization, and `TrajectoryWAL` can be exercised without a GPU.
    """

    def __init__(self, *, seed: int = 42, simulated_think_sec: float = 0.0) -> None:
        self._rng = random.Random(seed)
        self._wave_idx = 0
        self._lr = 0.0
        self.simulated_think_sec = float(simulated_think_sec)
        self._tasks_by_title: dict[str, TaskSpec] = {t.title: t for t in ALL_TASKS}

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

    def _resolve_task(self, conv: list[dict[str, str]]) -> TaskSpec:
        user_msg = conv[1]["content"] if len(conv) > 1 else ""
        for tid, task in TASKS_BY_ID.items():
            if tid in user_msg:
                return task
        for title, task in self._tasks_by_title.items():
            if title in user_msg:
                return task
        return TRAIN_TASKS[0]

    @staticmethod
    def _buggy_source_for_task(task: TaskSpec) -> str:
        rel_target = task.target_file.lstrip("/")
        if rel_target in task.files:
            return task.files[rel_target]
        if task.patch_lang == "bash":
            return "#!/bin/bash\nexit 1\n"
        return "pass\n"

    @staticmethod
    def _syntax_error_patch(task: TaskSpec) -> str:
        if task.patch_lang == "bash":
            return "#!/bin/bash\nif [ 1 -eq 1 ]; then\n  echo missing_fi\n"
        return "def broken_patch(:\n    return None\n"

    async def generate_actions(
        self,
        conversations: list[list[dict[str, str]]],
        max_new_tokens: int = DEFAULT_CODE_MAX_TOKENS,
        temperature: float = 0.85,
        greedy: bool = False,
        max_batch_size: int = 48,
    ) -> dict[str, Any]:
        del temperature
        t0 = time.perf_counter()
        if self.simulated_think_sec > 0:
            await asyncio.sleep(self.simulated_think_sec)

        replies: list[str] = []
        token_counts: list[int] = []
        truncated_flags: list[bool] = []
        per_task_slot: dict[str, int] = {}

        for conv in conversations:
            task = self._resolve_task(conv)
            slot = per_task_slot.get(task.task_id, 0)
            per_task_slot[task.task_id] = slot + 1
            lang = task.patch_lang
            is_turn2 = len(conv) > 2

            if task.turns == 2 and not is_turn2:
                reply = (
                    f"<think>Inspect {task.target_file} and public checks first.</think>\n"
                    f"<bash>{task.inspect_hint}</bash>"
                )
            elif greedy:
                reply = (
                    f"<think>Apply verified fix for {task.task_id}.</think>\n"
                    f"```{lang}\n{task.oracle_solution.rstrip()}\n```"
                )
            else:
                # Assign slot 0 the oracle solution, slot 2 (or alternating slot 1) a syntax
                # error to exercise the Tier-0 FnCall pre-gate, and other slots the baseline.
                task_parity = (sum(ord(ch) for ch in task.task_id) + self._wave_idx) % 2
                if slot == 0:
                    code = task.oracle_solution.rstrip()
                    think = f"Apply complete fix to {task.target_file}."
                elif slot == 2 or (slot == 1 and task_parity == 1):
                    code = self._syntax_error_patch(task).rstrip()
                    think = "Draft candidate patch with syntax defect."
                else:
                    code = self._buggy_source_for_task(task).rstrip()
                    think = "Keep baseline implementation to check partial verifier feedback."
                reply = f"<think>{think}</think>\n```{lang}\n{code}\n```"

            tok_cnt = max(1, len(reply.split()))
            replies.append(reply)
            token_counts.append(tok_cnt)
            truncated_flags.append(bool(tok_cnt >= max_new_tokens))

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
        del kl_beta, max_len, clip_eps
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
                seq_max_len = max(
                    seq_max_len,
                    sum(len(m["content"].split()) for m in tr),
                )

            n = len(rewards)
            if n <= 1:
                all_group_advs.append([0.0 for _ in rewards])
                continue
            mean_r = sum(rewards) / n
            std_r = math.sqrt(sum((r - mean_r) ** 2 for r in rewards) / (n - 1))
            if std_r < 1e-6:
                all_group_advs.append([0.0 for _ in rewards])
                continue
            advs = [round((r - mean_r) / (std_r + 1e-8), 4) for r in rewards]
            all_group_advs.append(advs)
            active_groups += 1
            active_trajs += n
            loss_terms.extend([-a * r for a, r in zip(advs, rewards, strict=True)])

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
            "loss": round(sum(loss_terms) / len(loss_terms), 6),
            "kl": 0.0,
            "clipped_frac": 0.0,
            "group_advantages": all_group_advs,
            "group_action_token_counts": all_group_act_counts,
            "seq_max_len": seq_max_len,
            "micro_bs": 1,
            "truncated_trajectories": 0,
            "gpu_update_sec": time.perf_counter() - t0,
        }
