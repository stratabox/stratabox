"""Cosine learning-rate schedule and deterministic CPU 3-turn dry-run policy engine."""

from __future__ import annotations

import asyncio
import math
import re
import time
from collections import defaultdict
from typing import Any

from frontier_tasks import TASKS_BY_ID, TRAIN_TASKS, TaskSpec


def cosine_lr(wave_idx: int, num_waves: int, lr_max: float, lr_min: float) -> float:
    if num_waves <= 1:
        return float(lr_max)
    progress = min(1.0, max(0.0, (wave_idx - 1) / (num_waves - 1)))
    return float(lr_min + 0.5 * (lr_max - lr_min) * (1.0 + math.cos(math.pi * progress)))


class DryRun3TurnPolicyEngine:
    """Deterministic CPU-only 3-turn policy for exercising self-debug rollouts without a GPU."""

    def __init__(self, *, simulated_think_sec: float = 0.6) -> None:
        self.simulated_think_sec = float(simulated_think_sec)
        self._lr = 0.0
        self._wave_idx = 0

    def info(self) -> dict[str, Any]:
        return {
            "mode": "dry-run",
            "model_name": "scripted-3turn-self-debug-policy",
            "device": "cpu",
            "vram_gb": 0.0,
        }

    def set_lr(self, lr: float) -> float:
        self._lr = float(lr)
        return self._lr

    @staticmethod
    def _extract_task(conv: list[dict[str, str]]) -> TaskSpec:
        for msg in conv:
            content = msg.get("content", "")
            for m in re.finditer(r"\[([a-z0-9-]+)\]", content):
                if m.group(1) in TASKS_BY_ID:
                    return TASKS_BY_ID[m.group(1)]
            for tid, task in TASKS_BY_ID.items():
                if tid in content:
                    return task
        return TRAIN_TASKS[0]

    @staticmethod
    def _buggy_baseline(task: TaskSpec) -> str:
        rel_key = task.target_file.lstrip("/")
        if rel_key in task.files:
            return task.files[rel_key]
        if task.patch_lang == "bash":
            return "#!/bin/bash\nexit 1\n"
        return "class MVCCStore:\n    pass\nclass RaftNode:\n    pass\nclass BPlusTree:\n    pass\n"

    @staticmethod
    def _syntax_error_patch(task: TaskSpec) -> str:
        if task.patch_lang == "bash":
            return "#!/bin/bash\nif [ ; then\n  echo broken\n"
        return "def broken_patch(:\n    return None\n"

    async def generate_actions(
        self,
        conversations: list[list[dict[str, str]]],
        max_new_tokens: int = 1536,
        temperature: float = 0.80,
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
        slot_counts: dict[str, int] = defaultdict(int)

        for conv in conversations:
            task = self._extract_task(conv)
            slot = slot_counts[task.task_id]
            slot_counts[task.task_id] += 1
            lang = task.patch_lang
            n_msgs = len(conv)

            is_stateful = task.backend != "fncall"
            if is_stateful and n_msgs == 2:
                inspect_cmd = (
                    f"ls -la $(dirname {task.target_file}) && head -n 40 {task.target_file}"
                )
                reply = f"Inspect the target file and directory layout.\n<bash>{inspect_cmd}</bash>"
            elif (is_stateful and n_msgs >= 6) or (not is_stateful and n_msgs >= 4):
                if greedy or slot == 0:
                    code = task.oracle_solution.rstrip()
                    reply = (
                        "Diagnosed the edge-case failure from the public self-test output; "
                        f"applying the complete fix:\n```{lang}\n{code}\n```"
                    )
                else:
                    code = self._buggy_baseline(task).rstrip()
                    reply = f"Submitting conservative repair attempt:\n```{lang}\n{code}\n```"
            else:
                if greedy or slot == 0:
                    code = task.oracle_solution.rstrip()
                    reply = f"Root cause identified; submitting complete implementation:\n```{lang}\n{code}\n```"
                elif slot == 1:
                    code = self._buggy_baseline(task).rstrip()
                    reply = f"Submitting initial candidate patch for public self-test:\n```{lang}\n{code}\n```"
                else:
                    code = self._syntax_error_patch(task).rstrip()
                    reply = f"Draft candidate patch for syntax pre-check:\n```{lang}\n{code}\n```"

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

    def update_from_dapo_groups(
        self,
        groups: list[dict[str, Any]],
        *,
        kl_beta: float = 0.04,
        max_len: int = 3584,
        ppo_epochs: int = 2,
        clip_eps_low: float = 0.20,
        clip_eps_high: float = 0.28,
        mini_batch_size: int = 16,
        require_positive_pass: bool = True,
    ) -> dict[str, Any]:
        del kl_beta, clip_eps_low, clip_eps_high
        t0 = time.perf_counter()
        self._wave_idx += 1

        all_group_advs: list[list[float]] = []
        all_group_act_counts: list[list[int]] = []
        active_groups = 0
        active_trajs = 0
        skipped_all_solved = 0
        skipped_all_zero = 0
        skipped_flat = 0
        seq_max_len = 0
        loss_terms: list[float] = []

        for grp in groups:
            trajs = grp["trajectories"]
            rewards = [float(r) for r in grp["rewards"]]
            pass_ratios = [float(p) for p in grp.get("pass_ratios", rewards)]
            act_counts = [
                sum(len(m["content"].split()) for m in tr if m.get("role") == "assistant")
                for tr in trajs
            ]
            all_group_act_counts.append(act_counts)
            for tr in trajs:
                tok_est = sum(len(m["content"].split()) for m in tr)
                seq_max_len = max(seq_max_len, min(int(max_len), tok_est))

            if min(pass_ratios) >= 1.0 - 1e-6:
                skipped_all_solved += 1
                all_group_advs.append([0.0 for _ in rewards])
                continue
            if require_positive_pass and max(pass_ratios) <= 1e-6:
                skipped_all_zero += 1
                all_group_advs.append([0.0 for _ in rewards])
                continue
            if (max(rewards) - min(rewards)) < 1e-4:
                skipped_flat += 1
                all_group_advs.append([0.0 for _ in rewards])
                continue

            r_mean = sum(rewards) / len(rewards)
            advs = [round(max(-1.5, min(1.5, r - r_mean)), 4) for r in rewards]
            all_group_advs.append(advs)
            active_groups += 1
            active_trajs += len(rewards)
            loss_terms.append(-sum(a * r for a, r in zip(advs, rewards)) / len(rewards))

        if active_trajs == 0:
            return {
                "skipped": True,
                "active_groups": 0,
                "total_groups": len(groups),
                "skipped_all_solved": skipped_all_solved,
                "skipped_all_zero": skipped_all_zero,
                "skipped_flat": skipped_flat,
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
            "skipped_all_solved": skipped_all_solved,
            "skipped_all_zero": skipped_all_zero,
            "skipped_flat": skipped_flat,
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
