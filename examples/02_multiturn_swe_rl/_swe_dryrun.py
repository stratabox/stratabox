"""Deterministic CPU dry-run policy and multi-turn action-mask alignment utilities."""

from __future__ import annotations

import asyncio
import difflib
import math
import random
import re
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from tasks import REFERENCE_FIXES, TASKS_BY_ID, TRAIN_SWE_TASKS  # noqa: E402


class DryRunPolicyEngine:
    """Deterministic scripted policy for CPU-only end-to-end pipeline verification.

    Turn 1 emits a repository inspection command; Turn 2 mixes reference fixes, unmodified
    buggy files, and syntax-invalid patches across group slots so advantage normalization,
    `FnCall` AST gating, upperdir auditing, and WAL persistence are exercised together.
    """

    def __init__(self, *, seed: int = 42, simulated_think_sec: float = 0.0) -> None:
        self._rng = random.Random(seed)
        self._step_idx = 0
        self.simulated_think_sec = float(simulated_think_sec)

    def info(self) -> dict[str, Any]:
        return {
            "mode": "dry-run",
            "model_name": "scripted-noisy-policy",
            "device": "cpu",
            "vram_gb": 0.0,
        }

    @staticmethod
    def _extract_task_id(conv: list[dict[str, str]]) -> str:
        user_msg = conv[1]["content"] if len(conv) > 1 else ""
        m = re.search(r"Task \(([^)]+)\):", user_msg)
        if m and m.group(1) in TASKS_BY_ID:
            return m.group(1)
        return TRAIN_SWE_TASKS[0]["task_id"]

    async def generate_actions(
        self,
        conversations: list[list[dict[str, str]]],
        max_new_tokens: int = 1024,
        temperature: float = 0.85,
        greedy: bool = False,
    ) -> dict[str, Any]:
        del max_new_tokens, temperature
        t0 = time.perf_counter()
        if self.simulated_think_sec > 0:
            await asyncio.sleep(self.simulated_think_sec)

        replies: list[str] = []
        token_counts: list[int] = []
        is_turn2 = len(conversations[0]) > 2 if conversations else False

        for slot, conv in enumerate(conversations):
            task_id = self._extract_task_id(conv)
            task = TASKS_BY_ID[task_id]

            if not is_turn2:
                reply = (
                    "<think>Inspect source file and run public unit tests.</think>\n"
                    "<bash>cat /workspace/repo/app.py && python3 /workspace/repo/test_public.py</bash>"
                )
            elif greedy:
                reply = (
                    "<think>Apply boundary condition fix to app.py.</think>\n"
                    f"```python\n{REFERENCE_FIXES[task_id]}```"
                )
            else:
                if slot == 0:
                    reply = (
                        "<think>Fix edge case identified by public test output.</think>\n"
                        f"```python\n{REFERENCE_FIXES[task_id]}```"
                    )
                elif slot == 2 or (len(conversations) == 2 and self._step_idx % 3 == 2 and slot == 1):
                    reply = (
                        "<think>Attempt patch with syntax error for FnCall gate check.</think>\n"
                        "```python\ndef broken_patch(:\n    return None\n```"
                    )
                else:
                    buggy = task["files"]["workspace/repo/app.py"]
                    reply = (
                        "<think>Keep baseline implementation with minor formatting tweak.</think>\n"
                        f"```python\n{buggy}```"
                    )

            replies.append(reply)
            token_counts.append(max(1, len(reply.split())))

        return {
            "replies": replies,
            "gen_token_counts": token_counts,
            "gpu_gen_sec": time.perf_counter() - t0,
        }

    def update_from_trajectories(
        self,
        trajectories: list[list[dict[str, str]]],
        rewards: list[float],
        kl_beta: float = 0.02,
    ) -> dict[str, Any]:
        del kl_beta
        t0 = time.perf_counter()
        self._step_idx += 1

        action_token_counts = [
            sum(len(m["content"].split()) for m in traj if m.get("role") == "assistant")
            for traj in trajectories
        ]
        n = len(rewards)
        if n <= 1:
            return {
                "skipped": True,
                "loss": 0.0,
                "kl": 0.0,
                "advantages": [0.0 for _ in rewards],
                "action_token_counts": action_token_counts,
                "gpu_update_sec": time.perf_counter() - t0,
            }

        mean_r = sum(rewards) / n
        var_r = sum((r - mean_r) ** 2 for r in rewards) / (n - 1)
        std_r = math.sqrt(var_r)
        if std_r < 1e-6:
            return {
                "skipped": True,
                "loss": 0.0,
                "kl": 0.0,
                "advantages": [0.0 for _ in rewards],
                "action_token_counts": action_token_counts,
                "gpu_update_sec": time.perf_counter() - t0,
            }

        advantages = [round((r - mean_r) / (std_r + 1e-8), 4) for r in rewards]
        return {
            "skipped": False,
            "loss": round(-sum(a * r for a, r in zip(advantages, rewards)) / n, 5),
            "kl": 0.0,
            "advantages": advantages,
            "action_token_counts": action_token_counts,
            "gpu_update_sec": time.perf_counter() - t0,
        }


def encode_trajectory_with_action_mask(
    messages: list[dict[str, str]],
    render_prefix_ids: Callable[[list[dict[str, str]], bool], list[int]],
) -> tuple[list[int], list[int]]:
    """Encode a multi-turn conversation and mark only assistant action tokens with `1`.

    System prompts and sandbox observations (`role == "user"`) receive mask `0` so policy
    gradients do not optimize over environment stdout/stderr. Sequence alignment handles chat
    templates whose prefix tokens rewrite earlier thinking blocks across turns.
    """

    def _common_prefix_len(a: list[int], b: list[int]) -> int:
        limit = min(len(a), len(b))
        k = 0
        while k < limit and a[k] == b[k]:
            k += 1
        return k

    def _align_mask(
        old_ids: list[int], old_mask: list[int], new_ids: list[int], new_label: int
    ) -> list[int]:
        matcher = difflib.SequenceMatcher(None, old_ids, new_ids, autojunk=False)
        aligned: list[int] = []
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                aligned.extend(old_mask[i1:i2])
            elif tag in ("insert", "replace"):
                aligned.extend([new_label] * (j2 - j1))
        return aligned

    full_ids: list[int] = []
    action_mask: list[int] = []
    seen_user = False
    for idx, msg in enumerate(messages):
        if msg["role"] == "user":
            seen_user = True
        # Some Jinja chat templates require at least one user turn before rendering.
        if not seen_user and msg["role"] != "assistant":
            continue
        upto_ids = render_prefix_ids(messages[: idx + 1], False)
        is_action = 1 if msg["role"] == "assistant" else 0
        if not full_ids:
            full_ids = upto_ids
            action_mask = [is_action] * len(upto_ids)
            continue

        if not is_action:
            if upto_ids[: len(full_ids)] == full_ids:
                action_mask.extend([0] * (len(upto_ids) - len(full_ids)))
                full_ids = upto_ids
            else:
                action_mask = _align_mask(full_ids, action_mask, upto_ids, 0)
                full_ids = upto_ids
        else:
            prefix_ids = render_prefix_ids(messages[:idx], True)
            lcp = _common_prefix_len(prefix_ids, upto_ids)
            if upto_ids[: len(full_ids)] == full_ids and lcp >= len(full_ids):
                action_mask.extend([0] * (lcp - len(full_ids)))
                action_mask.extend([1] * (len(upto_ids) - lcp))
                full_ids = upto_ids
            else:
                header_mask = _align_mask(full_ids, action_mask, upto_ids[:lcp], 0)
                action_mask = header_mask + [1] * (len(upto_ids) - lcp)
                full_ids = upto_ids
    return full_ids, action_mask
