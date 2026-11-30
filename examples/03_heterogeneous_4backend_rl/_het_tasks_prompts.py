"""Task registries, curriculum builder, prompts, parsers, pre-gates, and normalized rewards."""

from __future__ import annotations

import ast
import base64
import json
import re
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_holdout import HOLDOUT_TASKS  # noqa: E402
from _het_tasks_models import (  # noqa: E402
    BACKEND_ORDER,
    MAX_REWARD,
    BackendName,
    PatchLang,
    TaskSpec,
)
from _het_tasks_train_t0_t1 import TRAIN_TASKS_T0_T1  # noqa: E402
from _het_tasks_train_t2 import TRAIN_TASKS_T2  # noqa: E402
from _het_tasks_train_t3 import TRAIN_TASKS_T3  # noqa: E402

TRAIN_TASKS: list[TaskSpec] = [
    *TRAIN_TASKS_T0_T1,
    *TRAIN_TASKS_T2,
    *TRAIN_TASKS_T3,
]
ALL_TASKS: list[TaskSpec] = TRAIN_TASKS + HOLDOUT_TASKS
TASKS_BY_ID: dict[str, TaskSpec] = {t.task_id: t for t in ALL_TASKS}
TASKS_BY_BACKEND: dict[BackendName, list[TaskSpec]] = {
    b: [t for t in ALL_TASKS if t.backend == b] for b in BACKEND_ORDER
}
TRAIN_TASKS_BY_BACKEND: dict[BackendName, list[TaskSpec]] = {
    b: [t for t in TRAIN_TASKS if t.backend == b] for b in BACKEND_ORDER
}
HOLDOUT_TASKS_BY_BACKEND: dict[BackendName, list[TaskSpec]] = {
    b: [t for t in HOLDOUT_TASKS if t.backend == b] for b in BACKEND_ORDER
}


def build_mixed_curriculum(
    num_steps: int = 16,
    backends: Sequence[BackendName] | None = None,
) -> list[TaskSpec]:
    """Build a balanced interleaved curriculum cycling across selected backends.

    For default `backends=BACKEND_ORDER` and `num_steps=48` (4 epochs), each backend receives
    12 GRPO steps covering all 3 train tasks per tier with equal update budget.
    """
    active = tuple(BACKEND_ORDER if backends is None else backends)
    if not active:
        raise ValueError("`backends` must contain at least one backend.")
    schedule: list[TaskSpec] = []
    cursors = {b: 0 for b in active}
    for step_idx in range(num_steps):
        backend = active[step_idx % len(active)]
        pool = TRAIN_TASKS_BY_BACKEND[backend]
        task = pool[cursors[backend] % len(pool)]
        cursors[backend] += 1
        schedule.append(task)
    return schedule


def get_system_prompt(task: TaskSpec) -> str:
    """Return a concise system prompt tuned to stay within a 2048-token GRPO context."""
    if task.turns == 1:
        return (
            "You are an algorithmic synthesis agent running on the StrataBox FnCall warm Python pool. "
            "Complete the task in strictly one turn:\n"
            "- Write a brief plan and edge-case note (under 35 words) inside <think>...</think>.\n"
            f"- Then output ONLY the complete runnable `{task.target_file}` inside a "
            f"```{task.patch_lang} ... ``` fence (no extra examples or prose inside the fence)."
        )
    tier_label = {
        "container": "Container multi-file engineering sandbox",
        "microvm": "Firecracker KVM MicroVM isolated security sandbox",
        "fullvm": "QEMU KVM FullVM dedicated Linux OS sandbox",
    }[task.backend]
    return (
        f"You are an engineering agent running inside a StrataBox {tier_label}. "
        "Complete the task in strictly two concise turns:\n"
        "- [Turn 1 (before seeing source code)]: Write a short inspection plan (under 20 words) inside "
        "<think>...</think>, then output a single command "
        f"<bash>{task.inspect_hint}</bash>. Do NOT guess the patch on Turn 1.\n"
        "- [Turn 2 (after receiving sandbox output)]: State the root cause briefly (under 35 words) "
        "inside <think>...</think>, then output ONLY the complete fixed "
        f"`{task.target_file}` inside a ```{task.patch_lang} ... ``` fence."
    )


def get_user_prompt(task: TaskSpec) -> str:
    if task.turns == 1:
        return f"Task ({task.task_id} | Tier {task.tier} / {task.backend}): {task.title}\n{task.instruction}"
    return (
        f"Task ({task.task_id} | Tier {task.tier} / {task.backend}): {task.title}\n"
        f"{task.instruction}\n"
        "First inspect the sandbox files and failing checks using `<bash>...</bash>`."
    )


def get_turn2_observation_prompt(
    task: TaskSpec,
    obs_text: str | None,
    *,
    exit_code: int | None = None,
) -> str:
    lang = task.patch_lang
    if obs_text is None:
        return (
            "No `<bash>...</bash>` inspection command was found. "
            f"Output ONLY the complete fixed `{task.target_file}` inside ```{lang} ... ```."
        )
    clipped = obs_text.strip()[:1200]
    code_hdr = f" (exit_code={exit_code})" if exit_code is not None else ""
    return (
        f"Sandbox output{code_hdr}:\n```\n{clipped}\n```\n"
        "State the root cause in `<think>...</think>`, then output ONLY the complete fixed "
        f"`{task.target_file}` inside ```{lang} ... ```."
    )


def parse_bash_cmd(text: str) -> str | None:
    """Extract the Turn-1 shell command from `<bash>...</bash>` or a fenced bash block."""
    m = re.search(r"<bash>\s*(.*?)\s*</bash>", text, flags=re.DOTALL)
    if m:
        return m.group(1).strip()
    m2 = re.findall(r"```(?:bash|sh)\s*(.*?)```", text, flags=re.DOTALL)
    if m2:
        return m2[-1].strip()
    return None


def parse_code_patch_with_meta(
    text: str,
    lang: PatchLang = "python",
    *,
    allow_unclosed: bool = True,
) -> tuple[str | None, bool]:
    """Extract code patch strictly from closed fences first, with EOF unclosed fallback.

    Returns `(code, fence_unclosed)` so callers can log `fence_unclosed` without
    hiding truncated generations.
    """
    if not text:
        return None, False

    if lang == "python":
        matches = re.findall(r"```(?:python3?|py)\b\s*(.*?)```", text, flags=re.DOTALL)
    else:
        matches = re.findall(r"```(?:bash|sh|shell)\b\s*(.*?)```", text, flags=re.DOTALL)
    if matches:
        code = matches[-1].strip()
        if code:
            return code, False

    generic = re.findall(r"```(?![a-zA-Z0-9_+-])\s*(.*?)```", text, flags=re.DOTALL)
    if generic:
        code = generic[-1].strip()
        if code:
            return code, False

    if allow_unclosed:
        open_pat = (
            r"```(?:python3?|py)\b[ \t]*(?:\r?\n|\s+)"
            if lang == "python"
            else r"```(?:bash|sh|shell)\b[ \t]*(?:\r?\n|\s+)"
        )
        opens = list(re.finditer(open_pat, text))
        if opens:
            tail = text[opens[-1].end() :]
            if "```" not in tail:
                code = tail.strip()
                if code:
                    return code, True

    return None, False


def parse_code_patch(
    text: str,
    lang: PatchLang = "python",
    *,
    allow_unclosed: bool = True,
) -> str | None:
    """Extract the code/script patch from a model completion."""
    code, _ = parse_code_patch_with_meta(text, lang, allow_unclosed=allow_unclosed)
    return code


def build_syntax_precheck_fncall_payload(code: str, lang: PatchLang = "python") -> dict[str, Any]:
    """Return kwargs for `stratabox.StrataBoxFnCallArgs` to run syntax pre-gate on FnCall."""
    if lang == "python":
        return {
            "language": "python",
            "code": f"import ast\nast.parse({code!r})\nprint('SYNTAX_OK')\n",
            "use_warm_python": True,
            "timeout_ms": 5000,
        }
    b64_sh = base64.b64encode((code + "\n").encode("utf-8")).decode("ascii")
    return {
        "language": "bash",
        "code": "",
        "files_b64": {"check.sh": b64_sh},
        "run_cmd": "bash -n /workspace/check.sh && echo SYNTAX_OK",
        "use_warm_python": False,
        "timeout_ms": 5000,
    }


def local_syntax_check(code: str, lang: PatchLang = "python") -> tuple[bool, str]:
    """Local syntax helper (`ast.parse` for Python, `bash -n` for Bash)."""
    if lang == "python":
        try:
            ast.parse(code)
            return True, "ast_ok"
        except SyntaxError as e:
            return False, f"syntax_error:{e.msg}"
    proc = subprocess.run(
        ["bash", "-n"], check=False, input=code + "\n", text=True, capture_output=True
    )
    if proc.returncode == 0:
        return True, "bash_n_ok"
    return False, f"bash_syntax:{proc.stderr.strip()[:120]}"


def extract_verify_payload(stdout: str, marker: str) -> dict[str, Any] | None:
    """Extract the JSON verification payload anchored by *marker* from verifier stdout."""
    for line in stdout.splitlines():
        if line.startswith(marker):
            try:
                return json.loads(line[len(marker) :])
            except ValueError:
                return None
    return None


def compute_unified_reward(
    task: TaskSpec,
    *,
    turn1_reply: str | None,
    final_reply: str,
    syntax_ok: bool,
    pass_ratio: float,
    all_passed: bool,
    isolation_ok: bool = True,
) -> tuple[float, dict[str, Any]]:
    """Compute normalized `[0.00, 1.30]` GRPO reward across 1-turn and 2-turn tiers.

    Reward breakdown:
      - 1-turn (`fncall`)  : 0.10 (think+block) + 0.10 (syntax) + 0.80 * ratio + 0.30 (all_pass) = 1.30
      - 2-turn (ctr/mvm/fvm): 0.20 (clean explore) + 0.05 (think) + 0.05 (syntax) + 0.70 * ratio + 0.30 (all_pass) = 1.30
    """
    ratio = max(0.0, min(1.0, float(pass_ratio)))
    has_think = bool(re.search(r"<think>\s*\S+.*?</think>", final_reply or "", flags=re.DOTALL))
    patch_code, fence_unclosed = parse_code_patch_with_meta(final_reply or "", task.patch_lang)
    effective_all = bool(all_passed and isolation_ok and ratio >= 0.9999)

    if task.turns == 1:
        has_patch = patch_code is not None
        no_stray_bash = "<bash>" not in (final_reply or "")
        fmt_r = (
            0.10
            if (has_think and has_patch and not fence_unclosed and no_stray_bash)
            else (0.05 if has_patch else 0.0)
        )
        syn_r = 0.10 if syntax_ok else 0.0
        ver_r = 0.80 * ratio
        solve_r = 0.30 if effective_all else 0.0
        total = round(min(MAX_REWARD, fmt_r + syn_r + ver_r + solve_r), 4)
        return total, {
            "mode": "single_turn",
            "format_reward": fmt_r,
            "syntax_reward": syn_r,
            "verifier_reward": round(ver_r, 4),
            "solve_bonus": solve_r,
            "fence_unclosed": fence_unclosed,
            "isolation_ok": isolation_ok,
            "all_passed": effective_all,
        }

    t1 = turn1_reply or ""
    t1_cmd = parse_bash_cmd(t1)
    premature = f"```{task.patch_lang}" in t1
    clean_explore = bool(t1_cmd) and not premature
    exp_r = 0.20 if clean_explore else (0.08 if t1_cmd else 0.0)
    think_r = 0.05 if has_think else 0.0
    syn_r = 0.05 if syntax_ok else 0.0
    ver_r = 0.70 * ratio
    solve_r = 0.30 if effective_all else 0.0
    total = round(min(MAX_REWARD, exp_r + think_r + syn_r + ver_r + solve_r), 4)
    return total, {
        "mode": "multi_turn",
        "explored_turn1": bool(t1_cmd),
        "clean_explore": clean_explore,
        "explore_reward": exp_r,
        "think_reward": think_r,
        "syntax_reward": syn_r,
        "verifier_reward": round(ver_r, 4),
        "solve_bonus": solve_r,
        "fence_unclosed": fence_unclosed,
        "isolation_ok": isolation_ok,
        "all_passed": effective_all,
    }
