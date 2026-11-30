"""SWE bug-fixing task suite (10 training + 4 holdout repositories) and isolated verifier.

Each task entry specifies:
- `task_id`: Unique benchmark identifier.
- `layer_id`: Immutable StrataBox `WORKSPACE` EROFS layer identifier.
- `title`: Bug specification presented to the policy.
- `files`: Initial repository files packed into the EROFS layer via `upload_layer`.
- `func_name`: Target Python function graded by the isolated verifier.
- `hidden_cases`: Private input/output assertions kept on the host outside sandbox layers.

`TOOLKIT_VERIFIER_SCRIPT` is mounted read-only in a `TOOLKIT` layer at
`/opt/harness/hidden_verifier.py` and executed via `python3 -I` in a dedicated
`verifier_isolated` session with a per-rollout random `secret_marker`, preventing
`PYTHONPATH` hijacking and stdout spoofing.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _swe_repo_bank_a import TRAIN_SWE_TASKS  # noqa: E402
from _swe_repo_bank_b import HOLDOUT_SWE_TASKS, REFERENCE_FIXES  # noqa: E402

TOOLKIT_LAYER_ID = "tk/swe-verifier:v1"
VERIFIER_MOUNT_PATH = "/opt/harness/hidden_verifier.py"

AGENT_SYSTEM_PROMPT = (
    "You are a software engineering bug-fixing agent running inside an isolated StrataBox sandbox. "
    "Complete the task in strictly two concise turns:\n"
    "- [Turn 1 (before seeing source code)]: Write a brief plan (under 20 words) inside "
    "<think>...</think>, then output a single inspection command inside "
    "<bash>cat /workspace/repo/app.py && python3 /workspace/repo/test_public.py</bash>. "
    "Do NOT guess the fix on Turn 1.\n"
    "- [Turn 2 (after receiving sandbox output)]: State the root cause briefly inside "
    "<think>...</think>, then output ONLY the complete fixed `/workspace/repo/app.py` inside "
    "a ```python ... ``` code fence (no extra prose or usage examples inside the fence)."
)

TOOLKIT_VERIFIER_SCRIPT = """import importlib.util
import json
import sys


def main() -> None:
    marker = sys.argv[1]
    func_name = sys.argv[2]
    inputs = json.loads(sys.argv[3])

    spec = importlib.util.spec_from_file_location("target_app", "/workspace/repo/app.py")
    if spec is None or spec.loader is None:
        print(marker + json.dumps({"error": "spec_load_failed"}))
        return

    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:
        print(marker + json.dumps({"error": f"import_err:{type(exc).__name__}"}))
        return

    fn = getattr(mod, func_name, None)
    if not callable(fn):
        print(marker + json.dumps({"error": "func_not_found"}))
        return

    results = []
    for args in inputs:
        try:
            val = fn(*args)
            json.dumps(val)
            results.append({"ok": True, "val": val})
        except Exception as exc:
            results.append({"ok": False, "err": type(exc).__name__})
    print(marker + json.dumps({"results": results}))


if __name__ == "__main__":
    main()
"""

ALL_TASKS: list[dict[str, Any]] = TRAIN_SWE_TASKS + HOLDOUT_SWE_TASKS
TASKS_BY_ID: dict[str, dict[str, Any]] = {t["task_id"]: t for t in ALL_TASKS}


def parse_bash_cmd(text: str) -> str | None:
    """Extract the Turn-1 shell command from `<bash>...</bash>` or a fenced shell block."""
    m = re.search(r"<bash>\s*(.*?)\s*</bash>", text, flags=re.DOTALL)
    if m:
        return m.group(1).strip()
    m2 = re.findall(r"```(?:bash|sh)\s*(.*?)```", text, flags=re.DOTALL)
    if m2:
        return m2[-1].strip()
    return None


def parse_python_patch(text: str) -> str | None:
    """Extract the Turn-2 Python module from the last ```python ... ``` fence."""
    matches = re.findall(r"```python\s*(.*?)```", text, flags=re.DOTALL)
    if matches:
        return matches[-1].strip()
    return None


__all__ = [
    "AGENT_SYSTEM_PROMPT",
    "ALL_TASKS",
    "HOLDOUT_SWE_TASKS",
    "REFERENCE_FIXES",
    "TASKS_BY_ID",
    "TOOLKIT_LAYER_ID",
    "TOOLKIT_VERIFIER_SCRIPT",
    "TRAIN_SWE_TASKS",
    "VERIFIER_MOUNT_PATH",
    "parse_bash_cmd",
    "parse_python_patch",
]
