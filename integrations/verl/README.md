# `stratabox-verl`

Official **ByteDance `verl`**, **Ray**, **OpenRLHF**, and **slime** distributed multi-turn RL sandbox adapter powered by **StrataBox** (`stratabox`).

`stratabox-verl` imports cleanly with **zero hard dependency on `verl` or `ray`**:
- When ByteDance `verl` is installed, `StrataBoxVerlTool` dynamically subclasses `verl.tools.base_tool.BaseTool` and emits native `verl.tools.schemas.ToolResponse` objects.
- When running standalone (e.g. OpenRLHF, slime, custom GRPO loops, or lightweight CI), it falls back transparently to a clean `BaseTool`-compatible async protocol.

## Key Capabilities

- **Multi-Turn Agentic Tool Interface (`StrataBoxVerlTool`)**:
  - `create(instance_id=None, **kwargs) -> tuple[str, ToolResponse]`
  - `execute(instance_id, parameters, **kwargs) -> tuple[ToolResponse, float, dict]` (`bash`/`exec`, `read_file`, `write_file`, `apply_patch`, `python`)
  - `calc_reward(instance_id, **kwargs) -> float`
  - `release(instance_id, **kwargs) -> None`
- **Zero-Wake Frozen-Container Reward & File Reads**:
  - Sandboxes idle-auto-pause (`idle_auto_pause_ms=5000`) during host LLM decoding to reclaim RAM.
  - `read_file` and `calc_reward()` extract `/workspace/patch.diff` via StrataBox's host `openat2(..., RESOLVE_IN_ROOT)` fast path with `x-stratabox-auto-resumed: false` — **zero cgroup unfreezes and zero swap page-ins**.
- **L7 Time-Machine Anti-Contamination & GPU/MIG Leasing**:
  - First-class `knowledge_cutoff="2025-03-01"` + `blocked_repos=("django/django",)` enforcement for contamination-free SWE-bench RL rollouts.
  - Stateful container GPU & `exclusive_mig` slice leasing (`gpu_mode="none" | "shared" | "exclusive_mig"`, `gpu_count`) for CUDA / Triton kernel RL.
- **Step-Level GRPO / Tree-of-Thought / MCTS Branching (`branch_trajectory`)**:
  - `await env.branch_trajectory(instance_id, count=8)` calls `await sandbox.fork(count=8)` directly, returning 8 live `instance_id`s with cloned memory and filesystem state in milliseconds.
- **High-Concurrency Async Rollout Manager & Ray Actor Pool (`StrataBoxRolloutEnv`, `StrataBoxRayWorker`)**:
  - Semaphore-bounded (`max_concurrency=256`) `reset_batch`, `step_batch`, `evaluate_batch`, and `close_batch` scaling to 100–1,000+ concurrent RL trajectories per worker.

## Installation

```bash
pip install -e ./stratabox-sdk-python -e ./stratabox/integrations/verl
```

## ByteDance `verl` Multi-Turn Tool YAML Example

```yaml
tools:
  - class_name: "stratabox_verl.StrataBoxVerlTool"
    config:
      endpoint: "http://127.0.0.1:18080"
      api_key: "stratabox-root-token"
      backend: "container"
      base_layer: "base:swe-py312"
      idle_auto_pause_ms: 5000
      max_concurrency: 256
      knowledge_cutoff: "2025-03-01"
      blocked_repos:
        - "django/django"
      reward_patch_path: "/workspace/patch.diff"
    tool_schema:
      type: "function"
      function:
        name: "stratabox_sandbox"
        description: "Run bash commands, edit files, or apply patches in the sandbox."
```

## Step-Level GRPO Branching Quickstart

```python
from stratabox_verl import StrataBoxRolloutEnv, VerlSandboxConfig

cfg = VerlSandboxConfig(
    endpoint="http://127.0.0.1:18080",
    backend="container",
    knowledge_cutoff="2025-03-01",
    blocked_repos=("django/django",),
    idle_auto_pause_ms=5000,
    max_concurrency=256,
)

async with StrataBoxRolloutEnv(cfg) as env:
    [(root_id, _)] = await env.reset_batch([{"instance_id": "traj-root"}])
    await env.step_batch([(root_id, {"action": "bash", "command": "pytest -q"})])

    # Fork 8 parallel step-GRPO branches from the live sandbox state
    branch_ids = await env.branch_trajectory(root_id, count=8)
    await env.step_batch(
        [(bid, {"action": "write_file", "path": "/workspace/patch.diff", "content": f"+fix {i}\n"})
         for i, bid in enumerate(branch_ids)]
    )
    rewards = await env.evaluate_batch(branch_ids)
    await env.close_batch()
```
