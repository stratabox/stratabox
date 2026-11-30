"""Core routing models, policies, and environment argument builders for the 4-tier RL suite."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

BackendName = Literal["fncall", "container", "microvm", "fullvm"]
SplitName = Literal["train", "holdout"]
PatchLang = Literal["python", "bash"]

MAX_REWARD: float = 1.30
BACKEND_ORDER: tuple[BackendName, ...] = ("fncall", "container", "microvm", "fullvm")


@dataclass(frozen=True)
class BackendPolicy:
    """Resource, QoS, timeout, and lifecycle routing policy for one StrataBox backend tier."""

    backend: BackendName
    tier: int
    domain: str
    qos_class: Literal["LS", "BE"]
    base_layer: str | None
    memory_limit_mb: int
    cpu_cores_limit: float
    storage_mb: int
    idle_auto_pause_ms: int | None
    network_mode: Literal["no-network"]
    network_rules: dict[str, bool] = field(default_factory=dict)
    custom_network_allowlist: tuple[str, ...] = ()
    max_concurrency: int = 4
    create_timeout_sec: float = 45.0
    exec_timeout_sec: float = 15.0
    verifier_timeout_sec: float = 25.0
    turns: int = 2
    uses_erofs_workspace: bool = True


# Per-tier defaults:
# - fncall   : stateless warm Python slot (< 5 ms), no boot/pause, eBPF default-deny network
# - container: ~15-25 ms create, 512 MiB, LS QoS, 1500 ms cgroup freeze + memory.reclaim
# - microvm  : Firecracker KVM ~500 ms boot, 384 MiB, LS QoS, 1500 ms diff snapshot + UFFD wake
# - fullvm   : QEMU q35 KVM ~900 ms boot, 512 MiB, BE QoS, 2000 ms QMP snapshot pause/resume
BACKEND_POLICIES: dict[BackendName, BackendPolicy] = {
    "fncall": BackendPolicy(
        backend="fncall",
        tier=0,
        domain="algo_synthesis",
        qos_class="LS",
        base_layer=None,
        memory_limit_mb=256,
        cpu_cores_limit=1.0,
        storage_mb=256,
        idle_auto_pause_ms=None,
        network_mode="no-network",
        network_rules={},
        custom_network_allowlist=(),
        max_concurrency=16,
        create_timeout_sec=15.0,
        exec_timeout_sec=10.0,
        verifier_timeout_sec=15.0,
        turns=1,
        uses_erofs_workspace=False,
    ),
    "container": BackendPolicy(
        backend="container",
        tier=1,
        domain="swe_multifile",
        qos_class="LS",
        base_layer="base:default",
        memory_limit_mb=512,
        cpu_cores_limit=1.0,
        storage_mb=512,
        idle_auto_pause_ms=1500,
        network_mode="no-network",
        network_rules={},
        custom_network_allowlist=(),
        max_concurrency=8,
        create_timeout_sec=30.0,
        exec_timeout_sec=15.0,
        verifier_timeout_sec=20.0,
        turns=2,
        uses_erofs_workspace=True,
    ),
    "microvm": BackendPolicy(
        backend="microvm",
        tier=2,
        domain="sec_adversarial",
        qos_class="LS",
        base_layer="base:default",
        memory_limit_mb=384,
        cpu_cores_limit=1.0,
        storage_mb=512,
        idle_auto_pause_ms=1500,
        network_mode="no-network",
        network_rules={},
        custom_network_allowlist=(),
        max_concurrency=4,
        create_timeout_sec=45.0,
        exec_timeout_sec=20.0,
        verifier_timeout_sec=25.0,
        turns=2,
        uses_erofs_workspace=True,
    ),
    "fullvm": BackendPolicy(
        backend="fullvm",
        tier=3,
        domain="os_sysadmin",
        qos_class="BE",
        base_layer="base:default",
        memory_limit_mb=512,
        cpu_cores_limit=1.0,
        storage_mb=512,
        idle_auto_pause_ms=2000,
        network_mode="no-network",
        network_rules={},
        custom_network_allowlist=(),
        max_concurrency=4,
        create_timeout_sec=60.0,
        exec_timeout_sec=25.0,
        verifier_timeout_sec=30.0,
        turns=2,
        uses_erofs_workspace=True,
    ),
}


@dataclass(frozen=True)
class TaskSpec:
    """Self-contained specification for one benchmark task across any of the 4 StrataBox tiers."""

    task_id: str
    backend: BackendName
    tier: int
    domain: str
    split: SplitName
    turns: int
    layer_id: str | None
    title: str
    instruction: str
    target_file: str
    patch_lang: PatchLang
    inspect_hint: str
    files: dict[str, str]
    oracle_solution: str
    verify_py: str
    expected_checks: int
    max_new_tokens_t1: int = 160
    max_new_tokens_t2: int = 1024
    workdir: str = "/workspace"

    def policy(self) -> BackendPolicy:
        return BACKEND_POLICIES[self.backend]


def route_task(task: TaskSpec) -> BackendPolicy:
    """Return the deterministic backend routing policy for *task*."""
    return BACKEND_POLICIES[task.backend]


def parse_backends_arg(backends: str | Sequence[str] | None) -> tuple[BackendName, ...]:
    """Parse and validate a `--backends` subset (e.g. `'fncall,container'`) in canonical order."""
    if backends is None:
        return BACKEND_ORDER
    raw_items = (
        [part.strip().lower() for part in backends.split(",") if part.strip()]
        if isinstance(backends, str)
        else [str(item).strip().lower() for item in backends if str(item).strip()]
    )
    if not raw_items:
        raise ValueError(f"At least one backend must be selected from {BACKEND_ORDER}.")

    unknown = [b for b in raw_items if b not in BACKEND_POLICIES]
    if unknown:
        raise ValueError(f"Unsupported backend(s): {unknown}. Valid choices: {list(BACKEND_ORDER)}")

    selected_set = set(raw_items)
    return tuple(b for b in BACKEND_ORDER if b in selected_set)


def filter_tasks_by_backends(
    tasks: Sequence[TaskSpec],
    backends: Sequence[BackendName] | None = None,
) -> list[TaskSpec]:
    """Filter *tasks* to only those routed to one of *backends*."""
    allowed = set(BACKEND_ORDER if backends is None else backends)
    return [t for t in tasks if t.backend in allowed]


def build_native_run_args_dict(
    task: TaskSpec,
    *,
    toolkit_layers: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
    idle_auto_pause_ms_override: int | None = None,
) -> dict[str, Any]:
    """Build keyword args dict for `stratabox.StrataBoxSandboxRunArgs` (stateful tiers 1-3).

    Pass `idle_auto_pause_ms_override=0` to disable idle auto-pause (`None`), or omit / pass
    `None` to use the tier's default `BackendPolicy.idle_auto_pause_ms`.
    """
    if task.backend == "fncall":
        raise ValueError(f"Task {task.task_id!r} routes to stateless 'fncall', not run_sandbox().")
    pol = route_task(task)
    env = {"STRATABOX_TASK_ID": task.task_id, "STRATABOX_TIER": str(pol.tier)}
    if extra_env:
        env.update(extra_env)

    if idle_auto_pause_ms_override is None:
        idle_ms: int | None = pol.idle_auto_pause_ms
    elif idle_auto_pause_ms_override <= 0:
        idle_ms = None
    else:
        idle_ms = int(idle_auto_pause_ms_override)

    return {
        "backend": pol.backend,
        "base_layer": pol.base_layer or "base:default",
        "workspace_layers": [task.layer_id] if task.layer_id else [],
        "toolkit_layers": list(toolkit_layers or []),
        "memory_limit_mb": pol.memory_limit_mb,
        "cpu_cores_limit": pol.cpu_cores_limit,
        "qos_class": pol.qos_class,
        "idle_auto_pause_ms": idle_ms,
        "network_rules": dict(pol.network_rules),
        "custom_network_allowlist": list(pol.custom_network_allowlist),
        "task_id": task.task_id,
        "env": env,
    }


def build_harbor_env_kwargs(
    task: TaskSpec,
    *,
    idle_auto_pause_ms_override: int | None = None,
    fncall_use_warm_python: bool = True,
) -> dict[str, Any]:
    """Build `stratabox_harbor:StrataBoxEnvironment` kwargs dict for *task*.

    Sets `default_exec_timeout_sec = max(exec_timeout_sec, verifier_timeout_sec) + 5` so Harbor
    `Verifier.verify()` never truncates long guest verifiers. Pass `idle_auto_pause_ms_override=0`
    to disable idle auto-pause (`None`), or omit / pass `None` to use the tier default.
    """
    pol = route_task(task)
    safe_exec_timeout = int(max(pol.exec_timeout_sec, pol.verifier_timeout_sec) + 5)
    if pol.backend == "fncall":
        return {
            "backend": "fncall",
            "qos_class": pol.qos_class,
            "fncall_use_warm_python": fncall_use_warm_python,
            "default_exec_timeout_sec": safe_exec_timeout,
        }

    if idle_auto_pause_ms_override is None:
        idle_ms: int | None = pol.idle_auto_pause_ms
    elif idle_auto_pause_ms_override <= 0:
        idle_ms = None
    else:
        idle_ms = int(idle_auto_pause_ms_override)

    return {
        "backend": pol.backend,
        "base_layer": pol.base_layer or "base:default",
        "workspace_layers": [task.layer_id] if task.layer_id else [],
        "qos_class": pol.qos_class,
        "override_memory_mb": pol.memory_limit_mb,
        "idle_auto_pause_ms": idle_ms,
        "default_exec_timeout_sec": safe_exec_timeout,
    }
