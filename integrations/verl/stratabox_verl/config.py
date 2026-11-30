"""Typed sandbox rollout configuration for `stratabox-verl`."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from stratabox import (
    DEFAULT_STRATABOX_ENDPOINT,
    DEFAULT_STRATABOX_TOKEN,
    ENV_STRATABOX_ENDPOINT,
    ENV_STRATABOX_TOKEN,
    BackendKind,
    GpuMode,
    InvalidArgumentError,
    QoSClass,
    StrataBoxSandboxRunArgs,
)


def _default_endpoint() -> str:
    env_val = os.environ.get(ENV_STRATABOX_ENDPOINT, "").strip()
    return (env_val or DEFAULT_STRATABOX_ENDPOINT).rstrip("/")


def _default_api_key() -> str:
    env_val = os.environ.get(ENV_STRATABOX_TOKEN, "").strip()
    return env_val or DEFAULT_STRATABOX_TOKEN


def _normalize_str_tuple(value: Sequence[str] | None, field_name: str) -> tuple[str, ...]:
    if not value:
        return ()
    if isinstance(value, (str, bytes, bytearray)):
        raise InvalidArgumentError(
            f"{field_name} must be a sequence of strings, got {type(value).__name__}"
        )
    items: list[str] = []
    for raw in value:
        if not isinstance(raw, str):
            raise InvalidArgumentError(
                f"{field_name} entries must be strings, got {type(raw).__name__}"
            )
        cleaned = raw.strip()
        if cleaned:
            items.append(cleaned)
    return tuple(items)


def _validate_endpoint(value: str | None) -> str:
    if value is None or not str(value).strip():
        return _default_endpoint()
    cleaned = str(value).strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise InvalidArgumentError(
            f"endpoint must be an http:// or https:// URL, got {value!r}"
        )
    return cleaned


@dataclass
class VerlSandboxConfig:
    """Configuration for `StrataBoxVerlTool`, `StrataBoxRolloutEnv`, and `StrataBoxRayWorker`."""

    endpoint: str = field(default_factory=_default_endpoint)
    api_key: str = field(default_factory=_default_api_key)
    backend: str = "container"
    base_layer: str = "base:default"
    workspace_layers: tuple[str, ...] = ()
    toolkit_layers: tuple[str, ...] = ()
    memory_limit_mb: int = 4096
    cpu_cores_limit: float = 4.0
    gpu_mode: str = "none"
    gpu_count: int | None = None
    knowledge_cutoff: str | None = None
    blocked_repos: tuple[str, ...] = ()
    idle_auto_pause_ms: int | None = 5000
    max_concurrency: int = 256
    reward_patch_path: str = "/workspace/patch.diff"
    qos_class: str = "BE"
    ttl_running_stop: int = 0
    ttl_max_lifetime: int = 14400
    exec_timeout_secs: float = 120.0
    create_timeout_secs: float = 120.0
    workdir: str = "/workspace"
    project_id: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    network_rules: dict[str, bool] = field(default_factory=dict)
    custom_network_allowlist: tuple[str, ...] = ()
    use_raw_stream_for_reward: bool = False

    def __post_init__(self) -> None:
        self.endpoint = _validate_endpoint(self.endpoint)
        if not self.api_key or not str(self.api_key).strip():
            self.api_key = _default_api_key()
        else:
            self.api_key = str(self.api_key).strip()

        try:
            self.backend = BackendKind.from_code(self.backend).value
        except ValueError as exc:
            raise InvalidArgumentError(str(exc)) from exc

        self.base_layer = str(self.base_layer).strip() if self.base_layer else "base:default"
        self.workspace_layers = _normalize_str_tuple(self.workspace_layers, "workspace_layers")
        self.toolkit_layers = _normalize_str_tuple(self.toolkit_layers, "toolkit_layers")
        self.blocked_repos = _normalize_str_tuple(self.blocked_repos, "blocked_repos")
        self.custom_network_allowlist = _normalize_str_tuple(
            self.custom_network_allowlist, "custom_network_allowlist"
        )

        if isinstance(self.memory_limit_mb, bool) or int(self.memory_limit_mb) < 64:
            raise InvalidArgumentError(
                f"memory_limit_mb must be >= 64, got {self.memory_limit_mb!r}"
            )
        self.memory_limit_mb = int(self.memory_limit_mb)

        if isinstance(self.cpu_cores_limit, bool) or float(self.cpu_cores_limit) <= 0:
            raise InvalidArgumentError(
                f"cpu_cores_limit must be > 0, got {self.cpu_cores_limit!r}"
            )
        self.cpu_cores_limit = float(self.cpu_cores_limit)

        self.gpu_mode = GpuMode.normalize(self.gpu_mode).value
        if self.gpu_count is not None:
            if isinstance(self.gpu_count, bool) or int(self.gpu_count) < 1:
                raise InvalidArgumentError(
                    f"gpu_count must be >= 1 when set, got {self.gpu_count!r}"
                )
            self.gpu_count = int(self.gpu_count)

        if self.knowledge_cutoff is not None:
            cleaned_cutoff = str(self.knowledge_cutoff).strip()
            if not cleaned_cutoff:
                raise InvalidArgumentError("knowledge_cutoff must not be empty when provided")
            self.knowledge_cutoff = cleaned_cutoff

        if self.idle_auto_pause_ms is not None:
            if isinstance(self.idle_auto_pause_ms, bool) or int(self.idle_auto_pause_ms) < 0:
                raise InvalidArgumentError(
                    f"idle_auto_pause_ms must be >= 0 or None, got {self.idle_auto_pause_ms!r}"
                )
            parsed_idle = int(self.idle_auto_pause_ms)
            self.idle_auto_pause_ms = None if parsed_idle == 0 else parsed_idle

        if isinstance(self.max_concurrency, bool) or int(self.max_concurrency) < 1:
            raise InvalidArgumentError(
                f"max_concurrency must be >= 1, got {self.max_concurrency!r}"
            )
        self.max_concurrency = int(self.max_concurrency)

        if not isinstance(self.reward_patch_path, str) or not self.reward_patch_path.strip():
            raise InvalidArgumentError("reward_patch_path must be a non-empty path string")
        self.reward_patch_path = self.reward_patch_path.strip()

        self.qos_class = QoSClass.normalize(self.qos_class).value
        self.ttl_running_stop = int(self.ttl_running_stop)
        self.ttl_max_lifetime = int(self.ttl_max_lifetime)
        self.exec_timeout_secs = float(self.exec_timeout_secs)
        self.create_timeout_secs = float(self.create_timeout_secs)
        self.workdir = str(self.workdir).strip() or "/workspace"
        self.env = {str(k): str(v) for k, v in (self.env or {}).items()}
        self.network_rules = {str(k): bool(v) for k, v in (self.network_rules or {}).items()}
        self.use_raw_stream_for_reward = bool(self.use_raw_stream_for_reward)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | VerlSandboxConfig | None) -> VerlSandboxConfig:
        """Construct a `VerlSandboxConfig` from a Hydra/OmegaConf/YAML mapping or existing config."""
        if data is None:
            return cls()
        if isinstance(data, cls):
            return data
        if not isinstance(data, Mapping):
            raise InvalidArgumentError(
                f"config must be a VerlSandboxConfig or Mapping, got {type(data).__name__}"
            )
        kwargs = dict(data)
        if "token" in kwargs and "api_key" not in kwargs:
            kwargs["api_key"] = kwargs.pop("token")
        else:
            kwargs.pop("token", None)
        known_fields = set(cls.__dataclass_fields__.keys())
        filtered = {k: v for k, v in kwargs.items() if k in known_fields}
        return cls(**filtered)

    def to_dict(self) -> dict[str, Any]:
        """Serialize into a plain JSON/Ray-friendly dictionary."""
        return {
            "endpoint": self.endpoint,
            "api_key": self.api_key,
            "backend": self.backend,
            "base_layer": self.base_layer,
            "workspace_layers": list(self.workspace_layers),
            "toolkit_layers": list(self.toolkit_layers),
            "memory_limit_mb": self.memory_limit_mb,
            "cpu_cores_limit": self.cpu_cores_limit,
            "gpu_mode": self.gpu_mode,
            "gpu_count": self.gpu_count,
            "knowledge_cutoff": self.knowledge_cutoff,
            "blocked_repos": list(self.blocked_repos),
            "idle_auto_pause_ms": self.idle_auto_pause_ms,
            "max_concurrency": self.max_concurrency,
            "reward_patch_path": self.reward_patch_path,
            "qos_class": self.qos_class,
            "ttl_running_stop": self.ttl_running_stop,
            "ttl_max_lifetime": self.ttl_max_lifetime,
            "exec_timeout_secs": self.exec_timeout_secs,
            "create_timeout_secs": self.create_timeout_secs,
            "workdir": self.workdir,
            "project_id": self.project_id,
            "env": dict(self.env),
            "network_rules": dict(self.network_rules),
            "custom_network_allowlist": list(self.custom_network_allowlist),
            "use_raw_stream_for_reward": self.use_raw_stream_for_reward,
        }

    def to_sandbox_run_args(
        self,
        *,
        backend: str | None = None,
        base_layer: str | None = None,
        workspace_layers: Sequence[str] | None = None,
        toolkit_layers: Sequence[str] | None = None,
        memory_limit_mb: int | None = None,
        cpu_cores_limit: float | None = None,
        gpu_mode: str | GpuMode | None = None,
        gpu_count: int | None = None,
        knowledge_cutoff: str | None = None,
        blocked_repos: Sequence[str] | None = None,
        idle_auto_pause_ms: int | None = None,
        project_id: str | None = None,
        task_id: str | None = None,
        extra_env: Mapping[str, str] | None = None,
    ) -> StrataBoxSandboxRunArgs:
        """Build `StrataBoxSandboxRunArgs` applying optional per-trajectory overrides."""
        merged_env = dict(self.env)
        if extra_env:
            for k, v in extra_env.items():
                merged_env[str(k)] = str(v)

        effective_ws = (
            list(_normalize_str_tuple(workspace_layers, "workspace_layers"))
            if workspace_layers is not None
            else list(self.workspace_layers)
        )
        effective_tk = (
            list(_normalize_str_tuple(toolkit_layers, "toolkit_layers"))
            if toolkit_layers is not None
            else list(self.toolkit_layers)
        )
        effective_blocked = (
            list(_normalize_str_tuple(blocked_repos, "blocked_repos"))
            if blocked_repos is not None
            else list(self.blocked_repos)
        )
        effective_idle = (
            self.idle_auto_pause_ms
            if idle_auto_pause_ms is None
            else (None if idle_auto_pause_ms == 0 else int(idle_auto_pause_ms))
        )

        return StrataBoxSandboxRunArgs(
            backend=backend if backend is not None else self.backend,
            base_layer=base_layer if base_layer is not None else self.base_layer,
            workspace_layers=effective_ws,
            toolkit_layers=effective_tk,
            memory_limit_mb=int(memory_limit_mb) if memory_limit_mb is not None else self.memory_limit_mb,
            cpu_cores_limit=(
                float(cpu_cores_limit) if cpu_cores_limit is not None else self.cpu_cores_limit
            ),
            qos_class=self.qos_class,
            ttl_running_stop=self.ttl_running_stop,
            ttl_max_lifetime=self.ttl_max_lifetime,
            idle_auto_pause_ms=effective_idle,
            network_rules=dict(self.network_rules),
            custom_network_allowlist=list(self.custom_network_allowlist),
            project_id=project_id if project_id is not None else self.project_id,
            task_id=task_id,
            env=merged_env,
            gpu_mode=gpu_mode if gpu_mode is not None else self.gpu_mode,
            gpu_count=gpu_count if gpu_count is not None else self.gpu_count,
            knowledge_cutoff=(
                knowledge_cutoff if knowledge_cutoff is not None else self.knowledge_cutoff
            ),
            blocked_repos=effective_blocked,
        )
