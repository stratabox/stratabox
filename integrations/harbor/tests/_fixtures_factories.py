"""Factory functions and pool-patching helpers for `stratabox-harbor` tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from harbor.models.task.config import EnvironmentConfig
from harbor.models.trial.paths import TrialPaths
from stratabox import (
    BackendKind,
    LayerInfo,
    LayerKind,
    OciRuntimeConfig,
    SandboxInfo,
    SandboxState,
)

from stratabox_harbor import environment as env_mod


def make_trial_paths(tmp_path: Path, name: str = "trial-001") -> TrialPaths:
    trial_dir = tmp_path / name
    paths = TrialPaths(trial_dir=trial_dir)
    paths.mkdir()
    return paths


def make_env_dir(
    tmp_path: Path,
    *,
    name: str = "environment",
    dockerfile: str | None = None,
    compose: str | None = None,
    compose_filename: str = "docker-compose.yaml",
    extra_files: dict[str, str | bytes] | None = None,
) -> Path:
    env_dir = tmp_path / name
    env_dir.mkdir(parents=True, exist_ok=True)
    if dockerfile is not None:
        (env_dir / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    if compose is not None:
        (env_dir / compose_filename).write_text(compose, encoding="utf-8")
    for rel, content in (extra_files or {}).items():
        target = env_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
    return env_dir


def make_task_env_config(**kwargs: Any) -> EnvironmentConfig:
    return EnvironmentConfig(**kwargs)


def make_sandbox_info(
    sandbox_id: str = "stratabox-edge1-ctr-test0001",
    backend: BackendKind = BackendKind.CONTAINER,
    base_layer: str = "base:ubuntu-22.04",
) -> SandboxInfo:
    return SandboxInfo(
        sandbox_id=sandbox_id,
        edge_id="edge1",
        backend=backend,
        state=SandboxState.RUNNING,
        project_id="proj-default",
        qos_class="BE",
        memory_limit_mb=2048,
        cpu_cores_limit=2,
        ttl_running_stop=0,
        ttl_max_lifetime=14400,
        init_user="root",
        created_at_ms=1000,
        last_active_at_ms=1000,
        base_layer=base_layer,
    )


def make_layer_info(
    layer_id: str = "base:ubuntu-22.04",
    *,
    oci_config: OciRuntimeConfig | Any | None = None,
) -> LayerInfo:
    return LayerInfo(
        layer_id=layer_id,
        kind=LayerKind.BASE,
        size_bytes=1024,
        sha256="a" * 64,
        edge_ids=["edge1"],
        oci_config=oci_config,
    )


def patch_client_pool(monkeypatch: pytest.MonkeyPatch, client: Any) -> None:
    async def _acquire(cls: Any, endpoint: str, token: str) -> Any:
        await client.open()
        return client

    async def _release(cls: Any, endpoint: str, token: str) -> None:
        await client.close()

    monkeypatch.setattr(env_mod._LoopClientPool, "acquire", classmethod(_acquire))
    monkeypatch.setattr(env_mod._LoopClientPool, "release", classmethod(_release))
