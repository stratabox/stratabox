"""Unit tests for `StrataBoxEnvironment` startup lifecycle and `_LoopClientPool`."""

from __future__ import annotations

import asyncio
import dataclasses
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from harbor.models.task.config import NetworkMode, NetworkPolicy
from stratabox import BackendKind, OciRuntimeConfig, StrataBoxSandboxRunArgs
from stratabox.errors import ResourceExhaustedError

from stratabox_harbor import StrataBoxEnvironment, translate_network_policy
from stratabox_harbor import environment as env_mod
from stratabox_harbor import image_bridge as bridge_mod

from .conftest import (
    FakeStrataBoxClient,
    LocalFsFakeSandbox,
    make_env_dir,
    make_layer_info,
    make_task_env_config,
    make_trial_paths,
    patch_client_pool,
)

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _reset_loop_pool() -> None:
    env_mod._LoopClientPool.clear()
    bridge_mod._LayerMetaCache.clear()


def test_translate_network_policy() -> None:
    assert translate_network_policy(NetworkPolicy(network_mode=NetworkMode.NO_NETWORK)) == ({}, [])
    assert translate_network_policy(NetworkPolicy(network_mode=NetworkMode.PUBLIC)) == (
        {},
        ["0.0.0.0/0"],
    )
    assert translate_network_policy(
        NetworkPolicy(
            network_mode=NetworkMode.ALLOWLIST,
            allowed_hosts=["pypi.org", "1.1.1.1", "10.0.0.0/8"],
        )
    ) == ({}, ["pypi.org", "1.1.1.1", "10.0.0.0/8"])


@pytest.mark.parametrize("backend", ["container", "microvm", "fullvm"])
async def test_start_builds_run_args_and_creates_initial_dirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    backend: str,
) -> None:
    sandbox = LocalFsFakeSandbox(
        tmp_path / "sbx-root",
        backend=BackendKind.from_code(backend),
        execute_real_commands=True,
    )
    oci_cfg = OciRuntimeConfig(
        env={"OCI_VAR": "from-oci", "OVERRIDE_ME": "oci"},
        working_dir="/app",
        user="root",
        entrypoint=["/usr/local/bin/daemon"],
        cmd=["--serve"],
    )
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={
            "base:ubuntu-22.04": make_layer_info("base:ubuntu-22.04", oci_config=oci_cfg)
        },
    )
    patch_client_pool(monkeypatch, client)

    env_dir = make_env_dir(tmp_path)
    env = StrataBoxEnvironment(
        environment_dir=env_dir,
        environment_name="unit-start",
        session_id="sess-start-1",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(
            cpus=0.5,
            memory_mb=1536,
            storage_mb=2048,
            workdir="/app/sub",
            env={"OVERRIDE_ME": "task"},
        ),
        backend=backend,
        base_layer="base:ubuntu-22.04",
        workspace_layers=["workspace:repo-1"],
        toolkit_layers=["toolkit:uv"],
        qos_class="LS",
        ttl_running_stop=0,
        ttl_max_lifetime=7200,
        idle_auto_pause_ms=60000,
        pids_max=1024,
        dns_servers=["1.1.1.1"],
        project_id="proj-harbor",
        hardware_tags=["avx512"],
        run_oci_entrypoint=True,
        enable_docker_disk=(backend != "container"),
        network_policy=NetworkPolicy(
            network_mode=NetworkMode.ALLOWLIST,
            allowed_hosts=["pypi.org"],
        ),
    )

    await env.start(force_build=False)

    assert len(client.run_sandbox_calls) == 1
    run_args, _ = client.run_sandbox_calls[0]
    assert run_args.backend == BackendKind.from_code(backend)
    assert run_args.base_layer == "base:ubuntu-22.04"
    assert run_args.workspace_layers == ["workspace:repo-1"]
    assert run_args.toolkit_layers == ["toolkit:uv"]
    assert run_args.memory_limit_mb == 1536
    assert run_args.cpu_cores_limit == 0.5
    assert run_args.qos_class == "LS"
    assert run_args.ttl_running_stop == 0
    assert run_args.ttl_max_lifetime == 7200
    assert run_args.idle_auto_pause_ms == 60000
    assert run_args.network_rules == {}
    assert run_args.custom_network_allowlist == ["pypi.org"]
    assert run_args.project_id == "proj-harbor"
    assert run_args.hardware_tags == ["avx512"]
    assert run_args.task_id == "sess-start-1"
    assert run_args.env["STRATABOX_PIDS_MAX"] == "1024"
    assert run_args.env["OCI_VAR"] == "from-oci"
    assert run_args.env["OVERRIDE_ME"] == "task"

    supported = {f.name for f in dataclasses.fields(StrataBoxSandboxRunArgs)}
    if "cpu_millicores" in supported:
        assert run_args.cpu_millicores == 500
    if "scratch_quota_mb" in supported:
        assert run_args.scratch_quota_mb == 2048
    if "dns_servers" in supported:
        assert run_args.dns_servers == ["1.1.1.1"]
    if "apply_oci_config" in supported:
        assert run_args.apply_oci_config is True
    if "init_dirs" in supported:
        assert list(run_args.init_dirs) == [
            "/logs/agent",
            "/logs/verifier",
            "/logs/artifacts",
            "/app/sub",
        ]

    assert len(sandbox.run_shell_calls) == 1
    assert sandbox.run_shell_calls[0]["cmd"] == "/usr/local/bin/daemon --serve"
    assert sandbox.run_shell_calls[0]["background"] is True
    assert not sandbox.stream_calls

    assert (sandbox.root_dir / "logs/agent").is_dir()
    assert (sandbox.root_dir / "logs/verifier").is_dir()
    assert (sandbox.root_dir / "logs/artifacts").is_dir()
    assert (sandbox.root_dir / "app/sub").is_dir()

    await env.stop(delete=True)
    assert sandbox.stop_calls == 1
    assert client.close_calls == 1


async def test_start_defaults_idle_auto_pause_5000_and_zero_ensure_dirs_rpcs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = LocalFsFakeSandbox(tmp_path / "sbx-root")
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={"base:u": make_layer_info("base:u")},
    )
    patch_client_pool(monkeypatch, client)

    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="defaults-start",
        session_id="sess-def-start",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        base_layer="base:u",
    )
    await env.start(force_build=False)
    run_args, _ = client.run_sandbox_calls[-1]
    assert run_args.idle_auto_pause_ms == 5000
    assert list(run_args.init_dirs) == ["/logs/agent", "/logs/verifier", "/logs/artifacts"]
    assert not sandbox.run_shell_calls
    assert not sandbox.stream_calls
    await env.stop(delete=True)

    env_off = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path, name="env-off"),
        environment_name="off-start",
        session_id="sess-off-start",
        trial_paths=make_trial_paths(tmp_path, name="trial-off"),
        task_env_config=make_task_env_config(),
        base_layer="base:u",
        idle_auto_pause_ms="none",
    )
    await env_off.start(force_build=False)
    run_args_off, _ = client.run_sandbox_calls[-1]
    assert run_args_off.idle_auto_pause_ms is None
    await env_off.stop(delete=True)


async def test_start_retries_transient_create_and_cleans_up_on_post_boot_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = LocalFsFakeSandbox(tmp_path / "sbx-root")
    attempts = {"count": 0}

    def _run_sandbox(args: Any, timeout: float) -> LocalFsFakeSandbox:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise ResourceExhaustedError("edge busy", status_code=503)
        return sandbox

    oci_cfg = OciRuntimeConfig(entrypoint=["/bin/daemon"], cmd=[])
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={"base:test": make_layer_info("base:test", oci_config=oci_cfg)},
        run_sandbox_side_effect=_run_sandbox,
    )
    patch_client_pool(monkeypatch, client)

    sandbox.run_shell_raises = RuntimeError("post-boot boom")
    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="fail-post-boot",
        session_id="sess-fail",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        base_layer="base:test",
        run_oci_entrypoint=True,
    )

    with pytest.raises(RuntimeError, match="post-boot boom"):
        await env.start(force_build=False)

    assert attempts["count"] == 2
    assert sandbox.stop_calls == 1
    assert env.sandbox is None
    assert client.close_calls == 1


async def test_loop_client_pool_reuses_across_serial_trials_and_closes_after_idle_ttl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[Any] = []

    def _fake_client_factory(*, endpoint: str, token: str) -> Any:
        c = SimpleNamespace(
            endpoint=endpoint,
            token=token,
            open=AsyncMock(),
            close=AsyncMock(),
        )
        created.append(c)
        return c

    monkeypatch.setattr(env_mod, "StrataBoxClient", _fake_client_factory)
    monkeypatch.setattr(env_mod._LoopClientPool, "_idle_ttl_sec", 0.08)

    c1 = await env_mod._LoopClientPool.acquire("http://127.0.0.1:18080", "tok")
    c2 = await env_mod._LoopClientPool.acquire("http://127.0.0.1:18080", "tok")
    assert c1 is c2
    assert len(created) == 1

    await env_mod._LoopClientPool.release("http://127.0.0.1:18080", "tok")
    c1.close.assert_not_awaited()

    await env_mod._LoopClientPool.release("http://127.0.0.1:18080", "tok")
    c1.close.assert_not_awaited()

    await asyncio.sleep(0.02)
    c3 = await env_mod._LoopClientPool.acquire("http://127.0.0.1:18080", "tok")
    assert c3 is c1
    assert len(created) == 1
    c1.close.assert_not_awaited()

    await env_mod._LoopClientPool.release("http://127.0.0.1:18080", "tok")
    await asyncio.sleep(0.14)
    c1.close.assert_awaited_once()

    c4 = await env_mod._LoopClientPool.acquire("http://127.0.0.1:18080", "tok")
    assert c4 is not c1
    assert len(created) == 2
    await env_mod._LoopClientPool.release("http://127.0.0.1:18080", "tok")
    await env_mod._LoopClientPool.aclose_all()
    c4.close.assert_awaited_once()
