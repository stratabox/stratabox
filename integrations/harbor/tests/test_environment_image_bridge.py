"""Unit tests for `image_bridge`, OCI env parsing, layer metadata cache, and `flock` dedup."""

from __future__ import annotations

import asyncio
import logging
import multiprocessing
import os
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from harbor.environments.base import SandboxBuildFailedError
from stratabox.errors import InvalidArgumentError, NotFoundError, UnauthorizedError

from stratabox_harbor import (
    StrataBoxEnvironment,
    StrataBoxOptions,
    compute_layer_id,
    parse_oci_env,
    resolve_base_layer,
)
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


def _flock_mp_worker(
    env_dir_str: str,
    lock_dir_str: str,
    registry_dir_str: str,
    barrier_file_str: str,
    expected_workers: int,
    worker_idx: int,
    out_queue: Any,
) -> None:
    """Top-level picklable worker process verifying cross-process `flock` build dedup."""
    import asyncio as _asyncio
    import logging as _logging
    from pathlib import Path as _Path

    from harbor.models.task.config import EnvironmentConfig as _EnvCfg

    from stratabox_harbor import StrataBoxOptions as _Opts
    from stratabox_harbor import image_bridge as _bridge
    from stratabox_harbor import resolve_base_layer as _resolve

    registry_dir = _Path(registry_dir_str)
    barrier_dir = _Path(barrier_file_str)
    _bridge._BuildLockRegistry._lock_dir = _Path(lock_dir_str)

    class _FileBackedClient:
        async def layer_exists(self, layer_id: str) -> bool:
            safe = layer_id.replace(":", "_").replace("/", "_")
            return (registry_dir / f"{safe}.layer").is_file()

        async def get_layer(self, layer_id: str) -> Any:
            from stratabox.errors import NotFoundError as _NotFoundError

            safe = layer_id.replace(":", "_").replace("/", "_")
            if not (registry_dir / f"{safe}.layer").is_file():
                raise _NotFoundError(f"layer {layer_id!r} not found", status_code=404)
            return SimpleNamespace(layer_id=layer_id, oci_config=None)

        async def import_oci_layer(self, layer_id: str, source: str, **kwargs: Any) -> Any:
            safe = layer_id.replace(":", "_").replace("/", "_")
            (registry_dir / f"import-{worker_idx}-{os.getpid()}.marker").write_text(
                f"{layer_id}\n", encoding="utf-8"
            )
            (registry_dir / f"{safe}.layer").write_text("ready\n", encoding="utf-8")
            return SimpleNamespace(layer_id=layer_id, oci_config=None)

    async def _fake_docker_build(args: list[str], *, timeout_sec: float, cwd: Any = None) -> Any:
        (registry_dir / f"build-{worker_idx}-{os.getpid()}.marker").write_text(
            " ".join(args), encoding="utf-8"
        )
        await _asyncio.sleep(0.25)
        return 0, "built", ""

    _bridge._run_docker_command = _fake_docker_build  # type: ignore[assignment]

    (barrier_dir / f"ready-{worker_idx}").write_text("1", encoding="utf-8")
    deadline = time.monotonic() + 10.0
    while (
        len(list(barrier_dir.glob("ready-*"))) < expected_workers and time.monotonic() < deadline
    ):
        time.sleep(0.01)

    async def _run() -> tuple[str, bool]:
        res = await _resolve(
            _FileBackedClient(),  # type: ignore[arg-type]
            environment_dir=_Path(env_dir_str),
            environment_id="mp-shared-dockerfile-env",
            task_env_config=_EnvCfg(),
            options=_Opts(oci_import_mode="local"),
            force_build=False,
            build_timeout_sec=30.0,
            logger=_logging.getLogger(f"test.mp.{worker_idx}"),
        )
        return res.layer_id, res.was_imported

    try:
        out_queue.put(("ok", _asyncio.run(_run())))
    except BaseException as exc:
        out_queue.put(("err", repr(exc)))


@pytest.fixture(autouse=True)
def _reset_loop_pool() -> None:
    env_mod._LoopClientPool.clear()
    bridge_mod._LayerMetaCache.clear()


def test_parse_oci_env_handles_dict_and_list() -> None:
    assert parse_oci_env(None) == {}
    assert parse_oci_env(SimpleNamespace(env={"FOO": "bar", "PATH": "/usr/bin"})) == {
        "FOO": "bar",
        "PATH": "/usr/bin",
    }
    assert parse_oci_env(SimpleNamespace(env=["A=1", "B=x=y", "INVALID"])) == {
        "A": "1",
        "B": "x=y",
    }


async def test_image_bridge_resolution_modes_and_build_lock_dedup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log = logging.getLogger("test.image_bridge")
    env_dir = make_env_dir(tmp_path, dockerfile="FROM alpine:3.19\nWORKDIR /app\n")
    task_cfg = make_task_env_config(docker_image="alpine:3.19")

    client = FakeStrataBoxClient()
    res_vm = await resolve_base_layer(
        client,  # type: ignore[arg-type]
        environment_dir=env_dir,
        environment_id="env-1",
        task_env_config=task_cfg,
        options=StrataBoxOptions(backend="fullvm", vm_image="vm:custom-disk"),
        force_build=False,
        build_timeout_sec=60.0,
        logger=log,
    )
    assert res_vm.layer_id == "vm:custom-disk"
    assert not client.import_oci_calls

    with pytest.raises(SandboxBuildFailedError, match="does not exist"):
        await resolve_base_layer(
            client,  # type: ignore[arg-type]
            environment_dir=env_dir,
            environment_id="env-1",
            task_env_config=task_cfg,
            options=StrataBoxOptions(base_layer="base:missing"),
            force_build=False,
            build_timeout_sec=60.0,
            logger=log,
        )

    fake_docker = tmp_path / "fake-docker"
    fake_docker.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "if len(sys.argv) >= 2 and sys.argv[1] == 'save':\n"
        "    if sys.argv[-1] == 'bad:image':\n"
        "        sys.stderr.write('No such image: bad:image\\n')\n"
        "        sys.exit(1)\n"
        "    sys.stdout.buffer.write(b'fake-oci-tar-chunk-1')\n"
        "    sys.stdout.buffer.write(b'fake-oci-tar-chunk-2')\n"
        "    sys.exit(0)\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    monkeypatch.setattr(
        bridge_mod.shutil,
        "which",
        lambda name: str(fake_docker) if name == "docker" else None,
    )

    tmp_root = Path(tempfile.gettempdir())
    before_tmp_tars = set(tmp_root.glob("stratabox-oci-save-*"))

    fallback_client = FakeStrataBoxClient(
        import_oci_side_effect=lambda _: (_ for _ in ()).throw(
            InvalidArgumentError("docker daemon not available on edge", status_code=400)
        )
    )
    res_fb = await resolve_base_layer(
        fallback_client,  # type: ignore[arg-type]
        environment_dir=env_dir,
        environment_id="env-fb",
        task_env_config=task_cfg,
        options=StrataBoxOptions(oci_import_mode="auto"),
        force_build=False,
        build_timeout_sec=60.0,
        logger=log,
    )
    assert res_fb.was_imported is True
    assert len(fallback_client.import_oci_calls) == 1
    assert len(fallback_client.upload_stream_calls) == 1
    assert fallback_client.upload_stream_calls[0]["format"] == "oci_tar"
    assert fallback_client.upload_stream_calls[0]["source_path"] is None
    assert fallback_client.upload_stream_calls[0]["stream_bytes"] == (
        b"fake-oci-tar-chunk-1fake-oci-tar-chunk-2"
    )
    assert set(tmp_root.glob("stratabox-oci-save-*")) == before_tmp_tars

    with pytest.raises(SandboxBuildFailedError, match="No such image: bad:image"):
        await resolve_base_layer(
            FakeStrataBoxClient(),  # type: ignore[arg-type]
            environment_dir=env_dir,
            environment_id="env-bad-save",
            task_env_config=make_task_env_config(docker_image="bad:image"),
            options=StrataBoxOptions(oci_import_mode="upload_stream"),
            force_build=False,
            build_timeout_sec=60.0,
            logger=log,
        )

    unauth_client = FakeStrataBoxClient(
        import_oci_side_effect=lambda _: (_ for _ in ()).throw(
            UnauthorizedError("bad token", status_code=401)
        )
    )
    with pytest.raises(SandboxBuildFailedError, match="bad token"):
        await resolve_base_layer(
            unauth_client,  # type: ignore[arg-type]
            environment_dir=env_dir,
            environment_id="env-unauth",
            task_env_config=task_cfg,
            options=StrataBoxOptions(oci_import_mode="auto"),
            force_build=False,
            build_timeout_sec=60.0,
            logger=log,
        )
    assert not unauth_client.upload_stream_calls

    async def _slow_import(call: dict[str, object]) -> Any:
        await asyncio.sleep(0.05)
        info = make_layer_info(str(call["layer_id"]))
        dedup_client.existing_layers[str(call["layer_id"])] = info
        return info

    dedup_client = FakeStrataBoxClient(import_oci_side_effect=_slow_import)
    r1, r2 = await asyncio.gather(
        resolve_base_layer(
            dedup_client,  # type: ignore[arg-type]
            environment_dir=env_dir,
            environment_id="env-dedup",
            task_env_config=task_cfg,
            options=StrataBoxOptions(oci_import_mode="local"),
            force_build=False,
            build_timeout_sec=60.0,
            logger=log,
        ),
        resolve_base_layer(
            dedup_client,  # type: ignore[arg-type]
            environment_dir=env_dir,
            environment_id="env-dedup",
            task_env_config=task_cfg,
            options=StrataBoxOptions(oci_import_mode="local"),
            force_build=False,
            build_timeout_sec=60.0,
            logger=log,
        ),
    )
    expected_id = compute_layer_id("env-dedup", docker_image="alpine:3.19")
    assert r1.layer_id == expected_id
    assert r2.layer_id == expected_id
    assert len(dedup_client.import_oci_calls) == 1
    assert {r1.was_imported, r2.was_imported} == {True, False}

    async def _fail_docker_build(
        args: list[str], *, timeout_sec: float, cwd: Path | None = None
    ) -> tuple[int, str, str]:
        return 1, "", "syntax error in Dockerfile"

    monkeypatch.setattr(bridge_mod, "_run_docker_command", _fail_docker_build)
    with pytest.raises(SandboxBuildFailedError, match="docker build failed"):
        await resolve_base_layer(
            FakeStrataBoxClient(),  # type: ignore[arg-type]
            environment_dir=env_dir,
            environment_id="env-df-fail",
            task_env_config=make_task_env_config(),
            options=StrataBoxOptions(oci_import_mode="local"),
            force_build=True,
            build_timeout_sec=60.0,
            logger=log,
        )


def test_image_bridge_cross_process_flock_dedup_four_processes(tmp_path: Path) -> None:
    """Verify cross-process `fcntl.flock` deduplicates four parallel workers to one build."""
    env_dir = make_env_dir(tmp_path, dockerfile="FROM alpine:3.19\nRUN echo hi\n")
    lock_dir = tmp_path / "locks"
    registry_dir = tmp_path / "registry"
    barrier_dir = tmp_path / "barrier"
    registry_dir.mkdir()
    barrier_dir.mkdir()

    ctx = multiprocessing.get_context("spawn")
    out_queue = ctx.Queue()
    num_workers = 4
    procs = [
        ctx.Process(
            target=_flock_mp_worker,
            args=(
                str(env_dir),
                str(lock_dir),
                str(registry_dir),
                str(barrier_dir),
                num_workers,
                idx,
                out_queue,
            ),
        )
        for idx in range(num_workers)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=30.0)
        assert p.exitcode == 0, f"worker process failed with exitcode={p.exitcode}"

    results = [out_queue.get(timeout=5.0) for _ in range(num_workers)]
    for status, payload in results:
        assert status == "ok", f"worker raised: {payload}"

    layer_ids = {payload[0] for _, payload in results}
    imported_flags = [payload[1] for _, payload in results]
    expected_id = compute_layer_id("mp-shared-dockerfile-env")
    assert layer_ids == {expected_id}
    assert imported_flags.count(True) == 1
    assert imported_flags.count(False) == num_workers - 1

    assert len(list(registry_dir.glob("build-*.marker"))) == 1
    assert len(list(registry_dir.glob("import-*.marker"))) == 1
    assert len(list(lock_dir.glob("*.lock"))) == 1


async def test_base_layer_single_trip_get_layer_cache_and_not_found_eviction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = LocalFsFakeSandbox(tmp_path / "sbx-root")
    oci_cfg = SimpleNamespace(working_dir="/work", env={"MODE": "rl"})
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={"base:fast": make_layer_info("base:fast", oci_config=oci_cfg)},
    )
    patch_client_pool(monkeypatch, client)

    def _make_env(session_id: str) -> StrataBoxEnvironment:
        return StrataBoxEnvironment(
            environment_dir=make_env_dir(tmp_path),
            environment_name="fast-start",
            session_id=session_id,
            trial_paths=make_trial_paths(tmp_path),
            task_env_config=make_task_env_config(),
            base_layer="base:fast",
        )

    env1 = _make_env("sess-1")
    await env1.start(force_build=False)
    assert client.layer_exists_calls == []
    assert client.get_layer_calls == ["base:fast"]
    await env1.stop(delete=True)

    env2 = _make_env("sess-2")
    await env2.start(force_build=False)
    assert client.layer_exists_calls == []
    assert client.get_layer_calls == ["base:fast"]
    assert env2._oci_env == {"MODE": "rl"}
    await env2.stop(delete=True)

    client.existing_layers.pop("base:fast")

    def _raise_not_found(_args: Any, _timeout: float) -> Any:
        raise NotFoundError("layer base:fast deleted", status_code=404)

    client.run_sandbox_side_effect = _raise_not_found
    env3 = _make_env("sess-3")
    with pytest.raises(NotFoundError):
        await env3.start(force_build=False)

    client.run_sandbox_side_effect = None
    env4 = _make_env("sess-4")
    with pytest.raises(SandboxBuildFailedError, match="does not exist"):
        await env4.start(force_build=False)
    assert client.get_layer_calls == ["base:fast", "base:fast"]
