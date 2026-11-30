"""Live end-to-end tests against a running StrataBox cluster across all 4 backends.

Skipped automatically unless `STRATABOX_LIVE_ENDPOINT` is set in the environment.
Optional environment variables:
  - `STRATABOX_LIVE_ENDPOINT`: e.g. `http://127.0.0.1:18080`
  - `STRATABOX_LIVE_TOKEN`: bearer token (defaults to `stratabox-root-token`)
  - `STRATABOX_LIVE_BASE_LAYER`: optional pre-registered base layer (e.g. `base:alpine`)
  - `STRATABOX_LIVE_DOCKER_IMAGE`: optional OCI image ref for import test (default `alpine:3.19`)
  - `STRATABOX_LIVE_SKIP_VM`: set to `1` to skip `microvm`/`fullvm` tests on hosts without KVM
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import stat
from pathlib import Path

import pytest
from harbor.environments.factory import EnvironmentFactory
from harbor.models.task.config import NetworkMode, NetworkPolicy
from harbor.models.task.task import Task
from harbor.verifier.verifier import Verifier

from stratabox_harbor import StrataBoxEnvironment

from .conftest import make_env_dir, make_task_env_config, make_trial_paths

LIVE_ENDPOINT = os.environ.get("STRATABOX_LIVE_ENDPOINT")
LIVE_TOKEN = os.environ.get("STRATABOX_LIVE_TOKEN", "stratabox-root-token")
LIVE_BASE_LAYER = os.environ.get("STRATABOX_LIVE_BASE_LAYER")
LIVE_DOCKER_IMAGE = os.environ.get("STRATABOX_LIVE_DOCKER_IMAGE", "alpine:3.19")
SKIP_VM = os.environ.get("STRATABOX_LIVE_SKIP_VM", "").strip().lower() in {"1", "true", "yes"}

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not LIVE_ENDPOINT, reason="STRATABOX_LIVE_ENDPOINT is not set"),
]


def _base_image_kwargs() -> tuple[dict[str, object], dict[str, object]]:
    if LIVE_BASE_LAYER:
        return {"base_layer": LIVE_BASE_LAYER}, {}
    return {}, {"docker_image": LIVE_DOCKER_IMAGE}


async def test_live_container_full_harbor_lifecycle(tmp_path: Path) -> None:
    env_opts, task_cfg_kwargs = _base_image_kwargs()
    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="live-ctr",
        session_id="live-ctr-001",
        trial_paths=make_trial_paths(tmp_path, "live-ctr"),
        task_env_config=make_task_env_config(
            cpus=0.5,
            memory_mb=1024,
            **task_cfg_kwargs,
        ),
        endpoint=LIVE_ENDPOINT,
        token=LIVE_TOKEN,
        backend="container",
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
        pack_diff_on_stop=True,
        **env_opts,
    )
    await env.start(force_build=False)
    try:
        # 1. Root directories writable (Landlock root-dir fix)
        for path in ("/logs/agent", "/logs/verifier", "/logs/artifacts"):
            assert await env.is_dir(path) is True
        res = await env.exec("mkdir -p /tests /installed-agent && touch /tests/ok && echo ok")
        assert res.return_code == 0
        assert (res.stdout or "").strip() == "ok"

        # 2. Streaming callback + stderr separation + exit code
        seen: list[tuple[str, str]] = []

        async def _cb(chunk: str, stream: str) -> None:
            seen.append((stream, chunk))

        with env.scoped_output_callback(_cb):
            res = await env.exec("echo hello-out; echo hello-err >&2; exit 3")
        assert res.return_code == 3
        assert "hello-out" in (res.stdout or "")
        assert "hello-err" in (res.stderr or "")
        assert any(s == "stdout" for s, _ in seen)
        assert any(s == "stderr" for s, _ in seen)

        # 3. Timeout kills process and returns 124 (not TimeoutError)
        to_res = await env.exec("sleep 30", timeout_sec=2)
        assert to_res.return_code == 124

        # 4. CancelledError cancels stream cleanly
        task = asyncio.create_task(env.exec("sleep 30", timeout_sec=30))
        await asyncio.sleep(0.5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # 5. Large file transfer (>35 MiB upload + download roundtrip with SHA256 check)
        big_src = tmp_path / "big.bin"
        payload = os.urandom(1024 * 1024)
        hasher = hashlib.sha256()
        with big_src.open("wb") as fh:
            for _ in range(36):
                fh.write(payload)
                hasher.update(payload)
        expected_sha = hasher.hexdigest()

        await env.upload_file(big_src, "/workspace/big.bin")
        big_dst = tmp_path / "big-downloaded.bin"
        await env.download_file("/workspace/big.bin", big_dst)
        actual_sha = hashlib.sha256(big_dst.read_bytes()).hexdigest()
        assert actual_sha == expected_sha

        # 6. Directory transfer preserving modes, symlinks, empty dirs
        src_dir = tmp_path / "dir_in"
        (src_dir / "empty").mkdir(parents=True)
        script = src_dir / "tool.sh"
        script.write_text("#!/bin/sh\necho tool\n")
        script.chmod(0o755)
        (src_dir / "alias.sh").symlink_to("tool.sh")

        await env.upload_dir(src_dir, "/workspace/dir_out")
        dst_dir = tmp_path / "dir_back"
        await env.download_dir("/workspace/dir_out", dst_dir)
        assert (dst_dir / "empty").is_dir()
        assert stat.S_IMODE((dst_dir / "tool.sh").stat().st_mode) == 0o755
        assert (dst_dir / "alias.sh").is_symlink()

        # 7. Dynamic network policy toggle
        await env.set_network_policy(NetworkPolicy(network_mode=NetworkMode.PUBLIC))
        await env.set_network_policy(NetworkPolicy(network_mode=NetworkMode.NO_NETWORK))
    finally:
        await env.stop(delete=True)


@pytest.mark.skipif(SKIP_VM, reason="STRATABOX_LIVE_SKIP_VM is set")
@pytest.mark.parametrize("backend", ["microvm", "fullvm"])
async def test_live_vm_backends_lifecycle_and_scratch_quota(
    tmp_path: Path,
    backend: str,
) -> None:
    env_opts, task_cfg_kwargs = _base_image_kwargs()
    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name=f"live-{backend}",
        session_id=f"live-{backend}-001",
        trial_paths=make_trial_paths(tmp_path, f"live-{backend}"),
        task_env_config=make_task_env_config(
            cpus=1,
            memory_mb=1024,
            storage_mb=512,
            **task_cfg_kwargs,
        ),
        endpoint=LIVE_ENDPOINT,
        token=LIVE_TOKEN,
        backend=backend,
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
        **env_opts,
    )
    await env.start(force_build=False)
    try:
        res = await env.exec("uname -a && mkdir -p /logs/verifier && echo 1 > /logs/verifier/reward.txt")
        assert res.return_code == 0
        out = tmp_path / f"reward-{backend}.txt"
        await env.download_file("/logs/verifier/reward.txt", out)
        assert out.read_text().strip() == "1"
    finally:
        await env.stop(delete=True)


async def test_live_fncall_verifier_workflow(tmp_path: Path) -> None:
    task_dir = tmp_path / "fncall-task"
    (task_dir / "environment").mkdir(parents=True)
    (task_dir / "tests").mkdir(parents=True)
    (task_dir / "instruction.md").write_text("Write 42 to /workspace/out.txt\n")
    (task_dir / "task.toml").write_text(
        'version = "1.0"\n'
        "[environment]\n"
        'network_mode = "no-network"\n'
    )
    test_sh = task_dir / "tests/test.sh"
    test_sh.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'test "$(cat /workspace/out.txt)" = "42"\n'
        "echo 1 > /logs/verifier/reward.txt\n"
    )
    test_sh.chmod(0o755)

    task = Task(task_dir)
    trial_paths = make_trial_paths(tmp_path, "live-fncall")
    env = EnvironmentFactory.create_environment_from_import_path(
        "stratabox_harbor:StrataBoxEnvironment",
        environment_dir=task.paths.environment_dir,
        environment_name=task.name,
        session_id="live-fncall-001",
        trial_paths=trial_paths,
        task_env_config=task.config.environment,
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
        endpoint=LIVE_ENDPOINT,
        token=LIVE_TOKEN,
        backend="fncall",
    )
    await env.start(force_build=False)
    try:
        solve = await env.exec("printf '42' > /workspace/out.txt")
        assert solve.return_code == 0
        verifier = Verifier(task=task, trial_paths=trial_paths, environment=env)
        result = await verifier.verify()
        assert result.rewards == {"reward": 1.0}
    finally:
        await env.stop(delete=True)
