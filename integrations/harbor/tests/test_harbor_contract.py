"""Harbor 0.27.0 integration & contract tests for `stratabox_harbor:StrataBoxEnvironment`."""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import tarfile
from pathlib import Path

import pytest
from harbor.environments.factory import EnvironmentFactory
from harbor.environments.tar_transfer import pack_dir_to_bytes
from harbor.models.task.config import NetworkMode, NetworkPolicy
from harbor.models.task.file_filter import TaskFileFilter
from harbor.models.task.task import Task
from harbor.models.trial.config import (
    EnvironmentConfig as TrialEnvironmentConfig,
)
from harbor.models.trial.config import (
    ResourceMode,
)
from harbor.utils import file_staging
from harbor.utils.file_staging import selected_directory
from harbor.verifier.verifier import Verifier

from stratabox_harbor import StrataBoxEnvironment
from stratabox_harbor import environment as env_mod

from .conftest import (
    FakeStrataBoxClient,
    LocalFsFakeSandbox,
    make_env_dir,
    make_layer_info,
    make_task_env_config,
    make_trial_paths,
)

pytestmark = pytest.mark.contract


@pytest.fixture(autouse=True)
def _reset_loop_pool() -> None:
    env_mod._LoopClientPool._entries.clear()


def _patch_pool(monkeypatch: pytest.MonkeyPatch, client: FakeStrataBoxClient) -> None:
    async def _acquire(cls, endpoint: str, token: str):
        await client.open()
        return client

    async def _release(cls, endpoint: str, token: str):
        await client.close()

    monkeypatch.setattr(env_mod._LoopClientPool, "acquire", classmethod(_acquire))
    monkeypatch.setattr(env_mod._LoopClientPool, "release", classmethod(_release))


def test_environment_factory_discovery_preflight_and_resource_validation(tmp_path: Path) -> None:
    cls = EnvironmentFactory.get_environment_class(import_path="stratabox_harbor:StrataBoxEnvironment")
    assert cls is StrataBoxEnvironment

    trial_cfg = TrialEnvironmentConfig(
        import_path="stratabox_harbor:StrataBoxEnvironment",
        override_cpus=0.5,
        override_memory_mb=1024,
        cpu_enforcement_policy=ResourceMode.LIMIT,
        memory_enforcement_policy=ResourceMode.LIMIT,
        kwargs={
            "endpoint": "http://127.0.0.1:18080",
            "backend": "container",
            "base_layer": "base:ubuntu-22.04",
        },
    )
    EnvironmentFactory.validate_options(trial_cfg)
    EnvironmentFactory.run_preflight(
        type=None,
        import_path="stratabox_harbor:StrataBoxEnvironment",
        kwargs=trial_cfg.kwargs,
    )
    EnvironmentFactory.validate_resource_policies(trial_cfg)

    # Unsupported request policy fails job-level preflight
    bad_policy_cfg = TrialEnvironmentConfig(
        import_path="stratabox_harbor:StrataBoxEnvironment",
        cpu_enforcement_policy=ResourceMode.REQUEST,
        kwargs={"base_layer": "base:ubuntu-22.04"},
    )
    with pytest.raises(ValueError):
        EnvironmentFactory.validate_resource_policies(bad_policy_cfg)

    # Unknown kwarg fails EnvironmentFactory.validate_options
    bad_opts_cfg = TrialEnvironmentConfig(
        import_path="stratabox_harbor:StrataBoxEnvironment",
        kwargs={"bogus_flag": 1},
    )
    with pytest.raises(ValueError):
        EnvironmentFactory.validate_options(bad_opts_cfg)

    env = EnvironmentFactory.create_environment_from_config(
        config=trial_cfg,
        environment_dir=make_env_dir(tmp_path),
        environment_name="factory-test",
        session_id="sess-factory",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
    )
    assert isinstance(env, StrataBoxEnvironment)
    assert env.type() == "stratabox"
    assert env.task_env_config.cpus == 0.5
    assert env.task_env_config.memory_mb == 1024


@pytest.mark.parametrize("backend", ["container", "fncall"])
async def test_base_environment_dir_helpers_and_filtered_downloads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    backend: str,
) -> None:
    sandbox = LocalFsFakeSandbox(tmp_path / "sbx-root", execute_real_commands=True)
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={"base:u": make_layer_info("base:u")},
        execute_real_fncall=True,
    )
    _patch_pool(monkeypatch, client)

    kwargs: dict[str, object] = {"backend": backend}
    if backend == "container":
        kwargs["base_layer"] = "base:u"
    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name=f"helpers-{backend}",
        session_id=f"sess-helpers-{backend}",
        trial_paths=make_trial_paths(tmp_path, name=f"trial-{backend}"),
        task_env_config=make_task_env_config(),
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
        **kwargs,
    )
    await env.start(force_build=False)

    # Seed files in /logs/verifier
    seed = tmp_path / f"seed-{backend}"
    (seed / "sub").mkdir(parents=True)
    (seed / "keep.log").write_text("keep")
    (seed / "drop.tmp").write_text("drop")
    (seed / "reward.txt").write_text("1\n")
    (seed / "sub/nested.log").write_text("nested")
    await env.upload_dir(seed, "/logs/verifier")

    # download_dir_with_exclusions
    out_excl = tmp_path / f"out-excl-{backend}"
    await env.download_dir_with_exclusions(
        source_dir="/logs/verifier",
        target_dir=out_excl,
        exclude=["*.tmp"],
    )
    assert (out_excl / "keep.log").read_text() == "keep"
    assert (out_excl / "reward.txt").read_text() == "1\n"
    assert not (out_excl / "drop.tmp").exists()

    # download_dir_filtered with include, exclude, protect
    out_filt = tmp_path / f"out-filt-{backend}"
    await env.download_dir_filtered(
        source_dir="/logs/verifier",
        target_dir=out_filt,
        include=["*.log", "sub/*"],
        exclude=["sub/*"],
        protect=["reward.txt"],
    )
    assert (out_filt / "keep.log").read_text() == "keep"
    assert (out_filt / "reward.txt").read_text() == "1\n"
    assert not (out_filt / "drop.tmp").exists()
    assert not (out_filt / "sub/nested.log").exists()

    # empty_dirs & reset_dirs
    await env.empty_dirs(["/logs/verifier"])
    assert await env.is_dir("/logs/verifier") is True
    assert await env.is_file("/logs/verifier/keep.log") is False

    await env.reset_dirs(remove_dirs=["/logs/verifier"], create_dirs=["/logs/verifier"])
    assert await env.is_dir("/logs/verifier") is True

    await env.stop(delete=True)


def _archive_manifest(payload: bytes) -> dict[str, tuple[object, ...]]:
    entries: dict[str, tuple[object, ...]] = {}
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        for member in archive:
            assert member.name not in entries
            contents = None
            if member.isfile() or member.islnk():
                stream = archive.extractfile(member)
                assert stream is not None
                contents = hashlib.sha256(stream.read()).hexdigest()
            entries[member.name] = (
                "file" if contents is not None else member.type,
                member.mode,
                member.uid,
                member.gid,
                member.uname,
                member.gname,
                member.mtime,
                member.linkname if member.issym() else "",
                contents,
            )
    return entries


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes and symlinks")
async def test_staged_upload_parity_matches_harbor_contract(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mirror Harbor's `test_staged_upload_parity.py` against `StrataBoxEnvironment.upload_dir`."""
    monkeypatch.setattr(file_staging.tempfile, "tempdir", str(tmp_path))

    source = tmp_path / "tests"
    (source / "nested/empty").mkdir(parents=True)
    (source / "dev").mkdir()
    (source / "dev/private.txt").write_text("excluded")
    (source / ".harborignore").write_text("dev/\nignored.txt\n")
    (source / "ignored.txt").write_text("excluded")
    for name in (".hidden", "space name", "café-λ", "-flag"):
        (source / name).write_bytes(bytes(range(64)))
    (source / "nested/run.sh").write_text("#!/bin/sh\nexit 0\n")
    (source / "nested/run.sh").chmod(0o751)
    (source / "file-link").symlink_to("nested/run.sh")
    (source / "nested").chmod(0o750)
    (source / "nested/empty").chmod(0o555)

    file_filter = TaskFileFilter(tmp_path)
    selection = file_filter.select(source)
    before = _archive_manifest(pack_dir_to_bytes(source).getvalue())

    sandbox = LocalFsFakeSandbox(tmp_path / "sbx-root")
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={"base:u": make_layer_info("base:u")},
    )
    _patch_pool(monkeypatch, client)

    captured: list[dict[str, tuple[object, ...]]] = []

    async def _capture_upload_tar(source: Path | str | bytes, dest_dir: str = "/workspace", **kwargs):
        from stratabox.models import pack_tar_source

        captured.append(_archive_manifest(pack_tar_source(source)))

    monkeypatch.setattr(sandbox, "upload_tar", _capture_upload_tar)

    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="parity",
        session_id="sess-parity",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        base_layer="base:u",
    )
    await env.start(force_build=False)

    with selected_directory(selection) as staged_dir:
        await env.upload_dir(staged_dir, "/tests with spaces")

    assert _archive_manifest(pack_dir_to_bytes(source).getvalue()) == before
    assert stat.S_IMODE((source / "nested/run.sh").stat().st_mode) == 0o751

    # Manually prune source and compare archive manifest
    dirs = [source, *(p for p in source.rglob("*") if p.is_dir())]
    timestamps = {p: p.stat() for p in dirs}
    shutil.rmtree(source / "dev")
    (source / ".harborignore").unlink()
    (source / "ignored.txt").unlink()
    for p, md in timestamps.items():
        if p.exists():
            os.utime(p, ns=(md.st_atime_ns, md.st_mtime_ns))

    await env.upload_dir(source, "/tests with spaces")
    assert len(captured) == 2
    assert captured[0] == captured[1]
    assert not sandbox.run_shell_calls
    assert not sandbox.stream_calls

    await env.stop(delete=True)


def _create_harbor_task_dir(tmp_path: Path, name: str = "demo-task") -> Path:
    task_dir = tmp_path / name
    (task_dir / "environment").mkdir(parents=True)
    (task_dir / "tests").mkdir(parents=True)
    (task_dir / "instruction.md").write_text("Write answer to /workspace/answer.txt\n")
    (task_dir / "task.toml").write_text(
        'version = "1.0"\n'
        "\n"
        "[metadata]\n"
        'difficulty = "easy"\n'
        "\n"
        "[verifier]\n"
        "timeout_sec = 60.0\n"
        "\n"
        "[agent]\n"
        "timeout_sec = 60.0\n"
        "\n"
        "[environment]\n"
        "cpus = 1\n"
        "memory_mb = 512\n"
        'network_mode = "no-network"\n'
    )
    test_sh = task_dir / "tests/test.sh"
    test_sh.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'if [ "$(cat /workspace/answer.txt)" = "42" ]; then\n'
        "  echo 1 > /logs/verifier/reward.txt\n"
        "else\n"
        "  echo 0 > /logs/verifier/reward.txt\n"
        "fi\n"
    )
    test_sh.chmod(0o755)
    return task_dir


@pytest.mark.parametrize("backend", ["container", "fncall"])
async def test_harbor_verifier_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    backend: str,
) -> None:
    """Run real Harbor `Verifier.verify()` end-to-end against container & fncall backends."""
    task_dir = _create_harbor_task_dir(tmp_path, name=f"task-{backend}")
    task = Task(task_dir)
    trial_paths = make_trial_paths(tmp_path, name=f"verify-trial-{backend}")

    sandbox = LocalFsFakeSandbox(tmp_path / f"sbx-{backend}", execute_real_commands=True)
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={"base:u": make_layer_info("base:u")},
        execute_real_fncall=True,
    )
    _patch_pool(monkeypatch, client)

    extra_kwargs: dict[str, object] = {"backend": backend}
    if backend == "container":
        extra_kwargs["base_layer"] = "base:u"

    env = EnvironmentFactory.create_environment_from_import_path(
        "stratabox_harbor:StrataBoxEnvironment",
        environment_dir=task.paths.environment_dir,
        environment_name=task.name,
        session_id=f"verify-{backend}",
        trial_paths=trial_paths,
        task_env_config=task.config.environment,
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
        **extra_kwargs,
    )
    await env.start(force_build=False)

    # Simulate an agent solving the task inside the environment
    solve_res = await env.exec("printf '42' > /workspace/answer.txt")
    assert solve_res.return_code == 0

    verifier = Verifier(
        task=task,
        trial_paths=trial_paths,
        environment=env,
    )
    result = await verifier.verify()
    assert result.rewards == {"reward": 1.0}

    await env.stop(delete=True)
