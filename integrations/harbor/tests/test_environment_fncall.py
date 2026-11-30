"""Unit tests for `FnCallWorkspaceAdapter` staging, warm Python fast-path, and state sync."""

from __future__ import annotations

import base64
import stat
from pathlib import Path

import pytest
from harbor.models.task.config import NetworkMode, NetworkPolicy
from stratabox import FnCallResult
from stratabox.errors import TimeoutError as StrataBoxTimeoutError
from stratabox.errors import TransportTimeoutError

from stratabox_harbor import StrataBoxEnvironment
from stratabox_harbor import environment as env_mod
from stratabox_harbor import image_bridge as bridge_mod

from .conftest import (
    FakeStrataBoxClient,
    make_env_dir,
    make_task_env_config,
    make_trial_paths,
    patch_client_pool,
)

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _reset_loop_pool() -> None:
    env_mod._LoopClientPool.clear()
    bridge_mod._LayerMetaCache.clear()


async def test_fncall_workspace_adapter_roundtrip_warm_python_and_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = FakeStrataBoxClient(execute_real_fncall=True)
    patch_client_pool(monkeypatch, client)

    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="fncall-e2e",
        session_id="sess-fn-1",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(gpus=1),
        backend="fncall",
        gpu_mode="shared",
        fncall_use_warm_python=True,
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
    )
    await env.start(force_build=False)

    assert await env.is_dir("/logs/verifier") is True
    assert await env.is_dir("/logs/agent") is True

    tests_src = tmp_path / "tests_src"
    tests_src.mkdir()
    test_sh = tests_src / "test.sh"
    test_sh.write_text("#!/usr/bin/env bash\necho 1 > /logs/verifier/reward.txt\necho ran-ok\n")
    test_sh.chmod(0o755)
    await env.upload_dir(tests_src, "/tests")
    assert await env.is_file("/tests/test.sh") is True

    res = await env.exec("bash /tests/test.sh")
    assert res.return_code == 0
    assert "ran-ok" in (res.stdout or "")
    assert await env.is_file("/logs/verifier/reward.txt") is True

    out_reward = tmp_path / "reward.txt"
    await env.download_file("/logs/verifier/reward.txt", out_reward)
    assert out_reward.read_text().strip() == "1"

    py_res = await env.exec("python3 -c 'print(6 * 7)'")
    assert py_res.return_code == 0
    assert (py_res.stdout or "").strip() == "42"
    last_args, _ = client.fncall_calls[-1]
    assert last_args.language == "python"
    assert last_args.use_warm_python is True
    assert last_args.run_cmd is None
    assert str(last_args.gpu_mode) == "shared"

    client.fncall_side_effect = lambda args, timeout: (_ for _ in ()).throw(
        StrataBoxTimeoutError("fncall timed out", status_code=504)
    )
    to_res = await env.exec("echo slow", timeout_sec=2)
    assert to_res.return_code == 124

    client.fncall_side_effect = lambda args, timeout: (_ for _ in ()).throw(
        TransportTimeoutError("fncall http read timeout", status_code=504)
    )
    with pytest.raises(TransportTimeoutError, match="fncall http read timeout") as exc_info:
        await env.exec("echo slow", timeout_sec=None)
    assert not isinstance(exc_info.value, TimeoutError)

    staging_root = env._fncall.staging_root  # type: ignore[union-attr]
    assert staging_root.is_dir()
    await env.stop(delete=True)
    assert not staging_root.exists()
    assert client.close_calls == 1


async def test_fncall_state_sync_deletions_py_rewrite_chmod_and_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify FnCall file deletion sync, virtual path rewriting, chmod persistence, and b64 cache."""
    client = FakeStrataBoxClient(execute_real_fncall=True)
    patch_client_pool(monkeypatch, client)

    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="fncall-sync-fixes",
        session_id="sess-fn-sync",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        backend="fncall",
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
    )
    await env.start(force_build=False)
    adapter = env._fncall
    assert adapter is not None

    r1 = await env.exec(
        "mkdir -p /workspace/sub && printf 'stay' > /workspace/keep.txt "
        "&& printf 'bye' > /workspace/temp.txt && printf 'nested' > /workspace/sub/gone.txt"
    )
    assert r1.return_code == 0
    assert await env.is_file("/workspace/keep.txt") is True
    assert await env.is_file("/workspace/temp.txt") is True
    assert await env.is_file("/workspace/sub/gone.txt") is True

    r2 = await env.exec("rm /workspace/temp.txt && rm -rf /workspace/sub")
    assert r2.return_code == 0
    assert await env.is_file("/workspace/temp.txt") is False
    assert await env.is_dir("/workspace/sub") is False
    assert await env.is_file("/workspace/keep.txt") is True

    r3 = await env.exec(
        "test ! -e /workspace/temp.txt && test ! -e /workspace/sub && cat /workspace/keep.txt"
    )
    assert r3.return_code == 0
    assert (r3.stdout or "").strip() == "stay"

    tests_src = tmp_path / "py_tests"
    tests_src.mkdir()
    test_py = tests_src / "test_outputs.py"
    test_py.write_text(
        "from pathlib import Path\n"
        "assert Path('/workspace/keep.txt').read_text() == 'stay'\n"
        "Path('/logs/verifier/reward.txt').write_text('1\\n')\n"
        "print('py-verified')\n",
        encoding="utf-8",
    )
    raw_blob = b"\x00\x01\x02/logs/verifier/reward.txt\xff\xfe"
    (tests_src / "blob.bin").write_bytes(raw_blob)
    await env.upload_dir(tests_src, "/tests")

    py_run = await env.exec("python3 /tests/test_outputs.py")
    assert py_run.return_code == 0
    assert "py-verified" in (py_run.stdout or "")
    out_reward = tmp_path / "py_reward.txt"
    await env.download_file("/logs/verifier/reward.txt", out_reward)
    assert out_reward.read_text().strip() == "1"

    out_blob = tmp_path / "blob_out.bin"
    await env.download_file("/tests/blob.bin", out_blob)
    assert out_blob.read_bytes() == raw_blob
    out_py = tmp_path / "test_outputs_out.py"
    await env.download_file("/tests/test_outputs.py", out_py)
    assert "'/logs/verifier/reward.txt'" in out_py.read_text(encoding="utf-8")

    c1 = await env.exec(
        "printf '#!/usr/bin/env bash\\necho ran-directly\\n' > /workspace/run_me.sh "
        "&& chmod 751 /workspace/run_me.sh"
    )
    assert c1.return_code == 0
    assert not (adapter.staging_root / ".stratabox_harbor_modes").exists()

    c2 = await env.exec("test ! -e /workspace/.stratabox_harbor_modes && /workspace/run_me.sh")
    assert c2.return_code == 0
    assert (c2.stdout or "").strip() == "ran-directly"

    dl_script = tmp_path / "run_me_dl.sh"
    await env.download_file("/workspace/run_me.sh", dl_script)
    assert stat.S_IMODE(dl_script.stat().st_mode) == 0o751

    c3 = await env.exec("chmod -x /workspace/run_me.sh")
    assert c3.return_code == 0
    c4 = await env.exec("test ! -x /workspace/run_me.sh")
    assert c4.return_code == 0

    assert "keep.txt" in adapter._b64_cache
    encode_calls = 0
    orig_b64encode = base64.b64encode

    def _counting_b64encode(data: bytes) -> bytes:
        nonlocal encode_calls
        encode_calls += 1
        return orig_b64encode(data)

    monkeypatch.setattr(base64, "b64encode", _counting_b64encode)
    r_cached = await env.exec("true")
    assert r_cached.return_code == 0
    encode_calls = 0
    adapter._collect_staged_payload()
    assert encode_calls == 0
    monkeypatch.setattr(base64, "b64encode", orig_b64encode)

    oversized_rel = "huge_protected.bin"
    (adapter.staging_root / oversized_rel).write_bytes(b"x" * 16)
    adapter._sync_output_files(
        FnCallResult(
            exit_code=0,
            stdout="",
            stderr="",
            truncated=False,
            compile_duration_ms=0,
            run_duration_ms=1,
            warm_hit=False,
            edge_id="edge1",
            output_files_b64={},
        ),
        sent_sizes={
            "keep.txt": 4,
            oversized_rel: 17 * 1024 * 1024,
        },
        rewritten_sent={},
    )
    assert not (adapter.staging_root / "keep.txt").exists()
    assert (adapter.staging_root / oversized_rel).is_file()

    await env.stop(delete=True)
