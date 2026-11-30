"""Unit tests for `StrataBoxEnvironment.exec` streaming, non-streaming, timeouts, and cancellation."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from harbor.models.task.config import NetworkMode, NetworkPolicy
from stratabox import StreamChannel, StreamFrame, StreamPollResult
from stratabox.errors import NotFoundError, TransportError, TransportTimeoutError
from stratabox.errors import TimeoutError as StrataBoxTimeoutError
from stratabox.models import encode_b64

from stratabox_harbor import StrataBoxEnvironment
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


async def test_exec_non_streaming_fast_path_run_shell_and_session_pool(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = LocalFsFakeSandbox(tmp_path / "sbx-root")
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={
            "base:u": make_layer_info("base:u", oci_config=SimpleNamespace(working_dir="/oci-wd"))
        },
    )
    patch_client_pool(monkeypatch, client)

    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="fast-exec-test",
        session_id="sess-fast-exec",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        base_layer="base:u",
        persistent_env={"A": "persist", "B": "persist"},
    )
    await env.start(force_build=False)

    async def _handler(call: dict[str, object]) -> Any:
        if call["cmd"] == "slow-concurrent":
            await asyncio.sleep(0.05)
        if call["cmd"] == "hang-timeout":
            raise StrataBoxTimeoutError("command timed out after 1000ms", status_code=504)
        if call["cmd"] == "hang-cancel":
            await asyncio.sleep(5.0)
        return SimpleNamespace(exit_code=3, stdout=f"out:{call['cmd']}", stderr="warn\n")

    sandbox.set_run_shell_handler(_handler)

    with env.with_default_user(1000), env.scoped_exec_env({"B": "scoped", "C": "scoped"}):
        res = await env.exec("echo hi", env={"A": "exec", "B": "exec"}, timeout_sec=12)

    assert res.return_code == 3
    assert res.stdout == "out:echo hi"
    assert res.stderr == "warn\n"
    assert not sandbox.stream_calls
    assert len(sandbox.run_shell_calls) == 1
    call = sandbox.run_shell_calls[0]
    assert call["cwd"] == "/oci-wd"
    assert call["user"] == "1000"
    assert call["timeout"] == 12.0
    assert call["env"] == {"A": "exec", "B": "scoped", "C": "scoped"}

    for i in range(100):
        r = await env.exec(f"turn-{i}")
        assert r.return_code == 3
    assert not sandbox.stream_calls
    assert {c["session_id"] for c in sandbox.run_shell_calls} == {"harbor-exec-0"}

    r1, r2 = await asyncio.gather(
        env.exec("slow-concurrent", cwd="/custom"),
        env.exec("slow-concurrent", user="alice"),
    )
    assert r1.return_code == 3 and r2.return_code == 3
    c1, c2 = sandbox.run_shell_calls[-2], sandbox.run_shell_calls[-1]
    assert c1["session_id"] != c2["session_id"]
    assert c1["cwd"] == "/custom"
    assert c2["user"] == "alice"

    to_res = await env.exec("hang-timeout", timeout_sec=1)
    assert to_res.return_code == 124
    assert "timed out" in (to_res.stderr or "")

    cancel_task = asyncio.create_task(env.exec("hang-cancel", timeout_sec=30))
    await asyncio.sleep(0.05)
    cancel_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cancel_task
    assert len(sandbox.closed_sessions) == 1

    await env.stop(delete=True)


async def test_exec_streaming_callbacks_precedence_concurrency_and_session_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = LocalFsFakeSandbox(tmp_path / "sbx-root")
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={
            "base:u": make_layer_info("base:u", oci_config=SimpleNamespace(working_dir="/oci-wd"))
        },
    )
    patch_client_pool(monkeypatch, client)

    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="exec-test",
        session_id="sess-exec",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        base_layer="base:u",
        persistent_env={"A": "persist", "B": "persist"},
    )
    await env.start(force_build=False)

    sandbox.set_stream_handler(
        lambda call: [
            StreamPollResult(
                stream_id=call.stream_id,
                frames=[
                    StreamFrame(
                        seq=1, channel=StreamChannel.STDOUT, data_b64=encode_b64("out-1\n")
                    ),
                    StreamFrame(
                        seq=2, channel=StreamChannel.STDERR, data_b64=encode_b64("err-1\n")
                    ),
                ],
                done=False,
            ),
            StreamPollResult(
                stream_id=call.stream_id,
                frames=[
                    StreamFrame(
                        seq=2, channel=StreamChannel.STDERR, data_b64=encode_b64("err-1\n")
                    ),
                    StreamFrame(
                        seq=3, channel=StreamChannel.STDOUT, data_b64=encode_b64("out-2\n")
                    ),
                    StreamFrame(seq=4, channel=StreamChannel.EXIT, exit_code=7),
                ],
                done=True,
            ),
        ]
    )

    chunks: list[tuple[str, str]] = []

    async def _cb(text: str, stream: str) -> None:
        chunks.append((stream, text))

    with env.with_default_user(1000), env.scoped_exec_env({"B": "scoped", "C": "scoped"}):
        with env.scoped_output_callback(_cb):
            res = await env.exec("echo hi", env={"A": "exec", "B": "exec"})

    assert res.return_code == 7
    assert res.stdout == "out-1\nout-2\n"
    assert res.stderr == "err-1\n"
    assert chunks == [("stdout", "out-1\n"), ("stderr", "err-1\n"), ("stdout", "out-2\n")]

    last_call = sandbox.stream_calls[-1]
    assert last_call.cwd == "/oci-wd"
    assert last_call.user == "1000"
    assert last_call.env == {"A": "exec", "B": "scoped", "C": "scoped"}
    assert sandbox.closed_sessions == [last_call.session_id]

    with env.scoped_output_callback(_cb):
        r1, r2 = await asyncio.gather(
            env.exec("cmd1", cwd="/custom"),
            env.exec("cmd2", user="alice"),
        )
    assert r1.return_code == 7 and r2.return_code == 7
    s1, s2 = sandbox.stream_calls[-2], sandbox.stream_calls[-1]
    assert s1.session_id != s2.session_id
    assert s1.cwd == "/custom"
    assert s2.user == "alice"
    assert set(sandbox.closed_sessions) == {c.session_id for c in sandbox.stream_calls}

    sandbox.close_session_raises = NotFoundError("already closed", status_code=404)
    with env.scoped_output_callback(_cb):
        r3 = await env.exec("cmd3")
    assert r3.return_code == 7
    assert sandbox.closed_sessions[-1] == sandbox.stream_calls[-1].session_id

    await env.stop(delete=True)


async def test_exec_streaming_timeout_returns_124_kills_stream_and_closes_session(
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
        environment_name="timeout-test",
        session_id="sess-to",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        base_layer="base:u",
    )
    await env.start(force_build=False)

    sandbox.set_stream_handler(
        lambda call: [
            StreamPollResult(
                stream_id=call.stream_id,
                frames=[
                    StreamFrame(
                        seq=1,
                        channel=StreamChannel.STDOUT,
                        data_b64=encode_b64("partial\n"),
                    )
                ],
                done=False,
            ),
            5.0,
        ]
    )

    async def _noop_cb(text: str, stream: str) -> None:
        pass

    with env.scoped_output_callback(_noop_cb):
        res = await env.exec("sleep 30", timeout_sec=1)
    assert res.return_code == 124
    assert res.stdout == "partial\n"
    assert len(sandbox.killed_streams) == 1
    assert sandbox.killed_streams[0][1] == 9
    assert sandbox.closed_sessions == [sandbox.stream_calls[0].session_id]

    sandbox.set_stream_handler(
        lambda call: [StrataBoxTimeoutError("gateway poll timeout", status_code=504)]
    )
    with env.scoped_output_callback(_noop_cb):
        gw_to = await env.exec("sleep 30", timeout_sec=5)
    assert gw_to.return_code == 124
    assert len(sandbox.killed_streams) == 2

    await env.stop(delete=True)


async def test_exec_streaming_cancellation_kills_stream_closes_session_and_reraises(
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
        environment_name="cancel-test",
        session_id="sess-cancel",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        base_layer="base:u",
    )
    await env.start(force_build=False)

    async def _noop_cb(text: str, stream: str) -> None:
        pass

    sandbox.set_stream_handler(lambda call: [5.0])
    with env.scoped_output_callback(_noop_cb):
        task = asyncio.create_task(env.exec("sleep 60", timeout_sec=30))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert len(sandbox.killed_streams) == 1
    assert sandbox.closed_sessions == [sandbox.stream_calls[0].session_id]
    await env.stop(delete=True)


async def test_transport_timeout_error_propagates_cleanly_not_builtin_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert not hasattr(env_mod, "_wrap_stratabox_timeout")
    assert issubclass(TransportTimeoutError, TransportError)
    assert not issubclass(TransportTimeoutError, TimeoutError)

    sandbox = LocalFsFakeSandbox(tmp_path / "sbx-root")
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={"base:u": make_layer_info("base:u")},
    )
    patch_client_pool(monkeypatch, client)

    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="transport-timeout",
        session_id="sess-tt",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        base_layer="base:u",
    )
    await env.start(force_build=False)

    sandbox.run_shell_raises = TransportTimeoutError("http read timeout", status_code=504)
    with pytest.raises(TransportTimeoutError, match="http read timeout") as exc_info:
        await asyncio.wait_for(env.exec("echo hi", timeout_sec=30), timeout=5.0)
    assert not isinstance(exc_info.value, TimeoutError)
    sandbox.run_shell_raises = None

    async def _noop_cb(text: str, stream: str) -> None:
        pass

    sandbox.set_stream_handler(
        lambda call: [TransportTimeoutError("http pool timeout", status_code=504)]
    )
    with env.scoped_output_callback(_noop_cb):
        with pytest.raises(TransportTimeoutError, match="http pool timeout") as exc_info:
            await asyncio.wait_for(env.exec("echo hi", timeout_sec=30), timeout=5.0)
    assert not isinstance(exc_info.value, TimeoutError)
    assert sandbox.closed_sessions == [sandbox.stream_calls[-1].session_id]

    local_f = tmp_path / "f.txt"
    local_f.write_text("hello")
    sandbox.upload_raises = TransportTimeoutError("upload blip", status_code=504)
    with pytest.raises(TransportTimeoutError, match="upload blip") as exc_info:
        await env.upload_file(local_f, "/workspace/f.txt")
    assert not isinstance(exc_info.value, TimeoutError)
    sandbox.upload_raises = None

    sandbox.download_raises = TransportTimeoutError("download blip", status_code=504)
    with pytest.raises(TransportTimeoutError, match="download blip") as exc_info:
        await env.download_file("/workspace/f.txt", tmp_path / "out.txt")
    assert not isinstance(exc_info.value, TimeoutError)
    sandbox.download_raises = None

    sandbox.stat_raises = TransportTimeoutError("stat blip", status_code=504)
    with pytest.raises(TransportTimeoutError, match="stat blip") as exc_info:
        await env.is_dir("/workspace")
    assert not isinstance(exc_info.value, TimeoutError)
    sandbox.stat_raises = None

    sandbox.network_update_failures_remaining = 3
    sandbox.network_update_exception = TransportTimeoutError("fw blip", status_code=504)
    with pytest.raises(TransportTimeoutError, match="fw blip") as exc_info:
        await env.set_network_policy(NetworkPolicy(network_mode=NetworkMode.NO_NETWORK))
    assert not isinstance(exc_info.value, TimeoutError)

    await env.stop(delete=True)
