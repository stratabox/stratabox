"""Unit tests for file/directory transfer, firewall hot-swap, `pack_diff`, and SDK wire contract."""

from __future__ import annotations

import asyncio
import base64
import json
import stat
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from harbor.models.task.config import NetworkMode, NetworkPolicy
from stratabox import LayerKind, StrataBoxClient
from stratabox.errors import (
    InternalError,
    NotFoundError,
    TransportError,
    TransportTimeoutError,
)
from stratabox.models import pack_tar_source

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


async def test_file_transfer_network_hotswap_and_pack_diff_on_stop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = LocalFsFakeSandbox(tmp_path / "sbx-root", execute_real_commands=True)
    client = FakeStrataBoxClient(
        sandbox=sandbox,
        existing_layers={"base:u": make_layer_info("base:u")},
    )
    patch_client_pool(monkeypatch, client)

    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path),
        environment_name="ops-test",
        session_id="sess-ops",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        base_layer="base:u",
        pack_diff_on_stop=True,
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
    )
    await env.start(force_build=False)

    script = tmp_path / "run.sh"
    script.write_text("#!/bin/sh\necho ok\n")
    script.chmod(0o755)
    await env.upload_file(script, "/workspace/run.sh")
    assert stat.S_IMODE((sandbox.root_dir / "workspace/run.sh").stat().st_mode) == 0o755

    assert await env.is_file("/workspace/run.sh") is True
    assert await env.is_dir("/workspace") is True
    assert await env.is_file("/workspace/nonexistent") is False
    assert await env.is_dir("/workspace/run.sh") is False

    dl_dest = tmp_path / "nested/out/run.sh"
    await env.download_file("/workspace/run.sh", dl_dest)
    assert dl_dest.read_text() == "#!/bin/sh\necho ok\n"

    src_dir = tmp_path / "src_tree"
    (src_dir / "empty_sub").mkdir(parents=True)
    (src_dir / "tool.sh").write_text("#!/bin/sh\n")
    (src_dir / "tool.sh").chmod(0o751)
    (src_dir / "link.sh").symlink_to("tool.sh")
    await env.upload_dir(src_dir, "/workspace/uploaded")
    assert len(sandbox.upload_tar_calls) == 1
    assert not sandbox.run_shell_calls
    assert not sandbox.stream_calls

    dst_dir = tmp_path / "dst_tree"
    await env.download_dir("/workspace/uploaded", dst_dir)
    assert len(sandbox.download_tar_calls) == 1
    assert not sandbox.run_shell_calls
    assert not sandbox.stream_calls
    assert (dst_dir / "empty_sub").is_dir()
    assert stat.S_IMODE((dst_dir / "tool.sh").stat().st_mode) == 0o751
    assert (dst_dir / "link.sh").is_symlink()

    sandbox.download_tar_raises = NotFoundError("HTTP 404 (NOT_FOUND)", status_code=404)
    fallback_dst = tmp_path / "dst_tree_fallback"
    await env.download_dir("/workspace/uploaded", fallback_dst)
    assert (fallback_dst / "empty_sub").is_dir()
    assert stat.S_IMODE((fallback_dst / "tool.sh").stat().st_mode) == 0o751
    assert len(sandbox.run_shell_calls) >= 1

    sandbox.download_tar_raises = None
    with pytest.raises(NotFoundError, match="/workspace/does-not-exist"):
        await env.download_dir("/workspace/does-not-exist", tmp_path / "missing_dst")

    sandbox.download_tar_raises = InternalError("Not Implemented", status_code=501)
    fallback_501 = tmp_path / "dst_tree_501"
    await env.download_dir("/workspace/uploaded", fallback_501)
    assert (fallback_501 / "tool.sh").is_file()
    sandbox.download_tar_raises = None

    sandbox.network_update_failures_remaining = 1
    sandbox.network_update_exception = TransportError("transient reset", status_code=503)
    await env.set_network_policy(
        NetworkPolicy(network_mode=NetworkMode.ALLOWLIST, allowed_hosts=["pypi.org"])
    )
    await env.set_network_policy(NetworkPolicy(network_mode=NetworkMode.PUBLIC))
    await env.set_network_policy(NetworkPolicy(network_mode=NetworkMode.PUBLIC))
    assert sandbox.network_updates == [({}, ["pypi.org"]), ({}, ["0.0.0.0/0"])]

    await env.stop(delete=False)
    assert sandbox.pack_diff_calls == [("workspace:harbor-sess-ops", LayerKind.WORKSPACE)]
    assert sandbox.stop_calls == 0

    sandbox.stop_raises = NotFoundError("already gone", status_code=404)
    await env.stop(delete=True)
    assert sandbox.stop_calls == 1
    assert env.sandbox is None


async def test_real_sdk_wire_integration_with_mock_transport(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify end-to-end wire contract between `stratabox-harbor` and real `stratabox` SDK."""
    recorded_requests: list[tuple[str, str, dict[str, Any] | bytes | None]] = []
    uploaded_tar_b64: dict[str, str] = {}
    trigger_read_timeout = {"on_exec": False}
    sbx_id = "stratabox-edge1-ctr-wire0001"

    async def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "HEAD" and path.startswith("/v1/layers/"):
            return httpx.Response(404, json={"code": "NOT_FOUND", "message": "layer missing"})
        if request.method == "POST" and path == "/v1/layers/upload":
            body_bytes = await request.aread()
            recorded_requests.append(
                (request.method, f"{path}?{request.url.query.decode()}", body_bytes)
            )
            return httpx.Response(
                200,
                json={
                    "layer_id": request.url.params["layer_id"],
                    "kind": request.url.params["kind"],
                    "size_bytes": len(body_bytes),
                    "sha256": "b" * 64,
                    "edge_ids": ["edge1"],
                },
            )
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded_requests.append((request.method, path, body))
        if request.method == "POST" and path == "/v1/sandboxes":
            return httpx.Response(
                200,
                json={
                    "sandbox_id": sbx_id,
                    "edge_id": "edge1",
                    "backend": "container",
                    "state": "RUNNING",
                    "project_id": "proj-default",
                    "qos_class": "BE",
                    "memory_limit_mb": body["memory_limit_mb"],
                    "cpu_cores_limit": body["cpu_cores_limit"],
                    "ttl_running_stop": body["ttl_running_stop"],
                    "ttl_max_lifetime": body["ttl_max_lifetime"],
                    "init_user": "root",
                    "created_at_ms": 1000,
                    "last_active_at_ms": 1000,
                    "base_layer": body["base_layer"],
                    "idle_auto_pause_ms": body.get("idle_auto_pause_ms"),
                },
            )
        if request.method == "POST" and path == f"/v1/sandboxes/{sbx_id}/exec":
            if trigger_read_timeout["on_exec"]:
                raise httpx.ReadTimeout("simulated socket read timeout")
            return httpx.Response(
                200,
                json={
                    "exit_code": 0,
                    "stdout": f"ran:{body['cmd']}\n",
                    "stderr": "",
                    "truncated": False,
                    "duration_ms": 3,
                },
            )
        if request.method == "POST" and path == f"/v1/sandboxes/{sbx_id}/files/batch_write":
            uploaded_tar_b64[body["dest_dir"]] = body["tar_b64"]
            return httpx.Response(200, json={"files_written": 1, "bytes_written": 64})
        if request.method == "POST" and path == f"/v1/sandboxes/{sbx_id}/files/download_tar":
            tar_b64 = uploaded_tar_b64[body["source_dir"]]
            raw = base64.b64decode(tar_b64)
            return httpx.Response(
                200,
                json={"tar_b64": tar_b64, "file_count": 1, "total_bytes": len(raw)},
            )
        if request.method == "DELETE" and path == f"/v1/sandboxes/{sbx_id}":
            return httpx.Response(200, json={"sandbox_id": sbx_id, "state": "STOPPED"})
        return httpx.Response(404, json={"code": "NOT_FOUND", "message": f"unexpected {path}"})

    real_client = StrataBoxClient(
        endpoint="http://127.0.0.1:18080",
        token="stratabox-root-token",
        transport=httpx.MockTransport(_handler),
        max_retries=0,
    )
    patch_client_pool(monkeypatch, real_client)

    fake_docker = tmp_path / "wire-docker"
    fake_docker.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "if len(sys.argv) >= 2 and sys.argv[1] == 'save':\n"
        "    sys.stdout.buffer.write(b'WIRE-OCI-TAR-STREAM')\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    monkeypatch.setattr(
        bridge_mod.shutil,
        "which",
        lambda name: str(fake_docker) if name == "docker" else None,
    )

    env = StrataBoxEnvironment(
        environment_dir=make_env_dir(tmp_path, dockerfile="FROM alpine:3.19\n"),
        environment_name="wire-e2e",
        session_id="sess-wire",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(docker_image="alpine:3.19", workdir="/app"),
        oci_import_mode="upload_stream",
    )
    await env.start(force_build=False)

    upload_reqs = [(m, p, b) for m, p, b in recorded_requests if p.startswith("/v1/layers/upload")]
    assert len(upload_reqs) == 1
    assert "format=oci_tar" in upload_reqs[0][1]
    assert upload_reqs[0][2] == b"WIRE-OCI-TAR-STREAM"

    create_reqs = [b for m, p, b in recorded_requests if m == "POST" and p == "/v1/sandboxes"]
    assert len(create_reqs) == 1
    assert isinstance(create_reqs[0], dict)
    assert create_reqs[0]["idle_auto_pause_ms"] == 5000
    assert create_reqs[0]["init_dirs"] == [
        "/logs/agent",
        "/logs/verifier",
        "/logs/artifacts",
        "/app",
    ]
    assert not [p for _, p, _ in recorded_requests if p.endswith("/exec")]

    src_dir = tmp_path / "wire_src"
    src_dir.mkdir()
    (src_dir / "hello.txt").write_text("wire-hello\n", encoding="utf-8")
    assert pack_tar_source(src_dir)
    await env.upload_dir(src_dir, "/workspace/wire_dir")

    dst_dir = tmp_path / "wire_dst"
    await env.download_dir("/workspace/wire_dir", dst_dir)
    assert (dst_dir / "hello.txt").read_text(encoding="utf-8") == "wire-hello\n"
    assert not [p for _, p, _ in recorded_requests if p.endswith("/exec")]

    exec_res = await env.exec("echo fast")
    assert exec_res.return_code == 0
    assert exec_res.stdout == "ran:echo fast\n"

    trigger_read_timeout["on_exec"] = True
    with pytest.raises(TransportTimeoutError) as exc_info:
        await asyncio.wait_for(env.exec("echo timeout"), timeout=5.0)
    assert not isinstance(exc_info.value, TimeoutError)

    await env.stop(delete=True)
