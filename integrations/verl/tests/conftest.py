"""Shared mock StrataBox HTTP transport for `stratabox-verl` unit & concurrency tests."""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from stratabox import HEADER_AUTO_RESUMED, StrataBoxClient


@dataclass
class MockVerlClusterState:
    sandboxes: dict[str, dict[str, Any]] = field(default_factory=dict)
    files: dict[tuple[str, str], bytes] = field(default_factory=dict)
    requests: list[tuple[str, str, dict[str, str], Any]] = field(default_factory=list)
    exec_calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    fork_calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    active_http_calls: int = 0
    peak_http_calls: int = 0
    simulated_latency_secs: float = 0.0
    fail_on_create_seq: int | None = None
    next_seq: int = 1


def make_verl_mock_transport(state: MockVerlClusterState) -> httpx.MockTransport:
    async def handler(request: httpx.Request) -> httpx.Response:
        state.active_http_calls += 1
        if state.active_http_calls > state.peak_http_calls:
            state.peak_http_calls = state.active_http_calls

        try:
            if state.simulated_latency_secs > 0:
                await asyncio.sleep(state.simulated_latency_secs)

            method = request.method
            path = request.url.path
            params = dict(request.url.params)
            raw_body = await request.aread()
            body: Any = None
            if raw_body and "application/json" in request.headers.get(
                "content-type", "application/json"
            ):
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                except ValueError:
                    body = None
            state.requests.append((method, path, params, body))

            if path == "/v1/fncall/invoke" and method == "POST":
                out_files: dict[str, str] = {}
                if "patch.diff" in (body.get("code") or ""):
                    out_files["workspace/patch.diff"] = base64.b64encode(
                        b"--- a/x.py\n+++ b/x.py\n+ans = 42\n"
                    ).decode("ascii")
                return httpx.Response(
                    200,
                    json={
                        "exit_code": 0,
                        "stdout": f"fncall:{body['language']}:ok\n",
                        "stderr": "",
                        "truncated": False,
                        "compile_duration_ms": 0,
                        "run_duration_ms": 2,
                        "warm_hit": True,
                        "edge_id": "edge-01",
                        "output_files_b64": out_files,
                    },
                )

            if path == "/v1/sandboxes" and method == "POST":
                seq = state.next_seq
                state.next_seq += 1
                if state.fail_on_create_seq is not None and seq == state.fail_on_create_seq:
                    return httpx.Response(
                        500,
                        json={"code": "INTERNAL", "message": "injected spawn failure"},
                    )
                backend = body["backend"]
                short_map = {"container": "ctr", "microvm": "uvm", "fullvm": "vm", "fncall": "fn"}
                sbx_id = f"stratabox-edge-01-{short_map[backend]}-{seq:032x}"
                gpu_mode = body.get("gpu_mode", "none")
                gpu_count = int(body.get("gpu_count") or (1 if gpu_mode != "none" else 0))
                allocated = (
                    [f"MIG-0/{i}" for i in range(gpu_count)]
                    if gpu_mode == "exclusive_mig"
                    else ([f"GPU-{i}" for i in range(gpu_count)] if gpu_mode == "shared" else [])
                )
                doc: dict[str, Any] = {
                    "sandbox_id": sbx_id,
                    "edge_id": "edge-01",
                    "backend": backend,
                    "state": "RUNNING",
                    "project_id": body.get("project_id") or "root",
                    "task_id": body.get("task_id"),
                    "qos_class": body.get("qos_class", "BE"),
                    "memory_limit_mb": body["memory_limit_mb"],
                    "cpu_cores_limit": body["cpu_cores_limit"],
                    "ttl_running_stop": body["ttl_running_stop"],
                    "ttl_max_lifetime": body["ttl_max_lifetime"],
                    "init_user": body["init_user"],
                    "base_layer": body.get("base_layer"),
                    "workspace_layers": body.get("workspace_layers") or [],
                    "toolkit_layers": body.get("toolkit_layers") or [],
                    "gpu_mode": gpu_mode,
                    "allocated_gpus": allocated,
                    "knowledge_cutoff": body.get("knowledge_cutoff"),
                    "blocked_repos": body.get("blocked_repos") or [],
                    "idle_auto_pause_ms": body.get("idle_auto_pause_ms"),
                    "created_at_ms": 1700000000000,
                    "last_active_at_ms": 1700000000000,
                }
                state.sandboxes[sbx_id] = doc
                return httpx.Response(200, json=doc)

            if path.startswith("/v1/sandboxes/"):
                rest = path.removeprefix("/v1/sandboxes/")
                parts = rest.split("/")
                sbx_id = parts[0]
                sbx = state.sandboxes.get(sbx_id)
                if sbx is None:
                    return httpx.Response(
                        404,
                        json={"code": "NOT_FOUND", "message": f"sandbox {sbx_id} not found"},
                    )

                if len(parts) == 1 and method == "DELETE":
                    sbx["state"] = "STOPPED"
                    return httpx.Response(200, json={"sandbox_id": sbx_id, "state": "STOPPED"})
                if len(parts) == 1 and method == "GET":
                    return httpx.Response(200, json=sbx)

                action = "/".join(parts[1:])

                if action == "pause" and method == "POST":
                    sbx["state"] = "PAUSED"
                    return httpx.Response(
                        200,
                        json={"sandbox_id": sbx_id, "state": "PAUSED", "reclaimed_bytes": 8192},
                    )

                if action == "fork" and method == "POST":
                    state.fork_calls.append((sbx_id, body))
                    count = int(body.get("count", 1))
                    parent_files = {
                        fpath: fbytes
                        for (fid, fpath), fbytes in list(state.files.items())
                        if fid == sbx_id
                    }
                    clones: list[dict[str, Any]] = []
                    for _ in range(count):
                        seq = state.next_seq
                        state.next_seq += 1
                        short_code = {"container": "ctr", "microvm": "uvm", "fullvm": "vm"}[
                            sbx["backend"]
                        ]
                        cid = f"stratabox-edge-01-{short_code}-{seq:032x}"
                        child_doc = dict(sbx)
                        child_doc["sandbox_id"] = cid
                        child_doc["state"] = "RUNNING"
                        child_doc["restore_mode"] = "uffd"
                        state.sandboxes[cid] = child_doc
                        for fpath, fbytes in parent_files.items():
                            state.files[(cid, fpath)] = fbytes
                        clones.append(child_doc)

                    return httpx.Response(
                        200,
                        json={
                            "parent_id": sbx_id,
                            "snapshot_id": f"snap-fork-{sbx_id[-8:]}",
                            "sandboxes": clones,
                            "duration_ms": 4,
                        },
                    )

                if action == "exec" and method == "POST":
                    was_paused = sbx["state"] == "PAUSED"
                    if was_paused:
                        sbx["state"] = "RUNNING"
                    state.exec_calls.append((sbx_id, body))
                    cmd = body["cmd"]
                    stdin_text = body.get("stdin") or ""
                    if "git apply" in cmd:
                        state.files[(sbx_id, "/workspace/.applied_patch")] = stdin_text.encode(
                            "utf-8"
                        )
                        return httpx.Response(
                            200,
                            headers={HEADER_AUTO_RESUMED: "true" if was_paused else "false"},
                            json={
                                "exit_code": 0,
                                "stdout": "Applied patch cleanly.\n",
                                "stderr": "",
                                "truncated": False,
                                "duration_ms": 2,
                                "auto_resumed": was_paused,
                            },
                        )
                    if cmd.endswith("python3 -"):
                        return httpx.Response(
                            200,
                            headers={HEADER_AUTO_RESUMED: "true" if was_paused else "false"},
                            json={
                                "exit_code": 0,
                                "stdout": f"py_out:{stdin_text.strip()}\n",
                                "stderr": "",
                                "truncated": False,
                                "duration_ms": 3,
                                "auto_resumed": was_paused,
                            },
                        )
                    if cmd == "pytest -q":
                        has_fix = b"+def solve(): return 42" in state.files.get(
                            (sbx_id, "/workspace/patch.diff"), b""
                        )
                        return httpx.Response(
                            200,
                            headers={HEADER_AUTO_RESUMED: "true" if was_paused else "false"},
                            json={
                                "exit_code": 0 if has_fix else 1,
                                "stdout": "1 passed\n" if has_fix else "1 failed\n",
                                "stderr": "",
                                "truncated": False,
                                "duration_ms": 5,
                                "auto_resumed": was_paused,
                            },
                        )
                    return httpx.Response(
                        200,
                        headers={HEADER_AUTO_RESUMED: "true" if was_paused else "false"},
                        json={
                            "exit_code": 0,
                            "stdout": f"ran:{cmd}\n",
                            "stderr": "",
                            "truncated": False,
                            "duration_ms": 1,
                            "auto_resumed": was_paused,
                        },
                    )

                # Frozen-container zero-wake file ops (`x-stratabox-auto-resumed: false`, state stays PAUSED)
                if action == "files/write" and method == "POST":
                    fpath = body["path"]
                    chunk = base64.b64decode(body["content_b64"])
                    prev = state.files.get((sbx_id, fpath), b"")
                    state.files[(sbx_id, fpath)] = (
                        (prev + chunk) if body.get("append") else chunk
                    )
                    return httpx.Response(
                        200,
                        headers={HEADER_AUTO_RESUMED: "false"},
                        json={"path": fpath, "bytes_written": len(chunk)},
                    )

                if action == "files/batch_write" and method == "POST":
                    total = 0
                    for entry in body.get("files") or []:
                        raw = base64.b64decode(entry["content_b64"])
                        state.files[(sbx_id, entry["path"])] = raw
                        total += len(raw)
                    return httpx.Response(
                        200,
                        headers={HEADER_AUTO_RESUMED: "false"},
                        json={
                            "files_written": len(body.get("files") or []),
                            "bytes_written": total,
                        },
                    )

                if action == "files/read" and method == "POST":
                    fpath = body["path"]
                    hit = state.files.get((sbx_id, fpath))
                    if hit is None:
                        return httpx.Response(
                            404,
                            json={"code": "NOT_FOUND", "message": f"file {fpath} not found"},
                        )
                    offset = int(body.get("offset") or 0)
                    sliced = hit[offset:]
                    max_b = body.get("max_bytes")
                    truncated = False
                    if max_b is not None and len(sliced) > int(max_b):
                        sliced = sliced[: int(max_b)]
                        truncated = True
                    return httpx.Response(
                        200,
                        headers={HEADER_AUTO_RESUMED: "false"},
                        json={
                            "path": fpath,
                            "content_b64": base64.b64encode(sliced).decode("ascii"),
                            "size_bytes": len(hit),
                            "truncated": truncated,
                        },
                    )

                if action == "files/raw" and method == "GET":
                    fpath = params["path"]
                    hit = state.files.get((sbx_id, fpath))
                    if hit is None:
                        return httpx.Response(
                            404,
                            json={"code": "NOT_FOUND", "message": f"file {fpath} not found"},
                        )
                    return httpx.Response(
                        200,
                        headers={
                            "Content-Type": "application/octet-stream",
                            HEADER_AUTO_RESUMED: "false",
                        },
                        content=hit,
                    )

            return httpx.Response(404, json={"code": "NOT_FOUND", "message": path})
        finally:
            state.active_http_calls -= 1

    return httpx.MockTransport(handler)


@pytest.fixture
def cluster_state() -> MockVerlClusterState:
    return MockVerlClusterState()


@pytest.fixture
def mock_client(cluster_state: MockVerlClusterState) -> StrataBoxClient:
    return StrataBoxClient(
        "http://127.0.0.1:18080",
        token="test-verl-token",
        transport=make_verl_mock_transport(cluster_state),
    )
