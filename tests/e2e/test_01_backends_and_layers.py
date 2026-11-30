"""End-to-end tests for execution backends (`FnCall`, `Container`, `MicroVm`, `FullVm`) and EROFS layers."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import sys

import pytest

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _helpers import LiveClusterHarness  # noqa: E402
from stratabox import (  # noqa: E402
    AlreadyExistsError,
    BackendKind,
    ErrorCode,
    LayerKind,
    QoSClass,
    SandboxState,
    StrataBoxClient,
    StrataBoxContainerRunArgs,
    StrataBoxFnCallArgs,
    StrataBoxMicroVmRunArgs,
    StrataBoxVmRunArgs,
    StreamChannel,
    extract_edge_id,
)


def test_01_fncall_standard_and_warm_python_fast_path(cluster_harness: LiveClusterHarness) -> None:
    async def _run() -> None:
        async with StrataBoxClient(endpoint=cluster_harness.endpoint, token=cluster_harness.root_token) as client:
            health = await client.healthz()
            assert health.get("status") == "ok"

            r1 = await client.run_fncall(
                StrataBoxFnCallArgs(
                    language="python",
                    code="import math\nopen('dirty.txt', 'w').write('x')\nprint(math.factorial(9))",
                    use_warm_python=True,
                    task_id="e2e-fncall",
                )
            )
            assert r1.ok and r1.stdout.strip() == "362880"
            assert r1.warm_hit is True
            assert r1.edge_id in cluster_harness.edge_endpoints
            assert r1.retry_count == 0
            assert r1.placement_retries >= 0

            r2 = await client.run_fncall(
                StrataBoxFnCallArgs(
                    language="python",
                    code="import os\nprint(os.path.exists('dirty.txt'))",
                    use_warm_python=True,
                )
            )
            assert r2.ok and r2.stdout.strip() == "False"

            r3 = await client.run_fncall(
                StrataBoxFnCallArgs(
                    language="python",
                    code="import sys; sys.path.insert(0, '.')\nimport helper\nprint(helper.mul(int(sys.stdin.read().strip()), 7))",
                    files={"helper.py": "def mul(a, b):\n    return a * b\n"},
                    stdin="6\n",
                    use_warm_python=False,
                )
            )
            assert r3.ok and r3.stdout.strip() == "42"

    asyncio.run(_run())


def test_02_container_composable_layers_sessions_streams_files_http_and_pause(
    cluster_harness: LiveClusterHarness,
) -> None:
    async def _run() -> None:
        async with StrataBoxClient(endpoint=cluster_harness.endpoint, token=cluster_harness.root_token) as client:
            args = StrataBoxContainerRunArgs(
                container_image="base:default",
                workspace_layers=["ws/swe-django-11099:v1"],
                toolkit_layers=["tk/deepseek-harness:v4.1"],
                memory_limit_mb=512,
                cpu_cores_limit=2,
                qos_class=QoSClass.LS.value,
                task_id="e2e-container-full",
            )
            async with await client.run_container(args, timeout=30.0) as sbx:
                assert sbx.backend == BackendKind.CONTAINER
                assert sbx.edge_id == extract_edge_id(sbx.id)

                prio = await sbx.run_shell(
                    "cat /etc/stratabox-release && python3 -c "
                    "\"import sys; sys.path.insert(0, '/opt/harness'); sys.path.insert(0, '/workspace/repo'); "
                    "import bug, runner; print(runner.run_check(bug.VALUE))\""
                )
                assert prio.ok, prio.stderr
                assert "LAYER=toolkit_highest" in prio.stdout
                assert "HARNESS_OK:from_workspace_v1" in prio.stdout

                pycache_list = await sbx.list_dir("/opt/harness/__pycache__")
                assert len(pycache_list) >= 1, "expected __pycache__ copy-up in upperdir"

                await sbx.run_shell("cd /tmp && export SESS_TAG=alpha_only", session_id="sess_a")
                await sbx.run_shell("cd /workspace && export SESS_TAG=beta_only", session_id="sess_b")

                ra = await sbx.run_shell("pwd && echo $SESS_TAG", session_id="sess_a")
                rb = await sbx.run_shell("pwd && echo $SESS_TAG", session_id="sess_b")
                assert ra.stdout.splitlines() == ["/tmp", "alpha_only"]
                assert rb.stdout.splitlines() == ["/workspace", "beta_only"]

                bg = await sbx.run_shell("sleep 60", session_id="sess_a", background=True)
                assert bg.background_pid is not None
                closed = await sbx.close_session("sess_a")
                assert closed.closed is True

                rb_still_ok = await sbx.run_shell("echo $SESS_TAG", session_id="sess_b")
                assert rb_still_ok.stdout.strip() == "beta_only"

                chunks: list[str] = []
                exit_codes: list[int] = []
                async for frame in sbx.stream_shell(
                    "python3 -c \"import sys; data = sys.stdin.read().strip(); print('STREAM:' + data.upper())\"",
                    stdin="hello_stratabox\n",
                    stdin_eof=True,
                ):
                    if frame.channel == StreamChannel.STDOUT:
                        chunks.append(frame.text)
                    elif frame.channel == StreamChannel.EXIT and frame.exit_code is not None:
                        exit_codes.append(frame.exit_code)
                assert "STREAM:HELLO_STRATABOX" in "".join(chunks)
                assert exit_codes == [0]

                big_payload = b"STRATABOX_BLOB_" * (250 * 1024)
                w_res = await sbx.write_file("/workspace/artifacts/big.bin", big_payload)
                assert w_res.bytes_written == len(big_payload)
                st_res = await sbx.stat_file("/workspace/artifacts/big.bin")
                assert st_res.exists and st_res.is_file and st_res.size_bytes == len(big_payload)
                r_bytes = await sbx.read_file("/workspace/artifacts/big.bin")
                assert r_bytes == big_payload
                del_res = await sbx.delete_file("/workspace/artifacts", recursive=True)
                assert del_res.deleted is True

                first_step = await sbx.run_shell(
                    "expr $(cat /tmp/cnt 2>/dev/null || echo 0) + 1 > /tmp/cnt && cat /tmp/cnt",
                    rollout_id="roll-1",
                    step_seq=1,
                    idempotency_key="step-one",
                )
                assert first_step.stdout.strip() == "1"
                assert first_step.replayed_from_log is False

                replayed_step = await sbx.run_shell(
                    "expr $(cat /tmp/cnt 2>/dev/null || echo 0) + 1 > /tmp/cnt && cat /tmp/cnt",
                    rollout_id="roll-1",
                    step_seq=1,
                    idempotency_key="step-one",
                )
                assert replayed_step.stdout.strip() == "1"
                assert replayed_step.replayed_from_log is True
                assert replayed_step.auto_resumed is False
                assert replayed_step.auto_resume_ms == 0

                await sbx.run_shell(
                    "python3 -c 'import http.server, socketserver\n"
                    "class H(http.server.BaseHTTPRequestHandler):\n"
                    " def do_GET(self):\n"
                    "  self.send_response(200); self.send_header(\"X-StrataBox\",\"1\"); self.end_headers(); "
                    "  self.wfile.write(b\"{\\\"ok\\\":true}\")\n"
                    " def log_message(self,*a): pass\n"
                    "s=socketserver.TCPServer((\"127.0.0.1\",18088),H)\n"
                    "s.handle_request()'",
                    background=True,
                )
                await asyncio.sleep(0.15)
                http_res = await sbx.http_request("GET", "http://127.0.0.1:18088/health")
                assert http_res.status == 200
                assert http_res.json() == {"ok": True}

                pause_res = await sbx.pause()
                assert pause_res.state == SandboxState.PAUSED
                assert sbx.state == SandboxState.PAUSED

                post_pause = await sbx.run_shell("cat /tmp/cnt && echo AUTO_RESUMED_CTR")
                assert post_pause.ok
                assert "AUTO_RESUMED_CTR" in post_pause.stdout
                assert post_pause.auto_resumed is True
                assert post_pause.auto_resume_ms >= 0
                assert post_pause.retry_count == 0
                assert sbx.state == SandboxState.RUNNING

    asyncio.run(_run())


def test_03_real_firecracker_microvm_and_qemu_fullvm_lifecycle(
    cluster_harness: LiveClusterHarness,
) -> None:
    async def _run() -> None:
        async with StrataBoxClient(endpoint=cluster_harness.endpoint, token=cluster_harness.root_token) as client:
            uvm_args = StrataBoxMicroVmRunArgs(
                base_layer="base:microvm",
                workspace_layers=["ws/swe-django-11099:v1"],
                toolkit_layers=["tk/deepseek-harness:v4.1"],
                memory_limit_mb=256,
                cpu_cores_limit=2,
                enable_docker_disk=True,
                task_id="e2e-firecracker",
            )
            async with await client.run_microvm(uvm_args, timeout=45.0) as uvm:
                assert uvm.backend == BackendKind.MICROVM
                assert "-uvm-" in uvm.id

                r1 = await uvm.run_shell(
                    "uname -s -r && echo FC_MEM_STATE_2026 > /tmp/fc_ram.txt && cat /tmp/fc_ram.txt"
                )
                assert r1.ok, r1.stderr
                assert "Linux" in r1.stdout
                assert "FC_MEM_STATE_2026" in r1.stdout

                fc_paused = await uvm.pause()
                assert fc_paused.state == SandboxState.PAUSED
                assert fc_paused.reclaimed_bytes > 0

                r2 = await uvm.run_shell("cat /tmp/fc_ram.txt")
                assert r2.ok, r2.stderr
                assert r2.stdout.strip() == "FC_MEM_STATE_2026"
                assert uvm.state == SandboxState.RUNNING

            vm_args = StrataBoxVmRunArgs(
                base_layer="base:fullvm",
                memory_limit_mb=256,
                cpu_cores_limit=2,
                task_id="e2e-qemu-fullvm",
            )
            async with await client.run_vm(vm_args, timeout=60.0) as vm:
                assert vm.backend == BackendKind.FULLVM
                assert "-vm-" in vm.id

                v1 = await vm.run_shell(
                    "uname -s -r && echo QEMU_RAM_STATE_77 > /tmp/qemu_ram.txt && cat /tmp/qemu_ram.txt"
                )
                assert v1.ok, v1.stderr
                assert "Linux" in v1.stdout
                assert "QEMU_RAM_STATE_77" in v1.stdout

                vm_paused = await vm.pause()
                assert vm_paused.state == SandboxState.PAUSED
                assert vm_paused.reclaimed_bytes > 0

                v2 = await vm.run_shell("cat /tmp/qemu_ram.txt")
                assert v2.ok, v2.stderr
                assert v2.stdout.strip() == "QEMU_RAM_STATE_77"
                assert vm.state == SandboxState.RUNNING

    asyncio.run(_run())


def test_06_pack_diff_with_scrubbing_and_cross_edge_reuse(
    cluster_harness: LiveClusterHarness,
) -> None:
    async def _run() -> None:
        async with StrataBoxClient(endpoint=cluster_harness.endpoint, token=cluster_harness.root_token) as client:
            async with await client.run_container(
                StrataBoxContainerRunArgs(memory_limit_mb=512, cpu_cores_limit=1)
            ) as builder:
                setup = await builder.run_shell(
                    "mkdir -p /workspace/pkg && "
                    "echo 'INSTALLED_WHEEL=1.2.3' > /workspace/pkg/METADATA && "
                    "echo 'TOP_SECRET_GOLD_PATCH' > /root/.build_secret && "
                    "echo 'LEAKED_ANS_42' > /tmp/build_ans.txt && "
                    "echo 'secret history' > /root/.bash_history"
                )
                assert setup.ok

                packed = await builder.pack_diff(
                    layer_id="ws/agent-built-env:v1",
                    layer_kind=LayerKind.WORKSPACE.value,
                    scrub_paths=["/root/.build_secret", "/tmp/build_ans*"],
                )
                assert packed.layer_id == "ws/agent-built-env:v1"
                assert packed.scrubbed_entries >= 2

            consumers = await asyncio.gather(
                *[
                    client.run_container(
                        StrataBoxContainerRunArgs(
                            workspace_layers=["ws/agent-built-env:v1"],
                            memory_limit_mb=256,
                            cpu_cores_limit=1,
                        )
                    )
                    for _ in range(4)
                ]
            )
            try:
                for c in consumers:
                    chk = await c.run_shell(
                        "cat /workspace/pkg/METADATA && "
                        "test ! -e /root/.build_secret && "
                        "test ! -e /tmp/build_ans.txt && "
                        "test ! -e /root/.bash_history && "
                        "echo SCRUB_VERIFIED"
                    )
                    assert chk.ok, chk.stderr
                    assert "INSTALLED_WHEEL=1.2.3" in chk.stdout
                    assert "SCRUB_VERIFIED" in chk.stdout
            finally:
                await asyncio.gather(*[c.stop() for c in consumers])

    asyncio.run(_run())


def test_08_layer_management_crud_and_upload(
    cluster_harness: LiveClusterHarness,
    tmp_path: Path,
) -> None:
    local_dir = tmp_path / "e2e_layer_src"
    (local_dir / "workspace" / "e2e_uploaded" / "nested").mkdir(parents=True, exist_ok=True)
    (local_dir / "workspace" / "e2e_uploaded" / "hello.txt").write_text(
        "UPLOADED_VIA_HTTP_LAYER_V1\n", encoding="utf-8"
    )
    (local_dir / "workspace" / "e2e_uploaded" / "nested" / "tool.sh").write_text(
        "#!/bin/sh\necho TOOL_EXEC_OK\n", encoding="utf-8"
    )
    os.chmod(local_dir / "workspace" / "e2e_uploaded" / "nested" / "tool.sh", 0o755)

    layer_id = "ws/e2e-upload:v1"

    async def _run() -> None:
        async with StrataBoxClient(
            endpoint=cluster_harness.endpoint, token=cluster_harness.root_token
        ) as client:
            assert await client.layer_exists(layer_id) is False

            uploaded = await client.upload_layer(
                layer_id,
                local_dir,
                kind=LayerKind.WORKSPACE,
            )
            assert uploaded.layer_id == layer_id
            assert uploaded.kind == LayerKind.WORKSPACE
            assert uploaded.size_bytes > 0
            assert len(uploaded.sha256) == 64
            assert await client.layer_exists(layer_id) is True

            with pytest.raises(AlreadyExistsError) as dup_exc:
                await client.upload_layer(
                    layer_id,
                    local_dir,
                    kind=LayerKind.WORKSPACE,
                    overwrite=False,
                )
            assert dup_exc.value.status_code == 409
            assert dup_exc.value.code == ErrorCode.ALREADY_EXISTS

            fetched = await client.get_layer(layer_id)
            assert fetched.layer_id == layer_id
            assert fetched.kind == LayerKind.WORKSPACE

            listed = await client.list_layers(prefix="ws/e2e")
            assert any(item.layer_id == layer_id for item in listed)

            async with client.run_container_group(
                StrataBoxContainerRunArgs(
                    base_layer="base:default",
                    workspace_layers=[layer_id],
                    memory_limit_mb=256,
                    cpu_cores_limit=1,
                ),
                count=2,
            ) as group:
                for sbx in group:
                    res = await sbx.run_shell(
                        "cat /workspace/e2e_uploaded/hello.txt && /workspace/e2e_uploaded/nested/tool.sh"
                    )
                    assert res.ok, res.stderr
                    assert "UPLOADED_VIA_HTTP_LAYER_V1" in res.stdout
                    assert "TOOL_EXEC_OK" in res.stdout

            deleted = await client.delete_layer(layer_id)
            assert deleted.layer_id == layer_id
            assert deleted.deleted is True
            assert len(deleted.deleted_edges) >= 1

            assert await client.layer_exists(layer_id) is False
            listed_after = await client.list_layers(prefix="ws/e2e")
            assert all(item.layer_id != layer_id for item in listed_after)

    asyncio.run(_run())
