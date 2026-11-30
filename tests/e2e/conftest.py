"""Pytest session fixture provisioning a live 3-edge StrataBox cluster for E2E tests."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
from typing import Iterator
import uuid

import pytest

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _helpers import (  # noqa: E402
    LiveClusterHarness,
    MockRegistryServer,
    locate_binary,
    terminate_proc,
    wait_ready_json,
)


@pytest.fixture(scope="session")
def cluster_harness() -> Iterator[LiveClusterHarness]:
    daemon_bin = locate_binary("stratabox-daemon")
    agent_bin = locate_binary("stratabox-agent")

    work_dir = Path(f"/var/tmp/stratabox-py-e2e-{uuid.uuid4().hex[:12]}")
    shared_3fs = work_dir / "shared_3fs"
    shared_3fs.mkdir(parents=True, exist_ok=True)

    mock_pypi = MockRegistryServer(b"PYPI_E2E_BANNER\n")
    mock_npm = MockRegistryServer(b"NPM_E2E_BANNER\n")

    edge_procs: list[subprocess.Popen[bytes]] = []
    control_proc: subprocess.Popen[bytes] | None = None

    try:
        base_erofs = shared_3fs / "base-default.erofs"
        subprocess.run(
            [
                str(daemon_bin),
                "layer",
                "bootstrap-base",
                "--output",
                str(base_erofs),
                "--agent-bin",
                str(agent_bin),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        ws_src = work_dir / "ws_src"
        (ws_src / "workspace" / "repo").mkdir(parents=True, exist_ok=True)
        (ws_src / "workspace" / "repo" / "bug.py").write_text(
            "VALUE = 'from_workspace_v1'\n", encoding="utf-8"
        )
        (ws_src / "etc").mkdir(parents=True, exist_ok=True)
        (ws_src / "etc" / "stratabox-release").write_text("LAYER=workspace\n", encoding="utf-8")

        tk_src = work_dir / "tk_src"
        (tk_src / "opt" / "harness").mkdir(parents=True, exist_ok=True)
        (tk_src / "opt" / "harness" / "runner.py").write_text(
            "def run_check(val):\n    return f'HARNESS_OK:{val}'\n",
            encoding="utf-8",
        )
        (tk_src / "etc").mkdir(parents=True, exist_ok=True)
        (tk_src / "etc" / "stratabox-release").write_text("LAYER=toolkit_highest\n", encoding="utf-8")

        import_store = work_dir / "import_tmp"
        for lid, kind, src in [
            ("ws/swe-django-11099:v1", "workspace", ws_src),
            ("tk/deepseek-harness:v4.1", "toolkit", tk_src),
        ]:
            subprocess.run(
                [
                    str(daemon_bin),
                    "layer",
                    "import",
                    "--storage-root",
                    str(import_store),
                    "--shared-3fs-dir",
                    str(shared_3fs),
                    "--layer-id",
                    lid,
                    "--kind",
                    kind,
                    "--source",
                    str(src),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )

        edge_specs = [
            ("edge-01", 32, 32768, ["cpu", "kvm"]),
            ("edge-02", 32, 32768, ["cpu", "kvm"]),
            ("edge-tight", 1, 2048, ["cpu", "kvm", "tight-only"]),
        ]
        edge_endpoints: dict[str, str] = {}

        for edge_id, max_sbx, mem_mb, tags in edge_specs:
            ready_file = work_dir / f"{edge_id}.ready.json"
            edge_wd = work_dir / "edges" / edge_id
            cmd = [
                str(daemon_bin),
                "edge",
                "--edge-id",
                edge_id,
                "--listen",
                "127.0.0.1:0",
                "--work-dir",
                str(edge_wd),
                "--shared-3fs-dir",
                str(shared_3fs),
                "--base-erofs",
                str(base_erofs),
                "--max-sandboxes",
                str(max_sbx),
                "--memory-mb",
                str(mem_mb),
                "--pids-max",
                "512",
                "--agent-bin",
                str(agent_bin),
                "--service-rule",
                f"pypi=10.233.0.0/16:{mock_pypi.port}",
                "--service-rule",
                f"npm=10.233.0.0/16:{mock_npm.port}",
                "--ready-file",
                str(ready_file),
            ]
            for tag in tags:
                cmd.extend(["--hardware-tag", tag])

            with open(work_dir / f"{edge_id}.log", "wb") as log_f:
                p = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
            edge_procs.append(p)
            info = wait_ready_json(ready_file, p)
            edge_endpoints[edge_id] = info["endpoint"]

        ctrl_ready = work_dir / "control.ready.json"
        ctrl_cmd = [
            str(daemon_bin),
            "control",
            "--listen",
            "127.0.0.1:0",
            "--root-token",
            "stratabox-root-token",
            "--poll-interval-ms",
            "300",
            "--ready-file",
            str(ctrl_ready),
        ]
        for ep in edge_endpoints.values():
            ctrl_cmd.extend(["--seed-edge", ep])

        with open(work_dir / "control.log", "wb") as ctrl_log:
            control_proc = subprocess.Popen(ctrl_cmd, stdout=ctrl_log, stderr=subprocess.STDOUT)
        ctrl_info = wait_ready_json(ctrl_ready, control_proc)

        harness = LiveClusterHarness(
            endpoint=ctrl_info["endpoint"],
            listen_addr=ctrl_info["listen_addr"],
            root_token="stratabox-root-token",
            work_dir=work_dir,
            shared_3fs_dir=shared_3fs,
            edge_endpoints=edge_endpoints,
            pypi_port=mock_pypi.port,
            npm_port=mock_npm.port,
            daemon_bin=daemon_bin,
            agent_bin=agent_bin,
            control_proc=control_proc,
            edge_procs=edge_procs,
        )
        yield harness
        control_proc = harness.control_proc
    finally:
        terminate_proc(control_proc)
        for ep_proc in edge_procs:
            terminate_proc(ep_proc)
        mock_pypi.close()
        mock_npm.close()
        shutil.rmtree(work_dir, ignore_errors=True)

        mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore")
        assert str(work_dir) not in mounts, f"leaked mount under {work_dir}"
