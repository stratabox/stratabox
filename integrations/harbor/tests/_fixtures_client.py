"""Fake `StrataBoxClient` test double delegating sandbox and FnCall operations."""

from __future__ import annotations

import asyncio
import base64
import re
import subprocess
import tempfile
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stratabox import FnCallResult, LayerKind
from stratabox.errors import NotFoundError

from ._fixtures_factories import make_layer_info
from ._fixtures_sandbox import LocalFsFakeSandbox

_WORKSPACE_RE = re.compile(r"(?<![A-Za-z0-9_.-])/workspace(?=/|\b)")


@dataclass
class FakeStrataBoxClient:
    """Fake `StrataBoxClient` recording API calls and delegating to `LocalFsFakeSandbox`."""

    sandbox: LocalFsFakeSandbox | None = None
    existing_layers: dict[str, Any] = field(default_factory=dict)
    open_calls: int = 0
    close_calls: int = 0
    layer_exists_calls: list[str] = field(default_factory=list)
    get_layer_calls: list[str] = field(default_factory=list)
    run_sandbox_calls: list[tuple[Any, float]] = field(default_factory=list)
    import_oci_calls: list[dict[str, Any]] = field(default_factory=list)
    upload_stream_calls: list[dict[str, Any]] = field(default_factory=list)
    fncall_calls: list[tuple[Any, float]] = field(default_factory=list)
    import_oci_side_effect: Any | None = None
    upload_stream_side_effect: Any | None = None
    run_sandbox_side_effect: Any | None = None
    fncall_side_effect: Any | None = None
    execute_real_fncall: bool = False

    async def open(self) -> FakeStrataBoxClient:
        self.open_calls += 1
        return self

    async def close(self) -> None:
        self.close_calls += 1

    async def layer_exists(self, layer_id: str) -> bool:
        self.layer_exists_calls.append(layer_id)
        return layer_id in self.existing_layers

    async def get_layer(self, layer_id: str) -> Any:
        self.get_layer_calls.append(layer_id)
        if layer_id not in self.existing_layers:
            raise NotFoundError(f"layer {layer_id!r} not found", status_code=404)
        return self.existing_layers[layer_id]

    async def import_oci_layer(
        self,
        layer_id: str,
        source: str,
        *,
        image_ref: str | None = None,
        multi_device: bool = False,
        overwrite: bool = True,
        pull_if_missing: bool = True,
        timeout: float = 600.0,
    ) -> Any:
        call = {
            "layer_id": layer_id,
            "source": source,
            "image_ref": image_ref,
            "multi_device": multi_device,
            "overwrite": overwrite,
            "pull_if_missing": pull_if_missing,
            "timeout": timeout,
        }
        self.import_oci_calls.append(call)
        if self.import_oci_side_effect is not None:
            res = self.import_oci_side_effect(call)
            if asyncio.iscoroutine(res):
                return await res
            return res
        info = make_layer_info(layer_id)
        self.existing_layers[layer_id] = info
        return info

    async def upload_layer_stream(
        self,
        layer_id: str,
        source_path: Path | str | None = None,
        *,
        source_stream: AsyncIterator[bytes] | Iterable[bytes] | None = None,
        kind: LayerKind | str = LayerKind.BASE,
        format: str = "oci_tar",
        overwrite: bool = True,
        timeout: float = 600.0,
    ) -> Any:
        if (source_path is None) == (source_stream is None):
            raise ValueError("Provide exactly one of source_path or source_stream")
        stream_chunks: list[bytes] = []
        if source_stream is not None:
            if hasattr(source_stream, "__aiter__"):
                async for chunk in source_stream:  # type: ignore[union-attr]
                    stream_chunks.append(bytes(chunk))
            else:
                for chunk in source_stream:  # type: ignore[union-attr]
                    stream_chunks.append(bytes(chunk))
        call = {
            "layer_id": layer_id,
            "source_path": Path(source_path) if source_path is not None else None,
            "stream_bytes": b"".join(stream_chunks) if source_stream is not None else None,
            "kind": kind,
            "format": format,
            "overwrite": overwrite,
            "timeout": timeout,
        }
        self.upload_stream_calls.append(call)
        if self.upload_stream_side_effect is not None:
            res = self.upload_stream_side_effect(call)
            if asyncio.iscoroutine(res):
                return await res
            return res
        info = make_layer_info(layer_id)
        self.existing_layers[layer_id] = info
        return info

    async def run_sandbox(
        self,
        args: Any,
        *,
        backend: Any = None,
        timeout: float = 600.0,
    ) -> LocalFsFakeSandbox:
        self.run_sandbox_calls.append((args, timeout))
        if self.run_sandbox_side_effect is not None:
            res = self.run_sandbox_side_effect(args, timeout)
            if asyncio.iscoroutine(res):
                sbx = await res
            else:
                sbx = res
        else:
            assert self.sandbox is not None
            sbx = self.sandbox
        for init_dir in getattr(args, "init_dirs", None) or ():
            sbx._map_path(str(init_dir)).mkdir(parents=True, exist_ok=True)
        return sbx

    async def run_fncall(self, args: Any, timeout: float = 60.0) -> Any:
        self.fncall_calls.append((args, timeout))
        if self.fncall_side_effect is not None:
            res = self.fncall_side_effect(args, timeout)
            if asyncio.iscoroutine(res):
                return await res
            return res

        if self.execute_real_fncall:
            with tempfile.TemporaryDirectory(prefix="fake-fncall-slot-") as slot_dir:
                ws = Path(slot_dir) / "workspace"
                ws.mkdir()
                ws_str = str(ws)
                for rel, b64_content in (args.files_b64 or {}).items():
                    dest = ws / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    raw = base64.b64decode(b64_content)
                    if b"\x00" not in raw and (
                        rel.startswith("_harbor_fs/tests/")
                        or rel.startswith("_harbor_fs/solution/")
                    ):
                        try:
                            raw = _WORKSPACE_RE.sub(ws_str, raw.decode("utf-8")).encode("utf-8")
                        except UnicodeDecodeError:
                            pass
                    dest.write_bytes(raw)
                if args.run_cmd is not None:
                    rewritten = _WORKSPACE_RE.sub(ws_str, args.run_cmd)
                    cmd = ["sh", "-c", rewritten]
                else:
                    cmd = ["python3", "-c", args.code]
                proc_env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
                extra_env = getattr(args, "env", None)
                if extra_env:
                    proc_env.update(extra_env)
                completed = await asyncio.to_thread(
                    subprocess.run,
                    cmd,
                    cwd=ws_str,
                    env=proc_env,
                    capture_output=True,
                    text=True,
                )
                out_b64: dict[str, str] = {}
                for path in ws.rglob("*"):
                    if path.is_file() and not path.is_symlink():
                        rel = path.relative_to(ws).as_posix()
                        data = path.read_bytes()
                        if b"\x00" not in data and (
                            rel.startswith("_harbor_fs/tests/")
                            or rel.startswith("_harbor_fs/solution/")
                        ):
                            try:
                                data = (
                                    data.decode("utf-8")
                                    .replace(ws_str, "/workspace")
                                    .encode("utf-8")
                                )
                            except UnicodeDecodeError:
                                pass
                        out_b64[rel] = base64.b64encode(data).decode("ascii")
                return FnCallResult(
                    exit_code=completed.returncode,
                    stdout=completed.stdout,
                    stderr=completed.stderr,
                    truncated=False,
                    compile_duration_ms=0,
                    run_duration_ms=5,
                    warm_hit=bool(args.use_warm_python),
                    edge_id="edge1",
                    output_files_b64=out_b64,
                )

        return FnCallResult(
            exit_code=0,
            stdout="fncall-ok\n",
            stderr="",
            truncated=False,
            compile_duration_ms=0,
            run_duration_ms=2,
            warm_hit=bool(args.use_warm_python),
            edge_id="edge1",
            output_files_b64={},
        )
