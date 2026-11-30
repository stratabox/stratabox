"""Per-trial workspace staging adapter for StrataBox's stateless `FnCall` backend.

StrataBox `FnCall` slots execute inside a hardened `pivot_root` container where `/` is
Landlock read-only and only `/workspace`, `/tmp`, and `/root` are writable; scratch
storage is reset after every invocation. `FnCallWorkspaceAdapter` maintains a local
host staging directory per trial, maps Harbor's standard sandbox paths (`/workspace`,
`/logs`, `/tests`, `/solution`, `/runtime`, `/tmp/harbor-*`) into `/workspace` (and
`/workspace/_harbor_fs/...`), sends staged files via `files_b64`, requests
`return_workspace_files=True`, and syncs mutated files back to the staging tree.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import posixpath
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from harbor.environments.base import ExecResult
from harbor.environments.tar_transfer import extract_dir, pack_dir_to_bytes
from stratabox import StrataBoxClient, StrataBoxFnCallArgs
from stratabox.errors import TimeoutError as StrataBoxTimeoutError

from ._fncall_helpers import (
    _BINARY_EXTENSIONS as _BINARY_EXTENSIONS,
)
from ._fncall_helpers import (
    _INLINE_PYTHON_BINS as _INLINE_PYTHON_BINS,
)
from ._fncall_helpers import (
    _MANAGED_ROOTS as _MANAGED_ROOTS,
)
from ._fncall_helpers import (
    _MAX_FNCALL_OUTPUT_FILES_BYTES as _MAX_FNCALL_OUTPUT_FILES_BYTES,
)
from ._fncall_helpers import (
    _MODE_LINE_RE as _MODE_LINE_RE,
)
from ._fncall_helpers import (
    _MODES_MANIFEST_REL as _MODES_MANIFEST_REL,
)
from ._fncall_helpers import (
    _SHELL_METACHARS as _SHELL_METACHARS,
)
from ._fncall_helpers import (
    _VIRTUAL_FS_PREFIX as _VIRTUAL_FS_PREFIX,
)
from ._fncall_helpers import (
    B64CacheEntry,
    build_wrapped_shell_cmd,
    collect_staged_payload,
    parse_modes_manifest,
    prune_empty_parents,
    rewrite_virtual_paths,
    sync_output_files,
    virtual_root_pattern,
)
from ._fncall_helpers import (
    OutputCallback as OutputCallback,
)
from ._fncall_helpers import (
    _extract_inline_python as _extract_inline_python,
)
from ._fncall_helpers import (
    _is_rewritable_script_path as _is_rewritable_script_path,
)
from ._fncall_helpers import (
    _safe_session_prefix as _safe_session_prefix,
)
from .options import StrataBoxOptions


class FnCallWorkspaceAdapter:
    """Maintains per-trial filesystem state across stateless StrataBox `FnCall` calls."""

    def __init__(
        self,
        client: StrataBoxClient,
        *,
        session_id: str,
        options: StrataBoxOptions,
        logger: logging.Logger,
    ) -> None:
        self._client = client
        self._session_id = session_id
        self._options = options
        self._logger = logger
        self._staging_root = Path(
            tempfile.mkdtemp(prefix=f"stratabox-harbor-fncall-{_safe_session_prefix(session_id)}-")
        )
        (self._staging_root / _VIRTUAL_FS_PREFIX / "tmp").mkdir(parents=True, exist_ok=True)
        self._exec_modes: dict[str, int] = {}
        self._pinned_dirs: set[str] = {_VIRTUAL_FS_PREFIX, f"{_VIRTUAL_FS_PREFIX}/tmp"}
        self._b64_cache: dict[str, B64CacheEntry] = {}
        self._closed = False

    @property
    def staging_root(self) -> Path:
        return self._staging_root

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("FnCallWorkspaceAdapter has already been cleaned up.")

    def _map_sandbox_path(self, sandbox_path: str) -> tuple[Path, str, str]:
        """Map an absolute/relative sandbox path to `(host_path, rel_workspace, remote_path)`."""
        raw = sandbox_path.strip() or "/workspace"
        if not raw.startswith("/"):
            raw = posixpath.join("/workspace", raw)
        norm = posixpath.normpath(raw)

        if norm == "/workspace":
            rel = ""
            remote = "/workspace"
        elif norm.startswith("/workspace/"):
            rel = norm[len("/workspace/") :]
            remote = norm
        else:
            stripped = norm.lstrip("/")
            rel = f"{_VIRTUAL_FS_PREFIX}/{stripped}" if stripped else _VIRTUAL_FS_PREFIX
            remote = f"/workspace/{rel}"

        host_path = (self._staging_root / rel).resolve()
        root_resolved = self._staging_root.resolve()
        if host_path != root_resolved and root_resolved not in host_path.parents:
            raise ValueError(f"Sandbox path {sandbox_path!r} escapes FnCall staging root")
        return host_path, rel, remote

    def _virtual_roots(self) -> tuple[str, ...]:
        roots = set(_MANAGED_ROOTS)
        vfs_root = self._staging_root / _VIRTUAL_FS_PREFIX
        if vfs_root.is_dir():
            for child in vfs_root.iterdir():
                if child.name and child.name != "tmp":
                    roots.add(child.name)
        return tuple(sorted(roots, key=lambda r: (-len(r), r)))

    def _virtual_root_pattern(self, roots: tuple[str, ...] | None = None) -> re.Pattern[str]:
        effective_roots = roots if roots is not None else self._virtual_roots()
        return virtual_root_pattern(effective_roots)

    def _rewrite_virtual_paths(self, text: str, roots: tuple[str, ...] | None = None) -> str:
        effective_roots = roots if roots is not None else self._virtual_roots()
        return rewrite_virtual_paths(text, effective_roots)

    def _pin_dir_ancestors(self, rel: str) -> None:
        cur = rel.strip("/")
        while cur and cur != ".":
            self._pinned_dirs.add(cur)
            parent = posixpath.dirname(cur)
            if parent == cur:
                break
            cur = parent

    def _invalidate_cache_prefix(self, rel_prefix: str) -> None:
        if not rel_prefix:
            self._b64_cache.clear()
            return
        prefix_slash = f"{rel_prefix.rstrip('/')}/"
        for key in list(self._b64_cache):
            if key == rel_prefix or key.startswith(prefix_slash):
                self._b64_cache.pop(key, None)

    def _drop_modes_prefix(self, rel_prefix: str) -> None:
        if not rel_prefix:
            self._exec_modes.clear()
            return
        prefix_slash = f"{rel_prefix.rstrip('/')}/"
        for key in list(self._exec_modes):
            if key == rel_prefix or key.startswith(prefix_slash):
                self._exec_modes.pop(key, None)

    def _record_modes_under(self, directory: Path) -> None:
        for path in directory.rglob("*"):
            if path.is_file() and not path.is_symlink():
                mode = stat.S_IMODE(path.stat().st_mode)
                rel = path.relative_to(self._staging_root).as_posix()
                if mode & 0o111:
                    self._exec_modes[rel] = mode
                else:
                    self._exec_modes.pop(rel, None)

    def ensure_local_dirs(self, paths: list[str]) -> None:
        self._ensure_open()
        for sandbox_path in paths:
            host_path, rel, _ = self._map_sandbox_path(sandbox_path)
            host_path.mkdir(parents=True, exist_ok=True)
            if rel:
                self._pin_dir_ancestors(rel)

    def reset_local_dirs(
        self,
        *,
        remove_dirs: list[str],
        create_dirs: list[str],
    ) -> None:
        self._ensure_open()
        for sandbox_path in remove_dirs:
            host_path, rel, _ = self._map_sandbox_path(sandbox_path)
            if host_path.is_symlink() or host_path.is_file():
                host_path.unlink(missing_ok=True)
            elif host_path.is_dir():
                shutil.rmtree(host_path, ignore_errors=True)
            self._invalidate_cache_prefix(rel)
            self._drop_modes_prefix(rel)
        for sandbox_path in create_dirs:
            host_path, rel, _ = self._map_sandbox_path(sandbox_path)
            host_path.mkdir(parents=True, exist_ok=True)
            if rel:
                self._pin_dir_ancestors(rel)

    def empty_local_dirs(self, paths: list[str]) -> None:
        self._ensure_open()
        for sandbox_path in paths:
            host_path, rel, _ = self._map_sandbox_path(sandbox_path)
            if host_path.is_symlink() or host_path.is_file():
                host_path.unlink(missing_ok=True)
            host_path.mkdir(parents=True, exist_ok=True)
            for child in list(host_path.iterdir()):
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
            self._invalidate_cache_prefix(rel)
            self._drop_modes_prefix(rel)
            if rel:
                self._pin_dir_ancestors(rel)

    async def upload_file(self, source_path: Path | str, target_path: str) -> None:
        self._ensure_open()
        src = Path(source_path)
        if not src.is_file():
            raise FileNotFoundError(f"Source file {source_path} does not exist")
        host_dest, rel, _ = self._map_sandbox_path(target_path)

        def _copy() -> int:
            host_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, host_dest)
            return stat.S_IMODE(src.stat().st_mode)

        mode = await asyncio.to_thread(_copy)
        self._b64_cache.pop(rel, None)
        if mode & 0o111:
            self._exec_modes[rel] = mode
        else:
            self._exec_modes.pop(rel, None)

    async def upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
        self._ensure_open()
        src = Path(source_dir)
        if not src.is_dir():
            raise FileNotFoundError(f"Source directory {source_dir} does not exist")
        host_dest, rel, _ = self._map_sandbox_path(target_dir)

        def _copy_tree() -> None:
            host_dest.mkdir(parents=True, exist_ok=True)
            buf = pack_dir_to_bytes(src, compress=False, include_root=False)
            extract_dir(buf, host_dest)
            self._invalidate_cache_prefix(rel)
            self._record_modes_under(host_dest)

        await asyncio.to_thread(_copy_tree)

    async def download_file(self, source_path: str, target_path: Path | str) -> None:
        self._ensure_open()
        host_src, _, _ = self._map_sandbox_path(source_path)
        if not host_src.is_file():
            raise FileNotFoundError(f"FnCall staged file not found: {source_path}")
        dest = Path(target_path)

        def _copy() -> None:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(host_src, dest)

        await asyncio.to_thread(_copy)

    async def download_dir(self, source_dir: str, target_dir: Path | str) -> None:
        self._ensure_open()
        host_src, _, _ = self._map_sandbox_path(source_dir)
        if not host_src.is_dir():
            raise FileNotFoundError(f"FnCall staged directory not found: {source_dir}")
        dest = Path(target_dir)

        def _copy_tree() -> None:
            dest.mkdir(parents=True, exist_ok=True)
            buf = pack_dir_to_bytes(host_src, compress=False, include_root=False)
            extract_dir(buf, dest)

        await asyncio.to_thread(_copy_tree)

    async def is_dir(self, path: str) -> bool:
        self._ensure_open()
        host_path, _, _ = self._map_sandbox_path(path)
        return host_path.is_dir()

    async def is_file(self, path: str) -> bool:
        self._ensure_open()
        host_path, _, _ = self._map_sandbox_path(path)
        return host_path.is_file()

    def _collect_staged_payload(
        self,
    ) -> tuple[dict[str, str], list[str], dict[str, int], dict[str, int], dict[str, bytes]]:
        return collect_staged_payload(
            staging_root=self._staging_root,
            virtual_roots=self._virtual_roots(),
            b64_cache=self._b64_cache,
            exec_modes=self._exec_modes,
        )

    @staticmethod
    def _parse_modes_manifest(raw: bytes) -> dict[str, int]:
        return parse_modes_manifest(raw)

    def _prune_empty_parents(self, path: Path, root_resolved: Path) -> None:
        prune_empty_parents(path, root_resolved, self._pinned_dirs)

    def _sync_output_files(
        self,
        result: Any,
        *,
        sent_sizes: dict[str, int] | None = None,
        rewritten_sent: dict[str, bytes] | None = None,
    ) -> None:
        sync_output_files(
            result,
            staging_root=self._staging_root,
            pinned_dirs=self._pinned_dirs,
            b64_cache=self._b64_cache,
            exec_modes=self._exec_modes,
            sent_sizes=sent_sizes,
            rewritten_sent=rewritten_sent,
        )

    def _build_fncall_args(
        self,
        *,
        language: str,
        code: str,
        run_cmd: str | None,
        files_b64: dict[str, str],
        env: dict[str, str] | None,
        use_warm_python: bool,
        timeout_ms: int,
    ) -> StrataBoxFnCallArgs:
        supported = {f.name for f in dataclasses.fields(StrataBoxFnCallArgs)}
        kwargs: dict[str, Any] = {
            "language": language,
            "code": code,
            "files_b64": files_b64,
            "run_cmd": run_cmd,
            "use_warm_python": use_warm_python,
            "gpu_mode": self._options.gpu_mode,
            "timeout_ms": timeout_ms,
            "project_id": self._options.project_id,
            "task_id": self._session_id,
        }
        if "env" in supported and env:
            kwargs["env"] = dict(env)
        if "return_workspace_files" in supported:
            kwargs["return_workspace_files"] = True
        return StrataBoxFnCallArgs(**kwargs)

    async def exec(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        output_callback: OutputCallback | None = None,
    ) -> ExecResult:
        """Execute *command* via StrataBox `POST /v1/fncall/invoke` with workspace sync."""
        self._ensure_open()
        (
            files_b64,
            staged_dirs,
            exec_modes_to_apply,
            sent_sizes,
            rewritten_sent,
        ) = await asyncio.to_thread(self._collect_staged_payload)

        effective_timeout = (
            float(timeout_sec)
            if timeout_sec is not None
            else float(self._options.default_exec_timeout_sec)
        )
        timeout_ms = max(1, int(round(effective_timeout * 1000)))

        target_cwd = "/workspace"
        if cwd is not None:
            _, _, target_cwd = self._map_sandbox_path(cwd)

        inline_py = (
            _extract_inline_python(command)
            if self._options.fncall_use_warm_python and target_cwd == "/workspace"
            else None
        )

        if inline_py is not None:
            args = self._build_fncall_args(
                language="python",
                code=inline_py,
                run_cmd=None,
                files_b64=files_b64,
                env=env,
                use_warm_python=True,
                timeout_ms=timeout_ms,
            )
        else:
            rewritten_cmd = self._rewrite_virtual_paths(command)
            supports_native_env = "env" in {
                f.name for f in dataclasses.fields(StrataBoxFnCallArgs)
            }
            wrapped_cmd = build_wrapped_shell_cmd(
                rewritten_cmd=rewritten_cmd,
                staged_dirs=staged_dirs,
                exec_modes_to_apply=exec_modes_to_apply,
                target_cwd=target_cwd,
                env=env,
                supports_native_env=supports_native_env,
            )
            args = self._build_fncall_args(
                language="bash",
                code="",
                run_cmd=wrapped_cmd,
                files_b64=files_b64,
                env=env,
                use_warm_python=False,
                timeout_ms=timeout_ms,
            )

        try:
            result = await self._client.run_fncall(args, timeout=effective_timeout)
        except StrataBoxTimeoutError as exc:
            return ExecResult(stdout="", stderr=str(exc), return_code=124)

        await asyncio.to_thread(
            self._sync_output_files,
            result,
            sent_sizes=sent_sizes,
            rewritten_sent=rewritten_sent,
        )

        stdout = result.stdout or ""
        stderr = result.stderr or ""
        if output_callback is not None:
            if stdout:
                await output_callback(stdout, "stdout")
            if stderr:
                await output_callback(stderr, "stderr")

        return ExecResult(
            stdout=stdout,
            stderr=stderr,
            return_code=int(result.exit_code),
        )

    def cleanup(self) -> None:
        if self._closed:
            return
        self._closed = True
        shutil.rmtree(self._staging_root, ignore_errors=True)
