"""Local-filesystem fake StrataBox `Sandbox` test double."""

from __future__ import annotations

import asyncio
import io
import posixpath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from stratabox import (
    BackendKind,
    BatchFileWriteResult,
    FileReadResult,
    FileStatResult,
    LayerKind,
    PackDiffResult,
    SandboxState,
    StopSandboxResult,
    StreamChannel,
    StreamFrame,
    StreamKillResult,
    StreamPollResult,
    StreamStartResult,
    UpdateNetworkRulesResult,
)
from stratabox.errors import NotFoundError
from stratabox.models import encode_b64, pack_tar_source

from ._fixtures_factories import make_sandbox_info

_LOCAL_ROOT_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])(/(?:logs|tests|solution|tmp|workspace|app|runtime)(?=/|\b))"
)


@dataclass
class RecordedStreamCall:
    stream_id: str
    cmd: str
    session_id: str
    cwd: str | None
    env: dict[str, str] | None
    user: str | None


class LocalFsFakeSandbox:
    """Local-temp-root fake `Sandbox` supporting real shell and tar execution."""

    def __init__(
        self,
        root_dir: Path,
        *,
        sandbox_id: str = "stratabox-edge1-ctr-fake0001",
        backend: BackendKind = BackendKind.CONTAINER,
        execute_real_commands: bool = False,
    ) -> None:
        self.root_dir = root_dir
        self.root_dir.mkdir(parents=True, exist_ok=True)
        (self.root_dir / "tmp").mkdir(exist_ok=True)
        (self.root_dir / "workspace").mkdir(exist_ok=True)
        self.id = sandbox_id
        self.sandbox_id = sandbox_id
        self.backend = backend
        self.info = make_sandbox_info(sandbox_id=sandbox_id, backend=backend)
        self.execute_real_commands = execute_real_commands

        self.stream_calls: list[RecordedStreamCall] = []
        self.killed_streams: list[tuple[str, int]] = []
        self.closed_sessions: list[str] = []
        self.run_shell_calls: list[dict[str, Any]] = []
        self.uploaded_files: list[tuple[str, int | None, int]] = []
        self.downloaded_files: list[str] = []
        self.upload_tar_calls: list[tuple[Any, str, float]] = []
        self.download_tar_calls: list[tuple[str, Path | None, float]] = []
        self.network_updates: list[tuple[dict[str, bool], list[str]]] = []
        self.pack_diff_calls: list[tuple[str | None, Any]] = []
        self.stop_calls: int = 0

        self._stream_counter = 0
        self._stream_batches: dict[str, list[StreamPollResult | Exception | float]] = {}
        self._custom_stream_handler: Any | None = None
        self._custom_run_shell_handler: Any | None = None
        self.network_update_failures_remaining: int = 0
        self.network_update_exception: Exception | None = None
        self.stop_raises: Exception | None = None
        self.upload_raises: Exception | None = None
        self.download_raises: Exception | None = None
        self.upload_tar_raises: Exception | None = None
        self.download_tar_raises: Exception | None = None
        self.stat_raises: Exception | None = None
        self.start_stream_raises: Exception | None = None
        self.run_shell_raises: Exception | None = None
        self.close_session_raises: Exception | None = None

    def _map_path(self, remote_path: str) -> Path:
        norm = posixpath.normpath(remote_path)
        rel = norm.lstrip("/")
        return self.root_dir / rel if rel else self.root_dir

    def _rewrite_for_local_root(self, cmd: str) -> str:
        root_str = str(self.root_dir)
        return _LOCAL_ROOT_RE.sub(lambda m: f"{root_str}{m.group(1)}", cmd)

    def set_stream_handler(self, handler: Any) -> None:
        self._custom_stream_handler = handler

    def set_run_shell_handler(self, handler: Any) -> None:
        self._custom_run_shell_handler = handler

    async def _execute_local_bash(
        self,
        cmd: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        rewritten = self._rewrite_for_local_root(cmd)
        run_cwd = self._map_path(cwd) if cwd else (self.root_dir / "workspace")
        run_cwd.mkdir(parents=True, exist_ok=True)
        proc_env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
        if env:
            proc_env.update(env)

        def _run_bash() -> subprocess.CompletedProcess[str]:
            with tempfile.TemporaryDirectory(prefix="fake-sbx-exec-") as exec_tmp:
                effective_cmd = rewritten
                for script_path in (
                    (self.root_dir / "tests").rglob("*.sh")
                    if (self.root_dir / "tests").is_dir()
                    else ()
                ):
                    s_str = str(script_path)
                    if s_str in effective_cmd and not effective_cmd.lstrip().startswith("chmod "):
                        shadow = Path(exec_tmp) / script_path.name
                        shadow.write_text(
                            self._rewrite_for_local_root(script_path.read_text(encoding="utf-8")),
                            encoding="utf-8",
                        )
                        shadow.chmod(stat.S_IMODE(script_path.stat().st_mode))
                        effective_cmd = re.sub(re.escape(s_str), str(shadow), effective_cmd)
                return subprocess.run(
                    ["bash", "-c", effective_cmd],
                    cwd=str(run_cwd),
                    env=proc_env,
                    capture_output=True,
                    text=True,
                )

        return await asyncio.to_thread(_run_bash)

    async def start_stream(
        self,
        cmd: str,
        session_id: str = "default",
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        user: str | None = None,
        pty: bool = False,
        max_output_bytes: int | None = None,
    ) -> StreamStartResult:
        if self.start_stream_raises is not None:
            raise self.start_stream_raises
        self._stream_counter += 1
        stream_id = f"stream-{self._stream_counter}"
        call = RecordedStreamCall(
            stream_id=stream_id,
            cmd=cmd,
            session_id=session_id,
            cwd=cwd,
            env=dict(env) if env is not None else None,
            user=user,
        )
        self.stream_calls.append(call)

        if self._custom_stream_handler is not None:
            batches = self._custom_stream_handler(call)
            self._stream_batches[stream_id] = list(batches)
        elif self.execute_real_commands:
            completed = await self._execute_local_bash(cmd, cwd=cwd, env=env)
            frames: list[StreamFrame] = []
            seq = 1
            if completed.stdout:
                frames.append(
                    StreamFrame(
                        seq=seq,
                        channel=StreamChannel.STDOUT,
                        data_b64=encode_b64(completed.stdout),
                    )
                )
                seq += 1
            if completed.stderr:
                frames.append(
                    StreamFrame(
                        seq=seq,
                        channel=StreamChannel.STDERR,
                        data_b64=encode_b64(completed.stderr),
                    )
                )
                seq += 1
            frames.append(
                StreamFrame(
                    seq=seq,
                    channel=StreamChannel.EXIT,
                    exit_code=completed.returncode,
                )
            )
            self._stream_batches[stream_id] = [
                StreamPollResult(stream_id=stream_id, frames=frames, done=True)
            ]
        else:
            self._stream_batches[stream_id] = [
                StreamPollResult(
                    stream_id=stream_id,
                    frames=[
                        StreamFrame(
                            seq=1,
                            channel=StreamChannel.STDOUT,
                            data_b64=encode_b64("ok\n"),
                        ),
                        StreamFrame(seq=2, channel=StreamChannel.EXIT, exit_code=0),
                    ],
                    done=True,
                )
            ]

        return StreamStartResult(stream_id=stream_id, session_id=session_id)

    async def poll_stream(
        self,
        stream_id: str,
        after_seq: int | None = None,
        wait_ms: int | None = None,
    ) -> StreamPollResult:
        queue = self._stream_batches.setdefault(stream_id, [])
        if not queue:
            await asyncio.sleep(0.05)
            return StreamPollResult(stream_id=stream_id, frames=[], done=False)
        item = queue.pop(0)
        if isinstance(item, (int, float)):
            await asyncio.sleep(float(item))
            return StreamPollResult(stream_id=stream_id, frames=[], done=False)
        if isinstance(item, Exception):
            raise item
        return item

    async def kill_stream(self, stream_id: str, *, signal: int = 9) -> StreamKillResult:
        self.killed_streams.append((stream_id, signal))
        return StreamKillResult(stream_id=stream_id, killed=True)

    async def close_session(self, session_id: str) -> Any:
        self.closed_sessions.append(session_id)
        if self.close_session_raises is not None:
            raise self.close_session_raises
        return SimpleNamespace(session_id=session_id, closed=True)

    async def run_shell(self, cmd: str, **kwargs: Any) -> Any:
        call = {"cmd": cmd, **kwargs}
        self.run_shell_calls.append(call)
        if self.run_shell_raises is not None:
            raise self.run_shell_raises
        if self._custom_run_shell_handler is not None:
            res = self._custom_run_shell_handler(call)
            if asyncio.iscoroutine(res):
                return await res
            return res
        if self.execute_real_commands and not kwargs.get("background"):
            completed = await self._execute_local_bash(
                cmd,
                cwd=kwargs.get("cwd"),
                env=kwargs.get("env"),
            )
            return SimpleNamespace(
                exit_code=completed.returncode,
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        return SimpleNamespace(exit_code=0, stdout="", stderr="")

    @staticmethod
    def _extract_tar_bytes(archive_bytes: bytes, dest: Path) -> int:
        dest.mkdir(parents=True, exist_ok=True)
        files_written = 0
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as tf:
            for member in tf.getmembers():
                rel = posixpath.normpath(member.name.lstrip("/"))
                if not rel or rel == "." or rel.startswith(".."):
                    continue
                target = dest / rel
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    target.chmod(member.mode & 0o7777)
                elif member.issym():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if target.exists() or target.is_symlink():
                        target.unlink()
                    target.symlink_to(member.linkname)
                    files_written += 1
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    stream = tf.extractfile(member)
                    assert stream is not None
                    target.write_bytes(stream.read())
                    target.chmod(member.mode & 0o7777)
                    files_written += 1
        return files_written

    async def upload_tar(
        self,
        source: str | Path | bytes,
        dest_dir: str = "/workspace",
        *,
        timeout: float = 60.0,
    ) -> BatchFileWriteResult:
        self.upload_tar_calls.append((source, dest_dir, timeout))
        if self.upload_tar_raises is not None:
            raise self.upload_tar_raises
        archive_bytes = pack_tar_source(source)
        files_written = self._extract_tar_bytes(archive_bytes, self._map_path(dest_dir))
        return BatchFileWriteResult(files_written=files_written, bytes_written=len(archive_bytes))

    async def download_tar(
        self,
        source_dir: str,
        dest_dir: str | Path | None = None,
        *,
        timeout: float = 60.0,
    ) -> bytes:
        dest_path = Path(dest_dir) if dest_dir is not None else None
        self.download_tar_calls.append((source_dir, dest_path, timeout))
        if self.download_tar_raises is not None:
            raise self.download_tar_raises
        src = self._map_path(source_dir)
        if not src.is_dir():
            raise NotFoundError(
                f"download_tar {source_dir!r}: No such file or directory",
                status_code=404,
            )
        archive_bytes = pack_tar_source(src)
        if dest_path is not None:
            self._extract_tar_bytes(archive_bytes, dest_path)
        return archive_bytes

    async def upload_file_path(
        self,
        local_path: Path | str,
        remote_path: str,
        *,
        mode: int | None = None,
        create_dirs: bool = True,
    ) -> Any:
        if self.upload_raises is not None:
            raise self.upload_raises
        src = Path(local_path)
        dest = self._map_path(remote_path)
        if create_dirs:
            dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        if mode is not None:
            dest.chmod(mode)
        self.uploaded_files.append((remote_path, mode, dest.stat().st_size))
        return SimpleNamespace(path=remote_path, bytes_written=dest.stat().st_size)

    async def download_file_path(
        self,
        remote_path: str,
        local_path: Path | str,
    ) -> Any:
        if self.download_raises is not None:
            raise self.download_raises
        src = self._map_path(remote_path)
        if not src.is_file():
            raise NotFoundError(f"remote file not found: {remote_path}", status_code=404)
        dest = Path(local_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        self.downloaded_files.append(remote_path)
        return dest

    async def write_file(
        self,
        path: str,
        data: bytes | str,
        mode: int | None = None,
        create_dirs: bool = True,
    ) -> Any:
        if self.upload_raises is not None:
            raise self.upload_raises
        dest = self._map_path(path)
        if create_dirs:
            dest.parent.mkdir(parents=True, exist_ok=True)
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        dest.write_bytes(raw)
        if mode is not None:
            dest.chmod(mode)
        self.uploaded_files.append((path, mode, len(raw)))
        return SimpleNamespace(path=path, bytes_written=len(raw))

    async def read_file_info(
        self,
        path: str,
        offset: int | None = None,
        max_bytes: int | None = None,
    ) -> FileReadResult:
        if self.download_raises is not None:
            raise self.download_raises
        src = self._map_path(path)
        if not src.is_file():
            raise NotFoundError(f"remote file not found: {path}", status_code=404)
        raw = src.read_bytes()
        start = offset or 0
        end = start + max_bytes if max_bytes is not None else len(raw)
        chunk = raw[start:end]
        return FileReadResult(
            path=path,
            data=chunk,
            size_bytes=len(raw),
            truncated=end < len(raw),
        )

    async def stat_file(self, path: str) -> FileStatResult:
        if self.stat_raises is not None:
            raise self.stat_raises
        target = self._map_path(path)
        if not target.exists():
            return FileStatResult(
                path=path,
                exists=False,
                is_dir=False,
                is_file=False,
                is_symlink=False,
                size_bytes=0,
                mode=0,
                uid=0,
                gid=0,
                modified_at_ms=0,
            )
        st = target.stat()
        return FileStatResult(
            path=path,
            exists=True,
            is_dir=target.is_dir(),
            is_file=target.is_file(),
            is_symlink=target.is_symlink(),
            size_bytes=st.st_size,
            mode=stat.S_IMODE(st.st_mode),
            uid=st.st_uid,
            gid=st.st_gid,
            modified_at_ms=int(st.st_mtime * 1000),
        )

    async def update_network_rules(
        self,
        network_rules: dict[str, bool],
        custom_allowlist: list[str] | None = None,
        *,
        custom_network_allowlist: list[str] | None = None,
    ) -> UpdateNetworkRulesResult:
        if self.network_update_failures_remaining > 0 and self.network_update_exception is not None:
            self.network_update_failures_remaining -= 1
            raise self.network_update_exception
        effective = (
            list(custom_network_allowlist)
            if custom_network_allowlist is not None
            else list(custom_allowlist or [])
        )
        self.network_updates.append((dict(network_rules), effective))
        return UpdateNetworkRulesResult(
            sandbox_id=self.id,
            network_rules=dict(network_rules),
            custom_network_allowlist=effective,
        )

    async def pack_diff(
        self,
        layer_id: str | None = None,
        layer_kind: LayerKind | str = LayerKind.WORKSPACE,
        scrub_paths: list[str] | None = None,
        scrub_builder_uid: int | None = None,
    ) -> PackDiffResult:
        self.pack_diff_calls.append((layer_id, layer_kind))
        return PackDiffResult(
            layer_id=layer_id or "workspace:auto",
            layer_kind=LayerKind.normalize(layer_kind),
            size_bytes=128,
            scrubbed_entries=0,
        )

    async def stop(self) -> StopSandboxResult:
        self.stop_calls += 1
        if self.stop_raises is not None:
            raise self.stop_raises
        return StopSandboxResult(sandbox_id=self.id, state=SandboxState.STOPPED)
