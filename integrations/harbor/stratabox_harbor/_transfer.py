"""Command execution, streaming, and file/directory transfer helpers for `StrataBoxEnvironment`."""

from __future__ import annotations

import asyncio
import contextlib
import shlex
import stat
import tempfile
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from harbor.environments.base import ExecResult
from harbor.environments.tar_transfer import (
    extract_dir_from_file,
    remote_pack_command,
    tar_pack_succeeded,
)
from stratabox import Sandbox, StreamChannel
from stratabox.errors import NotFoundError, StrataBoxError
from stratabox.errors import TimeoutError as StrataBoxTimeoutError

if TYPE_CHECKING:
    from .environment import StrataBoxEnvironment

_TRANSFER_TIMEOUT_SEC = 600
_FALLBACK_CHUNK_BYTES = 16 * 1024 * 1024


def _is_download_tar_unsupported(exc: StrataBoxError, source_dir: str) -> bool:
    """Return True when a StrataBox server predates the native `/files/download_tar` endpoint."""
    if exc.status_code in (405, 501):
        return True
    msg = (getattr(exc, "message", "") or str(exc)).lower()
    if any(token in msg for token in ("not implemented", "unknown route", "unsupported")):
        return True
    if isinstance(exc, NotFoundError):
        if source_dir.lower() in msg:
            return False
        if any(token in msg for token in ("no such file", "does not exist", "enoent")):
            return False
        return True
    return False


async def run_non_streaming_exec(
    env: StrataBoxEnvironment,
    sandbox: Sandbox,
    *,
    command: str,
    effective_cwd: str | None,
    merged_env: dict[str, str] | None,
    user_str: str | None,
    effective_timeout: float,
) -> ExecResult:
    """Execute a command via single-trip `run_shell()` over a pooled session."""
    session_id = env._acquire_exec_session()
    return_to_pool = False
    try:
        res = await sandbox.run_shell(
            cmd=command,
            session_id=session_id,
            timeout=effective_timeout,
            cwd=effective_cwd,
            env=merged_env,
            user=user_str,
        )
        return_to_pool = True
    except StrataBoxTimeoutError as exc:
        return_to_pool = True
        return ExecResult(stdout="", stderr=str(exc), return_code=124)
    except asyncio.CancelledError:
        await asyncio.shield(env._best_effort_close_session(sandbox, session_id))
        raise
    finally:
        if return_to_pool:
            env._release_exec_session(session_id)

    return ExecResult(
        stdout=res.stdout or "",
        stderr=res.stderr or "",
        return_code=int(res.exit_code),
    )


async def run_streaming_exec(
    env: StrataBoxEnvironment,
    sandbox: Sandbox,
    *,
    command: str,
    effective_cwd: str | None,
    merged_env: dict[str, str] | None,
    user_str: str | None,
    effective_timeout: float,
    callback: Any,
) -> ExecResult:
    """Execute a command via `start_stream()` + `poll_stream()` forwarding output chunks."""
    session_id = f"harbor-{uuid.uuid4().hex[:12]}"
    started = await sandbox.start_stream(
        cmd=command,
        session_id=session_id,
        cwd=effective_cwd,
        env=merged_env,
        user=user_str,
    )

    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    exit_code: int | None = None
    last_seq: int | None = None
    timed_out = False

    loop = asyncio.get_running_loop()
    deadline = loop.time() + effective_timeout

    try:
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                timed_out = True
                await asyncio.shield(
                    env._best_effort_kill_stream(sandbox, started.stream_id, session_id)
                )
                break

            wait_ms = max(50, min(500, int(remaining * 1000)))
            try:
                batch = await asyncio.wait_for(
                    sandbox.poll_stream(
                        started.stream_id,
                        after_seq=last_seq,
                        wait_ms=wait_ms,
                    ),
                    timeout=max(remaining, 0.05),
                )
            except (TimeoutError, StrataBoxTimeoutError):
                timed_out = True
                await asyncio.shield(
                    env._best_effort_kill_stream(sandbox, started.stream_id, session_id)
                )
                break

            saw_exit = False
            for frame in batch.frames:
                if last_seq is not None and frame.seq <= last_seq:
                    continue
                last_seq = frame.seq
                if frame.channel == StreamChannel.STDOUT:
                    text = frame.text
                    stdout_parts.append(text)
                    if text:
                        await callback(text, "stdout")
                elif frame.channel == StreamChannel.STDERR:
                    text = frame.text
                    stderr_parts.append(text)
                    if text:
                        await callback(text, "stderr")
                elif frame.channel == StreamChannel.EXIT:
                    exit_code = frame.exit_code if frame.exit_code is not None else 0
                    saw_exit = True
                elif frame.channel == StreamChannel.ERROR:
                    err_text = frame.text
                    if err_text:
                        stderr_parts.append(err_text)
                        await callback(err_text, "stderr")
                    if exit_code is None:
                        exit_code = 1

            if batch.done or saw_exit:
                break
            if not batch.frames:
                sleep_sec = min(0.01, max(0.0, deadline - loop.time()))
                if sleep_sec > 0:
                    await asyncio.sleep(sleep_sec)
    except asyncio.CancelledError:
        await asyncio.shield(
            env._best_effort_kill_stream(sandbox, started.stream_id, session_id)
        )
        raise
    finally:
        await asyncio.shield(env._best_effort_close_session(sandbox, session_id))

    return ExecResult(
        stdout="".join(stdout_parts),
        stderr="".join(stderr_parts),
        return_code=124 if timed_out else (exit_code if exit_code is not None else 0),
    )


async def upload_sandbox_file(
    sandbox: Sandbox,
    source_path: Path | str,
    target_path: str,
) -> None:
    """Upload a local file to `target_path` inside `sandbox` preserving file mode."""
    src = Path(source_path)
    if not src.is_file():
        raise FileNotFoundError(f"Source file {source_path} does not exist")
    mode = stat.S_IMODE(src.stat().st_mode)

    if hasattr(sandbox, "upload_file_path"):
        await sandbox.upload_file_path(
            src,
            target_path,
            mode=mode,
            create_dirs=True,
        )
    else:
        data = await asyncio.to_thread(src.read_bytes)
        await sandbox.write_file(target_path, data, mode=mode, create_dirs=True)


async def download_sandbox_file(
    env: StrataBoxEnvironment,
    sandbox: Sandbox,
    source_path: str,
    target_path: Path | str,
) -> None:
    """Download `source_path` from `sandbox` to `target_path`."""
    dest = Path(target_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    if hasattr(sandbox, "download_file_path"):
        await sandbox.download_file_path(source_path, dest)
    else:
        await env._download_file_paginated_fallback(sandbox, source_path, dest)


async def download_file_paginated_fallback(
    sandbox: Sandbox,
    source_path: str,
    dest: Path,
) -> None:
    """Paginate `read_file_info` chunks when `download_file_path` is unavailable."""
    offset = 0
    with dest.open("wb") as fh:
        while True:
            chunk = await sandbox.read_file_info(
                source_path,
                offset=offset,
                max_bytes=_FALLBACK_CHUNK_BYTES,
            )
            if chunk.data:
                fh.write(chunk.data)
                offset += len(chunk.data)
            if not chunk.truncated or not chunk.data:
                break


async def upload_sandbox_dir(
    sandbox: Sandbox,
    source_dir: Path | str,
    target_dir: str,
) -> None:
    """Upload local directory `source_dir` into `target_dir` via `upload_tar`."""
    src = Path(source_dir)
    if not src.is_dir():
        raise FileNotFoundError(f"Source directory {source_dir} does not exist")
    await sandbox.upload_tar(src, target_dir, timeout=_TRANSFER_TIMEOUT_SEC)


async def download_sandbox_dir(
    env: StrataBoxEnvironment,
    sandbox: Sandbox,
    source_dir: str,
    target_dir: Path | str,
) -> None:
    """Download remote directory `source_dir` via native `download_tar` or shell fallback."""
    dest = Path(target_dir)
    dest.mkdir(parents=True, exist_ok=True)

    if hasattr(sandbox, "download_tar"):
        try:
            await sandbox.download_tar(
                source_dir,
                dest_dir=dest,
                timeout=_TRANSFER_TIMEOUT_SEC,
            )
            return
        except StrataBoxError as exc:
            if not _is_download_tar_unsupported(exc, source_dir):
                raise
            env.logger.debug(
                "Native download_tar unsupported by StrataBox server (%s); "
                "falling back to shell tar transfer for %s",
                exc,
                source_dir,
            )

    await env._download_dir_shell_fallback(source_dir, dest)


async def download_dir_shell_fallback(
    env: StrataBoxEnvironment,
    source_dir: str,
    dest: Path,
) -> None:
    """Pack `source_dir` into a temporary remote archive and extract into `dest`."""
    transfer_id = uuid.uuid4().hex
    remote_archive = f"/tmp/harbor_download_{transfer_id}.tar.gz"

    try:
        result = await env.exec(
            remote_pack_command(source_dir, remote_archive),
            cwd="/",
            timeout_sec=_TRANSFER_TIMEOUT_SEC,
            user="root",
        )
        if not tar_pack_succeeded(
            result.return_code,
            stdout=result.stdout,
            stderr=result.stderr,
            logger=env.logger,
        ):
            detail = (result.stderr or result.stdout or "no output").strip()
            raise RuntimeError(
                f"Failed packing remote directory {source_dir!r} "
                f"(exit {result.return_code}): {detail}"
            )

        with tempfile.TemporaryDirectory(prefix="stratabox-harbor-download-") as tmp_dir:
            local_archive = Path(tmp_dir) / "download.tar.gz"
            await env.download_file(remote_archive, local_archive)
            await asyncio.to_thread(extract_dir_from_file, local_archive, dest)
    finally:
        with contextlib.suppress(Exception):
            await env.exec(
                f"rm -f {shlex.quote(remote_archive)}",
                cwd="/",
                timeout_sec=60,
                user="root",
            )


async def stat_is_dir(sandbox: Sandbox, path: str) -> bool:
    """Return True if `path` exists inside `sandbox` and is a directory."""
    try:
        st = await sandbox.stat_file(path)
        return bool(st.exists and st.is_dir)
    except NotFoundError:
        return False


async def stat_is_file(sandbox: Sandbox, path: str) -> bool:
    """Return True if `path` exists inside `sandbox` and is a regular file."""
    try:
        st = await sandbox.stat_file(path)
        is_reg = getattr(st, "is_file", not st.is_dir)
        return bool(st.exists and is_reg)
    except NotFoundError:
        return False
