"""Per-event-loop StrataBoxClient connection pooling and network policy translation."""

from __future__ import annotations

import asyncio
import contextlib
import sys
import weakref
from dataclasses import dataclass
from typing import Any

from harbor.models.task.config import NetworkMode, NetworkPolicy
from stratabox import StrataBoxClient
from stratabox.errors import ResourceExhaustedError, TransportError

_ORIG_STRATABOX_CLIENT = StrataBoxClient


def _resolve_client_cls() -> Any:
    """Resolve `StrataBoxClient`, honoring test monkeypatches on `environment`."""
    if StrataBoxClient is not _ORIG_STRATABOX_CLIENT:
        return StrataBoxClient
    env_mod = sys.modules.get("stratabox_harbor.environment")
    if env_mod is not None:
        candidate = getattr(env_mod, "StrataBoxClient", None)
        if candidate is not None:
            return candidate
    return StrataBoxClient


def _is_transient_stratabox_error(exc: BaseException) -> bool:
    """Return True for transient errors eligible for bounded retry on idempotent RPCs."""
    return isinstance(exc, (ResourceExhaustedError, TransportError))


def translate_network_policy(network_policy: NetworkPolicy) -> tuple[dict[str, bool], list[str]]:
    """Translate a Harbor `NetworkPolicy` into StrataBox `(network_rules, custom_network_allowlist)`."""
    if network_policy.network_mode == NetworkMode.NO_NETWORK:
        return {}, []
    if network_policy.network_mode == NetworkMode.PUBLIC:
        return {}, ["0.0.0.0/0"]
    if network_policy.network_mode == NetworkMode.ALLOWLIST:
        return {}, list(network_policy.allowed_hosts)
    raise ValueError(f"Unsupported Harbor network_mode: {network_policy.network_mode!r}")


@dataclass
class _PoolEntry:
    loop_ref: weakref.ref[asyncio.AbstractEventLoop]
    client: StrataBoxClient
    refcount: int = 0
    close_handle: asyncio.TimerHandle | None = None


class _LoopClientPool:
    """Per-`(event_loop, endpoint, token)` shared `StrataBoxClient` connection pool.

    Shares one `httpx.AsyncClient` pool across concurrent and sequential Harbor trials
    targeting the same StrataBox cluster on the same event loop. When the last active
    trial releases its reference, the client stays warm for `_idle_ttl_sec` seconds so
    serial single-task evaluations reuse the existing HTTP connection pool.
    """

    _entries: dict[tuple[int, str, str], _PoolEntry] = {}
    _pending_closes: set[asyncio.Task[None]] = set()
    _idle_ttl_sec: float = 30.0

    @classmethod
    def _cancel_close_timer(cls, entry: _PoolEntry) -> None:
        if entry.close_handle is not None:
            entry.close_handle.cancel()
            entry.close_handle = None

    @classmethod
    def _prune_closed_loops(cls) -> None:
        stale_keys: list[tuple[int, str, str]] = []
        for key, entry in cls._entries.items():
            loop = entry.loop_ref()
            if loop is None or loop.is_closed():
                cls._cancel_close_timer(entry)
                stale_keys.append(key)
        for key in stale_keys:
            cls._entries.pop(key, None)

    @classmethod
    def _on_idle_timeout(cls, key: tuple[int, str, str], entry: _PoolEntry) -> None:
        entry.close_handle = None
        if entry.refcount > 0 or cls._entries.get(key) is not entry:
            return
        cls._entries.pop(key, None)
        loop = entry.loop_ref()
        if loop is None or loop.is_closed():
            return

        async def _close_quietly() -> None:
            with contextlib.suppress(Exception):
                await entry.client.close()

        task = loop.create_task(_close_quietly())
        cls._pending_closes.add(task)
        task.add_done_callback(cls._pending_closes.discard)

    @classmethod
    async def acquire(cls, endpoint: str, token: str) -> StrataBoxClient:
        cls._prune_closed_loops()
        loop = asyncio.get_running_loop()
        key = (id(loop), endpoint, token)
        entry = cls._entries.get(key)
        if entry is None:
            client_cls = _resolve_client_cls()
            client = client_cls(endpoint=endpoint, token=token)
            entry = _PoolEntry(loop_ref=weakref.ref(loop), client=client, refcount=0)
            cls._entries[key] = entry
        else:
            cls._cancel_close_timer(entry)
        entry.refcount += 1
        try:
            await entry.client.open()
        except BaseException:
            entry.refcount -= 1
            if entry.refcount <= 0 and cls._entries.get(key) is entry:
                cls._cancel_close_timer(entry)
                cls._entries.pop(key, None)
            raise
        return entry.client

    @classmethod
    async def release(cls, endpoint: str, token: str) -> None:
        loop = asyncio.get_running_loop()
        key = (id(loop), endpoint, token)
        entry = cls._entries.get(key)
        if entry is None:
            return
        entry.refcount -= 1
        if entry.refcount <= 0:
            entry.refcount = 0
            cls._cancel_close_timer(entry)
            if cls._idle_ttl_sec <= 0:
                cls._entries.pop(key, None)
                await entry.client.close()
            else:
                entry.close_handle = loop.call_later(
                    cls._idle_ttl_sec,
                    cls._on_idle_timeout,
                    key,
                    entry,
                )

    @classmethod
    async def aclose_all(cls) -> None:
        """Close all pooled clients belonging to the current running event loop."""
        cls._prune_closed_loops()
        running_loop = asyncio.get_running_loop()
        loop_id = id(running_loop)
        to_close: list[_PoolEntry] = []
        for key in list(cls._entries):
            if key[0] == loop_id:
                entry = cls._entries.pop(key, None)
                if entry is not None:
                    cls._cancel_close_timer(entry)
                    to_close.append(entry)
        for entry in to_close:
            with contextlib.suppress(Exception):
                await entry.client.close()
        pending = [t for t in list(cls._pending_closes) if t.get_loop() is running_loop]
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    @classmethod
    def clear(cls) -> None:
        """Cancel all idle timers and drop pool entries for deterministic test teardown."""
        for entry in cls._entries.values():
            cls._cancel_close_timer(entry)
        cls._entries.clear()
