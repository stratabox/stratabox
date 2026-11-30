"""OCI metadata, per-client layer caching, and cross-process build lock helpers."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import hashlib
import os
import tempfile
import threading
import time
import weakref
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_DEFAULT_LOCK_DIR = Path(tempfile.gettempdir()) / "stratabox-harbor-locks"
_DEFAULT_LAYER_META_TTL_SEC = 300.0


@dataclass(frozen=True)
class ResolvedBaseLayer:
    """Result of resolving a Harbor task environment definition to a StrataBox base layer."""

    layer_id: str
    oci_config: Any | None = None
    was_imported: bool = False
    docker_ref: str | None = None


class _LayerMetaCache:
    """Per-client immutable base-layer metadata cache eliminating repeat `get_layer()` RPCs.

    Keyed by `id(client)` + `weakref.ref` callback so pooled `StrataBoxClient` instances
    skip redundant metadata RPCs across trials, unhashable test doubles remain safe, and
    entries are evicted automatically when clients are garbage-collected.
    """

    _buckets: dict[
        int, tuple[weakref.ReferenceType[Any], dict[str, tuple[float, ResolvedBaseLayer]]]
    ] = {}
    _ttl_sec: float = _DEFAULT_LAYER_META_TTL_SEC

    @classmethod
    def _bucket(
        cls, client: Any, *, create: bool = False
    ) -> dict[str, tuple[float, ResolvedBaseLayer]] | None:
        key = id(client)
        existing = cls._buckets.get(key)
        if existing is not None:
            ref, bucket = existing
            if ref() is client:
                return bucket
            cls._buckets.pop(key, None)

        if not create:
            return None

        bucket: dict[str, tuple[float, ResolvedBaseLayer]] = {}

        def _on_gc(dead_ref: weakref.ReferenceType[Any], _k: int = key) -> None:
            cur = cls._buckets.get(_k)
            if cur is not None and cur[0] is dead_ref:
                cls._buckets.pop(_k, None)

        try:
            ref = weakref.ref(client, _on_gc)
        except TypeError:
            return None

        cls._buckets[key] = (ref, bucket)
        return bucket

    @classmethod
    def get(cls, client: Any, layer_id: str) -> ResolvedBaseLayer | None:
        if cls._ttl_sec <= 0:
            return None
        bucket = cls._bucket(client, create=False)
        if bucket is None:
            return None
        entry = bucket.get(layer_id)
        if entry is None:
            return None
        expires_at, resolved = entry
        if time.monotonic() >= expires_at:
            bucket.pop(layer_id, None)
            return None
        return resolved

    @classmethod
    def put(cls, client: Any, resolved: ResolvedBaseLayer) -> None:
        if cls._ttl_sec <= 0:
            return
        bucket = cls._bucket(client, create=True)
        if bucket is None:
            return
        cached = ResolvedBaseLayer(
            layer_id=resolved.layer_id,
            oci_config=resolved.oci_config,
            was_imported=False,
            docker_ref=resolved.docker_ref,
        )
        bucket[resolved.layer_id] = (time.monotonic() + cls._ttl_sec, cached)

    @classmethod
    def invalidate(cls, client: Any, layer_id: str) -> None:
        bucket = cls._bucket(client, create=False)
        if bucket is not None:
            bucket.pop(layer_id, None)

    @classmethod
    def clear(cls) -> None:
        cls._buckets.clear()


def invalidate_cached_layer(client: Any, layer_id: str) -> None:
    """Evict a cached base-layer metadata entry for *client*."""
    _LayerMetaCache.invalidate(client, layer_id)


@dataclass
class _RefLock:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0


def _acquire_flock(lock_path: Path, abandoned: threading.Event) -> int:
    """Acquire an exclusive cross-process `fcntl.flock(LOCK_EX)` without unlinking the inode."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
    except BaseException:
        os.close(fd)
        raise
    if abandoned.is_set():
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        return -1
    return fd


def _release_flock(fd: int) -> None:
    """Release `fcntl.flock` and close *fd* without unlinking the lockfile."""
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


class _BuildLockRegistry:
    """Hybrid in-process `asyncio.Lock` + cross-process `fcntl.flock` build dedup registry."""

    _entries: dict[tuple[int, str], _RefLock] = {}
    _lock_dir: Path = _DEFAULT_LOCK_DIR

    @classmethod
    def lock_file_for(cls, layer_id: str) -> Path:
        digest = hashlib.sha256(layer_id.encode("utf-8")).hexdigest()
        return cls._lock_dir / f"{digest}.lock"

    @classmethod
    @contextlib.asynccontextmanager
    async def hold(cls, layer_id: str) -> AsyncIterator[None]:
        key = (id(asyncio.get_running_loop()), layer_id)
        entry = cls._entries.setdefault(key, _RefLock())
        entry.users += 1
        lock_path = cls.lock_file_for(layer_id)
        try:
            async with entry.lock:
                abandoned = threading.Event()
                fd: int | None = None
                try:
                    fd = await asyncio.to_thread(_acquire_flock, lock_path, abandoned)
                    yield
                except BaseException:
                    abandoned.set()
                    raise
                finally:
                    if fd is not None and fd >= 0:
                        _release_flock(fd)
        finally:
            entry.users -= 1
            if entry.users == 0 and cls._entries.get(key) is entry:
                del cls._entries[key]


def compute_layer_id(
    environment_id: str,
    *,
    docker_image: str | None = None,
    multi_device: bool = False,
) -> str:
    """Compute a stable, content-addressed StrataBox base layer ID (`base:harbor-<hash>`)."""
    parts = [environment_id]
    if docker_image:
        parts.append(f"image={docker_image}")
    if multi_device:
        parts.append("multi_device=1")
    digest = hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()[:24]
    return f"base:harbor-{digest}"


def parse_oci_env(oci_config: Any | None) -> dict[str, str]:
    """Extract environment variables from an `OciRuntimeConfig` (`dict[str, str]` or `list[str]`)."""
    if oci_config is None:
        return {}
    raw_env = getattr(oci_config, "env", None)
    if not raw_env:
        return {}
    if isinstance(raw_env, dict):
        return {str(k): str(v) for k, v in raw_env.items() if str(k)}
    result: dict[str, str] = {}
    for entry in raw_env:
        if not isinstance(entry, str) or "=" not in entry:
            continue
        key, value = entry.split("=", 1)
        if key:
            result[key] = value
    return result
