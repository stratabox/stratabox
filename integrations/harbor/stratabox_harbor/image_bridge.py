"""Bridge Harbor task Dockerfiles and prebuilt OCI images to StrataBox EROFS base layers."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import shutil
import signal
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from harbor.environments.base import SandboxBuildFailedError
from harbor.environments.definition import (
    DOCKERFILE_NAME,
    should_use_prebuilt_docker_image,
)
from harbor.models.task.config import EnvironmentConfig
from stratabox import LayerKind, StrataBoxClient
from stratabox.errors import (
    ForbiddenError,
    InternalError,
    InvalidArgumentError,
    NotFoundError,
    SandboxFailedError,
    StrataBoxError,
    UnauthorizedError,
)

from ._oci_helpers import (
    _DEFAULT_LAYER_META_TTL_SEC as _DEFAULT_LAYER_META_TTL_SEC,
)
from ._oci_helpers import (
    _DEFAULT_LOCK_DIR as _DEFAULT_LOCK_DIR,
)
from ._oci_helpers import (
    ResolvedBaseLayer as ResolvedBaseLayer,
)
from ._oci_helpers import (
    _acquire_flock as _acquire_flock,
)
from ._oci_helpers import (
    _BuildLockRegistry as _BuildLockRegistry,
)
from ._oci_helpers import (
    _LayerMetaCache as _LayerMetaCache,
)
from ._oci_helpers import (
    _RefLock as _RefLock,
)
from ._oci_helpers import (
    _release_flock as _release_flock,
)
from ._oci_helpers import (
    compute_layer_id as compute_layer_id,
)
from ._oci_helpers import (
    invalidate_cached_layer as invalidate_cached_layer,
)
from ._oci_helpers import (
    parse_oci_env as parse_oci_env,
)
from .options import StrataBoxOptions

_DOCKER_SAVE_CHUNK_BYTES = 1024 * 1024


async def _run_docker_command(
    args: list[str],
    *,
    timeout_sec: float,
    cwd: Path | None = None,
) -> tuple[int, str, str]:
    """Execute a local `docker` CLI command without blocking the event loop."""
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        raise SandboxBuildFailedError(
            "Docker CLI ('docker') is not installed or not on PATH; required to build "
            "Dockerfiles or stream local OCI tarballs to StrataBox."
        )

    proc = await asyncio.create_subprocess_exec(
        docker_bin,
        *args,
        cwd=str(cwd) if cwd is not None else None,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
    except TimeoutError as exc:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()
        raise SandboxBuildFailedError(
            f"Command 'docker {' '.join(args)}' timed out after {timeout_sec:.0f}s."
        ) from exc
    except BaseException:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
        raise

    return (
        proc.returncode if proc.returncode is not None else 1,
        stdout_b.decode("utf-8", errors="replace"),
        stderr_b.decode("utf-8", errors="replace"),
    )


async def _build_local_dockerfile(
    environment_dir: Path,
    *,
    image_tag: str,
    timeout_sec: float,
    logger: logging.Logger,
) -> None:
    dockerfile_path = environment_dir / DOCKERFILE_NAME
    if not dockerfile_path.is_file():
        raise SandboxBuildFailedError(f"Dockerfile not found at {dockerfile_path}")

    logger.debug("Building local Docker image %s from %s", image_tag, environment_dir)
    rc, stdout, stderr = await _run_docker_command(
        [
            "build",
            "-t",
            image_tag,
            "-f",
            str(dockerfile_path),
            str(environment_dir),
        ],
        timeout_sec=timeout_sec,
    )
    if rc != 0:
        detail = (stderr or stdout or "no output").strip()
        if len(detail) > 2000:
            detail = detail[-2000:]
        raise SandboxBuildFailedError(
            f"docker build failed (exit {rc}) for {dockerfile_path}:\n{detail}"
        )


async def _ensure_local_docker_image(
    docker_ref: str,
    *,
    timeout_sec: float,
    logger: logging.Logger,
) -> None:
    rc, _, _ = await _run_docker_command(
        ["image", "inspect", docker_ref],
        timeout_sec=min(30.0, timeout_sec),
    )
    if rc == 0:
        return
    logger.debug("Pulling prebuilt image %s locally for upload_stream", docker_ref)
    rc, stdout, stderr = await _run_docker_command(
        ["pull", docker_ref],
        timeout_sec=timeout_sec,
    )
    if rc != 0:
        detail = (stderr or stdout or "no output").strip()
        raise SandboxBuildFailedError(f"docker pull {docker_ref!r} failed (exit {rc}): {detail}")


async def _import_via_local_endpoint(
    client: StrataBoxClient,
    *,
    layer_id: str,
    docker_ref: str,
    multi_device: bool,
    overwrite: bool,
    pull_if_missing: bool,
    timeout_sec: float,
) -> Any:
    return await client.import_oci_layer(
        layer_id=layer_id,
        source=f"docker:{docker_ref}",
        image_ref=docker_ref,
        multi_device=multi_device,
        overwrite=overwrite,
        pull_if_missing=pull_if_missing,
        timeout=timeout_sec,
    )


async def _import_via_upload_stream(
    client: StrataBoxClient,
    *,
    layer_id: str,
    docker_ref: str,
    use_prebuilt: bool,
    overwrite: bool,
    timeout_sec: float,
    logger: logging.Logger,
) -> Any:
    if use_prebuilt:
        await _ensure_local_docker_image(docker_ref, timeout_sec=timeout_sec, logger=logger)

    docker_bin = shutil.which("docker")
    if docker_bin is None:
        raise SandboxBuildFailedError(
            "Docker CLI ('docker') is not installed or not on PATH; required to stream "
            "local OCI tarballs to StrataBox."
        )

    proc = await asyncio.create_subprocess_exec(
        docker_bin,
        "save",
        docker_ref,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None

    stderr_task = asyncio.create_task(proc.stderr.read())

    async def _stream_stdout() -> AsyncIterator[bytes]:
        assert proc.stdout is not None
        while True:
            chunk = await proc.stdout.read(_DOCKER_SAVE_CHUNK_BYTES)
            if not chunk:
                break
            yield chunk

    upload_error: BaseException | None = None
    killed_by_us = False
    info: Any = None
    try:
        info = await asyncio.wait_for(
            client.upload_layer_stream(
                layer_id=layer_id,
                source_stream=_stream_stdout(),
                kind=LayerKind.BASE,
                format="oci_tar",
                overwrite=overwrite,
                timeout=timeout_sec,
            ),
            timeout=timeout_sec,
        )
        if proc.returncode is None:
            await asyncio.wait_for(proc.wait(), timeout=min(30.0, timeout_sec))
    except TimeoutError as exc:
        if proc.returncode is None:
            killed_by_us = True
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
        with contextlib.suppress(Exception):
            await stderr_task
        raise SandboxBuildFailedError(
            f"docker save {docker_ref!r} timed out after {timeout_sec:.0f}s."
        ) from exc
    except BaseException as exc:
        upload_error = exc
        if proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except TimeoutError:
                killed_by_us = True
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                await proc.wait()
    finally:
        if proc.returncode is None:
            killed_by_us = True
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()

    stderr_b = await stderr_task
    stderr_text = stderr_b.decode("utf-8", errors="replace").strip()
    rc = proc.returncode if proc.returncode is not None else 1

    if upload_error is not None:
        is_sigpipe = rc in (-int(signal.SIGPIPE), 128 + int(signal.SIGPIPE))
        if (
            not killed_by_us
            and not is_sigpipe
            and rc != 0
            and not isinstance(
                upload_error, (asyncio.CancelledError, UnauthorizedError, ForbiddenError)
            )
        ):
            detail = stderr_text or str(upload_error) or "no output"
            raise SandboxBuildFailedError(
                f"docker save {docker_ref!r} failed (exit {rc}): {detail}"
            ) from upload_error
        raise upload_error

    if rc != 0:
        detail = stderr_text or "no output"
        raise SandboxBuildFailedError(
            f"docker save {docker_ref!r} failed (exit {rc}): {detail}"
        )

    return info


def _should_fallback_to_upload_stream(exc: BaseException) -> bool:
    """Return True if a local `import_oci_layer` error warrants falling back to `upload_stream`."""
    if isinstance(exc, (UnauthorizedError, ForbiddenError, asyncio.CancelledError)):
        return False
    return isinstance(
        exc,
        (InvalidArgumentError, NotFoundError, InternalError, SandboxFailedError),
    )


async def resolve_base_layer(
    client: StrataBoxClient,
    *,
    environment_dir: Path,
    environment_id: str,
    task_env_config: EnvironmentConfig,
    options: StrataBoxOptions,
    force_build: bool,
    build_timeout_sec: float,
    logger: logging.Logger,
) -> ResolvedBaseLayer:
    """Resolve or import a Harbor task image/Dockerfile into a StrataBox base layer."""
    if options.backend in ("fullvm", "microvm") and options.vm_image:
        if not force_build:
            cached = _LayerMetaCache.get(client, options.vm_image)
            if cached is not None:
                return cached
        oci_config = None
        try:
            info = await client.get_layer(options.vm_image)
            oci_config = getattr(info, "oci_config", None)
        except StrataBoxError:
            # A raw/qcow2 VM image path or disk handle may not appear in the EROFS layer catalog.
            pass
        resolved = ResolvedBaseLayer(layer_id=options.vm_image, oci_config=oci_config)
        _LayerMetaCache.put(client, resolved)
        return resolved

    if options.base_layer:
        if not force_build:
            cached = _LayerMetaCache.get(client, options.base_layer)
            if cached is not None:
                return cached
        try:
            info = await client.get_layer(options.base_layer)
        except NotFoundError as exc:
            raise SandboxBuildFailedError(
                f"Configured StrataBox base_layer {options.base_layer!r} does not exist on the cluster."
            ) from exc
        except StrataBoxError as exc:
            raise SandboxBuildFailedError(
                f"Failed to check StrataBox base_layer {options.base_layer!r}: {exc}"
            ) from exc
        resolved = ResolvedBaseLayer(
            layer_id=options.base_layer,
            oci_config=getattr(info, "oci_config", None),
        )
        _LayerMetaCache.put(client, resolved)
        return resolved

    use_prebuilt = should_use_prebuilt_docker_image(
        environment_dir,
        docker_image=task_env_config.docker_image,
        force_build=force_build,
    )
    dockerfile_path = environment_dir / DOCKERFILE_NAME
    if not use_prebuilt and not dockerfile_path.is_file():
        raise SandboxBuildFailedError(
            "No base_layer, vm_image, docker_image, or environment/Dockerfile found for StrataBox."
        )

    layer_id = compute_layer_id(
        environment_id,
        docker_image=task_env_config.docker_image if use_prebuilt else None,
        multi_device=options.multi_device_erofs,
    )

    if not force_build:
        cached = _LayerMetaCache.get(client, layer_id)
        if cached is not None:
            return cached
    else:
        _LayerMetaCache.invalidate(client, layer_id)

    async with _BuildLockRegistry.hold(layer_id):
        if not force_build:
            cached = _LayerMetaCache.get(client, layer_id)
            if cached is not None:
                return cached
            try:
                info = await client.get_layer(layer_id)
            except NotFoundError:
                info = None
            except StrataBoxError as exc:
                raise SandboxBuildFailedError(
                    f"Failed querying StrataBox layer cache for {layer_id!r}: {exc}"
                ) from exc
            if info is not None:
                logger.debug("Reusing cached StrataBox base layer %s", layer_id)
                resolved = ResolvedBaseLayer(
                    layer_id=layer_id,
                    oci_config=getattr(info, "oci_config", None),
                    was_imported=False,
                    docker_ref=task_env_config.docker_image if use_prebuilt else None,
                )
                _LayerMetaCache.put(client, resolved)
                return resolved

        if use_prebuilt:
            assert task_env_config.docker_image is not None
            docker_ref = task_env_config.docker_image
        else:
            tag_suffix = layer_id.split(":", 1)[-1]
            docker_ref = f"harbor-stratabox-{tag_suffix}:latest"
            await _build_local_dockerfile(
                environment_dir,
                image_tag=docker_ref,
                timeout_sec=build_timeout_sec,
                logger=logger,
            )

        mode = options.oci_import_mode
        try:
            if mode == "upload_stream":
                info = await _import_via_upload_stream(
                    client,
                    layer_id=layer_id,
                    docker_ref=docker_ref,
                    use_prebuilt=use_prebuilt,
                    overwrite=True,
                    timeout_sec=build_timeout_sec,
                    logger=logger,
                )
            elif mode == "local":
                info = await _import_via_local_endpoint(
                    client,
                    layer_id=layer_id,
                    docker_ref=docker_ref,
                    multi_device=options.multi_device_erofs,
                    overwrite=True,
                    pull_if_missing=use_prebuilt,
                    timeout_sec=build_timeout_sec,
                )
            else:
                try:
                    info = await _import_via_local_endpoint(
                        client,
                        layer_id=layer_id,
                        docker_ref=docker_ref,
                        multi_device=options.multi_device_erofs,
                        overwrite=True,
                        pull_if_missing=use_prebuilt,
                        timeout_sec=build_timeout_sec,
                    )
                except Exception as exc:
                    if not _should_fallback_to_upload_stream(exc):
                        raise
                    logger.debug(
                        "StrataBox local OCI import failed for %s (%s); falling back to upload_stream",
                        docker_ref,
                        exc,
                    )
                    info = await _import_via_upload_stream(
                        client,
                        layer_id=layer_id,
                        docker_ref=docker_ref,
                        use_prebuilt=use_prebuilt,
                        overwrite=True,
                        timeout_sec=build_timeout_sec,
                        logger=logger,
                    )
        except SandboxBuildFailedError:
            raise
        except Exception as exc:
            raise SandboxBuildFailedError(
                f"Failed importing OCI image {docker_ref!r} into StrataBox layer {layer_id!r}: {exc}"
            ) from exc

        resolved = ResolvedBaseLayer(
            layer_id=getattr(info, "layer_id", layer_id) or layer_id,
            oci_config=getattr(info, "oci_config", None),
            was_imported=True,
            docker_ref=docker_ref,
        )
        _LayerMetaCache.put(client, resolved)
        return resolved
