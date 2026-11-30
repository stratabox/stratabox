"""Sandbox provisioning, OCI entrypoint startup, and teardown helpers for `StrataBoxEnvironment`."""

from __future__ import annotations

import dataclasses
import shlex
from pathlib import Path
from typing import TYPE_CHECKING, Any

from harbor.environments.definition import DOCKERFILE_NAME, parse_dockerfile_workdir
from harbor.models.trial.config import ResourceMode
from stratabox import BackendKind, LayerKind, Sandbox, StrataBoxSandboxRunArgs
from stratabox.errors import NotFoundError

from ._client_pool import translate_network_policy
from .image_bridge import ResolvedBaseLayer, invalidate_cached_layer, parse_oci_env

if TYPE_CHECKING:
    from .environment import StrataBoxEnvironment

_DEFAULT_MEMORY_LIMIT_MB = 2048


def build_sandbox_run_args(
    env: StrataBoxEnvironment,
    resolved_layer: ResolvedBaseLayer,
) -> StrataBoxSandboxRunArgs:
    """Build `StrataBoxSandboxRunArgs` from Harbor task config, resource limits, and options."""
    network_rules, custom_allowlist = translate_network_policy(env._network_policy)
    cpu_limit = env._resource_limit_value("cpu", auto_mode=ResourceMode.LIMIT)
    memory_limit = env._resource_limit_value("memory", auto_mode=ResourceMode.LIMIT)

    startup_env: dict[str, str] = {"STRATABOX_PIDS_MAX": str(env.options.pids_max)}
    startup_env.update(env._oci_env)
    startup_env.update(env._startup_env())

    supported = {f.name for f in dataclasses.fields(StrataBoxSandboxRunArgs)}
    kwargs: dict[str, Any] = {
        "backend": BackendKind.from_code(env.options.backend),
        "base_layer": resolved_layer.layer_id,
        "workspace_layers": list(env.options.workspace_layers),
        "toolkit_layers": list(env.options.toolkit_layers),
        "memory_limit_mb": (
            int(memory_limit) if memory_limit is not None else _DEFAULT_MEMORY_LIMIT_MB
        ),
        "cpu_cores_limit": float(cpu_limit) if cpu_limit is not None else 2.0,
        "qos_class": env.options.qos_class,
        "ttl_running_stop": env.options.ttl_running_stop,
        "ttl_max_lifetime": env.options.ttl_max_lifetime,
        "idle_auto_pause_ms": env.options.idle_auto_pause_ms,
        "network_rules": network_rules,
        "custom_network_allowlist": custom_allowlist,
        "hardware_tags": list(env.options.hardware_tags),
        "project_id": env.options.project_id,
        "task_id": env.session_id,
        "env": startup_env,
        "enable_docker_disk": env.options.enable_docker_disk,
    }
    if env.options.backend in ("fullvm", "microvm") and env.options.vm_image:
        kwargs["vm_image"] = env.options.vm_image
    if "cpu_millicores" in supported and cpu_limit is not None:
        kwargs["cpu_millicores"] = max(100, int(round(float(cpu_limit) * 1000)))
    if "scratch_quota_mb" in supported and env._effective_storage_mb is not None:
        if env._effective_storage_mb > 0:
            kwargs["scratch_quota_mb"] = int(env._effective_storage_mb)
    if "dns_servers" in supported and env.options.dns_servers:
        kwargs["dns_servers"] = list(env.options.dns_servers)
    if "apply_oci_config" in supported:
        kwargs["apply_oci_config"] = True
    if "init_dirs" in supported:
        init_dirs = env._initial_startup_dirs()
        if init_dirs:
            kwargs["init_dirs"] = init_dirs
    return StrataBoxSandboxRunArgs(**kwargs)


def resolve_initial_workdir(
    environment_dir: Path,
    resolved_layer: ResolvedBaseLayer,
) -> str | None:
    """Resolve initial working directory from OCI metadata or local Dockerfile."""
    oci_workdir = getattr(resolved_layer.oci_config, "working_dir", None)
    if isinstance(oci_workdir, str) and oci_workdir.strip():
        return oci_workdir.strip()
    dockerfile_path = environment_dir / DOCKERFILE_NAME
    if dockerfile_path.is_file():
        return parse_dockerfile_workdir(dockerfile_path)
    return None


async def maybe_launch_oci_entrypoint(
    env: StrataBoxEnvironment,
    sandbox: Sandbox,
    resolved_layer: ResolvedBaseLayer,
) -> None:
    """Launch OCI image ENTRYPOINT/CMD in a detached background session when enabled."""
    if not env.options.run_oci_entrypoint or resolved_layer.oci_config is None:
        return
    entrypoint = list(getattr(resolved_layer.oci_config, "entrypoint", None) or [])
    cmd = list(getattr(resolved_layer.oci_config, "cmd", None) or [])
    argv = [*entrypoint, *cmd]
    if not argv:
        return
    joined = shlex.join(argv)
    env.logger.debug("Launching OCI entrypoint in background: %s", joined)
    await sandbox.run_shell(
        cmd=joined,
        session_id="harbor-entrypoint",
        cwd=env.task_env_config.workdir or env._workdir,
        env=env._startup_env() or None,
        background=True,
    )


async def start_environment(
    env: StrataBoxEnvironment,
    force_build: bool,
    *,
    resolve_layer_fn: Any,
    fncall_adapter_cls: Any,
) -> None:
    """Start stateful StrataBox sandbox or initialize stateless FnCall staging."""
    client = await env._acquire_client()

    if env.options.backend == "fncall":
        adapter = fncall_adapter_cls(
            client,
            session_id=env.session_id,
            options=env.options,
            logger=env.logger,
        )
        env._fncall = adapter
        try:
            initial_dirs = env._initial_writable_dirs()
            if env.task_env_config.workdir:
                initial_dirs.append(env.task_env_config.workdir)
            adapter.ensure_local_dirs(initial_dirs)
            await env._upload_environment_dir_after_start()
        except BaseException:
            adapter.cleanup()
            env._fncall = None
            await env._release_client()
            raise
        return

    build_timeout = float(env.task_env_config.build_timeout_sec or 600.0)
    try:
        resolved_layer = await resolve_layer_fn(
            client,
            environment_dir=env.environment_dir,
            environment_id=env.environment_id,
            task_env_config=env.task_env_config,
            options=env.options,
            force_build=force_build,
            build_timeout_sec=build_timeout,
            logger=env.logger,
        )
    except BaseException:
        await env._release_client()
        raise

    env._resolved_layer = resolved_layer
    env._oci_env = parse_oci_env(resolved_layer.oci_config)
    env._workdir = env._resolve_initial_workdir(resolved_layer)
    env._idle_exec_sessions.clear()
    env._exec_session_seq = 0

    run_args = env._build_run_args(resolved_layer)
    used_init_dirs = bool(getattr(run_args, "init_dirs", None))

    try:
        sandbox = await env._create_sandbox(client, run_args, timeout=build_timeout)
    except NotFoundError:
        invalidate_cached_layer(client, resolved_layer.layer_id)
        await env._release_client()
        raise
    except BaseException:
        await env._release_client()
        raise

    env._sandbox = sandbox
    try:
        await env._maybe_launch_oci_entrypoint(sandbox, resolved_layer)
        if not used_init_dirs:
            await env.ensure_dirs(env._initial_writable_dirs(), chmod=True)
            if env.task_env_config.workdir:
                await env.ensure_dirs([env.task_env_config.workdir], chmod=False)
        await env._upload_environment_dir_after_start()
    except BaseException:
        await env._safe_stop_sandbox(sandbox)
        env._sandbox = None
        await env._release_client()
        raise


async def stop_environment(env: StrataBoxEnvironment, delete: bool) -> None:
    """Snapshot optional writable diff, stop sandbox or clean FnCall staging, and release client."""
    try:
        if env._fncall is not None:
            if delete:
                env._fncall.cleanup()
                env._fncall = None
            return

        sandbox = env._sandbox
        if sandbox is None:
            return

        if env.options.pack_diff_on_stop:
            target_layer = (
                f"workspace:harbor-{env.session_id}"
                if env.options.pack_diff_on_stop is True
                else str(env.options.pack_diff_on_stop)
            )
            try:
                await sandbox.pack_diff(
                    layer_id=target_layer,
                    layer_kind=LayerKind.WORKSPACE,
                )
            except Exception as exc:
                env.logger.warning(
                    "pack_diff(layer_id=%r) failed for sandbox %s: %s",
                    target_layer,
                    sandbox.id,
                    exc,
                )

        if delete:
            try:
                await sandbox.stop()
            except NotFoundError:
                pass
            except Exception as exc:
                env.logger.warning("Failed stopping StrataBox sandbox %s: %s", sandbox.id, exc)
            finally:
                env._sandbox = None
                env._idle_exec_sessions.clear()
                env._exec_session_seq = 0
    finally:
        if delete or (env._sandbox is None and env._fncall is None):
            await env._release_client()
