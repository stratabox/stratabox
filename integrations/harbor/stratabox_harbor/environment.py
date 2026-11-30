"""Zero-fork Harbor `BaseEnvironment` plugin backed by StrataBox (`stratabox_harbor:StrataBoxEnvironment`)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, cast, override

from harbor.environments.base import BaseEnvironment, ExecResult
from harbor.environments.capabilities import (
    EnvironmentCapabilities,
    EnvironmentResourceCapabilities,
)
from harbor.environments.definition import DOCKERFILE_NAME, effective_exec_cwd
from harbor.models.task.config import EnvironmentConfig, NetworkMode, NetworkPolicy
from harbor.models.trial.paths import EnvironmentPaths, TrialPaths
from stratabox import Sandbox, StrataBoxClient, StrataBoxSandboxRunArgs
from stratabox.errors import NotFoundError
from tenacity import (
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

from ._client_pool import (
    _is_transient_stratabox_error as _is_transient_stratabox_error,
)
from ._client_pool import (
    _LoopClientPool as _LoopClientPool,
)
from ._client_pool import (
    _PoolEntry as _PoolEntry,
)
from ._client_pool import (
    translate_network_policy as translate_network_policy,
)
from ._lifecycle import (
    _DEFAULT_MEMORY_LIMIT_MB as _DEFAULT_MEMORY_LIMIT_MB,
)
from ._lifecycle import (
    build_sandbox_run_args,
    maybe_launch_oci_entrypoint,
    resolve_initial_workdir,
    start_environment,
    stop_environment,
)
from ._transfer import (
    _FALLBACK_CHUNK_BYTES as _FALLBACK_CHUNK_BYTES,
)
from ._transfer import (
    _TRANSFER_TIMEOUT_SEC as _TRANSFER_TIMEOUT_SEC,
)
from ._transfer import (
    _is_download_tar_unsupported as _is_download_tar_unsupported,
)
from ._transfer import (
    download_dir_shell_fallback,
    download_file_paginated_fallback,
    download_sandbox_dir,
    download_sandbox_file,
    run_non_streaming_exec,
    run_streaming_exec,
    stat_is_dir,
    stat_is_file,
    upload_sandbox_dir,
    upload_sandbox_file,
)
from .fncall_adapter import FnCallWorkspaceAdapter as FnCallWorkspaceAdapter
from .image_bridge import (
    ResolvedBaseLayer as ResolvedBaseLayer,
)
from .image_bridge import (
    invalidate_cached_layer as invalidate_cached_layer,
)
from .image_bridge import (
    parse_oci_env as parse_oci_env,
)
from .image_bridge import (
    resolve_base_layer as resolve_base_layer,
)
from .options import StrataBoxOptions

logger = logging.getLogger(__name__)

_COMPOSE_FILENAMES = ("docker-compose.yaml", "docker-compose.yml")


class StrataBoxEnvironment(BaseEnvironment):
    """Harbor environment provider backed by StrataBox (`container`, `microvm`, `fullvm`, `fncall`).

    Invoke directly with Harbor without forking (use `-p/--path` for local task directories;
    `-t/--task` is reserved for Harbor registry `org/name` identifiers):

        harbor run -p path/to/task -a oracle \\
            -e stratabox_harbor:StrataBoxEnvironment \\
            --ek endpoint=http://127.0.0.1:18080 \\
            --ek backend=container
    """

    options_model = StrataBoxOptions
    options: StrataBoxOptions

    def __init__(
        self,
        environment_dir: Path,
        environment_name: str,
        session_id: str,
        trial_paths: TrialPaths,
        task_env_config: EnvironmentConfig,
        auto_mounting: bool = False,
        **kwargs: Any,
    ) -> None:
        # Populate `self.options` before `super().__init__()` reads `self.capabilities`
        # during definition, GPU, network, and resource validation.
        base_runtime_keys = {
            "logger",
            "override_cpus",
            "override_memory_mb",
            "override_storage_mb",
            "override_gpus",
            "override_tpu",
            "cpu_enforcement_policy",
            "memory_enforcement_policy",
            "mounts",
            "auto_mounts",
            "persistent_env",
            "network_policy",
            "phase_network_policies",
            "extra_docker_compose",
            "enable_environment_dir_upload",
            "stream",
            "suppress_override_warnings",
        }
        base_kwargs: dict[str, Any] = {}
        option_kwargs: dict[str, Any] = {"auto_mounting": auto_mounting}
        for key, value in kwargs.items():
            if key in base_runtime_keys:
                base_kwargs[key] = value
            else:
                option_kwargs[key] = value

        self.options = cast(StrataBoxOptions, type(self).parse_options(option_kwargs))

        self._client: StrataBoxClient | None = None
        self._client_key: tuple[str, str] | None = None
        self._sandbox: Sandbox | None = None
        self._fncall: FnCallWorkspaceAdapter | None = None
        self._resolved_layer: ResolvedBaseLayer | None = None
        self._workdir: str | None = None
        self._oci_env: dict[str, str] = {}
        self._idle_exec_sessions: list[str] = []
        self._exec_session_seq: int = 0

        super().__init__(
            environment_dir=environment_dir,
            environment_name=environment_name,
            session_id=session_id,
            trial_paths=trial_paths,
            task_env_config=task_env_config,
            auto_mounting=self.options.auto_mounting,
            **base_kwargs,
        )

    @staticmethod
    @override
    def type() -> str:
        return "stratabox"

    @property
    @override
    def capabilities(self) -> EnvironmentCapabilities:
        if self.options.backend == "fncall":
            return EnvironmentCapabilities(
                gpus=self.options.gpu_mode != "none",
                disable_internet=True,
                network_allowlist=False,
                network_allowlist_hostnames=False,
                network_allowlist_ipv4_addresses=False,
                network_allowlist_ipv4_cidrs=False,
                dynamic_network_policy=False,
                mounted=False,
                docker_compose=False,
            )
        return EnvironmentCapabilities(
            gpus=False,
            disable_internet=True,
            network_allowlist=True,
            network_allowlist_hostnames=True,
            network_allowlist_ipv4_addresses=True,
            network_allowlist_ipv4_cidrs=True,
            dynamic_network_policy=True,
            mounted=False,
            docker_compose=False,
        )

    @classmethod
    @override
    def resource_capabilities(cls) -> EnvironmentResourceCapabilities:
        return EnvironmentResourceCapabilities(
            cpu_limit=True,
            memory_limit=True,
            cpu_request=False,
            memory_request=False,
            fractional_cpus=True,
        )

    @classmethod
    @override
    def preflight(cls, kwargs: dict[str, Any] | None = None) -> None:
        super().preflight(kwargs)
        parsed = cast(StrataBoxOptions, cls.parse_options(kwargs))
        parsed.resolved_endpoint()
        parsed.resolved_token()

    @override
    def _validate_definition(self) -> None:
        if any((self.environment_dir / name).exists() for name in _COMPOSE_FILENAMES):
            raise ValueError(
                "StrataBoxEnvironment does not support docker-compose tasks. "
                "Use a single-container Dockerfile, prebuilt docker_image, or StrataBox base_layer."
            )

        if self.options.gpu_mode != "none" and self.options.backend != "fncall":
            raise ValueError(
                f"gpu_mode={self.options.gpu_mode!r} is only supported with backend='fncall', "
                f"not backend={self.options.backend!r}."
            )

        dockerfile_path = self.environment_dir / DOCKERFILE_NAME
        if self.options.backend == "fncall":
            has_custom_image = dockerfile_path.is_file() or bool(self.task_env_config.docker_image)
            if has_custom_image and not self.options.fncall_allow_host_rootfs:
                raise ValueError(
                    "StrataBox 'fncall' backend is a stateless fast lane using the warm slot's "
                    "read-only host rootfs (ideal for zero-build Python/code/GPU eval) and does "
                    "not build custom Dockerfiles or pull docker_image tasks. Use "
                    "--ek backend=container (or --ek backend=microvm) for Dockerfile/OCI tasks, "
                    "or pass --ek fncall_allow_host_rootfs=true to explicitly opt into the host rootfs."
                )
            return

        if self.options.backend in ("fullvm", "microvm") and self.options.vm_image:
            return
        if self.options.base_layer:
            return
        if self.task_env_config.docker_image:
            return
        if dockerfile_path.is_file():
            return

        raise FileNotFoundError(
            "StrataBoxEnvironment requires one of: options.base_layer, options.vm_image "
            f"(for microvm/fullvm), task docker_image, or {dockerfile_path}."
        )

    @override
    def validate_network_policy_support(
        self, network_policy: NetworkPolicy | None = None
    ) -> None:
        super().validate_network_policy_support(network_policy)
        policy = network_policy or self._network_policy
        if self.options.backend == "fncall" and policy.network_mode != NetworkMode.NO_NETWORK:
            raise ValueError(
                "StrataBox 'fncall' backend enforces strict eBPF default-deny networking and only "
                f"supports network_mode='no-network' (got {policy.network_mode.value!r})."
            )

    @property
    def sandbox(self) -> Sandbox | None:
        """Return the underlying `stratabox` `Sandbox` handle when started (stateful backends)."""
        return self._sandbox

    def _initial_writable_dirs(self) -> list[str]:
        env_paths = EnvironmentPaths.for_os(self.os)
        return list(
            dict.fromkeys(
                [
                    str(env_paths.agent_dir),
                    str(env_paths.verifier_dir),
                    str(env_paths.artifacts_dir),
                    *self._mount_targets(writable_only=True),
                ]
            )
        )

    def _initial_startup_dirs(self) -> list[str]:
        dirs = self._initial_writable_dirs()
        if self.task_env_config.workdir:
            dirs.append(self.task_env_config.workdir)
        return list(dict.fromkeys(d for d in dirs if d))

    async def _acquire_client(self) -> StrataBoxClient:
        if self._client is not None:
            return self._client
        endpoint = self.options.resolved_endpoint()
        token = self.options.resolved_token()
        self._client = await _LoopClientPool.acquire(endpoint, token)
        self._client_key = (endpoint, token)
        return self._client

    async def _release_client(self) -> None:
        if self._client_key is None:
            self._client = None
            return
        endpoint, token = self._client_key
        self._client_key = None
        self._client = None
        await _LoopClientPool.release(endpoint, token)

    def _build_run_args(self, resolved_layer: ResolvedBaseLayer) -> StrataBoxSandboxRunArgs:
        return build_sandbox_run_args(self, resolved_layer)

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=5.0),
        retry=retry_if_exception(_is_transient_stratabox_error),
        reraise=True,
    )
    async def _create_sandbox(
        self,
        client: StrataBoxClient,
        run_args: StrataBoxSandboxRunArgs,
        *,
        timeout: float,
    ) -> Sandbox:
        return await client.run_sandbox(run_args, timeout=timeout)

    def _resolve_initial_workdir(self, resolved_layer: ResolvedBaseLayer) -> str | None:
        return resolve_initial_workdir(self.environment_dir, resolved_layer)

    async def _maybe_launch_oci_entrypoint(
        self,
        sandbox: Sandbox,
        resolved_layer: ResolvedBaseLayer,
    ) -> None:
        await maybe_launch_oci_entrypoint(self, sandbox, resolved_layer)

    @override
    async def start(self, force_build: bool) -> None:
        await start_environment(
            self,
            force_build,
            resolve_layer_fn=resolve_base_layer,
            fncall_adapter_cls=FnCallWorkspaceAdapter,
        )

    async def _safe_stop_sandbox(self, sandbox: Sandbox) -> None:
        try:
            await sandbox.stop()
        except NotFoundError:
            pass
        except Exception as exc:
            self.logger.warning("Failed to clean up StrataBox sandbox %s: %s", sandbox.id, exc)

    def _require_sandbox(self) -> Sandbox:
        if self._sandbox is None:
            raise RuntimeError("StrataBox sandbox is not running. Call start() first.")
        return self._sandbox

    def _require_fncall(self) -> FnCallWorkspaceAdapter:
        if self._fncall is None:
            raise RuntimeError("StrataBox FnCall adapter is not initialized. Call start() first.")
        return self._fncall

    def _acquire_exec_session(self) -> str:
        if self._idle_exec_sessions:
            return self._idle_exec_sessions.pop()
        session_id = f"harbor-exec-{self._exec_session_seq}"
        self._exec_session_seq += 1
        return session_id

    def _release_exec_session(self, session_id: str) -> None:
        self._idle_exec_sessions.append(session_id)

    async def _best_effort_close_session(self, sandbox: Sandbox, session_id: str) -> None:
        try:
            await sandbox.close_session(session_id)
        except NotFoundError:
            pass
        except Exception as exc:
            self.logger.debug(
                "Best-effort session close failed for session=%s: %s",
                session_id,
                exc,
            )

    async def _best_effort_kill_stream(
        self,
        sandbox: Sandbox,
        stream_id: str,
        session_id: str,
    ) -> None:
        try:
            if hasattr(sandbox, "kill_stream"):
                await sandbox.kill_stream(stream_id, signal=9)
            else:
                await sandbox.close_session(session_id)
        except Exception as exc:
            self.logger.debug(
                "Best-effort stream termination failed for stream=%s session=%s: %s",
                stream_id,
                session_id,
                exc,
            )

    @override
    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        user: str | int | None = None,
    ) -> ExecResult:
        merged_env = self._merge_env(env)
        effective_cwd = effective_exec_cwd(cwd, self.task_env_config.workdir, self._workdir)
        callback = self._output_callback()

        if self.options.backend == "fncall":
            adapter = self._require_fncall()
            return await adapter.exec(
                command,
                cwd=effective_cwd,
                env=merged_env,
                timeout_sec=timeout_sec,
                output_callback=callback,
            )

        sandbox = self._require_sandbox()
        resolved_user = self._resolve_user(user)
        user_str = str(resolved_user) if resolved_user is not None else None
        effective_timeout = (
            float(timeout_sec)
            if timeout_sec is not None
            else float(self.options.default_exec_timeout_sec)
        )

        if callback is None:
            return await run_non_streaming_exec(
                self,
                sandbox,
                command=command,
                effective_cwd=effective_cwd,
                merged_env=merged_env,
                user_str=user_str,
                effective_timeout=effective_timeout,
            )

        return await run_streaming_exec(
            self,
            sandbox,
            command=command,
            effective_cwd=effective_cwd,
            merged_env=merged_env,
            user_str=user_str,
            effective_timeout=effective_timeout,
            callback=callback,
        )

    @override
    async def upload_file(self, source_path: Path | str, target_path: str) -> None:
        if self.options.backend == "fncall":
            await self._require_fncall().upload_file(source_path, target_path)
            return
        await upload_sandbox_file(self._require_sandbox(), source_path, target_path)

    @override
    async def download_file(self, source_path: str, target_path: Path | str) -> None:
        if self.options.backend == "fncall":
            await self._require_fncall().download_file(source_path, target_path)
            return
        await download_sandbox_file(self, self._require_sandbox(), source_path, target_path)

    async def _download_file_paginated_fallback(
        self,
        sandbox: Sandbox,
        source_path: str,
        dest: Path,
    ) -> None:
        await download_file_paginated_fallback(sandbox, source_path, dest)

    @override
    async def upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
        if self.options.backend == "fncall":
            await self._require_fncall().upload_dir(source_dir, target_dir)
            return
        await upload_sandbox_dir(self._require_sandbox(), source_dir, target_dir)

    @override
    async def download_dir(self, source_dir: str, target_dir: Path | str) -> None:
        if self.options.backend == "fncall":
            await self._require_fncall().download_dir(source_dir, target_dir)
            return
        await download_sandbox_dir(self, self._require_sandbox(), source_dir, target_dir)

    async def _download_dir_shell_fallback(self, source_dir: str, dest: Path) -> None:
        await download_dir_shell_fallback(self, source_dir, dest)

    @override
    async def reset_dirs(
        self,
        *,
        remove_dirs: Any,
        create_dirs: Any,
        chmod_dirs: Any = None,
    ) -> ExecResult:
        if self.options.backend == "fncall":
            self._require_fncall().reset_local_dirs(
                remove_dirs=[str(p) for p in remove_dirs],
                create_dirs=[str(p) for p in create_dirs],
            )
            return ExecResult(stdout="", stderr="", return_code=0)
        return await super().reset_dirs(
            remove_dirs=remove_dirs,
            create_dirs=create_dirs,
            chmod_dirs=chmod_dirs,
        )

    @override
    async def ensure_dirs(
        self,
        dirs: Any,
        *,
        chmod: bool = True,
    ) -> ExecResult | None:
        if self.options.backend == "fncall":
            dir_list = [str(p) for p in dirs]
            if not dir_list:
                return None
            self._require_fncall().ensure_local_dirs(dir_list)
            return ExecResult(stdout="", stderr="", return_code=0)
        return await super().ensure_dirs(dirs, chmod=chmod)

    @override
    async def empty_dirs(
        self,
        dirs: Any,
        *,
        chmod: bool = True,
    ) -> ExecResult | None:
        if self.options.backend == "fncall":
            dir_list = [str(p) for p in dirs]
            if not dir_list:
                return None
            self._require_fncall().empty_local_dirs(dir_list)
            return ExecResult(stdout="", stderr="", return_code=0)
        return await super().empty_dirs(dirs, chmod=chmod)

    @override
    async def is_dir(self, path: str, user: str | int | None = None) -> bool:
        if self.options.backend == "fncall":
            return await self._require_fncall().is_dir(path)
        return await stat_is_dir(self._require_sandbox(), path)

    @override
    async def is_file(self, path: str, user: str | int | None = None) -> bool:
        if self.options.backend == "fncall":
            return await self._require_fncall().is_file(path)
        return await stat_is_file(self._require_sandbox(), path)

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=0.25, min=0.25, max=2.0),
        retry=retry_if_exception(_is_transient_stratabox_error),
        reraise=True,
    )
    async def _update_network_rules_with_retry(
        self,
        sandbox: Sandbox,
        network_rules: dict[str, bool],
        custom_allowlist: list[str],
    ) -> None:
        await sandbox.update_network_rules(
            network_rules,
            custom_network_allowlist=custom_allowlist,
        )

    @override
    async def _apply_network_policy(self, network_policy: NetworkPolicy) -> None:
        sandbox = self._require_sandbox()
        network_rules, custom_allowlist = translate_network_policy(network_policy)
        await self._update_network_rules_with_retry(sandbox, network_rules, custom_allowlist)

    @override
    async def stop(self, delete: bool) -> None:
        await stop_environment(self, delete)
