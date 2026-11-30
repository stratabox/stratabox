"""ByteDance `verl` `BaseTool` / `SandboxFusion`-compatible multi-turn async sandbox adapter."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import shlex
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from stratabox import (
    BackendKind,
    InvalidArgumentError,
    NotFoundError,
    Sandbox,
    SandboxState,
    SnapshotRestoreMode,
    StrataBoxClient,
    StrataBoxError,
    StrataBoxFnCallArgs,
)

from .config import VerlSandboxConfig

SUPPORTED_TOOL_ACTIONS: tuple[str, ...] = (
    "bash",
    "exec",
    "read_file",
    "write_file",
    "apply_patch",
    "python",
)

DEFAULT_TOOL_NAME: str = "stratabox_sandbox"
DEFAULT_TOOL_DESCRIPTION: str = (
    "Execute shell commands, read/write workspace files, apply unified git patches, "
    "or run Python snippets inside an isolated StrataBox trajectory sandbox."
)


@dataclass
class _StandaloneToolResponse:
    """Standalone `verl.tools.schemas.ToolResponse`-compatible response container."""

    text: str = ""
    image: list[Any] | None = None
    video: list[Any] | None = None

    def is_empty(self) -> bool:
        return not self.text and not self.image and not self.video

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"text": self.text}
        if self.image is not None:
            out["image"] = self.image
        if self.video is not None:
            out["video"] = self.video
        return out

    def __str__(self) -> str:
        return self.text


class _StandaloneBaseTool:
    """Fallback `verl.tools.base_tool.BaseTool`-compatible base class when `verl` is not installed."""

    def __init__(self, config: dict[str, Any], tool_schema: Any = None) -> None:
        self.config: dict[str, Any] = config
        self.tool_schema: Any = tool_schema
        self.name: str = _extract_schema_name(tool_schema) or DEFAULT_TOOL_NAME

    def get_openai_tool_schema(self) -> dict[str, Any]:
        if isinstance(self.tool_schema, Mapping):
            return dict(self.tool_schema)
        if hasattr(self.tool_schema, "model_dump"):
            return dict(self.tool_schema.model_dump())
        return get_openai_tool_schema(name=self.name)


try:
    from verl.tools.base_tool import BaseTool as _DetectedBaseTool  # type: ignore[import-not-found]
    from verl.tools.schemas import (  # type: ignore[import-not-found]
        ToolResponse as _DetectedToolResponse,
    )

    HAS_VERL: bool = True
    VerlBaseToolClass: type[Any] = _DetectedBaseTool
    ToolResponse: type[Any] = _DetectedToolResponse
except ImportError:
    HAS_VERL = False
    VerlBaseToolClass = _StandaloneBaseTool
    ToolResponse = _StandaloneToolResponse


def _extract_schema_name(tool_schema: Any) -> str | None:
    if tool_schema is None:
        return None
    if isinstance(tool_schema, Mapping):
        fn = tool_schema.get("function")
        if isinstance(fn, Mapping) and isinstance(fn.get("name"), str):
            return fn["name"]
    fn_attr = getattr(tool_schema, "function", None)
    name_attr = getattr(fn_attr, "name", None)
    if isinstance(name_attr, str) and name_attr:
        return name_attr
    return None


def get_openai_tool_schema(
    name: str = DEFAULT_TOOL_NAME,
    description: str = DEFAULT_TOOL_DESCRIPTION,
) -> dict[str, Any]:
    """Build the OpenAI / ByteDance `verl` function-calling JSON schema for `StrataBoxVerlTool`."""
    clean_name = name.strip() if isinstance(name, str) and name.strip() else DEFAULT_TOOL_NAME
    return {
        "type": "function",
        "function": {
            "name": clean_name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": list(SUPPORTED_TOOL_ACTIONS),
                        "description": (
                            "Tool action to perform inside the sandbox: "
                            "'bash'/'exec' (run shell command), 'read_file' (zero-wake file read), "
                            "'write_file' (write text file), 'apply_patch' (apply unified diff), "
                            "or 'python' (run Python snippet)."
                        ),
                    },
                    "command": {
                        "type": "string",
                        "description": "Shell command string for 'bash' or 'exec'.",
                    },
                    "path": {
                        "type": "string",
                        "description": "Target file path inside the sandbox for 'read_file' or 'write_file'.",
                    },
                    "content": {
                        "type": "string",
                        "description": "UTF-8 file content to write when action='write_file'.",
                    },
                    "patch": {
                        "type": "string",
                        "description": "Unified diff patch text to apply when action='apply_patch'.",
                    },
                    "code": {
                        "type": "string",
                        "description": "Python source snippet to execute when action='python'.",
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory override (defaults to /workspace).",
                    },
                    "offset": {
                        "type": "integer",
                        "description": "Optional non-negative byte offset for action='read_file'.",
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": "Optional maximum byte count to read for action='read_file'.",
                    },
                    "timeout": {
                        "type": "number",
                        "description": "Optional command timeout in seconds.",
                    },
                },
                "required": ["action"],
            },
        },
    }


RewardCallable = Callable[..., float | Awaitable[float]]


def _normalize_patch_text(text: str) -> str:
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").strip().splitlines()]
    return "\n".join(lines)


async def _invoke_reward_fn(
    reward_fn: RewardCallable,
    patch_text: str,
    ground_truth: Any,
    instance_meta: dict[str, Any],
) -> float:
    sig = inspect.signature(reward_fn)
    positional = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    if has_varargs or len(positional) >= 3:
        raw = reward_fn(patch_text, ground_truth, instance_meta)
    elif len(positional) == 2:
        raw = reward_fn(patch_text, ground_truth)
    else:
        raw = reward_fn(patch_text)

    if inspect.isawaitable(raw):
        return float(await raw)
    return float(raw)


def _score_patch_against_ground_truth(patch_text: str, ground_truth: Any) -> float:
    if ground_truth is None:
        return 1.0 if bool(patch_text.strip()) else 0.0

    if isinstance(ground_truth, str):
        norm_patch = _normalize_patch_text(patch_text)
        norm_gt = _normalize_patch_text(ground_truth)
        return 1.0 if (norm_patch and norm_patch == norm_gt) else 0.0

    if isinstance(ground_truth, Mapping):
        if "expected_patch" in ground_truth and ground_truth["expected_patch"] is not None:
            norm_patch = _normalize_patch_text(patch_text)
            norm_gt = _normalize_patch_text(str(ground_truth["expected_patch"]))
            if not norm_patch or norm_patch != norm_gt:
                return 0.0
        forbidden = ground_truth.get("must_not_contain") or ()
        for item in forbidden:
            if str(item) in patch_text:
                return 0.0
        required = list(ground_truth.get("must_contain") or ())
        if required:
            if not patch_text.strip():
                return 0.0
            hits = sum(1 for token in required if str(token) in patch_text)
            return float(hits) / float(len(required))
        return 1.0 if bool(patch_text.strip()) else 0.0

    return 1.0 if bool(patch_text.strip()) else 0.0


@dataclass
class TrajectoryInstance:
    """Live per-trajectory sandbox handle and step metadata."""

    instance_id: str
    sandbox: Sandbox | None
    reward_patch_path: str
    workdir: str
    ground_truth: Any = None
    reward_fn: RewardCallable | None = None
    reward_cmd: str | None = None
    parent_instance_id: str | None = None
    step_count: int = 0
    last_patch: str = ""
    last_reward: float = 0.0
    last_reward_zero_wake: bool = False
    fncall_files: dict[str, bytes] = field(default_factory=dict)


class StrataBoxVerlTool(VerlBaseToolClass):  # type: ignore[misc]
    """Official StrataBox multi-turn RL tool adapter for ByteDance `verl` (`BaseTool`).

    Works both inside a full `verl` + Ray training cluster and standalone without
    `verl` or `ray` installed at import time.
    """

    def __init__(
        self,
        config: VerlSandboxConfig | Mapping[str, Any] | None = None,
        tool_schema: Any = None,
        *,
        client: StrataBoxClient | None = None,
        reward_fn: RewardCallable | None = None,
        semaphore: asyncio.Semaphore | None = None,
    ) -> None:
        self.verl_config: VerlSandboxConfig = VerlSandboxConfig.from_dict(config)
        resolved_schema = (
            tool_schema
            if tool_schema is not None
            else get_openai_tool_schema(name=DEFAULT_TOOL_NAME)
        )
        super().__init__(self.verl_config.to_dict(), resolved_schema)
        if not hasattr(self, "name") or not getattr(self, "name", None):
            self.name = _extract_schema_name(resolved_schema) or DEFAULT_TOOL_NAME

        self._owns_client: bool = client is None
        self._client: StrataBoxClient = (
            client
            if client is not None
            else StrataBoxClient(
                endpoint=self.verl_config.endpoint,
                token=self.verl_config.api_key,
                timeout=max(
                    self.verl_config.exec_timeout_secs,
                    self.verl_config.create_timeout_secs,
                ),
                max_connections=max(256, self.verl_config.max_concurrency * 2),
                max_keepalive_connections=max(64, self.verl_config.max_concurrency),
            )
        )
        self._default_reward_fn: RewardCallable | None = reward_fn
        self._semaphore: asyncio.Semaphore = (
            semaphore
            if semaphore is not None
            else asyncio.Semaphore(self.verl_config.max_concurrency)
        )
        self._instances: dict[str, TrajectoryInstance] = {}
        self._in_flight: int = 0
        self.peak_in_flight: int = 0

    @property
    def client(self) -> StrataBoxClient:
        return self._client

    @property
    def active_instance_ids(self) -> list[str]:
        return list(self._instances.keys())

    @property
    def active_count(self) -> int:
        return len(self._instances)

    def get_instance(self, instance_id: str) -> TrajectoryInstance:
        inst = self._instances.get(instance_id)
        if inst is None:
            raise KeyError(f"unknown or already-released trajectory instance_id {instance_id!r}")
        return inst

    def get_openai_tool_schema(self) -> dict[str, Any]:
        if isinstance(self.tool_schema, Mapping):
            return dict(self.tool_schema)
        if hasattr(self.tool_schema, "model_dump"):
            return dict(self.tool_schema.model_dump())
        return get_openai_tool_schema(name=getattr(self, "name", DEFAULT_TOOL_NAME))

    @contextlib.asynccontextmanager
    async def _bounded_slot(self) -> Any:
        async with self._semaphore:
            self._in_flight += 1
            if self._in_flight > self.peak_in_flight:
                self.peak_in_flight = self._in_flight
            try:
                yield
            finally:
                self._in_flight -= 1

    async def __aenter__(self) -> StrataBoxVerlTool:
        await self._client.open()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Release all remaining trajectory sandboxes and close owned `StrataBoxClient`."""
        remaining = list(self._instances.keys())
        if remaining:
            await asyncio.gather(
                *(self.release(iid) for iid in remaining),
                return_exceptions=True,
            )
        if self._owns_client:
            await self._client.close()

    async def create(
        self,
        instance_id: str | None = None,
        ground_truth: Any = None,
        **kwargs: Any,
    ) -> tuple[str, Any]:
        """Provision a new StrataBox sandbox trajectory (`verl.tools.base_tool.BaseTool.create`)."""
        merged_kwargs: dict[str, Any] = {}
        nested = kwargs.get("create_kwargs")
        if isinstance(nested, Mapping):
            merged_kwargs.update(nested)
        for k, v in kwargs.items():
            if k != "create_kwargs":
                merged_kwargs[k] = v

        if ground_truth is None and "ground_truth" in merged_kwargs:
            ground_truth = merged_kwargs["ground_truth"]

        effective_backend = BackendKind.from_code(
            merged_kwargs.get("backend") or self.verl_config.backend
        )
        reward_patch_path = str(
            merged_kwargs.get("reward_patch_path") or self.verl_config.reward_patch_path
        )
        workdir = str(merged_kwargs.get("workdir") or self.verl_config.workdir)
        reward_fn: RewardCallable | None = merged_kwargs.get("reward_fn", self._default_reward_fn)
        reward_cmd: str | None = merged_kwargs.get("reward_cmd")
        initial_files: Mapping[str, str | bytes] | None = merged_kwargs.get("files")

        async with self._bounded_slot():
            if effective_backend == BackendKind.FNCALL:
                resolved_id = (
                    instance_id.strip()
                    if isinstance(instance_id, str) and instance_id.strip()
                    else f"fncall-{uuid.uuid4().hex}"
                )
                seed_files: dict[str, bytes] = {}
                if initial_files:
                    for fpath, content in initial_files.items():
                        seed_files[str(fpath)] = (
                            content.encode("utf-8") if isinstance(content, str) else bytes(content)
                        )
                inst = TrajectoryInstance(
                    instance_id=resolved_id,
                    sandbox=None,
                    reward_patch_path=reward_patch_path,
                    workdir=workdir,
                    ground_truth=ground_truth,
                    reward_fn=reward_fn,
                    reward_cmd=reward_cmd,
                    fncall_files=seed_files,
                )
                self._instances[resolved_id] = inst
                return resolved_id, ToolResponse(text=f"Initialized FnCall trajectory {resolved_id}")

            run_args = self.verl_config.to_sandbox_run_args(
                backend=effective_backend.value,
                base_layer=merged_kwargs.get("base_layer"),
                workspace_layers=merged_kwargs.get("workspace_layers"),
                toolkit_layers=merged_kwargs.get("toolkit_layers"),
                memory_limit_mb=merged_kwargs.get("memory_limit_mb"),
                cpu_cores_limit=merged_kwargs.get("cpu_cores_limit"),
                gpu_mode=merged_kwargs.get("gpu_mode"),
                gpu_count=merged_kwargs.get("gpu_count"),
                knowledge_cutoff=merged_kwargs.get("knowledge_cutoff"),
                blocked_repos=merged_kwargs.get("blocked_repos"),
                idle_auto_pause_ms=merged_kwargs.get("idle_auto_pause_ms"),
                project_id=merged_kwargs.get("project_id"),
                task_id=merged_kwargs.get("task_id") or instance_id,
                extra_env=merged_kwargs.get("env"),
            )
            create_timeout = float(
                merged_kwargs.get("create_timeout_secs") or self.verl_config.create_timeout_secs
            )
            sbx = await self._client.create_sandbox(run_args, timeout=create_timeout)
            resolved_id = (
                instance_id.strip()
                if isinstance(instance_id, str) and instance_id.strip()
                else sbx.id
            )
            if resolved_id in self._instances:
                await self._release_unlocked(resolved_id)

            if initial_files:
                await sbx.write_files(initial_files)

            inst = TrajectoryInstance(
                instance_id=resolved_id,
                sandbox=sbx,
                reward_patch_path=reward_patch_path,
                workdir=workdir,
                ground_truth=ground_truth,
                reward_fn=reward_fn,
                reward_cmd=reward_cmd,
            )
            self._instances[resolved_id] = inst
            return (
                resolved_id,
                ToolResponse(text=f"Sandbox {sbx.id} ready (backend={sbx.backend.value})"),
            )

    async def execute(
        self,
        instance_id: str,
        parameters: Mapping[str, Any] | str,
        **kwargs: Any,
    ) -> tuple[Any, float, dict[str, Any]]:
        """Execute a single multi-turn agent tool action (`bash`/`exec`, `read_file`, `write_file`, `apply_patch`, `python`)."""
        inst = self._instances.get(instance_id)
        if inst is None:
            return (
                ToolResponse(text=f"[error] unknown instance_id: {instance_id}"),
                0.0,
                {"error": "instance_not_found", "instance_id": instance_id},
            )

        if isinstance(parameters, str):
            try:
                parsed_params = json.loads(parameters)
            except ValueError as exc:
                return (
                    ToolResponse(text=f"[error] malformed JSON tool arguments: {exc}"),
                    0.0,
                    {"error": "invalid_json", "instance_id": instance_id},
                )
            if not isinstance(parsed_params, Mapping):
                return (
                    ToolResponse(text="[error] tool parameters must decode to a JSON object"),
                    0.0,
                    {"error": "invalid_parameters", "instance_id": instance_id},
                )
            params: Mapping[str, Any] = parsed_params
        elif isinstance(parameters, Mapping):
            params = parameters
        else:
            return (
                ToolResponse(text=f"[error] unsupported parameters type: {type(parameters).__name__}"),
                0.0,
                {"error": "invalid_parameters", "instance_id": instance_id},
            )

        action_raw = str(params.get("action") or "").strip().lower()
        if not action_raw:
            if "command" in params or "cmd" in params:
                action_raw = "bash"
            elif "patch" in params or "diff" in params:
                action_raw = "apply_patch"
            elif "code" in params:
                action_raw = "python"
            elif "path" in params and "content" in params:
                action_raw = "write_file"
            elif "path" in params:
                action_raw = "read_file"

        if action_raw not in SUPPORTED_TOOL_ACTIONS:
            return (
                ToolResponse(
                    text=(
                        f"[error] unsupported action {action_raw!r}; "
                        f"expected one of {list(SUPPORTED_TOOL_ACTIONS)}"
                    )
                ),
                0.0,
                {"error": "unsupported_action", "action": action_raw},
            )

        step_reward = float(kwargs.get("step_reward", 0.0))
        timeout = float(params.get("timeout") or self.verl_config.exec_timeout_secs)
        cwd = str(params.get("cwd") or inst.workdir)

        async with self._bounded_slot():
            inst.step_count += 1
            step_seq = inst.step_count
            try:
                if inst.sandbox is None:
                    return await self._execute_fncall_step(
                        inst, action_raw, params, timeout=timeout, step_reward=step_reward
                    )

                sbx = inst.sandbox
                was_paused = sbx.state == SandboxState.PAUSED

                if action_raw in ("bash", "exec"):
                    cmd = str(params.get("command") if "command" in params else params.get("cmd", ""))
                    if not cmd.strip():
                        return (
                            ToolResponse(text="[error] 'command' is required for bash/exec action"),
                            0.0,
                            {"action": action_raw, "error": "missing_command", "step_seq": step_seq},
                        )
                    res = await sbx.run_shell(
                        cmd,
                        cwd=cwd,
                        timeout=timeout,
                        rollout_id=inst.instance_id,
                        step_seq=step_seq,
                    )
                    formatted = _format_exec_output(res.stdout, res.stderr, res.exit_code, res.truncated)
                    metrics = {
                        "action": action_raw,
                        "exit_code": res.exit_code,
                        "duration_ms": res.duration_ms,
                        "truncated": res.truncated,
                        "auto_resumed": res.auto_resumed,
                        "zero_wake": False,
                        "sandbox_id": sbx.id,
                        "sandbox_state": sbx.state.value,
                        "step_seq": step_seq,
                    }
                    return ToolResponse(text=formatted), step_reward, metrics

                if action_raw == "read_file":
                    fpath = str(params.get("path") or "").strip()
                    if not fpath:
                        return (
                            ToolResponse(text="[error] 'path' is required for read_file action"),
                            0.0,
                            {"action": action_raw, "error": "missing_path", "step_seq": step_seq},
                        )
                    raw_offset = params.get("offset")
                    raw_max = params.get("max_bytes")
                    raw_bytes = await sbx.read_file(
                        fpath,
                        offset=int(raw_offset) if raw_offset is not None else None,
                        max_bytes=int(raw_max) if raw_max is not None else None,
                    )
                    zero_wake = was_paused and (sbx.state == SandboxState.PAUSED)
                    text = raw_bytes.decode("utf-8", errors="replace")
                    metrics = {
                        "action": "read_file",
                        "path": fpath,
                        "bytes_read": len(raw_bytes),
                        "zero_wake": zero_wake,
                        "sandbox_id": sbx.id,
                        "sandbox_state": sbx.state.value,
                        "step_seq": step_seq,
                    }
                    return ToolResponse(text=text), step_reward, metrics

                if action_raw == "write_file":
                    fpath = str(params.get("path") or "").strip()
                    if not fpath:
                        return (
                            ToolResponse(text="[error] 'path' is required for write_file action"),
                            0.0,
                            {"action": action_raw, "error": "missing_path", "step_seq": step_seq},
                        )
                    content = params.get("content", "")
                    raw_mode = params.get("mode")
                    wr = await sbx.write_file(
                        fpath,
                        content if isinstance(content, (bytes, str)) else str(content),
                        mode=int(raw_mode) if raw_mode is not None else None,
                        create_dirs=True,
                        append=bool(params.get("append", False)),
                        timeout=timeout,
                    )
                    zero_wake = was_paused and (sbx.state == SandboxState.PAUSED)
                    metrics = {
                        "action": "write_file",
                        "path": wr.path,
                        "bytes_written": wr.bytes_written,
                        "zero_wake": zero_wake,
                        "sandbox_id": sbx.id,
                        "sandbox_state": sbx.state.value,
                        "step_seq": step_seq,
                    }
                    return (
                        ToolResponse(text=f"Wrote {wr.bytes_written} bytes to {wr.path}"),
                        step_reward,
                        metrics,
                    )

                if action_raw == "apply_patch":
                    patch_body = str(
                        params.get("patch") if "patch" in params else params.get("diff", "")
                    )
                    if not patch_body.strip():
                        return (
                            ToolResponse(text="[error] 'patch' is required for apply_patch action"),
                            0.0,
                            {"action": "apply_patch", "error": "missing_patch", "step_seq": step_seq},
                        )
                    if not patch_body.endswith("\n"):
                        patch_body += "\n"
                    apply_cmd = (
                        "git apply --whitespace=nowarn - 2>&1 || patch -p1 --batch --forward"
                    )
                    res = await sbx.run_shell(
                        apply_cmd,
                        cwd=cwd,
                        stdin=patch_body,
                        timeout=timeout,
                        rollout_id=inst.instance_id,
                        step_seq=step_seq,
                    )
                    if res.ok and bool(params.get("save_to_reward_patch", True)):
                        await sbx.write_file(inst.reward_patch_path, patch_body, create_dirs=True)
                    formatted = _format_exec_output(
                        res.stdout or ("Patch applied successfully." if res.ok else ""),
                        res.stderr,
                        res.exit_code,
                        res.truncated,
                    )
                    metrics = {
                        "action": "apply_patch",
                        "exit_code": res.exit_code,
                        "duration_ms": res.duration_ms,
                        "auto_resumed": res.auto_resumed,
                        "zero_wake": False,
                        "sandbox_id": sbx.id,
                        "sandbox_state": sbx.state.value,
                        "step_seq": step_seq,
                    }
                    return ToolResponse(text=formatted), step_reward, metrics

                # action_raw == "python"
                code = str(params.get("code") or "")
                if not code.strip():
                    return (
                        ToolResponse(text="[error] 'code' is required for python action"),
                        0.0,
                        {"action": "python", "error": "missing_code", "step_seq": step_seq},
                    )
                py_bin = shlex.quote(str(params.get("python_bin") or "python3"))
                res = await sbx.run_shell(
                    f"{py_bin} -",
                    cwd=cwd,
                    stdin=code,
                    timeout=timeout,
                    rollout_id=inst.instance_id,
                    step_seq=step_seq,
                )
                formatted = _format_exec_output(res.stdout, res.stderr, res.exit_code, res.truncated)
                metrics = {
                    "action": "python",
                    "exit_code": res.exit_code,
                    "duration_ms": res.duration_ms,
                    "truncated": res.truncated,
                    "auto_resumed": res.auto_resumed,
                    "zero_wake": False,
                    "sandbox_id": sbx.id,
                    "sandbox_state": sbx.state.value,
                    "step_seq": step_seq,
                }
                return ToolResponse(text=formatted), step_reward, metrics
            except StrataBoxError as exc:
                return (
                    ToolResponse(text=f"[sandbox_error:{exc.code.value}] {exc.message}"),
                    0.0,
                    {
                        "action": action_raw,
                        "error": exc.code.value,
                        "status_code": exc.status_code,
                        "step_seq": step_seq,
                    },
                )

    async def _execute_fncall_step(
        self,
        inst: TrajectoryInstance,
        action: str,
        params: Mapping[str, Any],
        *,
        timeout: float,
        step_reward: float,
    ) -> tuple[Any, float, dict[str, Any]]:
        if action == "read_file":
            fpath = str(params.get("path") or "").lstrip("/")
            raw = inst.fncall_files.get(fpath) or inst.fncall_files.get("/" + fpath)
            if raw is None:
                return (
                    ToolResponse(text=f"[sandbox_error:NOT_FOUND] file {fpath} not found"),
                    0.0,
                    {"action": "read_file", "error": "NOT_FOUND", "zero_wake": True},
                )
            return (
                ToolResponse(text=raw.decode("utf-8", errors="replace")),
                step_reward,
                {"action": "read_file", "bytes_read": len(raw), "zero_wake": True},
            )
        if action == "write_file":
            fpath = str(params.get("path") or "").lstrip("/")
            content = params.get("content", "")
            raw_bytes = content.encode("utf-8") if isinstance(content, str) else bytes(content)
            inst.fncall_files[fpath] = raw_bytes
            return (
                ToolResponse(text=f"Wrote {len(raw_bytes)} bytes to /{fpath}"),
                step_reward,
                {"action": "write_file", "bytes_written": len(raw_bytes), "zero_wake": True},
            )

        code = (
            str(params.get("code") or "")
            if action == "python"
            else str(params.get("command") or params.get("cmd") or "")
        )
        lang = "python" if action == "python" else "bash"
        fn_args = StrataBoxFnCallArgs(
            language=lang,
            code=code,
            files=dict(inst.fncall_files),
            use_warm_python=(lang == "python"),
            gpu_mode=self.verl_config.gpu_mode,
            env=dict(self.verl_config.env),
            return_workspace_files=True,
        )
        res = await self._client.run_fncall(fn_args, timeout=timeout)
        inst.fncall_files.update(res.output_files)
        formatted = _format_exec_output(res.stdout, res.stderr, res.exit_code, res.truncated)
        return (
            ToolResponse(text=formatted),
            step_reward,
            {
                "action": action,
                "exit_code": res.exit_code,
                "duration_ms": res.duration_ms,
                "warm_hit": res.warm_hit,
                "zero_wake": False,
            },
        )

    async def extract_reward_patch(
        self,
        instance_id: str,
        *,
        reward_patch_path: str | None = None,
        use_raw_stream: bool | None = None,
        direct_edge: bool = False,
    ) -> tuple[str, bool]:
        """Read `/workspace/patch.diff` at **zero-wake cost** on auto-paused containers.

        Returns `(patch_text, zero_wake)` where `zero_wake` is `True` when the sandbox was
        `PAUSED` prior to extraction and remained `PAUSED` without unfreezing its cgroup.
        """
        inst = self.get_instance(instance_id)
        target_path = reward_patch_path or inst.reward_patch_path

        if inst.sandbox is None:
            rel = target_path.lstrip("/")
            raw = inst.fncall_files.get(rel) or inst.fncall_files.get(target_path) or b""
            return raw.decode("utf-8", errors="replace"), True

        sbx = inst.sandbox
        was_paused = sbx.state == SandboxState.PAUSED
        stream_mode = (
            self.verl_config.use_raw_stream_for_reward
            if use_raw_stream is None
            else bool(use_raw_stream)
        )
        try:
            if stream_mode:
                buf = bytearray()
                async for chunk in sbx.download_file_stream(target_path, direct_edge=direct_edge):
                    buf.extend(chunk)
                raw_bytes = bytes(buf)
            else:
                raw_bytes = await sbx.read_file(target_path)
        except NotFoundError:
            raw_bytes = b""

        zero_wake = was_paused and (sbx.state == SandboxState.PAUSED)
        patch_text = raw_bytes.decode("utf-8", errors="replace")
        inst.last_patch = patch_text
        inst.last_reward_zero_wake = zero_wake
        return patch_text, zero_wake

    async def calc_reward(self, instance_id: str, **kwargs: Any) -> float:
        """Compute trajectory terminal reward, reading `/workspace/patch.diff` at zero-wake cost on paused containers."""
        inst = self._instances.get(instance_id)
        if inst is None:
            raise KeyError(f"unknown or already-released trajectory instance_id {instance_id!r}")

        reward_patch_path: str | None = kwargs.get("reward_patch_path")
        use_raw_stream: bool | None = kwargs.get("use_raw_stream")
        direct_edge: bool = bool(kwargs.get("direct_edge", False))
        reward_fn: RewardCallable | None = (
            kwargs.get("reward_fn") or inst.reward_fn or self._default_reward_fn
        )
        reward_cmd: str | None = kwargs.get("reward_cmd") or inst.reward_cmd
        ground_truth = kwargs.get("ground_truth", inst.ground_truth)

        async with self._bounded_slot():
            if reward_cmd is not None and inst.sandbox is not None:
                exec_res = await inst.sandbox.run_shell(
                    reward_cmd,
                    cwd=inst.workdir,
                    timeout=float(kwargs.get("timeout") or self.verl_config.exec_timeout_secs),
                )
                score = 1.0 if exec_res.ok else 0.0
                inst.last_reward = score
                inst.last_reward_zero_wake = False
                return score

            patch_text, zero_wake = await self.extract_reward_patch(
                instance_id,
                reward_patch_path=reward_patch_path,
                use_raw_stream=use_raw_stream,
                direct_edge=direct_edge,
            )
            if reward_fn is not None:
                meta = {
                    "instance_id": instance_id,
                    "sandbox_id": inst.sandbox.id if inst.sandbox is not None else None,
                    "zero_wake": zero_wake,
                    "step_count": inst.step_count,
                }
                score = await _invoke_reward_fn(reward_fn, patch_text, ground_truth, meta)
            else:
                score = _score_patch_against_ground_truth(patch_text, ground_truth)

            inst.last_reward = float(score)
            return inst.last_reward

    async def branch_trajectory(
        self,
        instance_id: str,
        count: int = 8,
        *,
        restore_mode: SnapshotRestoreMode | str = SnapshotRestoreMode.AUTO,
        ttl_secs: int | None = None,
        auto_pause_idle_secs: int | None = None,
        labels: Mapping[str, str] | None = None,
        instance_ids: Sequence[str] | None = None,
    ) -> list[str]:
        """Fork `count` parallel live trajectories from `instance_id` via `await sandbox.fork(count=count)`."""
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise InvalidArgumentError(f"count must be >= 1, got {count!r}")
        if instance_ids is not None and len(instance_ids) != count:
            raise InvalidArgumentError(
                f"len(instance_ids) ({len(instance_ids)}) must match count ({count})"
            )

        parent = self.get_instance(instance_id)
        if parent.sandbox is None:
            raise InvalidArgumentError(
                "branch_trajectory requires a stateful sandbox backend ('container', 'microvm', or 'fullvm')"
            )

        async with self._bounded_slot():
            fork_group = await parent.sandbox.fork(
                count=count,
                restore_mode=restore_mode,
                ttl_secs=ttl_secs,
                auto_pause_idle_secs=auto_pause_idle_secs,
                labels=labels,
                timeout=self.verl_config.create_timeout_secs,
            )
            child_ids: list[str] = []
            for idx, child_sbx in enumerate(fork_group):
                cid = (
                    str(instance_ids[idx]).strip()
                    if instance_ids is not None
                    else child_sbx.id
                )
                if cid in self._instances and self._instances[cid].sandbox is not child_sbx:
                    await self._release_unlocked(cid)
                self._instances[cid] = TrajectoryInstance(
                    instance_id=cid,
                    sandbox=child_sbx,
                    reward_patch_path=parent.reward_patch_path,
                    workdir=parent.workdir,
                    ground_truth=parent.ground_truth,
                    reward_fn=parent.reward_fn,
                    reward_cmd=parent.reward_cmd,
                    parent_instance_id=instance_id,
                    step_count=parent.step_count,
                )
                child_ids.append(cid)
            return child_ids

    async def _release_unlocked(self, instance_id: str) -> None:
        inst = self._instances.pop(instance_id, None)
        if inst is None or inst.sandbox is None:
            return
        with contextlib.suppress(NotFoundError):
            await inst.sandbox.stop()

    async def release(self, instance_id: str, **kwargs: Any) -> None:
        """Stop and clean up the StrataBox sandbox backing `instance_id` (`BaseTool.release`)."""
        inst = self._instances.pop(instance_id, None)
        if inst is None or inst.sandbox is None:
            return
        async with self._bounded_slot():
            with contextlib.suppress(NotFoundError):
                await inst.sandbox.stop()


def _format_exec_output(stdout: str, stderr: str, exit_code: int, truncated: bool) -> str:
    parts: list[str] = []
    if stdout:
        parts.append(stdout.rstrip("\n"))
    if stderr:
        parts.append(f"[stderr]\n{stderr.rstrip()}")
    if truncated:
        parts.append("[output truncated]")
    parts.append(f"[exit_code={exit_code}]")
    return "\n".join(parts)
