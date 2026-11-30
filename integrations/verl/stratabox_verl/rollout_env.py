"""High-concurrency async RL batch rollout environment (`StrataBoxRolloutEnv`) and Ray worker (`StrataBoxRayWorker`)."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Mapping, Sequence
from types import TracebackType
from typing import Any

from stratabox import (
    InvalidArgumentError,
    SnapshotRestoreMode,
    StrataBoxClient,
)

from .config import VerlSandboxConfig
from .tool import (
    DEFAULT_TOOL_NAME,
    RewardCallable,
    StrataBoxVerlTool,
    TrajectoryInstance,
    get_openai_tool_schema,
)

try:
    import ray as _detected_ray  # type: ignore[import-not-found]

    HAS_RAY: bool = True
except ImportError:
    _detected_ray = None
    HAS_RAY = False


class StrataBoxRolloutEnv:
    """High-concurrency async batch rollout manager for OpenRLHF, slime, and ByteDance `verl`.

    All batch lifecycle operations (`reset_batch`, `step_batch`, `evaluate_batch`,
    `branch_trajectory`, `close_batch`) are bounded by `asyncio.Semaphore(config.max_concurrency)`
    so a single rollout worker cleanly drives 100–1,000+ concurrent RL trajectories.
    """

    def __init__(
        self,
        config: VerlSandboxConfig | Mapping[str, Any] | None = None,
        *,
        client: StrataBoxClient | None = None,
        reward_fn: RewardCallable | None = None,
    ) -> None:
        self.config: VerlSandboxConfig = VerlSandboxConfig.from_dict(config)
        self._semaphore: asyncio.Semaphore = asyncio.Semaphore(self.config.max_concurrency)
        self.tool: StrataBoxVerlTool = StrataBoxVerlTool(
            self.config,
            client=client,
            reward_fn=reward_fn,
            semaphore=self._semaphore,
        )

    @property
    def max_concurrency(self) -> int:
        return self.config.max_concurrency

    @property
    def active_instance_ids(self) -> list[str]:
        return self.tool.active_instance_ids

    @property
    def active_count(self) -> int:
        return self.tool.active_count

    @property
    def peak_in_flight(self) -> int:
        return self.tool.peak_in_flight

    def get_instance(self, instance_id: str) -> TrajectoryInstance:
        return self.tool.get_instance(instance_id)

    def get_openai_tool_schema(self, name: str = DEFAULT_TOOL_NAME) -> dict[str, Any]:
        return get_openai_tool_schema(name=name)

    async def __aenter__(self) -> StrataBoxRolloutEnv:
        await self.tool.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close all active trajectories and release underlying HTTP connection pools."""
        await self.tool.aclose()

    async def reset_batch(
        self,
        batch_specs: Sequence[Mapping[str, Any]] | int,
        *,
        cleanup_on_error: bool = True,
        **shared_kwargs: Any,
    ) -> list[tuple[str, Any]]:
        """Provision a batch of RL trajectories concurrently under `Semaphore(max_concurrency)`.

        `batch_specs` may be an integer count `N` (homogeneous batch) or a sequence of per-sample
        dictionaries (`instance_id`, `ground_truth`, `knowledge_cutoff`, `blocked_repos`,
        `gpu_mode`, `workspace_layers`, `files`, etc.).
        """
        specs_list: list[dict[str, Any]]
        if isinstance(batch_specs, int) and not isinstance(batch_specs, bool):
            if batch_specs < 0:
                raise InvalidArgumentError(f"batch_specs count must be >= 0, got {batch_specs!r}")
            specs_list = [dict(shared_kwargs) for _ in range(batch_specs)]
        elif isinstance(batch_specs, Sequence) and not isinstance(
            batch_specs, (str, bytes, bytearray)
        ):
            specs_list = []
            for idx, item in enumerate(batch_specs):
                if not isinstance(item, Mapping):
                    raise InvalidArgumentError(
                        f"batch_specs[{idx}] must be a Mapping, got {type(item).__name__}"
                    )
                merged = dict(shared_kwargs)
                merged.update(item)
                specs_list.append(merged)
        else:
            raise InvalidArgumentError(
                "batch_specs must be a non-negative integer count or Sequence[Mapping]; "
                f"got {type(batch_specs).__name__}"
            )

        if not specs_list:
            return []

        created_ids: list[str] = []

        async def _spawn_one(spec: dict[str, Any]) -> tuple[str, Any]:
            iid = spec.pop("instance_id", None)
            gt = spec.pop("ground_truth", None)
            out_id, resp = await self.tool.create(instance_id=iid, ground_truth=gt, **spec)
            created_ids.append(out_id)
            return out_id, resp

        results = await asyncio.gather(
            *(_spawn_one(spec) for spec in specs_list),
            return_exceptions=True,
        )
        first_err = next((r for r in results if isinstance(r, BaseException)), None)
        if first_err is not None:
            if cleanup_on_error and created_ids:
                with contextlib.suppress(Exception):
                    await self.close_batch(created_ids)
            raise first_err

        return [r for r in results if not isinstance(r, BaseException)]  # type: ignore[misc]

    async def step_batch(
        self,
        actions: Sequence[tuple[str, Mapping[str, Any] | str]],
        **kwargs: Any,
    ) -> list[tuple[Any, float, dict[str, Any]]]:
        """Execute multi-turn tool actions across `(instance_id, parameters)` pairs concurrently."""
        if not actions:
            return []
        coros = [
            self.tool.execute(instance_id, parameters, **kwargs)
            for instance_id, parameters in actions
        ]
        return list(await asyncio.gather(*coros))

    async def evaluate_batch(
        self,
        instance_ids: Sequence[str],
        **kwargs: Any,
    ) -> list[float]:
        """Evaluate terminal rewards across `instance_ids` concurrently (zero-wake on paused containers)."""
        if not instance_ids:
            return []
        coros = [self.tool.calc_reward(instance_id, **kwargs) for instance_id in instance_ids]
        return list(await asyncio.gather(*coros))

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
        """Branch `instance_id` into `count` live trajectories via `await sandbox.fork(count=count)`.

        Designed for Tree-of-Thought, MCTS, and Step-level GRPO branching: each returned
        `instance_id` owns a live forked StrataBox sandbox with cloned memory and filesystem state,
        ready for immediate parallel `step_batch` and `evaluate_batch` rollouts.
        """
        return await self.tool.branch_trajectory(
            instance_id,
            count=count,
            restore_mode=restore_mode,
            ttl_secs=ttl_secs,
            auto_pause_idle_secs=auto_pause_idle_secs,
            labels=labels,
            instance_ids=instance_ids,
        )

    async def close_batch(self, instance_ids: Sequence[str] | None = None) -> None:
        """Release specified `instance_ids` (or all active trajectories when `instance_ids=None`)."""
        targets = (
            list(self.tool.active_instance_ids)
            if instance_ids is None
            else [str(i) for i in instance_ids]
        )
        if not targets:
            return
        await asyncio.gather(
            *(self.tool.release(iid) for iid in targets),
            return_exceptions=True,
        )


class StrataBoxRayWorker:
    """`@ray.remote`-compatible async rollout actor wrapping `StrataBoxRolloutEnv`.

    Can be instantiated directly in standard `asyncio` processes/tests or turned into a
    distributed Ray actor class via `StrataBoxRayWorker.as_ray_actor(**ray_options)`.
    """

    def __init__(
        self,
        config: VerlSandboxConfig | Mapping[str, Any] | None = None,
        *,
        client: StrataBoxClient | None = None,
        reward_fn: RewardCallable | None = None,
    ) -> None:
        self.env: StrataBoxRolloutEnv = StrataBoxRolloutEnv(
            config,
            client=client,
            reward_fn=reward_fn,
        )

    async def reset_batch(
        self,
        batch_specs: Sequence[Mapping[str, Any]] | int,
        **kwargs: Any,
    ) -> list[tuple[str, dict[str, Any]]]:
        """Reset a trajectory batch and return Ray-serializable `(instance_id, response_dict)` tuples."""
        pairs = await self.env.reset_batch(batch_specs, **kwargs)
        out: list[tuple[str, dict[str, Any]]] = []
        for iid, resp in pairs:
            if hasattr(resp, "to_dict"):
                out.append((iid, resp.to_dict()))
            elif hasattr(resp, "model_dump"):
                out.append((iid, dict(resp.model_dump())))
            else:
                out.append((iid, {"text": str(resp)}))
        return out

    async def step_batch(
        self,
        actions: Sequence[tuple[str, Mapping[str, Any] | str]],
        **kwargs: Any,
    ) -> list[tuple[dict[str, Any], float, dict[str, Any]]]:
        """Step a batch of trajectories and return Ray-serializable `(response_dict, reward, metrics)` tuples."""
        raw_results = await self.env.step_batch(actions, **kwargs)
        serialized: list[tuple[dict[str, Any], float, dict[str, Any]]] = []
        for resp, reward, metrics in raw_results:
            if hasattr(resp, "to_dict"):
                resp_doc = resp.to_dict()
            elif hasattr(resp, "model_dump"):
                resp_doc = dict(resp.model_dump())
            else:
                resp_doc = {"text": str(resp)}
            serialized.append((resp_doc, reward, metrics))
        return serialized

    async def evaluate_batch(self, instance_ids: Sequence[str], **kwargs: Any) -> list[float]:
        return await self.env.evaluate_batch(instance_ids, **kwargs)

    async def branch_trajectory(
        self,
        instance_id: str,
        count: int = 8,
        **kwargs: Any,
    ) -> list[str]:
        return await self.env.branch_trajectory(instance_id, count=count, **kwargs)

    async def close_batch(self, instance_ids: Sequence[str] | None = None) -> None:
        await self.env.close_batch(instance_ids)

    async def get_stats(self) -> dict[str, Any]:
        return {
            "active_count": self.env.active_count,
            "peak_in_flight": self.env.peak_in_flight,
            "max_concurrency": self.env.max_concurrency,
            "endpoint": self.env.config.endpoint,
            "backend": self.env.config.backend,
        }

    async def shutdown(self) -> None:
        await self.env.aclose()

    @classmethod
    def as_ray_actor(
        cls,
        *,
        _ray_module: Any = None,
        **ray_options: Any,
    ) -> Any:
        """Decorate `StrataBoxRayWorker` with `@ray.remote(**ray_options)` for Ray actor pools."""
        ray_mod = _ray_module if _ray_module is not None else _detected_ray
        if ray_mod is None:
            raise ImportError(
                "Ray is not installed; install `ray>=2.10.0` (`pip install stratabox-verl[ray]`) "
                "to spawn distributed StrataBoxRayWorker actors."
            )
        effective_opts = dict(ray_options)
        effective_opts.setdefault("max_concurrency", 256)
        return ray_mod.remote(**effective_opts)(cls)


def create_ray_rollout_workers(
    config: VerlSandboxConfig | Mapping[str, Any] | None = None,
    *,
    num_workers: int = 4,
    _ray_module: Any = None,
    **ray_options: Any,
) -> list[Any]:
    """Instantiate `num_workers` distributed `@ray.remote` `StrataBoxRayWorker` actors."""
    if isinstance(num_workers, bool) or not isinstance(num_workers, int) or num_workers < 1:
        raise InvalidArgumentError(f"num_workers must be >= 1, got {num_workers!r}")
    cfg_dict = VerlSandboxConfig.from_dict(config).to_dict()
    actor_cls = StrataBoxRayWorker.as_ray_actor(_ray_module=_ray_module, **ray_options)
    return [actor_cls.remote(cfg_dict) for _ in range(num_workers)]
