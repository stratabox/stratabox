"""`stratabox-verl` — Official ByteDance `verl`, Ray, OpenRLHF, and slime RL adapter for StrataBox."""

from .config import VerlSandboxConfig
from .rollout_env import (
    HAS_RAY,
    StrataBoxRayWorker,
    StrataBoxRolloutEnv,
    create_ray_rollout_workers,
)
from .tool import (
    DEFAULT_TOOL_DESCRIPTION,
    DEFAULT_TOOL_NAME,
    HAS_VERL,
    SUPPORTED_TOOL_ACTIONS,
    StrataBoxVerlTool,
    ToolResponse,
    TrajectoryInstance,
    get_openai_tool_schema,
)

__version__ = "0.1.1"

__all__ = [
    "__version__",
    "DEFAULT_TOOL_DESCRIPTION",
    "DEFAULT_TOOL_NAME",
    "HAS_RAY",
    "HAS_VERL",
    "SUPPORTED_TOOL_ACTIONS",
    "StrataBoxRayWorker",
    "StrataBoxRolloutEnv",
    "StrataBoxVerlTool",
    "ToolResponse",
    "TrajectoryInstance",
    "VerlSandboxConfig",
    "create_ray_rollout_workers",
    "get_openai_tool_schema",
]
