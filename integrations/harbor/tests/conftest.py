"""Shared fixtures and fake StrataBox client/sandbox helpers for tests."""

from __future__ import annotations

from ._fixtures_client import FakeStrataBoxClient as FakeStrataBoxClient
from ._fixtures_factories import (
    make_env_dir as make_env_dir,
)
from ._fixtures_factories import (
    make_layer_info as make_layer_info,
)
from ._fixtures_factories import (
    make_sandbox_info as make_sandbox_info,
)
from ._fixtures_factories import (
    make_task_env_config as make_task_env_config,
)
from ._fixtures_factories import (
    make_trial_paths as make_trial_paths,
)
from ._fixtures_factories import (
    patch_client_pool as patch_client_pool,
)
from ._fixtures_sandbox import (
    LocalFsFakeSandbox as LocalFsFakeSandbox,
)
from ._fixtures_sandbox import (
    RecordedStreamCall as RecordedStreamCall,
)

__all__ = [
    "FakeStrataBoxClient",
    "LocalFsFakeSandbox",
    "RecordedStreamCall",
    "make_env_dir",
    "make_layer_info",
    "make_sandbox_info",
    "make_task_env_config",
    "make_trial_paths",
    "patch_client_pool",
]
