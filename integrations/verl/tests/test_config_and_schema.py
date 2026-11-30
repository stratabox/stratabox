"""Tests for `VerlSandboxConfig`, OpenAI tool schema generation, and dynamic `verl` BaseTool inheritance."""

from __future__ import annotations

import importlib
import sys
import types
from typing import Any

import pytest

from stratabox import GpuMode, InvalidArgumentError
import stratabox_verl.tool as tool_mod
from stratabox_verl import (
    HAS_VERL,
    SUPPORTED_TOOL_ACTIONS,
    ToolResponse,
    VerlSandboxConfig,
    get_openai_tool_schema,
)


def test_verl_sandbox_config_defaults_roundtrip_and_validation() -> None:
    cfg = VerlSandboxConfig()
    assert cfg.backend == "container"
    assert cfg.base_layer == "base:default"
    assert cfg.memory_limit_mb == 4096
    assert cfg.cpu_cores_limit == 4.0
    assert cfg.gpu_mode == "none"
    assert cfg.gpu_count is None
    assert cfg.knowledge_cutoff is None
    assert cfg.blocked_repos == ()
    assert cfg.idle_auto_pause_ms == 5000
    assert cfg.max_concurrency == 256
    assert cfg.reward_patch_path == "/workspace/patch.diff"

    custom = VerlSandboxConfig.from_dict(
        {
            "endpoint": "http://10.0.0.10:18080/",
            "token": "scoped-rl-token",
            "backend": "ctr",
            "base_layer": "base:cuda12",
            "workspace_layers": ["ws/swe-django:v1"],
            "toolkit_layers": ["tk/ripgrep:v1"],
            "memory_limit_mb": 8192,
            "cpu_cores_limit": 2.5,
            "gpu_mode": "EXCLUSIVE_MIG",
            "gpu_count": 1,
            "knowledge_cutoff": "2025-03-01",
            "blocked_repos": ["django/django", "https://github.com/pallets/flask.git"],
            "idle_auto_pause_ms": 0,
            "max_concurrency": 512,
            "reward_patch_path": "/workspace/model.patch",
        }
    )
    assert custom.endpoint == "http://10.0.0.10:18080"
    assert custom.api_key == "scoped-rl-token"
    assert custom.backend == "container"
    assert custom.gpu_mode == GpuMode.EXCLUSIVE_MIG.value
    assert custom.gpu_count == 1
    assert custom.knowledge_cutoff == "2025-03-01"
    assert custom.blocked_repos == ("django/django", "https://github.com/pallets/flask.git")
    assert custom.idle_auto_pause_ms is None
    assert custom.max_concurrency == 512

    wire = custom.to_sandbox_run_args(task_id="traj-42").to_wire()
    assert wire["gpu_mode"] == "exclusive_mig"
    assert wire["gpu_count"] == 1
    assert wire["knowledge_cutoff"] == "2025-03-01"
    assert wire["blocked_repos"] == ["django/django", "https://github.com/pallets/flask.git"]
    assert wire["task_id"] == "traj-42"

    roundtripped = VerlSandboxConfig.from_dict(custom.to_dict())
    assert roundtripped == custom

    with pytest.raises(InvalidArgumentError):
        VerlSandboxConfig(endpoint="not-a-url")
    with pytest.raises(InvalidArgumentError):
        VerlSandboxConfig(gpu_mode="invalid")
    with pytest.raises(InvalidArgumentError):
        VerlSandboxConfig(gpu_count=0)
    with pytest.raises(InvalidArgumentError):
        VerlSandboxConfig(max_concurrency=0)
    with pytest.raises(InvalidArgumentError):
        VerlSandboxConfig(blocked_repos="django/django")  # type: ignore[arg-type]
    with pytest.raises(InvalidArgumentError):
        VerlSandboxConfig(knowledge_cutoff="   ")


def test_openai_tool_schema_format_and_instance_exposure() -> None:
    schema = get_openai_tool_schema(name="swe_sandbox")
    assert schema["type"] == "function"
    fn = schema["function"]
    assert fn["name"] == "swe_sandbox"
    assert isinstance(fn["description"], str) and len(fn["description"]) > 10
    params = fn["parameters"]
    assert params["type"] == "object"
    assert params["required"] == ["action"]
    props = params["properties"]
    assert props["action"]["enum"] == list(SUPPORTED_TOOL_ACTIONS)
    for key in ("command", "path", "content", "patch", "code", "cwd", "timeout"):
        assert key in props


def test_dynamic_verl_basetool_inheritance_without_hard_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert HAS_VERL is False
    resp = ToolResponse(text="hello")
    assert resp.text == "hello"
    assert str(resp) == "hello"
    assert not resp.is_empty()

    # Simulate ByteDance `verl` being installed in `sys.modules` and reload `stratabox_verl.tool`
    class FakeVerlBaseTool:
        def __init__(self, config: dict[str, Any], tool_schema: Any) -> None:
            self.config = config
            self.tool_schema = tool_schema
            self.verl_marker = True

    class FakeVerlToolResponse:
        def __init__(self, text: str = "", **extra: Any) -> None:
            self.text = text
            self.extra = extra

    verl_pkg = types.ModuleType("verl")
    verl_tools_pkg = types.ModuleType("verl.tools")
    verl_base_mod = types.ModuleType("verl.tools.base_tool")
    verl_schemas_mod = types.ModuleType("verl.tools.schemas")
    verl_base_mod.BaseTool = FakeVerlBaseTool  # type: ignore[attr-defined]
    verl_schemas_mod.ToolResponse = FakeVerlToolResponse  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "verl", verl_pkg)
    monkeypatch.setitem(sys.modules, "verl.tools", verl_tools_pkg)
    monkeypatch.setitem(sys.modules, "verl.tools.base_tool", verl_base_mod)
    monkeypatch.setitem(sys.modules, "verl.tools.schemas", verl_schemas_mod)

    try:
        reloaded = importlib.reload(tool_mod)
        assert reloaded.HAS_VERL is True
        assert issubclass(reloaded.StrataBoxVerlTool, FakeVerlBaseTool)
        inst = reloaded.StrataBoxVerlTool({"endpoint": "http://127.0.0.1:18080"})
        assert getattr(inst, "verl_marker", False) is True
    finally:
        monkeypatch.delitem(sys.modules, "verl.tools.schemas", raising=False)
        monkeypatch.delitem(sys.modules, "verl.tools.base_tool", raising=False)
        monkeypatch.delitem(sys.modules, "verl.tools", raising=False)
        monkeypatch.delitem(sys.modules, "verl", raising=False)
        restored = importlib.reload(tool_mod)
        assert restored.HAS_VERL is False
        assert issubclass(restored.StrataBoxVerlTool, restored._StandaloneBaseTool)
