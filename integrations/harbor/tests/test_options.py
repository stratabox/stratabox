"""Unit tests for `StrataBoxOptions`, schema discovery, and `preflight()`."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from stratabox_harbor import (
    DEFAULT_IDLE_AUTO_PAUSE_MS,
    DEFAULT_STRATABOX_ENDPOINT,
    DEFAULT_STRATABOX_TOKEN,
    StrataBoxEnvironment,
    StrataBoxOptions,
)

pytestmark = pytest.mark.unit


def test_stratabox_options_defaults() -> None:
    assert DEFAULT_STRATABOX_ENDPOINT == "http://127.0.0.1:18080"
    assert DEFAULT_IDLE_AUTO_PAUSE_MS == 5000
    opts = StrataBoxOptions()
    assert opts.endpoint is None
    assert opts.token is None
    assert opts.backend == "container"
    assert opts.base_layer is None
    assert opts.workspace_layers == []
    assert opts.toolkit_layers == []
    assert opts.qos_class == "BE"
    assert opts.ttl_running_stop == 0
    assert opts.ttl_max_lifetime == 14400
    assert opts.idle_auto_pause_ms == 5000
    assert opts.pids_max == 2048
    assert opts.dns_servers == []
    assert opts.project_id is None
    assert opts.hardware_tags == []
    assert opts.oci_import_mode == "auto"
    assert opts.multi_device_erofs is False
    assert opts.run_oci_entrypoint is False
    assert opts.enable_docker_disk is False
    assert opts.gpu_mode == "none"
    assert opts.fncall_use_warm_python is False
    assert opts.fncall_allow_host_rootfs is False
    assert opts.pack_diff_on_stop is None
    assert opts.default_exec_timeout_sec == 3600
    assert opts.vm_image is None
    assert opts.auto_mounting is False


@pytest.mark.parametrize("disabled_val", [0, "0", "none", "NONE", "off", "false", False, None, " "])
def test_idle_auto_pause_ms_explicit_disable_variants(disabled_val: object) -> None:
    opts = StrataBoxEnvironment.parse_options({"idle_auto_pause_ms": disabled_val})
    assert isinstance(opts, StrataBoxOptions)
    assert opts.idle_auto_pause_ms is None


def test_idle_auto_pause_ms_numeric_string_and_invalid() -> None:
    opts = StrataBoxEnvironment.parse_options({"idle_auto_pause_ms": "15000"})
    assert isinstance(opts, StrataBoxOptions)
    assert opts.idle_auto_pause_ms == 15000

    for bad in (True, -1, "-5", "enabled", "not-a-number"):
        with pytest.raises(ValueError):
            StrataBoxEnvironment.parse_options({"idle_auto_pause_ms": bad})


def test_stratabox_options_normalization_and_valid_values() -> None:
    opts = StrataBoxOptions(
        endpoint="http://10.0.0.5:8080/",
        token="  secret-token  ",
        backend="MICROVM",  # type: ignore[arg-type]
        base_layer="base:ubuntu-22.04",
        workspace_layers=["workspace:repo"],
        toolkit_layers=["toolkit:uv"],
        qos_class="ls",  # type: ignore[arg-type]
        ttl_running_stop=600,
        ttl_max_lifetime=3600,
        idle_auto_pause_ms=30000,
        pids_max=512,
        dns_servers=[" 1.1.1.1 ", "8.8.8.8"],
        project_id="proj-harbor",
        hardware_tags=["avx512", "nvme"],
        oci_import_mode="UPLOAD_STREAM",  # type: ignore[arg-type]
        multi_device_erofs=True,
        run_oci_entrypoint=True,
        enable_docker_disk=True,
        gpu_mode="SHARED",  # type: ignore[arg-type]
        fncall_use_warm_python=True,
        fncall_allow_host_rootfs=True,
        pack_diff_on_stop="  workspace:snapshot-1 ",
        default_exec_timeout_sec=1800,
        vm_image="vm:ubuntu-22.04",
    )
    assert opts.endpoint == "http://10.0.0.5:8080"
    assert opts.token == "secret-token"
    assert opts.backend == "microvm"
    assert opts.qos_class == "LS"
    assert opts.dns_servers == ["1.1.1.1", "8.8.8.8"]
    assert opts.oci_import_mode == "upload_stream"
    assert opts.gpu_mode == "shared"
    assert opts.pack_diff_on_stop == "workspace:snapshot-1"

    assert StrataBoxOptions(pack_diff_on_stop=True).pack_diff_on_stop is True
    assert StrataBoxOptions(pack_diff_on_stop=False).pack_diff_on_stop is None


@pytest.mark.parametrize(
    "kwargs",
    [
        {"unknown_option": 123},
        {"endpoint": "ftp://example.com"},
        {"endpoint": "not-a-url"},
        {"endpoint": "   "},
        {"token": "   "},
        {"backend": "kubernetes"},
        {"qos_class": "HIGH"},
        {"ttl_running_stop": -1},
        {"ttl_max_lifetime": -5},
        {"idle_auto_pause_ms": -10},
        {"pids_max": 4},
        {"dns_servers": ["not-an-ip"]},
        {"dns_servers": ["2001:4860:4860::8888"]},
        {"oci_import_mode": "magic"},
        {"gpu_mode": "dedicated"},
        {"pack_diff_on_stop": "   "},
        {"default_exec_timeout_sec": 0},
    ],
)
def test_stratabox_options_rejects_invalid_kwargs(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        StrataBoxEnvironment.parse_options(kwargs)


def test_endpoint_and_token_resolution_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STRATABOX_ENDPOINT", raising=False)
    monkeypatch.delenv("STRATABOX_TOKEN", raising=False)

    default_opts = StrataBoxOptions()
    assert default_opts.resolved_endpoint() == "http://127.0.0.1:18080"
    assert default_opts.resolved_endpoint() == DEFAULT_STRATABOX_ENDPOINT
    assert default_opts.resolved_token() == DEFAULT_STRATABOX_TOKEN

    monkeypatch.setenv("STRATABOX_ENDPOINT", "https://stratabox.internal:9443/")
    monkeypatch.setenv("STRATABOX_TOKEN", "env-token")
    assert default_opts.resolved_endpoint() == "https://stratabox.internal:9443"
    assert default_opts.resolved_token() == "env-token"

    explicit = StrataBoxOptions(endpoint="http://127.0.0.1:19090", token="explicit-token")
    assert explicit.resolved_endpoint() == "http://127.0.0.1:19090"
    assert explicit.resolved_token() == "explicit-token"

    monkeypatch.setenv("STRATABOX_ENDPOINT", "invalid-scheme")
    with pytest.raises(ValueError, match="Invalid StrataBox endpoint"):
        default_opts.resolved_endpoint()

    monkeypatch.setenv("STRATABOX_ENDPOINT", "http://127.0.0.1:18080")
    monkeypatch.setenv("STRATABOX_TOKEN", "   ")
    with pytest.raises(ValueError, match="STRATABOX_TOKEN"):
        default_opts.resolved_token()


def test_preflight_validates_options_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STRATABOX_ENDPOINT", raising=False)
    monkeypatch.delenv("STRATABOX_TOKEN", raising=False)

    StrataBoxEnvironment.preflight({"backend": "container", "endpoint": "http://127.0.0.1:18080"})

    with pytest.raises(ValueError):
        StrataBoxEnvironment.preflight({"nonexistent_key": True})

    monkeypatch.setenv("STRATABOX_ENDPOINT", "bad-url")
    with pytest.raises(ValueError):
        StrataBoxEnvironment.preflight({})


def test_options_schema_and_harbor_cli_schema() -> None:
    schema = StrataBoxEnvironment.options_schema()
    assert schema is not None
    props = schema["properties"]
    for expected in (
        "endpoint",
        "token",
        "backend",
        "base_layer",
        "workspace_layers",
        "toolkit_layers",
        "qos_class",
        "ttl_running_stop",
        "ttl_max_lifetime",
        "pids_max",
        "dns_servers",
        "oci_import_mode",
        "gpu_mode",
        "pack_diff_on_stop",
        "default_exec_timeout_sec",
        "vm_image",
    ):
        assert expected in props

    harbor_bin = str(sys.executable.rsplit("/", 1)[0] + "/harbor")
    table_res = subprocess.run(
        [harbor_bin, "environment", "schema", "stratabox_harbor:StrataBoxEnvironment"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "stratabox_harbor:StrataBoxEnvironment options" in table_res.stdout
    assert "oci_import_mode" in table_res.stdout

    json_res = subprocess.run(
        [harbor_bin, "environment", "schema", "--json", "stratabox_harbor:StrataBoxEnvironment"],
        capture_output=True,
        text=True,
        check=True,
    )
    cli_schema = json.loads(json_res.stdout)
    assert cli_schema["title"] == "StrataBoxOptions"
    assert "backend" in cli_schema["properties"]
    assert "oci_import_mode" in cli_schema["properties"]
