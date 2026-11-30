"""Typed user-facing options (`--ek` / `environment.kwargs`) for `StrataBoxEnvironment`."""

from __future__ import annotations

import ipaddress
import os
from typing import Any, Literal
from urllib.parse import urlsplit

from harbor.environments.options import EnvironmentOptions
from pydantic import Field, field_validator

DEFAULT_STRATABOX_ENDPOINT = "http://127.0.0.1:18080"
DEFAULT_STRATABOX_TOKEN = "stratabox-root-token"
DEFAULT_IDLE_AUTO_PAUSE_MS = 5000

StrataBoxBackend = Literal["container", "microvm", "fullvm", "fncall"]
OciImportMode = Literal["auto", "local", "upload_stream"]
StrataBoxGpuMode = Literal["none", "shared", "exclusive_mig"]
StrataBoxQoSClass = Literal["LS", "BE"]


def validate_endpoint_url(value: str) -> str:
    """Validate that a StrataBox control/edge endpoint is a well-formed http(s) URL."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("endpoint must be a non-empty http(s) URL")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(
            f"Invalid StrataBox endpoint {value!r}: expected an http:// or https:// URL with a host."
        )
    return cleaned.rstrip("/")


class StrataBoxOptions(EnvironmentOptions):
    """User-facing configuration options for `StrataBoxEnvironment`.

    Pass via Harbor CLI (`--ek key=value`) or job config (`environment.kwargs`).
    """

    endpoint: str | None = Field(
        default=None,
        description=(
            "StrataBox control-plane or edge HTTP URL (e.g. 'http://127.0.0.1:18080'). "
            "Defaults to STRATABOX_ENDPOINT env var or 'http://127.0.0.1:18080'."
        ),
    )
    token: str | None = Field(
        default=None,
        description=(
            "Bearer token for StrataBox IAM authentication. "
            "Defaults to STRATABOX_TOKEN env var or 'stratabox-root-token'."
        ),
    )
    backend: StrataBoxBackend = Field(
        default="container",
        description="StrataBox execution backend: 'container', 'microvm', 'fullvm', or 'fncall'.",
    )
    base_layer: str | None = Field(
        default=None,
        description=(
            "Pre-registered StrataBox base layer ID (e.g. 'base:ubuntu-22.04'). "
            "When set, skips automatic OCI/Dockerfile import."
        ),
    )
    workspace_layers: list[str] = Field(
        default_factory=list,
        description="Additional read-only StrataBox workspace EROFS layer IDs stacked above base_layer.",
    )
    toolkit_layers: list[str] = Field(
        default_factory=list,
        description="Additional read-only StrataBox toolkit EROFS layer IDs stacked above workspace layers.",
    )
    qos_class: StrataBoxQoSClass = Field(
        default="BE",
        description="Two-layer CPU Quality-of-Service class: 'LS' (latency-sensitive) or 'BE' (best-effort).",
    )
    ttl_running_stop: int = Field(
        default=0,
        ge=0,
        description=(
            "Idle auto-stop timeout in seconds. Defaults to 0 (disabled) so long host-side "
            "LLM turns never trigger StrataBox's 300s idle reaper."
        ),
    )
    ttl_max_lifetime: int = Field(
        default=14400,
        ge=0,
        description="Hard maximum sandbox wall-clock lifetime in seconds (default: 4h).",
    )
    idle_auto_pause_ms: int | None = Field(
        default=DEFAULT_IDLE_AUTO_PAUSE_MS,
        ge=0,
        description=(
            "Idle auto-pause threshold in milliseconds for high-density RL rollouts "
            "(default: 5000ms). Pass 0, 'none', 'off', 'false', or None to disable."
        ),
    )
    pids_max: int = Field(
        default=2048,
        ge=16,
        description="Maximum PIDs inside the sandbox cgroup (injected as STRATABOX_PIDS_MAX).",
    )
    dns_servers: list[str] = Field(
        default_factory=list,
        description="Explicit IPv4 DNS servers configured inside the sandbox (overrides host auto-detection).",
    )
    project_id: str | None = Field(
        default=None,
        description="Optional StrataBox IAM project ID to charge sandbox quotas against.",
    )
    hardware_tags: list[str] = Field(
        default_factory=list,
        description="Placement Engine hardware capability tags required on the target edge node.",
    )
    oci_import_mode: OciImportMode = Field(
        default="auto",
        description=(
            "How to import Docker/OCI task images into StrataBox EROFS layers: "
            "'local' (POST /v1/layers/import_oci on edge), "
            "'upload_stream' (docker save + POST /v1/layers/upload), or "
            "'auto' (try 'local', fall back to 'upload_stream')."
        ),
    )
    multi_device_erofs: bool = Field(
        default=False,
        description="Preserve per-OCI-layer EROFS multi-device stacking when importing images.",
    )
    run_oci_entrypoint: bool = Field(
        default=False,
        description="Launch the OCI image's ENTRYPOINT/CMD in the background after sandbox boot.",
    )
    enable_docker_disk: bool = Field(
        default=False,
        description="Attach an extra scratch disk for nested Docker workloads in VM backends.",
    )
    gpu_mode: StrataBoxGpuMode = Field(
        default="none",
        description="GPU execution mode for the 'fncall' backend: 'none', 'shared', or 'exclusive_mig'.",
    )
    fncall_use_warm_python: bool = Field(
        default=False,
        description="Enable StrataBox's warm Python worker fast-path when executing Python under 'fncall'.",
    )
    fncall_allow_host_rootfs: bool = Field(
        default=False,
        description=(
            "Allow 'fncall' to run tasks that declare a custom Dockerfile or docker_image "
            "using the FnCall slot's read-only host rootfs instead of failing fast."
        ),
    )
    pack_diff_on_stop: str | bool | None = Field(
        default=None,
        description=(
            "Snapshot writable sandbox diff via pack_diff() before stop(). "
            "Pass a target layer_id string, or True to auto-generate one from session_id."
        ),
    )
    default_exec_timeout_sec: int = Field(
        default=3600,
        gt=0,
        description=(
            "Fallback per-command execution ceiling in seconds when Harbor calls exec(timeout_sec=None). "
            "Harbor's Trial phase timeout (asyncio.wait_for) bounds overall execution."
        ),
    )
    vm_image: str | None = Field(
        default=None,
        description="Optional pre-registered VM disk/layer image ID for the 'fullvm' (or 'microvm') backend.",
    )

    @field_validator("endpoint")
    @classmethod
    def _validate_endpoint(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_endpoint_url(value)

    @field_validator("token")
    @classmethod
    def _validate_token(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("token must be a non-empty string when explicitly provided")
        return cleaned

    @field_validator("backend", "oci_import_mode", "gpu_mode", mode="before")
    @classmethod
    def _normalize_lower(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("qos_class", mode="before")
    @classmethod
    def _normalize_qos(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("dns_servers")
    @classmethod
    def _validate_dns_servers(cls, servers: list[str]) -> list[str]:
        normalized: list[str] = []
        for entry in servers:
            cleaned = entry.strip()
            try:
                addr = ipaddress.IPv4Address(cleaned)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid DNS server {entry!r}: expected an IPv4 address (e.g. '1.1.1.1')."
                ) from exc
            normalized.append(str(addr))
        return normalized

    @field_validator("idle_auto_pause_ms", mode="before")
    @classmethod
    def _normalize_idle_auto_pause_ms(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool):
            if value is False:
                return None
            raise ValueError(
                "idle_auto_pause_ms must be a non-negative integer, or 0/'none'/'off'/'false' to disable."
            )
        if isinstance(value, str):
            cleaned = value.strip().lower()
            if cleaned in {"", "none", "null", "off", "false", "0"}:
                return None
            try:
                parsed = int(cleaned)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid idle_auto_pause_ms {value!r}: expected non-negative integer "
                    "milliseconds or 0/'none'/'off'/'false' to disable."
                ) from exc
            return None if parsed == 0 else parsed
        if isinstance(value, int):
            return None if value == 0 else value
        return value

    @field_validator("pack_diff_on_stop")
    @classmethod
    def _validate_pack_diff_on_stop(cls, value: str | bool | None) -> str | bool | None:
        if value is None or value is False:
            return None
        if value is True:
            return True
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("pack_diff_on_stop must be a non-empty layer_id, boolean, or None")
        return cleaned

    def resolved_endpoint(self) -> str:
        """Resolve effective endpoint from option -> STRATABOX_ENDPOINT -> local default."""
        raw = self.endpoint if self.endpoint is not None else os.environ.get("STRATABOX_ENDPOINT")
        if raw is None or not raw.strip():
            return DEFAULT_STRATABOX_ENDPOINT
        return validate_endpoint_url(raw)

    def resolved_token(self) -> str:
        """Resolve effective bearer token from option -> STRATABOX_TOKEN -> default root token."""
        raw = self.token if self.token is not None else os.environ.get("STRATABOX_TOKEN")
        if raw is None:
            return DEFAULT_STRATABOX_TOKEN
        cleaned = raw.strip()
        if not cleaned:
            raise ValueError("STRATABOX_TOKEN must not be empty")
        return cleaned
