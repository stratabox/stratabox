"""Capability matrix, resource policy, network policy, and definition validation tests."""

from __future__ import annotations

import warnings
from pathlib import Path

import pytest
from harbor.environments.capabilities import EnvironmentResourceCapabilities
from harbor.models.task.config import NetworkMode, NetworkPolicy, TaskOS, TpuSpec
from harbor.models.trial.config import ResourceMode

from stratabox_harbor import StrataBoxEnvironment

from .conftest import make_env_dir, make_task_env_config, make_trial_paths

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("backend", ["container", "microvm", "fullvm"])
def test_stateful_backend_capabilities(tmp_path: Path, backend: str) -> None:
    env_dir = make_env_dir(tmp_path, dockerfile="FROM alpine:3.19\n")
    env = StrataBoxEnvironment(
        environment_dir=env_dir,
        environment_name="cap-test",
        session_id="sess-cap",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(),
        backend=backend,
    )
    caps = env.capabilities
    assert caps.disable_internet is True
    assert caps.network_allowlist is True
    assert caps.network_allowlist_hostnames is True
    assert caps.network_allowlist_ipv4_addresses is True
    assert caps.network_allowlist_ipv4_cidrs is True
    assert caps.dynamic_network_policy is True
    assert caps.network_allowlist_wildcard_hostnames is False
    assert caps.network_allowlist_ipv6_addresses is False
    assert caps.network_allowlist_ipv6_cidrs is False
    assert caps.gpus is False
    assert caps.tpus is False
    assert caps.mounted is False
    assert caps.docker_compose is False
    assert caps.windows is False
    assert caps.stream is False


@pytest.mark.parametrize(
    ("gpu_mode", "expect_gpus"),
    [
        ("none", False),
        ("shared", True),
        ("exclusive_mig", True),
    ],
)
def test_fncall_backend_capabilities(
    tmp_path: Path,
    gpu_mode: str,
    expect_gpus: bool,
) -> None:
    env_dir = make_env_dir(tmp_path)
    env = StrataBoxEnvironment(
        environment_dir=env_dir,
        environment_name="fncall-cap",
        session_id="sess-fn",
        trial_paths=make_trial_paths(tmp_path),
        task_env_config=make_task_env_config(gpus=1 if expect_gpus else 0),
        backend="fncall",
        gpu_mode=gpu_mode,
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
    )
    caps = env.capabilities
    assert caps.disable_internet is True
    assert caps.gpus is expect_gpus
    assert caps.network_allowlist is False
    assert caps.dynamic_network_policy is False
    assert caps.mounted is False
    assert caps.docker_compose is False


def test_no_deprecated_legacy_capability_attrs() -> None:
    for legacy in ("is_mounted", "supports_gpus", "can_disable_internet"):
        assert legacy not in StrataBoxEnvironment.__dict__

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")

        class _Sub(StrataBoxEnvironment):
            pass

    dep_warnings = [w for w in caught if issubclass(w.category, DeprecationWarning)]
    assert not dep_warnings


def test_resource_capabilities_exact() -> None:
    rc = StrataBoxEnvironment.resource_capabilities()
    assert rc == EnvironmentResourceCapabilities(
        cpu_limit=True,
        memory_limit=True,
        cpu_request=False,
        memory_request=False,
        fractional_cpus=True,
    )


def test_network_policy_validation_stateful_backends(tmp_path: Path) -> None:
    env_dir = make_env_dir(tmp_path)
    trial_paths = make_trial_paths(tmp_path)

    # Valid: NO_NETWORK, PUBLIC, ALLOWLIST (hostname + IPv4 + IPv4 CIDR) + dynamic phase switching
    env = StrataBoxEnvironment(
        environment_dir=env_dir,
        environment_name="net-valid",
        session_id="sess-net",
        trial_paths=trial_paths,
        task_env_config=make_task_env_config(docker_image="alpine:3.19"),
        network_policy=NetworkPolicy(
            network_mode=NetworkMode.ALLOWLIST,
            allowed_hosts=["pypi.org", "1.1.1.1", "10.0.0.0/8"],
        ),
        phase_network_policies=[
            NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
            NetworkPolicy(network_mode=NetworkMode.PUBLIC),
        ],
    )
    assert env.network_policy.network_mode == NetworkMode.ALLOWLIST

    # Reject wildcard hostname
    with pytest.raises(ValueError, match="wildcard hostnames"):
        StrataBoxEnvironment(
            environment_dir=env_dir,
            environment_name="net-wildcard",
            session_id="sess-wc",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(docker_image="alpine:3.19"),
            network_policy=NetworkPolicy(
                network_mode=NetworkMode.ALLOWLIST,
                allowed_hosts=["*.example.com"],
            ),
        )

    # Reject IPv6 address
    with pytest.raises(ValueError, match="IPv6"):
        StrataBoxEnvironment(
            environment_dir=env_dir,
            environment_name="net-v6",
            session_id="sess-v6",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(docker_image="alpine:3.19"),
            network_policy=NetworkPolicy(
                network_mode=NetworkMode.ALLOWLIST,
                allowed_hosts=["2001:db8::1"],
            ),
        )

    # Reject IPv6 CIDR
    with pytest.raises(ValueError, match="IPv6"):
        StrataBoxEnvironment(
            environment_dir=env_dir,
            environment_name="net-v6-cidr",
            session_id="sess-v6c",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(docker_image="alpine:3.19"),
            network_policy=NetworkPolicy(
                network_mode=NetworkMode.ALLOWLIST,
                allowed_hosts=["2001:db8::/32"],
            ),
        )


def test_network_policy_validation_fncall_rejects_public_and_allowlist(tmp_path: Path) -> None:
    env_dir = make_env_dir(tmp_path)
    trial_paths = make_trial_paths(tmp_path)

    # Default NetworkPolicy() is PUBLIC -> must reject on fncall
    with pytest.raises(ValueError, match="default-deny"):
        StrataBoxEnvironment(
            environment_dir=env_dir,
            environment_name="fn-public",
            session_id="sess-fnp",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(),
            backend="fncall",
        )

    # ALLOWLIST -> must reject on fncall
    with pytest.raises(ValueError, match="allowlist"):
        StrataBoxEnvironment(
            environment_dir=env_dir,
            environment_name="fn-allow",
            session_id="sess-fna",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(),
            backend="fncall",
            network_policy=NetworkPolicy(
                network_mode=NetworkMode.ALLOWLIST,
                allowed_hosts=["pypi.org"],
            ),
        )


def test_resource_modes_and_fractional_cpus(tmp_path: Path) -> None:
    env_dir = make_env_dir(tmp_path)
    trial_paths = make_trial_paths(tmp_path)

    # Fractional CPU with LIMIT / AUTO / IGNORE works
    for mode in (ResourceMode.AUTO, ResourceMode.LIMIT, ResourceMode.IGNORE):
        env = StrataBoxEnvironment(
            environment_dir=env_dir,
            environment_name="res-ok",
            session_id="sess-res",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(
                docker_image="alpine:3.19",
                cpus=0.5,
                memory_mb=1024,
            ),
            cpu_enforcement_policy=mode,
            memory_enforcement_policy=mode,
        )
        assert env.task_env_config.cpus == 0.5

    # REQUEST and GUARANTEE are rejected because cpu_request/memory_request are False
    for unsupported in (ResourceMode.REQUEST, ResourceMode.GUARANTEE):
        with pytest.raises(ValueError):
            StrataBoxEnvironment(
                environment_dir=env_dir,
                environment_name="res-bad",
                session_id="sess-bad",
                trial_paths=trial_paths,
                task_env_config=make_task_env_config(docker_image="alpine:3.19"),
                cpu_enforcement_policy=unsupported,
            )


def test_definition_validation_rules(tmp_path: Path) -> None:
    trial_paths = make_trial_paths(tmp_path)

    # Compose files rejected
    for fname in ("docker-compose.yaml", "docker-compose.yml"):
        compose_dir = make_env_dir(
            tmp_path,
            name=f"compose-{fname}",
            compose="services:\n  main:\n    image: alpine\n",
            compose_filename=fname,
        )
        with pytest.raises(ValueError, match="docker-compose"):
            StrataBoxEnvironment(
                environment_dir=compose_dir,
                environment_name="cmp",
                session_id="sess-cmp",
                trial_paths=trial_paths,
                task_env_config=make_task_env_config(),
            )

    # extra_docker_compose rejected
    extra_compose = tmp_path / "overlay.yaml"
    extra_compose.write_text("services: {}\n")
    ok_dir = make_env_dir(tmp_path, name="ok-dir")
    with pytest.raises(ValueError, match="extra-docker-compose"):
        StrataBoxEnvironment(
            environment_dir=ok_dir,
            environment_name="extra",
            session_id="sess-extra",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(docker_image="alpine:3.19"),
            extra_docker_compose=[extra_compose],
        )

    # auto_mounting=True rejected
    with pytest.raises(ValueError, match="automatic host mounts"):
        StrataBoxEnvironment(
            environment_dir=ok_dir,
            environment_name="mnt",
            session_id="sess-mnt",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(docker_image="alpine:3.19"),
            auto_mounting=True,
        )

    # stream=True rejected
    with pytest.raises(ValueError, match="stream mode"):
        StrataBoxEnvironment(
            environment_dir=ok_dir,
            environment_name="strm",
            session_id="sess-strm",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(docker_image="alpine:3.19"),
            stream=True,
        )

    # Windows and TPU rejected
    with pytest.raises(RuntimeError, match="Windows"):
        StrataBoxEnvironment(
            environment_dir=ok_dir,
            environment_name="win",
            session_id="sess-win",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(docker_image="mcr.microsoft.com/windows", os=TaskOS.WINDOWS),
        )
    with pytest.raises(RuntimeError, match="TPU"):
        StrataBoxEnvironment(
            environment_dir=ok_dir,
            environment_name="tpu",
            session_id="sess-tpu",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(
                docker_image="alpine:3.19",
                tpu=TpuSpec(type="v5litepod", topology="2x2"),
            ),
        )

    # GPU rejected on container; gpu_mode != none rejected on non-fncall
    with pytest.raises(RuntimeError, match="GPU"):
        StrataBoxEnvironment(
            environment_dir=ok_dir,
            environment_name="gpu-ctr",
            session_id="sess-gpu",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(docker_image="alpine:3.19", gpus=1),
        )
    with pytest.raises(ValueError, match="gpu_mode"):
        StrataBoxEnvironment(
            environment_dir=ok_dir,
            environment_name="gpu-mode-ctr",
            session_id="sess-gpum",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(docker_image="alpine:3.19"),
            backend="container",
            gpu_mode="shared",
        )

    # Missing base_layer / vm_image / docker_image / Dockerfile raises FileNotFoundError
    empty_dir = make_env_dir(tmp_path, name="empty-env")
    with pytest.raises(FileNotFoundError):
        StrataBoxEnvironment(
            environment_dir=empty_dir,
            environment_name="missing",
            session_id="sess-miss",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(),
        )

    # base_layer or vm_image satisfies definition even with empty environment_dir
    StrataBoxEnvironment(
        environment_dir=empty_dir,
        environment_name="base-layer-ok",
        session_id="sess-bl",
        trial_paths=trial_paths,
        task_env_config=make_task_env_config(),
        base_layer="base:ubuntu-22.04",
    )
    StrataBoxEnvironment(
        environment_dir=empty_dir,
        environment_name="vm-image-ok",
        session_id="sess-vm",
        trial_paths=trial_paths,
        task_env_config=make_task_env_config(),
        backend="fullvm",
        vm_image="vm:ubuntu-22.04",
    )

    # FnCall rejects custom Dockerfile or docker_image unless fncall_allow_host_rootfs=True
    df_dir = make_env_dir(tmp_path, name="df-env", dockerfile="FROM python:3.12\n")
    with pytest.raises(ValueError, match="fncall_allow_host_rootfs"):
        StrataBoxEnvironment(
            environment_dir=df_dir,
            environment_name="fn-df",
            session_id="sess-fndf",
            trial_paths=trial_paths,
            task_env_config=make_task_env_config(),
            backend="fncall",
            network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
        )
    StrataBoxEnvironment(
        environment_dir=df_dir,
        environment_name="fn-df-ok",
        session_id="sess-fndf-ok",
        trial_paths=trial_paths,
        task_env_config=make_task_env_config(),
        backend="fncall",
        fncall_allow_host_rootfs=True,
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
    )
