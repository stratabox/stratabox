# `stratabox-harbor`

Zero-fork Harbor Framework (`harbor-framework/harbor`) environment backend powered by **StrataBox** elastic sandboxes (`stratabox`).

Supports all four StrataBox execution backends out of the box via Harbor's `--env module.path:ClassName` import-path mechanism:

| Backend | Isolation | Network Modes | Dynamic Policy | Custom OCI/Dockerfile | Fractional CPU | GPU/MIG |
|---|---|---|---|---|---|---|
| `container` | Namespaces + cgroups v2 + Landlock v8 + Seccomp + AppArmor | `no-network`, `public`, `allowlist` (IPv4/CIDR/hostname) | Yes | Yes (EROFS) | Yes | Yes (`gpu_mode`) |
| `microvm` | Firecracker KVM MicroVM + `virtio-pmem` EROFS + `virtio-net` | `no-network`, `public`, `allowlist` (IPv4/CIDR/hostname) | Yes | Yes (EROFS) | Yes | No |
| `fullvm` | QEMU KVM FullVM + `virtio-net` | `no-network`, `public`, `allowlist` (IPv4/CIDR/hostname) | Yes | Yes (EROFS or `vm_image`) | Yes | No |
| `fncall` | Pre-warmed containerized stateless slot + GPU/MIG pool | `no-network` only | No | Host RO rootfs (opt-in via `fncall_allow_host_rootfs=true`) | Fixed slot | Yes (`gpu_mode`) |

## Recommended RL Training `--ek` Presets

For high-concurrency multi-turn RL rollouts (GRPO / veRL / Ray), StrataBox defaults to **`endpoint=http://127.0.0.1:18080`** and **`idle_auto_pause_ms=5000`** so idle sandboxes pause automatically during host-side LLM decoding and auto-resume transparently on the next tool call:

| Workload | Recommended `--ek` Combination | Why |
|---|---|---|
| **Standard SWE / Terminal RL (Container)** | `--ek backend=container --ek idle_auto_pause_ms=5000 --ek qos_class=BE --ek ttl_running_stop=0` | Elastic 5s auto-pause reclaims RAM between LLM turns; `ttl_running_stop=0` prevents long thinking turns from triggering idle eviction; `BE` maximizes host density. |
| **Untrusted / Kernel-Isolated RL (Firecracker MicroVM)** | `--ek backend=microvm --ek idle_auto_pause_ms=5000 --ek qos_class=BE --ek oci_import_mode=auto` | Hardware KVM + UFFD lazy restore + EROFS `virtio-pmem` page-cache sharing; cross-process `flock` deduplicates parallel Dockerfile builds across Ray/veRL workers. |
| **Interactive / Latency-Sensitive Eval** | `--ek backend=container --ek qos_class=LS --ek idle_auto_pause_ms=0` | `LS` prioritizes CPU scheduling; `idle_auto_pause_ms=0` (or `none` / `off` / `false`) disables idle auto-pause for zero-jitter interactive runs. |
| **High-Concurrency Code / GPU Eval Fast Lane** | `--ek backend=fncall --ek fncall_use_warm_python=true --ek gpu_mode=shared` | Millisecond pre-warmed slots with zero image build; ideal for OJ / Python / GPU kernel scoring (see [`fncall` Sweet Spot & Boundaries](#fncall-sweet-spot--boundaries) below). |

Example GRPO / RL rollout command:

```bash
harbor run \
  -p path/to/dataset \
  -a your-agent \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek endpoint=http://127.0.0.1:18080 \
  --ek backend=container \
  --ek idle_auto_pause_ms=5000 \
  --ek qos_class=BE \
  --ek ttl_running_stop=0
```

> **Disabling auto-pause:** Pass `--ek idle_auto_pause_ms=0` (or `none` / `off` / `false`) to disable automatic idle pausing (`None`).

## Installation

`stratabox-harbor` depends on the sibling Python SDK repository (`stratabox-sdk-python`). Clone both repositories side by side and install both editable packages into a single **Python 3.12** virtual environment so `uv` / `pip` resolves the local `stratabox` package directly without a PyPI lookup failure:

```bash
# Expected sibling directory layout:
#   /path/to/workspace/stratabox
#   /path/to/workspace/stratabox-sdk-python

cd /path/to/workspace/stratabox

# 1. Create a consistent Python 3.12 virtualenv
uv venv --python 3.12 ./integrations/harbor/.venv

# 2. Install the sibling Python SDK and Harbor plugin together (editable)
uv pip install --python ./integrations/harbor/.venv/bin/python \
  -e ../stratabox-sdk-python \
  -e ./integrations/harbor
```

> **Python 3.12 venv consistency:** Always install both `-e ../stratabox-sdk-python` and `-e ./integrations/harbor` into the **same** Python 3.12 virtual environment (and invoke `harbor` / `pytest` from that `.venv/bin/`). Mixing a system Python `harbor` binary with a separate SDK venv causes `ModuleNotFoundError: No module named 'stratabox'` or mismatched SDK versions.

## Quick Start

> **Note:** In Harbor (`>=0.27.0`), pass local task or dataset directories with `-p` / `--path`. The `-t` / `--task` flag is reserved for Harbor registry `org/name` identifiers.

### Container backend (default)
```bash
export STRATABOX_ENDPOINT=http://127.0.0.1:18080
export STRATABOX_TOKEN=stratabox-root-token

harbor run \
  -p path/to/task \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment
```

### Firecracker MicroVM backend
```bash
harbor run \
  -p path/to/task \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=microvm \
  --ek endpoint=http://127.0.0.1:18080
```

### QEMU FullVM backend
```bash
harbor run \
  -p path/to/task \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=fullvm \
  --ek vm_image=base:fullvm
```

### Stateless FnCall backend (with optional GPU/MIG)
```bash
harbor run \
  -p path/to/task \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=fncall \
  --ek fncall_allow_host_rootfs=true \
  --ek fncall_use_warm_python=true \
  --ek gpu_mode=shared
```

## `fncall` Sweet Spot & Boundaries

The `fncall` backend runs each `exec()` inside a pre-warmed, isolated container slot (`pivot_root`, Landlock v8, Seccomp, AppArmor, eBPF default-deny network) while `FnCallWorkspaceAdapter` synchronizes `/workspace` files, deletions (`rm`), virtual Harbor paths (`/tests/*`, `/solution/*`, `/logs/*`), and executable bits (`chmod +x`) across turns.

- **Sweet spot (`backend=fncall`)**: Zero-build, millisecond-latency, high-concurrency **Python / competitive programming / snippet verification / GPU & MIG kernel evaluation** tasks that run cleanly on the host's read-only Python/toolchain rootfs with `network_mode="no-network"`.
- **Use `backend=container` or `backend=microvm` instead when**:
  - The task requires a **custom `Dockerfile` or OCI `docker_image`** (custom system packages, `apt`/`pip` dependencies, services, or non-standard base OS) — `fncall` intentionally rejects Dockerfile/OCI tasks unless `--ek fncall_allow_host_rootfs=true` is explicitly set.
  - The task needs **`public` or `allowlist` networking** or dynamic per-phase firewall updates (`fncall` enforces strict eBPF `no-network`).
  - The task mutates large workspaces exceeding the 16 MiB per-turn `output_files` sync budget or relies on long-running background daemons across turns.

### Inspecting the JSON options schema
```bash
harbor environment schema stratabox_harbor:StrataBoxEnvironment
```

## Running Tests

```bash
# Fast unit + Harbor contract tests (mocked StrataBox SDK)
./integrations/harbor/.venv/bin/pytest ./integrations/harbor/tests/ -m "not live"

# Live end-to-end tests against a running StrataBox cluster
STRATABOX_LIVE_ENDPOINT=http://127.0.0.1:18080 STRATABOX_LIVE_TOKEN=stratabox-root-token \
  ./integrations/harbor/.venv/bin/pytest ./integrations/harbor/tests/test_live_e2e.py -m live
```
