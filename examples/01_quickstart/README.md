# 01 · StrataBox Quickstart & DX Showcase

[English](README.md) | [简体中文](README_CN.md) | [All Examples](../README.md)

A self-contained, runnable tour of StrataBox's Python SDK (`stratabox`) — covering both the async client (`StrataBoxClient`) and the event-loop-safe synchronous client (`SyncStrataBoxClient`).

Both scripts work out of the box with **zero manual cluster setup**: if `--endpoint` / `STRATABOX_ENDPOINT` is not set, they automatically find `stratabox-daemon`, launch an ephemeral local multi-edge cluster, run every workflow end-to-end, and shut everything down cleanly on exit.

---

## What's Included

| Script | SDK Surface | Key Capabilities Demonstrated |
| :--- | :--- | :--- |
| [`quickstart_async.py`](quickstart_async.py) | `StrataBoxClient`, `Sandbox` | Warm `FnCall` Python pool, `upload_layer` / `layer_exists` / `list_layers` / `delete_layer`, unified `StrataBoxSandboxRunArgs` + direct `async with client.run_sandbox(...)`, `--microvm` backend switch (`Container` ↔ `MicroVM`), `write_files` + `upload_tar` + `list_modified_files()`, `idle_auto_pause_ms` automatic freeze & transparent wake, `list_sandboxes` + `stop_project_sandboxes`. |
| [`quickstart_sync.py`](quickstart_sync.py) | `SyncStrataBoxClient`, `SyncSandbox`, `SyncSandboxGroup` | Drop-in synchronous sandbox & batch group orchestration (`pause_all` / `resume_all` / automatic `stop_all`), plus calling `SyncStrataBoxClient` **directly inside a running `asyncio` event loop** (the exact pattern needed for Jupyter Notebooks, Hugging Face TRL reward functions, and OpenRLHF). |

---

## Prerequisites

From the repository root:

```bash
# 1. Build release stratabox, stratabox-daemon, and 100% static musl stratabox-agent
make build

# 2. Install the Python SDK (`stratabox`)
pip install "git+https://github.com/stratabox/stratabox-sdk-python.git"
# Or from a sibling local checkout:
# pip install -e ../stratabox-sdk-python
```

> **Note**: Linux `x86_64` with `CAP_SYS_ADMIN` / `root` is required for real `EROFS`, `OverlayFS`, namespaces, and `cgroups v2`. Running with `--microvm` additionally requires `/dev/kvm` and `firecracker` (`v1.18+`) in `PATH`.

---

## Running the Examples

### 1. Self-Contained Mode (Auto-Launches an Ephemeral Local Cluster)

```bash
# Async quickstart (Container backend by default)
python3 examples/01_quickstart/quickstart_async.py

# Async quickstart switching the exact same code to Firecracker MicroVM
python3 examples/01_quickstart/quickstart_async.py --microvm

# Synchronous quickstart (plain sync + SyncSandboxGroup + inside a running asyncio loop)
python3 examples/01_quickstart/quickstart_sync.py
```

### 2. Connecting to an Existing Cluster

Start a persistent cluster in one terminal:

```bash
./target/release/stratabox-daemon cluster --listen 127.0.0.1:18080 --edges 2
```

Then point either script at it via CLI flags or environment variables:

```bash
python3 examples/01_quickstart/quickstart_async.py \
  --endpoint http://127.0.0.1:18080 \
  --token stratabox-root-token

# Or via environment variables
export STRATABOX_ENDPOINT=http://127.0.0.1:18080
export STRATABOX_TOKEN=stratabox-root-token
python3 examples/01_quickstart/quickstart_sync.py --group-size 4
```

You can also override binary discovery in self-contained mode with `STRATABOX_DAEMON_BIN` and `STRATABOX_AGENT_BIN`.

---

## Core Primitives

### 1. `FnCall` Warm Python Pool (`use_warm_python=True`)
`client.run_fncall(StrataBoxFnCallArgs(..., use_warm_python=True))` dispatches stateless snippets into an isolated, pre-warmed Python worker pool (`< 5 ms` on `warm_hit=True`) without allocating a stateful container slot or session multiplexer.

### 2. HTTP Layer Catalog (`upload_layer`, `layer_exists`, `list_layers`, `delete_layer`)
`upload_layer("ws/my-repo:v1", local_dir, kind=LayerKind.WORKSPACE)` packs a local directory deterministically and compiles it on the node into an immutable, deduplicated `EROFS` layer shared across concurrent sandboxes via the kernel page cache. Pair `layer_exists()` to skip redundant uploads across runs, and `delete_layer()` when retiring temporary fixtures.

### 3. Unified `StrataBoxSandboxRunArgs` & Direct `async with client.run_sandbox(...)`
Every `run_*` and `run_*_group` handle implements both `__await__` and `__aenter__`/`__aexit__`, allowing `async with client.run_sandbox(...) as sbx:` directly with deterministic teardown on scope exit. Switching `BackendKind.CONTAINER` to `BackendKind.MICROVM` (`--microvm`) requires changing only `backend`.

### 4. Batch File Injection & Upperdir Auditing (`write_files`, `upload_tar`, `list_modified_files`)
`write_files()` and `upload_tar()` populate file maps or directory trees in a single RPC. Afterward, `list_modified_files()` inspects the OverlayFS upperdir directly (host-side for containers, guest `/mnt/rw/upper` for VMs), returning `ADDED` / `MODIFIED` / `DELETED` / `OPAQUE_DIR` entries (`ModifiedFileEntry.change`) independent of in-guest `git` metadata.

### 5. Automatic Idle Freeze (`idle_auto_pause_ms`) & Transparent Wake
Setting `idle_auto_pause_ms=1000` instructs `stratabox-edge` to freeze the sandbox and reclaim pages automatically (`SandboxState.PAUSED`) once no RPC has been active for the configured window. Subsequent `run_shell()` or file RPCs transparently resume the sandbox to `RUNNING` with filesystem and process state preserved.

### 6. Fleet Listing & Project-Wide Cleanup (`list_sandboxes`, `stop_project_sandboxes`)
`list_sandboxes(project_id=...)` queries active sandboxes across all edges, and `stop_project_sandboxes(project_id)` terminates every active sandbox in a project in one call (`BatchStopResult.stopped_ids`), releasing IAM quotas immediately.

### 7. Event-Loop-Safe `SyncStrataBoxClient` & `SyncSandboxGroup`
`SyncStrataBoxClient` runs its async HTTP transport on a dedicated background event-loop thread, providing synchronous `with client.run_sandbox_group(..., count=G) as group:` semantics that work identically in standalone scripts, Jupyter notebooks, and synchronous RL reward callbacks.

---

## Next Steps

Once you have run both quickstart scripts, head to [`../02_multiturn_swe_rl/`](../02_multiturn_swe_rl/README.md) to see these primitives combined into a complete multi-turn SWE Agentic RL (GRPO) training and anti-reward-hacking verification pipeline.
