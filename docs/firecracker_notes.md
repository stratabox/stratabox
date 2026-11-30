# Firecracker MicroVM Developer Specification (`stratabox-sandbox`)

> **Reference Kernel & KVM Stack:** Custom slim `7.0.0-stratabox-microvm` (`15.75 MiB`, 46 built-in drivers) on Ubuntu 24.04 LTS HWE `Linux 7.0+` (`/dev/kvm` Intel VT-x, `Firecracker v1.18.0` + `Jailer v1.18.0`, verified across 10 GCP Spot Edges in [`docs/gcp_loadtest_report.md`](gcp_loadtest_report.md)), with full **`x86_64` and `aarch64`** architecture support (`vmlinux` on `x86_64`; `Image` + `keep_bootcon` omitting x86-only `i8042.noaux`/`8250.nr_uarts=1` on `aarch64`)  
> **Scope:** `BackendKind::MicroVm` ([`crates/stratabox-sandbox/src/firecracker/`](../crates/stratabox-sandbox/src/firecracker/mod.rs)), strictly separated from `BackendKind::FullVm` (`qemu-system-{x86_64,aarch64} -accel kvm` in [`crates/stratabox-sandbox/src/vm/`](../crates/stratabox-sandbox/src/vm/mod.rs)).

---

## 1. Installed Paths & Artifacts

| Artifact | Exact Path | Verified Details |
| :--- | :--- | :--- |
| **Firecracker VMM Binary** | `/usr/local/bin/firecracker` | **`Firecracker v1.18.0`** (`x86_64` static musl binary, `0755`, SHA256 verified) |
| **Jailer Binary** | `var/firecracker/jailer` | `Jailer v1.18.0` (`x86_64` static binary, `0755`) |
| **Uncompressed Slim ELF Kernel** | `var/firecracker/vmlinux` | `ELF 64-bit LSB executable, x86-64` (**`15.75 MiB`** stripped `7.0.0-stratabox-microvm`, 46 built-in drivers `=y`, 0 `.ko` modules required) |
| **Reproducible Kernel Builder** | [`deploy/firecracker-kernel/`](../deploy/firecracker-kernel/build-vmlinux.sh) | `build-vmlinux.sh` + [`microvm.config`](../deploy/firecracker-kernel/microvm.config) (`allnoconfig` fragment, out-of-tree `O=` build) |
| **Guest Module Manifest & Dir** | `var/firecracker/modules.txt` (`modules/`) | Declares `kernel_release=7.0.0-stratabox-microvm` & `builtin=vsock,erofs,overlay,pmem,dax,damon` (0 `.ko`s for slim kernel; also supports ordered `.ko` lists for modular host kernels) |
| **OpenAPI v1.18.0 Spec** | `var/firecracker/firecracker_spec-v1.18.0.yaml` | Official Firecracker v1.18.0 REST & `--config-file` JSON schema |

### Kernel Configuration & `build_vm_initramfs` Compatibility
- **Built-in (`=y`) in Production Slim `var/firecracker/vmlinux` (`7.0.0-stratabox-microvm`, 46 Required Symbols Verified by [`build-vmlinux.sh`](../deploy/firecracker-kernel/build-vmlinux.sh)):**
  - **Virtio MMIO & Devices:** `CONFIG_VIRTIO_MMIO=y`, `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y`, `CONFIG_VIRTIO_BLK=y`, `CONFIG_VIRTIO_NET=y`, `CONFIG_VIRTIO_BALLOON=y`, `CONFIG_PAGE_REPORTING=y` (Order-9 / 2 MiB `free_page_reporting`), `CONFIG_VSOCKETS=y`, `CONFIG_VIRTIO_VSOCKETS=y`
  - **Layered Filesystems & DAX:** `CONFIG_EROFS_FS=y`, `CONFIG_EROFS_FS_BACKED_BY_FILE=y`, `CONFIG_EROFS_FS_ZIP=y`, `CONFIG_LZ4_DECOMPRESS=y`, `CONFIG_EROFS_FS_ZIP_ZSTD=y`, `CONFIG_OVERLAY_FS=y`, `CONFIG_EXT4_FS=y`, `CONFIG_TMPFS=y`, `CONFIG_DEVTMPFS=y`, `CONFIG_LIBNVDIMM=y`, `CONFIG_BLK_DEV_PMEM=y`, `CONFIG_VIRTIO_PMEM=y`, `CONFIG_DAX=y`, `CONFIG_FS_DAX=y`
  - **Initrd, Console, Reclaim & Isolation:** `CONFIG_BLK_DEV_INITRD=y`, `CONFIG_RD_GZIP=y`, `CONFIG_RD_ZSTD=y`, `CONFIG_SERIAL_8250=y`, `CONFIG_SERIAL_8250_CONSOLE=y`, `CONFIG_DAMON=y`, `CONFIG_DAMON_VADDR=y`, `CONFIG_DAMON_PADDR=y`, `CONFIG_DAMON_SYSFS=y`, `CONFIG_DAMON_RECLAIM=y`, `CONFIG_LRU_GEN=y`, `CONFIG_NF_TABLES=y`, `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, `CONFIG_NAMESPACES=y`, `CONFIG_SECCOMP_FILTER=y`, `CONFIG_IKCONFIG=y` (`# CONFIG_MODULES is not set`)
- **Dual-Mode `vm::build_vm_initramfs` Support (Built-In Slim Kernel + Modular Host Kernel Fallback):**
  - **Slim kernel fast path (`7.0.0-stratabox-microvm`):** `build-vmlinux.sh --install` writes `# kernel_release=7.0.0-stratabox-microvm` and `# builtin=vsock,erofs,overlay,pmem,dax,damon` to `var/firecracker/modules.txt` with zero `.ko` entries. `vm::build_vm_initramfs(agent_bin, kernel_path)` detects all built-in drivers (`stratabox doctor` verifies `built-in drivers ok` with `0 FAIL`), skips `.ko` staging/`insmod`, and boots straight into `/.stratabox/bin/stratabox-agent aether --vsock-port 5500`.
  - **Modular host kernel compatibility:** When pointed at a generic distribution kernel whose drivers are compiled as loadable modules (`=m`), `build_vm_initramfs` reads the ordered manifest in `var/firecracker/modules.txt` (or resolves matching `vermagic` `.ko` files such as `vsock.ko` $\rightarrow$ `vmw_vsock_virtio_transport_common.ko` $\rightarrow$ `vmw_vsock_virtio_transport.ko`, `pmem`/`dax`, `erofs.ko`, and `overlay.ko` from `var/firecracker/modules/` and `/lib/modules/<release>/`), packs them into the CPIO initramfs, and `insmod`s them in dependency order before `exec`ing `stratabox-agent`.

---

## 2. Multi-Node Cluster Performance & Verification Summary

All Firecracker integration paths were verified at fleet scale across the **10-Edge GCP Spot cluster** (`10 × n2-standard-16` Intel Ice Lake with nested KVM, 160 Edge vCPUs / 640 GiB Edge RAM; full breakdown in [`docs/gcp_loadtest_report.md`](gcp_loadtest_report.md)):

1. **Slim-Kernel Cold Boot (`15.75 MiB` `7.0.0-stratabox-microvm`, 256 MiB Guest RAM Spec):**
   - **`131.7 /s`** cluster creation rate at `1,000` concurrent MicroVMs (`7.59 s` wall; `120.4 /s` at `2,000` VMs) and **`1,494 ms` `p50` / `5,651 ms` `p99`** at `~4,100` VMs (`-51.2%` `p50` vs. the `67.72 MiB` generic Ubuntu guest kernel).
   - Sustained **`4,155` simultaneous live MicroVMs** (`100%` `AF_VSOCK` `exec` pass, `0` leaked) at **`~63 MiB` physical host RAM/VM** (`31.57 GiB` min free RAM per 64 GiB Edge — `2.2×` lower host RAM than generic cold boot's `~138 MiB`/VM).
2. **10-Edge File-Backed Snapshot Clone (`from_snapshot_id` + Power-of-k Snapshot Affinity):**
   - **`189.5 /s`** cluster clone rate at `1,000` VMs (`5.28 s` wall) and **`567 ms` `p50` / `3,460 ms` `p99`** at `4,000` VMs (`5.4×` faster `p50` than Round 1 cold boot).
   - Reached **`4,535` simultaneous live MicroVMs** (`4,535 / 4,535` concurrent `exec` pass, `379.9 ms` `exec p99` at 4k live, `0` leaked) while consuming only **`~19 MiB` physical host RAM/VM** (`49.69–54.07 GiB` free RAM remaining per 64 GiB Edge — `7.3×` lower host RAM than generic cold boot).
3. **Host $\leftrightarrow$ Guest `vsock` UDS Multiplexer (`CONNECT 5500\n` $\rightarrow$ `OK <host_port>\n`) & `virtio-balloon` (`free_page_reporting: true`):**
   - Verified across sequential and concurrent `Aether` RPC streams (`OK 1073741825`, `OK 1073741826`, ...) and `virtio-balloon` Order-9 (`2 MiB`) free-page reporting (`GET /balloon` & `GET /balloon/statistics`).
4. **Batch Pause (Snapshot + `SIGKILL` Firecracker = 100% VMM RAM Reclaim) & Transparent Auto-Resume:**
   - Across a 50-VM concurrent cluster batch (`ten-edge-01`), `PATCH /vm {"state":"Paused"}` + `PUT /snapshot/create` + VMM termination completed at **`631 ms` `pause p50`**, reclaiming **`6.26 GiB` (`6,406.7 MiB`)** of host VMM RAM; subsequent `exec`-triggered fresh `firecracker` spawn + `PUT /snapshot/load` (`resume_vm: true`) achieved **`218.5 ms` `auto-resume p50`** (`p99 = 353.0 ms`) with preserved in-RAM guest process state.

---

## 3. Protocol & Socket Implementation Notes

1. **HTTP/1.1 `keep-alive` Framing on `--api-sock`:**
   - Firecracker's internal `micro_http` server keeps the `--api-sock` Unix stream open (`Connection: keep-alive`), even if the client sends `Connection: close`.
   - `PUT` and `PATCH` endpoints return `HTTP/1.1 204 No Content` with **no `Content-Length` header and 0 body bytes**, whereas `GET` (`200`) and error (`400`/`500`) responses include an explicit `Content-Length: <N>`.
   - `crates/stratabox-sandbox/src/firecracker/api.rs` reads headers up to `\r\n\r\n`, returns immediately when status is `204` (or `1xx`/`304`), and otherwise parses `Content-Length: <N>` and calls `read_exact` for `N` bytes rather than reading to socket EOF.
2. **Unlinking Stale `api.sock` and `vsock.sock` Across Pause / Restore (`EADDRINUSE`):**
   - Terminating a `firecracker` process during `pause()` leaves its `vsock.sock` and `api.sock` inodes on disk.
   - On `resume()`, `PUT /snapshot/load` re-binds the host-side `vsock` `uds_path` (or `vsock_override.uds_path`). If a stale `vsock.sock` inode remains on disk, `PUT /snapshot/load` fails with HTTP `400`:
     `VsockUnixBackend: Error binding to the host-side Unix socket: Address in use (os error 98)`.
   - `crates/stratabox-sandbox/src/firecracker/` removes stale `api.sock` and `vsock.sock` files before spawning `firecracker` and before issuing `PUT /snapshot/load` (passing `"vsock_override": {"uds_path": "..."}`).
3. **Unix Domain Socket Path Length Limit (`SUN_LEN` < 108 Bytes):**
   - Linux bounds `sockaddr_un.sun_path` to 108 bytes. Short `/tmp/stratabox-fc-<uid>-{api,vsock}.sock` paths and directory-FD-relative socket helpers (`crates/stratabox-sandbox/src/common/uds.rs`, matching QMP socket handling in [`crates/stratabox-sandbox/src/vm/`](../crates/stratabox-sandbox/src/vm/mod.rs)) prevent `SUN_LEN` overflow when `host_runtime_dir` is deeply nested.
4. **Host-to-Guest `aether` Transport (Firecracker UDS Vsock Multiplexer vs. Kernel `AF_VSOCK`):**
   - Unlike QEMU (`vhost-vsock-pci`, which uses host kernel `/dev/vhost-vsock` and `libc::socket(AF_VSOCK, ...)`), Firecracker multiplexes guest `AF_VSOCK` streams over a per-VM host Unix Domain Socket (`vsock.sock`) without touching `/dev/vhost-vsock`.
   - Inside the **guest**, `stratabox-agent aether --vsock-port 5500` listens on standard `AF_VSOCK` `(VMADDR_CID_ANY, 5500)` with no Firecracker-specific code path.
   - On the **host**, `stratabox-sandbox` connects via `UnixStream::connect(&vsock_uds_path)`, completes the 1-line ASCII handshake (`CONNECT 5500\n` $\rightarrow$ `OK <ephemeral_port>\n`), and passes that `UnixStream` directly as `BoxedAetherStream`.
   - Because `guest_cid` is scoped to each Firecracker instance's `uds_path` rather than a host-global `/dev/vhost-vsock` table, every Firecracker MicroVM uses `"guest_cid": 3` (`FIRECRACKER_GUEST_CID`; minimum valid guest CID is `3`).
5. **Block Device Guest Naming Order:**
   - Drives attached in the `drives` array (or sequential `PUT /drives/{id}` calls) enumerate inside the guest in attachment order as `/dev/vda`, `/dev/vdb`, `/dev/vdc`, ... (`virtio-blk` over `virtio-mmio`, built into `vmlinux`).
   - All drives set `"is_root_device": false` when booting via `initrd_path` (`rdinit=/init`).
6. **`vcpu_count` Configuration:**
   - On Firecracker `v1.18.0`, any integer `1..=32` (including odd counts such as `3`) succeeds with `204` when `"smt": false`.

---

## 4. Exact CLI, Kernel Cmdline & JSON Payloads (`Firecracker v1.18.0`)

### 4.1 Recommended Cold-Boot Pattern (`--config-file` + `--api-sock`)
Writing `fc-config.json` and spawning:
```bash
/usr/local/bin/firecracker --api-sock <api_sock_path> --config-file <fc_config_json_path>
```
boots the MicroVM in a single process launch **while keeping `<api_sock_path>` active** for subsequent `PATCH /vm` and `PUT /snapshot/create` on `pause()`!

#### Verified `fc-config.json` Schema (`FullVmConfiguration`)
```json
{
  "boot-source": {
    "kernel_image_path": "var/firecracker/vmlinux",
    "initrd_path": "/path/to/runtime/initramfs.cpio",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=0 nokaslr rdinit=/init"
  },
  "machine-config": {
    "vcpu_count": 2,
    "mem_size_mib": 512,
    "smt": false,
    "track_dirty_pages": false
  },
  "drives": [
    {
      "drive_id": "layer0",
      "path_on_host": "/path/to/layer0.erofs",
      "is_root_device": false,
      "is_read_only": true
    },
    {
      "drive_id": "rwdisk",
      "path_on_host": "/path/to/writable.ext4",
      "is_root_device": false,
      "is_read_only": false
    }
  ],
  "balloon": {
    "amount_mib": 0,
    "deflate_on_oom": true,
    "free_page_reporting": true,
    "free_page_hinting": false,
    "stats_polling_interval_s": 0
  },
  "vsock": {
    "guest_cid": 3,
    "uds_path": "/tmp/stratabox-fc-vsock-123.sock"
  }
}
```
*(Optional serial log: before `InstanceStart` in REST mode, `PUT /serial` with `{"serial_out_path": "/path/to/serial.log"}`, or redirect Firecracker `stdout`/`stderr` to `firecracker.log` since `console=ttyS0` writes to Firecracker stdout by default.)*

### 4.2 Equivalent Pre-Boot REST `PUT` Sequence (When Spawning `firecracker --api-sock <api.sock>` Without `--config-file`)
All endpoints below return `HTTP/1.1 204 No Content`:
1. `PUT /machine-config` $\rightarrow$ `{"vcpu_count": 2, "mem_size_mib": 512, "smt": false}`
2. `PUT /serial` *(optional)* $\rightarrow$ `{"serial_out_path": ".../serial.log"}`
3. `PUT /boot-source` $\rightarrow$ `{"kernel_image_path": "var/firecracker/vmlinux", "initrd_path": ".../initramfs.cpio", "boot_args": "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=0 nokaslr rdinit=/init"}`
4. `PUT /drives/{drive_id}` *(0 or more)* $\rightarrow$ `{"drive_id": "layer0", "path_on_host": "...", "is_root_device": false, "is_read_only": true}`
5. `PUT /balloon` $\rightarrow$ `{"amount_mib": 0, "deflate_on_oom": true, "free_page_reporting": true}`
6. `PUT /vsock` $\rightarrow$ `{"guest_cid": 3, "uds_path": ".../vsock.sock"}`
7. `PUT /actions` $\rightarrow$ `{"action_type": "InstanceStart"}`

---

## 5. Host $\rightarrow$ Guest `vsock` UDS Multiplexer Handshake (`Aether` Transport)

For every new RPC stream to in-guest `stratabox-agent aether` (listening on `AF_VSOCK` port `5500`):

1. Connect a standard Unix stream socket to `uds_path`:
   ```rust
   let mut stream = tokio::net::UnixStream::connect(vsock_uds_path).await?;
   ```
2. Send the ASCII connect command terminated by `\n`:
   ```rust
   stream.write_all(format!("CONNECT {port}\n").as_bytes()).await?;
   stream.flush().await?;
   ```
3. Read **byte-by-byte** up to the first `\n` so no bytes of the subsequent binary `Aether` RPC frames are buffered and discarded:
   - Success line format: `OK <host_ephemeral_port>\n` (e.g. `OK 1073741825\n`).
   - If the guest listener is not yet bound during boot, Firecracker either closes the UDS (`EOF`) before `OK ` or refuses the connection, and `connect_firecracker_aether` retries with short backoff until boot timeout.
4. Immediately after the `\n` of `OK <host_port>\n`, the `UnixStream` acts as a transparent byte stream directly to the guest's `accept()`ed `AF_VSOCK` socket (`Box::new(stream) as BoxedAetherStream`).

> **Endpoint Dispatch (`stratabox-proto` & `stratabox-sandbox`):** Spawned Firecracker MicroVMs report `AetherEndpoint::Vsock { cid: 3, port: 5500 }` (defined in [`stratabox_proto::traits`](../crates/stratabox-proto/src/traits.rs)). In [`crates/stratabox-sandbox/src/runtime/trait_impl.rs`](../crates/stratabox-sandbox/src/runtime/trait_impl.rs), `LinuxSandboxRuntime::connect_aether` resolves `ManagedSandbox::Firecracker` instances to their live host-side `vsock.sock` path (updating transparently across `pause`/`resume` and snapshot clones) and connects via `connect_firecracker_aether`, while routing QEMU `FullVm` instances through host kernel `AF_VSOCK`.

---

## 6. Pause (Snapshot + Kill = 100% RAM Reclaim) & Resume (Restore)

### 6.1 `pause()` Sequence (§6.3)
1. Measure current Firecracker RSS (`/proc/<pid>/statm` / `cgroup.memory_current()`).
2. Pause vCPUs via `--api-sock`:
   - `PATCH /vm`
   - Body: `{"state": "Paused"}` $\rightarrow$ expects `204`.
3. Write VM device state + guest memory snapshot:
   - Remove any previous `vm.snap` / `vm.mem` files first.
   - `PUT /snapshot/create`
   - Body:
     ```json
     {
       "snapshot_type": "Full",
       "snapshot_path": "/path/to/runtime/vm.snap",
       "mem_file_path": "/path/to/runtime/vm.mem",
       "sync_snapshot_files": false
     }
     ```
   - Expects `204` (`sync_snapshot_files: false` keeps pages in host page cache without blocking on synchronous disk `fsync`; set `true` if crash durability across host reboot is desired).
4. **Kill and reap the `firecracker` process** (`child.kill().await` + `child.wait().await`), then unlink `api.sock` and `vsock.sock`. Host anonymous RAM of the VMM drops to **0 bytes (100% reclaimed)**.

### 6.2 `resume()` Sequence (§6.3)
1. Ensure stale `api.sock` and `vsock.sock` are unlinked (`let _ = fs::remove_file(...)`).
2. Spawn a fresh Firecracker process **without `--config-file`**:
   ```bash
   /usr/local/bin/firecracker --api-sock <api_sock_path>
   ```
3. Poll until `<api_sock_path>` exists, then issue:
   - `PUT /snapshot/load`
   - Body:
     ```json
     {
       "snapshot_path": "/path/to/runtime/vm.snap",
       "mem_backend": {
         "backend_type": "File",
         "backend_path": "/path/to/runtime/vm.mem"
       },
       "vsock_override": {
         "uds_path": "/tmp/stratabox-fc-vsock-123.sock"
       },
       "clock_realtime": true,
       "resume_vm": true
     }
     ```
   - Expects `204 No Content`.
4. Verify guest `aether` health via `CONNECT 5500\n` $\rightarrow$ `OK ...\n` $\rightarrow$ `AetherRpcRequest::Ping` $\rightarrow$ `Pong`, then remove `vm.snap` and `vm.mem` so disk space is reclaimed once running again.

---

## 7. Cross-Node 256 KiB Sparse Snapshots, Cold `UFFD` $\rightarrow$ Warm `file` Clone & `sandbox.fork(n)`

1. **Sparse `SEEK_DATA`/`SEEK_HOLE` 256 KiB Chunk Export (`src/runtime/snapshots`)**:
   - Creating a snapshot (`POST /v1/sandboxes/{id}/snapshots`) scans `vm.mem` and writable disks (`rwdisk`, `dockerdisk`) with `SEEK_DATA`/`SEEK_HOLE` so zero-filled holes are never transmitted or hashed, publishing `SnapshotChunkManifest` + compacted 256 KiB chunks to SharedDir (`STRATABOX_SNAPSHOT_SHARED_DIR`), Peer-Edge HTTP `Range` (`/v1/edge/snapshots/{id}/artifacts/{artifact}`), or AWS SigV4 S3 HTTP `Range` (`STRATABOX_SNAPSHOT_S3_*`).
2. **Cold-Node 1st Clone (`UFFD`) $\rightarrow$ 2nd..Nth Clone (`file` `MAP_PRIVATE`) Loop (`src/uffd/remote`)**:
   - Under `SnapshotRestoreMode::Auto` (default), the **1st clone** on a cold Edge node boots in milliseconds with `mem_backend.backend_type = "Uffd"`, paging 256 KiB chunks on demand (`RemoteChunkedBacking`) while a background task atomically materializes the sparse `vm.mem` file on local disk.
   - Once materialized, **2nd..Nth clones** on that Edge automatically use `mem_backend.backend_type = "File"` (`MAP_PRIVATE`), sharing a single host kernel Page Cache copy (`~19 MiB` RSS/VM).
3. **Parallel Universe Fork (`POST /v1/sandboxes/{id}/fork`, `count = 1..128`) & Heavy-I/O Semaphore**:
   - Captures one transient snapshot of a live `MicroVm` (or `FullVm` / `Container`) and fans out `1..128` independent writable clones in parallel for RL tree-of-thought / Step-GRPO rollouts, guarded per node by `EdgeConfig.max_concurrent_snapshots` (default `4`).
