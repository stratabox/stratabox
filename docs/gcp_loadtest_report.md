# StrataBox GCP Spot Large-Scale Multi-Node Load Test Report

> **Date**: 2026-11-29 (Round 1 Baseline + Round 2 Slim Kernel & Multi-Edge Snapshot Clone)  
> **Cloud Platform**: Google Cloud Platform (`us-central1-a`, Spot VMs with `--enable-nested-virtualization`)  
> **Host OS & Kernel**: Ubuntu 24.04 LTS (`Linux 7.0.0-1018-gcp`, unified cgroup v2, loop-free file-backed EROFS, AppArmor, Landlock, eBPF)  
> **Guest MicroVM Kernel**: Custom slim [`7.0.0-stratabox-microvm`](../deploy/firecracker-kernel/microvm.config) (`15.75 MiB`, 46 built-in drivers, 0 `.ko` modules; Round 1 baseline used Ubuntu generic `67.72 MiB` `vmlinux`)  
> **Hypervisors & Runtime**: Firecracker `v1.18.0` + `Jailer v1.18.0` (`MicroVm`), QEMU `8.2.2` + `/dev/vhost-vsock` (`FullVm`), 100% static `x86_64-unknown-linux-musl` `stratabox-agent`  
> **Reproducibility Toolkit**: [`deploy/gcp-loadtest/`](../deploy/gcp-loadtest/README.md)

---

## 1. Executive Summary & Headline Results

To validate StrataBox's stateless control plane (`ApiServer` + `PlacementEngine` + `Watcher`), composable `EROFS + OverlayFS` storage stack, and all four isolation backends (`FnCall`, `Container`, `MicroVm`, `FullVm`) under extreme burst provisioning storms, we executed progressive multi-node stress tests across two GCP Spot topologies (up to **10 Edge nodes / 192 vCPUs / 640 GiB Edge RAM**).

### Headline Achievements (10-Edge Spot Cluster: 160 Edge vCPUs / 640 GiB RAM + 1×16c Control Plane)

| Execution Backend | Peak Live / Zero-Error | Peak Rate / QPS | Create p50 / p99 | Full-Fleet Exec p99 | Pause → Auto-Resume | Physical RAM / Sandbox | Edge Peak CPU | Control Peak CPU | 10-Node Skew | Leaked |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`FnCall`** (Warm Python) | **105,000 calls** (2,048 conc.) | **`56,104 QPS`** | `6.18 / 28.84 ms` | — | — | Constant pool | — | — | **`1.00x`** | **`0`** |
| **`Container`** (EROFS + eBPF) | **`40,000 / 40,000`** (`4,000`/node) | **`1,068.7 /s`** (4k)<br>`477.9 /s` (40k) | `1,318 / 5,499 ms` (40k) | **`490.5 ms`** (40k live) | `357 ms` → **`2.0 ms`** (300 batch) | **`~13 MiB`** | `89.7%` | **`21.2%`** | **`1.00x`** (±2/40k) | **`0`** |
| **`MicroVm` Cold** (R1: 68M Ubuntu) | **`4,200 / 4,200`** (`420`/node) | `75.4 /s` (1k)<br>`53.5 /s` (4.2k) | `3,064 / 8,720 ms` (4.2k) | `295.9 ms` (4.2k live) | `631 ms` → `218.5 ms` (`6.26 GiB` freed) | `~138 MiB` (256M spec) | `99.95%` | `1.37%` | `1.07x` | **`0`** |
| **`MicroVm` Cold** (R2: **15.75M Slim**) | **`4,155` live** (`2,000/2,000` 0-err @ c=256) | **`131.7 /s`** (1k)<br>`120.4 /s` (2k) | **`1,494 / 5,651 ms`** (4.1k) | `363.5 ms` (4.15k live) | — | **`~63 MiB`** (`31.6 GiB` free/node) | `99.97%` | `6.78%` | `1.12x` | **`0`** |
| **`MicroVm` Clone** (R2: **10-Edge `file`**) | **`4,535` live** (`3,996/4,000` 99.9%) | **`189.5 /s`** (1k)<br>`77.4 /s` (4k) | **`567 / 3,460 ms`** (4k) | `379.9 ms` (4k live) | — | **`~19 MiB`** (`49.7–54.1 GiB` free/node) | `100.0%` | `7.43%` | `1.18x` | **`0`** |
| **`FullVm`** (QEMU/KVM 512M) | **`1,600 / 1,600`** (`160`/node)<br>Breaking point: **`2,000`** | **`39.8 /s`** (900)<br>`22.1 /s` (1.6k) | `3,382 / 17,877 ms` (1.6k) | **`167.6 ms`** (1.6k live) | `973 ms` → **`241.5 ms`** (`8.56 GiB` freed) | **`~265 MiB`** (512M spec) | **`98.9%`** | **`1.31%`** | `1.09x` | **`0`** |

**Key Takeaways:**
1. **Zero Control-Plane Bottleneck**: A single 16-vCPU `stratabox-control` instance coordinated **40,000 simultaneous live containers** at only **`21.2%` CPU** (60.9 / 64 GiB RAM free) and **4,535 live Firecracker MicroVMs** at **`7.43%` CPU**, while sustaining **`56,104 QPS`** on stateless `FnCall`.
2. **Near-Ideal Power-of-k-Choices Balance**: Across 10 independent Edge nodes, a 40,000-container provisioning storm landed with **`1.00x` skew** (`3998–4002` containers per Edge, max deviation ±2 out of 40,000).
3. **Slim Kernel + 10-Edge File-Backed Snapshot Cloning Turns MicroVMs Near Container Density**: Replacing the `67.72 MiB` Ubuntu generic kernel with the custom `15.75 MiB` `7.0.0-stratabox-microvm` kernel and adding multi-edge snapshot scheduling (`cached_snapshots` + `required_snapshot_id` Power-of-k) slashed MicroVM physical host RAM from **`~138 MiB` → `~63 MiB` (cold) → `~19 MiB` (file-backed clone, 7.3× lower!)**, boosted 1k burst throughput **`2.51×` (`75.4 → 189.5/s`)**, cut 4k `create p50` **`5.4×` (`3,064 → 567 ms`)**, and reached **`4,535` live MicroVMs** while leaving **`49.69–54.07 GiB` FREE RAM per 64 GiB Edge** (shifting the physical ceiling completely from RAM to nested-KVM CPU watermark).
4. **Zero Resource Leaks Across Every Run**: Every single burst step across both rounds — including capacity oversubscription, `98%` host CPU watermark backpressure, and the `FullVm` physical breaking point (`2,000` VMs) — tore down to **0 active sandboxes** and **0 orphan mounts/cgroups**.
5. **Four Real Production Fixes + Multi-Edge Snapshot Affinity Validated Under Load**: Large-scale testing uncovered and verified fixes for a `FullVm` 60-CID wrap-around collision bug (unlocking `240 -> 1,600+` live FullVMs), high-concurrency `bpf(BPF_PROG_LOAD)` `EAGAIN` contention (`> 1,068/s` containers), structured Edge `5xx` diagnostics, Ubuntu 24.04 `mkfs.erofs` compatibility (`0 FAIL` across all 10 Edges), and 100%-accurate subset snapshot affinity (`599/599` routed strictly to 3 snapshot-bearing Edges, `0` leaked to the remaining 7).

---

## 2. Cluster Topologies & Test Methodology

### 2.1 GCP Spot Topologies Tested

| Topology | Control Plane | LoadGen + Prometheus | Edge Fleet | Total Cluster Resources | Runs Executed |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Cluster A (4-Edge High-Spec)** | 1 × `n2-standard-16` Spot | 1 × `n2-standard-16` Spot | **4 × `n2-standard-32` Spot** (Intel Ice Lake, nested KVM, 4×375 GiB Local NVMe SSD, 32 GiB swap + `zswap`) | 160 vCPU / 640 GiB RAM (128 Edge vCPU / 512 GiB Edge RAM) | `smoke-01`, `medium-01`, `extreme-01`, `extreme-fullvm-01/02`, `ultimate-01` |
| **Cluster B (10-Edge Scale-Out)** | 1 × `n2-standard-16` Spot | 1 × `n2-standard-16` Spot | **10 × `n2-standard-16` Spot** (Intel Ice Lake, nested KVM, `--no-address` + Cloud NAT, 38 GiB `pd-balanced`, 8 GiB swap + `zswap`) | 192 vCPU / 768 GiB RAM (160 Edge vCPU / 640 GiB Edge RAM) | R1: `ten-edge-01`, `break-01`<br>R2: `slim-cold-01/02`, `slim-clone-01/02` |

### 2.2 Load Generation & Observability Stack
- **Isolated Load Generator (`sbx-lt-loadgen`)**: Multi-process Python `asyncio` + `aiohttp` (`8–16` OS worker processes, `ulimit -n 262144`, `ip_local_port_range = 10240 65000`) running inside the same GCP VPC (< 0.3 ms RTT to Control Plane) to eliminate client GIL and WAN bottlenecks.
- **2-Second Telemetry**: Prometheus v2.55.1 scraped `stratabox-control` (`:18080/metrics`), every `stratabox-edge` (`:19001/metrics`), and `node_exporter` (`:9100/metrics`) across all nodes every 2 seconds.
- **End-to-End Verification Per Step**: Every burst step executed:
  1. Concurrent `POST /v1/sandboxes` burst until all `target` sandboxes were provisioned.
  2. Concurrent `POST /v1/sandboxes/{id}/exec` across **100% of live sandboxes** to prove every control channel (`aether` UDS / Firecracker `vsock` UDS / QEMU `AF_VSOCK`) was genuinely healthy.
  3. Optional batch `POST /v1/sandboxes/{id}/pause` followed by transparent auto-resume via `exec`.
  4. Concurrent `DELETE /v1/sandboxes/{id}` teardown followed by `GET /v1/watcher/fleet` leak audit (`active_sandboxes == 0`).

---

## 3. Detailed Quantitative Results

### 3.1 Stateless `FnCall` Fast-Path QPS Ceiling (`ten-edge-01`, 16 Workers, 10 Edges)

| Concurrency | Total Calls | Succeeded | Wall (s) | **Cluster QPS** | Warm Hit % | E2E p50 (ms) | E2E p99 (ms) | Edge Skew |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `512` | `20,000` | `20,000` | `0.36` | **`56,104.1`** | `100.0%` | `6.18` | **`28.84`** | `1.00x` |
| `1,024` | `35,000` | `35,000` | `0.64` | **`54,648.6`** | `100.0%` | `12.85` | **`71.00`** | `1.00x` |
| `2,048` | `50,000` | `50,000` | `1.10` | **`45,553.3`** | `100.0%` | `22.29` | **`92.73`** | `1.01x` |

- On Cluster A (4 Edges, `ultimate-01`), the same 16-worker harness peaked at **`52,172 QPS`** (`p50 = 5.82 ms`, `p99 = 45.37 ms`).
- Control Plane `/metrics` histogram confirmed `>99.9%` of `POST /v1/fncall/invoke` server-side latencies stayed `<= 5 ms` under moderate concurrency (`0.47 ms` mean in `medium-01`).

### 3.2 `Container` Density & Breaking-Point Progression (`ten-edge-01` + `break-01`, 10 Edges)

| Target | Created / Failed | Wall (s) | Rate (/s) | Create p50 (ms) | Create p99 (ms) | Exec OK / p99 (ms) | Teardown (s) | Skew | Edge Peak CPU | Min Edge Free RAM | Max FDs / Edge | Leaked |
| ---: | :---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `4,000` | `4,000 / 0` | `3.74` | **`1,068.7`** | `523.5` | `1,476.0` | `4k/4k` (`63.1`) | `1.88` | `1.08x` | — | — | — | `0` |
| `6,000` | `6,000 / 0` | `5.85` | **`1,025.6`** | `533.8` | `1,477.6` | `6k/6k` (`82.6`) | `3.87` | `1.01x` | — | — | — | `0` |
| `8,000` | `8,000 / 0` | `8.81` | `907.6` | `567.9` | `2,017.9` | `8k/8k` (`87.7`) | `5.99` | `1.01x` | — | — | — | `0` |
| `10,000` | `10,000 / 0` | `10.91` | `916.2` | `609.6` | `1,782.5` | `10k/10k` (`96.1`) | `3.78` | `1.01x` | — | — | — | `0` |
| `12,000` | `12,000 / 0` | `14.88` | `806.3` | `825.9` | `2,444.2` | `12k/12k` (`220.8`) | `6.70` | `1.11x` | `86.2%` | `51.91 GiB` | — | `0` |
| `16,000` | `16,000 / 0` | `23.37` | `684.6` | `904.4` | `3,467.9` | `16k/16k` (`213.0`) | `8.79` | `1.10x` | `89.0%` | `46.39 GiB` | — | `0` |
| `20,000` | `20,000 / 0` | `30.94` | `646.4` | `1,057.5` | `3,595.8` | `20k/20k` (`151.9`) | `13.55` | `1.01x` | `94.2%` | `40.84 GiB` | — | `0` |
| `25,000` | `25,000 / 0` | `40.27` | `620.8` | `1,060.9` | `3,732.8` | `25k/25k` (`148.9`) | `19.08` | **`1.00x`** | `91.0%` | `34.06 GiB` | — | `0` |
| `30,000` | `30,000 / 0` | `51.06` | `587.6` | `1,160.9` | `4,117.0` | `30k/30k` (`282.2`) | `31.14` | **`1.00x`** | `90.3%` | `24.60 GiB` | — | `0` |
| **`40,000`** | **`40,000 / 0`** | **`83.70`** | **`477.9`** | `1,318.0` | **`5,498.9`** | **`40k/40k` (`490.5`)** | `57.30` | **`1.00x`** | `89.7%` | **`10.50 GiB`** | `87,058` | **`0`** |

- **40,000-Container Placement Spread Across 10 Edges**:
  `edge-01: 3999 | edge-02: 4002 | edge-03: 4000 | edge-04: 4000 | edge-05: 3999 | edge-06: 4000 | edge-07: 3999 | edge-08: 4002 | edge-09: 3998 | edge-10: 4001`
- **Batch Container `pause()` + Transparent `auto-resume`** (`300/300` sample at 10,000 live containers):
  `pause p50 = 357.3 ms` (`p99 = 1,296.2 ms`), **`auto-resume p50 = 2.0 ms` (`p99 = 16.0 ms`)**, `231.5 MiB` reclaimed.
- **Physical Ceiling Analysis**: Free RAM dropped linearly from `51.9 GiB` (1,200/node) to `10.5 GiB` (4,000/node) — roughly **`~13 MiB` physical RAM per live container** (including shared EROFS page cache, `stratabox-agent`, namespaces, veth, and cgroup v2 metadata). Extrapolated physical OOM ceiling on 64 GiB nodes is **~47,000–48,000 containers** (`~4,700–4,800`/node).

### 3.3 `MicroVm` (Firecracker `v1.18.0` Nested KVM, 256 MiB Guest RAM) (`ten-edge-01` + `break-01`)

| Target | Created / Failed | Wall (s) | Rate (/s) | Create p50 (ms) | Create p99 (ms) | Exec OK / p99 (ms) | Teardown (s) | Skew | Edge Peak CPU | Min Edge Free RAM | Max FDs / Edge | Leaked |
| ---: | :---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `500` | `500 / 0` | `7.86` | `63.6` | `1,905.9` | `3,685.7` | `500/500` (`69.1`) | `3.03` | `1.47x` | — | — | — | `0` |
| `1,000` | `1,000 / 0` | `13.27` | **`75.4`** | `1,669.4` | `4,592.3` | `1k/1k` (`79.5`) | `8.07` | `1.07x` | — | — | — | `0` |
| `1,600` | `1,600 / 0` | `23.26` | `68.8` | `1,953.0` | `3,974.6` | `1.6k/1.6k` (`106.9`) | `7.86` | `1.11x` | — | — | — | `0` |
| `2,000` | `2,000 / 0` | `30.87` | `64.8` | `2,658.7` | `5,370.8` | `2k/2k` (`354.1`) | `13.06` | `1.15x` | `95.6%` | `18.37 GiB` | — | `0` |
| `2,500` | `2,500 / 0` | `41.58` | `60.1` | `2,608.6` | `8,110.6` | `2.5k/2.5k` (`270.8`) | `38.86` | `1.07x` | `97.1%` | `16.95 GiB` | — | `0` |
| `3,000` | `3,000 / 0` | `49.37` | `60.8` | `2,837.8` | `6,198.8` | `3k/3k` (`247.9`) | `20.08` | `1.16x` | `99.9%` | `17.61 GiB` | — | `0` |
| `3,600` | `3,600 / 0` | `62.59` | `57.5` | `3,027.0` | `7,529.0` | `3.6k/3.6k` (`367.1`) | `32.24` | `1.08x` | `99.9%` | `11.62 GiB` | — | `0` |
| **`4,200`** | **`4,200 / 0`** | **`78.57`** | `53.5` | `3,063.6` | **`8,720.0`** | **`4.2k/4.2k` (`295.9`)** | `43.36` | `1.07x` | **`99.95%`** | **`4.30 GiB`** | `26,641` | **`0`** |

- **Batch MicroVM `pause()` + Transparent `auto-resume`** (`50/50` sample in `ten-edge-01`):
  `pause p50 = 631.4 ms`, `auto-resume p50 = 218.5 ms` (`p99 = 353.0 ms`), **`6,406.7 MiB` (`6.26 GiB`) host VMM RAM reclaimed**.
- **Physical Ceiling Analysis (Round 1 Baseline)**: At `4,200` live Firecracker MicroVMs (`406–433`/node), every 16-vCPU / 64-GiB Edge sat at **`98.3%–99.95%` CPU** and **`4.30–6.89 GiB` remaining RAM** (`~138 MiB` actual host RAM per live 256-MiB guest) — standing right at the physical OOM threshold (~4,400–4,500 MicroVMs) with **0 errors and 0 leaks**.

### 3.3b Round 2: Slim MicroVM Kernel (`7.0.0-stratabox-microvm`) & 10-Edge Snapshot Clone (`slim-cold-01/02`, `slim-clone-01/02`)

Replacing the `67.72 MiB` Ubuntu generic guest kernel with our custom `15.75 MiB` `7.0.0-stratabox-microvm` kernel (`46` built-in drivers, `0` `.ko` modules) and deploying Multi-Edge Snapshot Template Power-of-k Scheduling (`EdgeHeartbeatSnapshot.cached_snapshots` + `PlacementSelectRequest.required_snapshot_id`) produced dramatic apples-to-apples gains on the identical 10-Edge `n2-standard-16` Spot topology (all 10 Edges passed `stratabox doctor` with `0 FAIL` and `built-in drivers ok`):

#### A. Head-to-Head Comparison on 10 × `n2-standard-16` (256 MiB Guest RAM Spec)

| Mode (10 Edges) | 1,000-VM Rate & Wall | 2,000-VM Rate & Min Free RAM | ~4,000–4,500-VM Create p50 / p99 | Peak Live MicroVMs | Min / Avg Free RAM at Peak | **Actual Physical RAM / VM** | Exec OK at Peak | Leaked |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **R1: Cold Boot (`67.72 MiB` Ubuntu)** | `75.4 /s` (`13.27 s`) | `64.8 /s` / `18.37 GiB` | `3,064 / 8,720 ms` (4,200) | `4,200` | `4.30` / `~5.5 GiB` | `~138 MiB` | `4,200 / 4,200` | `0` |
| **R2: Cold Boot (`15.75 MiB` Slim)** | **`131.7 /s`** (`7.59 s`, **+74.7%**) | **`120.4 /s`** (**+85.8%**) / **`46.05 GiB`** | **`1,494 / 5,651 ms`** (4,127, **-51.2% p50**) | `4,155` | **`31.57`** / **`33.41 GiB`** | **`~63 MiB`** (**2.2× less**) | `4,155 / 4,155` | **`0`** |
| **R2: 10-Edge `file` Snapshot Clone** | **`189.5 /s`** (`5.28 s`, **2.51×**) | **`139.1 /s`** (**2.15×**) / **`52.35 GiB`** | **`567 / 3,460 ms`** (3,996, **5.4× faster p50**) | **`4,535`** | **`49.69`** / **`52.15 GiB`** | **`~19 MiB`** (**7.3× less!**) | **`4,535 / 4,535`** | **`0`** |

#### B. Detailed Round 2 Step Progression (`slim-cold-01/02` + `slim-clone-01/02`)

| Run / Mode | Conc. | Target | Created / Failed | Wall (s) | Rate (/s) | Create p50 (ms) | Create p99 (ms) | Exec OK / p99 (ms) | Del (s) | Skew | Peak Edge CPU | Min Edge Free RAM | Leaked |
| :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `slim-cold-01` (Cold) | `256` | `1,000` | `1,000 / 0` | `7.59` | **`131.7`** | `1,632.8` | `3,368.8` | `1k/1k` (`156.5`) | `6.77` | `1.38x` | `80.9%` | **`52.87 GiB`** | `0` |
| `slim-cold-01` (Cold) | `256` | `2,000` | `2,000 / 0` | `16.61` | **`120.4`** | `1,745.2` | `4,782.4` | `2k/2k` (`193.2`) | `13.89` | `1.14x` | `97.6%` | **`46.05 GiB`** | `0` |
| `slim-cold-01` (Cold) | `256` | `3,000` | `2,997 / 3` | `35.86` | `83.6` | `2,254.2` | `9,908.7` | `2,997/2,997` (`287.6`) | `29.07` | `1.09x` | `99.95%` | **`39.77 GiB`** | `0` |
| `slim-cold-02` (Cold) | `96` | `4,200` | `4,127 / 73` | `84.81` | `48.7` | **`1,493.7`** | **`5,651.3`** | `4,127/4,127` (`355.7`) | `52.67` | `1.14x` | `100.0%` | **`31.85 GiB`** | `0` |
| `slim-cold-02` (Cold) | `96` | `5,500` | `4,155 / 1,345` | `85.07` | `48.8` | `1,542.7` | `8,059.0` | `4,155/4,155` (`363.5`) | `41.77` | `1.12x` | `99.97%` | **`31.57 GiB`** | `0` |
| `slim-clone-01` (**3/10 Subset**) | `256` | `600` | `599 / 1` | `14.17` | `42.3` | `4,371.1` | `8,210.0` | `599/599` (`1,265.4`) | `15.51` | `1.38x` | `99.97%` (3 nodes)<br>`0.16%` (other 7) | `49.28 GiB` | `0` |
| `slim-clone-01` (10-Edge Clone) | `256` | `1,000` | `1,000 / 0` | **`5.28`** | **`189.5`** | **`877.8`** | **`2,906.8`** | `1k/1k` (`482.3`) | `3.55` | `1.44x` | `88.5%` | **`56.03 GiB`** | `0` |
| `slim-clone-01` (10-Edge Clone) | `256` | `2,000` | `1,993 / 7` | `14.33` | **`139.1`** | `1,070.5` | `4,911.2` | `1,993/1,993` (`559.9`) | `14.13` | `1.29x` | `99.95%` | **`52.35 GiB`** | `0` |
| `slim-clone-02` (10-Edge Clone) | `64` | `4,000` | `3,996 / 4` | `51.64` | `77.4` | **`566.7`** | **`3,459.8`** | `3,996/3,996` (`379.9`) | `44.54` | `1.18x` | `100.0%` | **`49.84 GiB`** | `0` |
| `slim-clone-02` (10-Edge Clone) | `64` | `6,000` | **`4,535`** / `1,465` | `75.52` | `60.0` | **`642.4`** | `6,511.2` | **`4,535/4,535`** (`574.5`) | `53.32` | `1.19x` | `100.0%` | **`49.69 GiB`** | **`0`** |

- **Multi-Edge Subset Snapshot Affinity Proof (`slim-clone-01`, `tpl-subset-3`)**:
  - Seeding `tpl-subset-3` on ONLY 3 of 10 Edges (`edge-01`, `edge-02`, `edge-03`) and firing `600` concurrent `from_snapshot_id` clones through `ApiServer` landed **100% (`599/599`) strictly on the 3 snapshot-bearing Edges** (`edge-01: 234 | edge-02: 196 | edge-03: 169`, `off_target = []`), while `edge-04..10` remained completely idle (`0.10%–0.16%` CPU, `~59 GiB` free RAM).
- **Bottleneck Shift Analysis (RAM → Nested-KVM CPU Watermark)**:
  - Every `RESOURCE_EXHAUSTED` rejection above `~4,155` cold / `~4,535` cloned MicroVMs was cleanly triggered by Edge's built-in **`host CPU watermark exceeded (> 98.0%)`** guard (confirmed immediately via our new structured Edge `5xx` logs) as **`~450` simultaneous nested-KVM guests per 16-vCPU VM (`28:1` nested vCPU overcommit)** saturated host CPU.
  - Physical RAM is no longer the limiting factor: at **`4,535` live Firecracker MicroVMs** (`416–493`/node), the 10 Edges still had **`49.69–54.07 GiB` FREE RAM per 64 GiB node** (`~19 MiB` actual host RAM per live 256-MiB MicroVM — within `1.5×` of bare Linux Containers!). On bare-metal hosts (without GCP nested-KVM tax) or higher-core instances, a single 64 GiB Edge now has physical RAM headroom for **`~2,000+` live file-backed MicroVM clones** (`20,000+` across 10 nodes).

### 3.4 `FullVm` (QEMU/KVM `8.2.2`, 512 MiB Guest RAM, `AF_VSOCK`) (`ten-edge-01` + `break-01`)

| Target | Created / Failed | Wall (s) | Rate (/s) | Create p50 (ms) | Create p99 (ms) | Exec OK / p99 (ms) | Teardown (s) | Skew | Edge Peak CPU | Min Edge Free RAM | Max FDs / Edge | Leaked |
| ---: | :---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `300` | `300 / 0` | `8.47` | `35.4` | `3,059.1` | `4,422.3` | `300/300` (`48.3`) | `1.42` | `1.62x` | — | — | — | `0` |
| `600` | `600 / 0` | `15.70` | `38.2` | `2,884.1` | `4,467.8` | `600/600` (`53.3`) | `3.50` | `1.43x` | — | — | — | `0` |
| `900` | `900 / 0` | `22.64` | **`39.8`** | `2,904.7` | `4,232.2` | `900/900` (`56.4`) | `5.66` | `1.10x` | — | — | — | `0` |
| `1,000` | `1,000 / 0` | `25.63` | `39.0` | `2,946.6` | `4,374.2` | `1k/1k` (`57.0`) | `6.32` | `1.16x` | — | — | — | `0` |
| `1,200` | `1,200 / 0` | `36.45` | `32.9` | `3,486.8` | `7,022.0` | `1.2k/1.2k` (`209.1`) | `6.12` | `1.12x` | `99.9%` | `24.94 GiB` | — | `0` |
| **`1,600`** | **`1,600 / 0`** | `72.51` | `22.1` | `3,381.8` | `17,876.6` | **`1.6k/1.6k` (`167.6`)** | `6.36` | `1.15x` | `98.5%` | `14.73 GiB` | — | **`0`** |
| **`2,000`** *(cliff)* | `2,000 / 0` | `123.16` | `16.2` | `3,961.3` | `22,030.5` | **`1,803 / 2,000`** (`9.85%` fail) | `9.48` | `1.09x` | **`98.9%`** | **`5.06 GiB`** | `20,587` | **`0`** |

- **Batch FullVm QMP `pause()` + Transparent `auto-resume`** (`30/30` sample in `ten-edge-01`):
  `pause p50 = 973.5 ms` (`p99 = 1,018.6 ms`), `auto-resume p50 = 241.5 ms`, **`8,764.9 MiB` (`8.56 GiB`) host RAM reclaimed**.
- **True Physical Breaking Point Pinpointed**: At `2,000` live 512-MiB QEMU FullVMs (`192–210` VMs per 16-vCPU / 64-GiB Edge = **12.5:1 nested vCPU overcommit** + `5.06 GiB` free RAM), all 2,000 VMs booted (`100%`), but `9.85%` (`197 / 2,000`) of concurrent `AF_VSOCK` `exec` calls timed out under extreme CPU & memory pressure. Teardown still succeeded cleanly in **`9.48 s`** with **0 leaked sandboxes**.

### 3.5 Capacity Oversubscription & `503 RESOURCE_EXHAUSTED` Backpressure (`medium-01`, 4 Edges / 1,200 Slots)

- Fired **`1,380`** concurrent container creations against a **`1,200`-slot** cluster cap (`300`/Edge):
  - Provisioned **exactly `1,200`** containers (`edge-01: 300 | edge-02: 300 | edge-03: 300 | edge-04: 300`, `skew = 1.00x`).
  - Cleanly rejected the exact **`180`** excess requests with HTTP `503 RESOURCE_EXHAUSTED`.
  - Prometheus recorded `stratabox_control_placement_retries_total = 720` (`180 × 4` automatic `exclude_edges` retries) and `180` `retries_exhausted / no_candidate`, with **0 crashes and 0 leaked sandboxes**.

---

## 4. Production Bugs & Optimizations Discovered and Fixed

Large-scale testing surfaced four real engineering issues that were fixed in the repository and re-verified on GCP Spot:

1. **P0 — `FullVm` 60-CID Wrap-Around & Cross-VM `AF_VSOCK` Collision** ([`crates/stratabox-sandbox/src/vm/vsock.rs`](../crates/stratabox-sandbox/src/vm/vsock.rs), [`crates/stratabox-sandbox/src/vm/qmp/qemu_args.rs`](../crates/stratabox-sandbox/src/vm/qmp/qemu_args.rs))
   - **Symptom**: On Cluster A (4 Edges), pushing `FullVm` to `400` and `600` caused `SANDBOX_FAILED` (`4%`) and capped successful `exec` at **exactly `240` (`4 × 60`)**.
   - **Root Cause**: `allocate_guest_cid()` computed `base + (NEXT_VSOCK_CID.fetch_add(1) % 60)`, wrapping onto live VMs' `/dev/vhost-vsock` CIDs after 60 VMs/node (posing a multi-tenant control-channel collision hazard).
   - **Fix**: Replaced with a **16,384-CID RAII `GuestCidLease`** backed by a locked `HashSet<u32>` released automatically on `VmInstance::drop()` / spawn abort.
   - **Verified Impact**: `FullVm` jumped from a hard `240` ceiling to **`1,600 / 1,600` (100%)** on 10 Edges (and `800 / 800` on 4 Edges) with zero CID collisions.

2. **P1 — High-Concurrency `bpf(BPF_PROG_LOAD)` `EAGAIN` & Unconditional Verifier Logging** ([`crates/stratabox-sandbox/src/network/ebpf/syscall/`](../crates/stratabox-sandbox/src/network/ebpf/syscall/))
   - **Symptom**: At `3,000–6,000` concurrent containers (`extreme-01` / `ultimate-01`), `0.03%–0.08%` failed with HTTP `500`: `bpf(BPF_PROG_LOAD) failed: Resource temporarily unavailable (os error 11)`.
   - **Root Cause**: `load_cgroup_sock_addr_prog()` loaded every container's eBPF firewall with `log_level = 1` (forcing kernel verifier trace string formatting on every container) and did not retry transient kernel `EAGAIN`/`EINTR`.
   - **Fix**: Switched hot path to `log_level = 0` with a 10-attempt `EAGAIN`/`EINTR` retry loop, falling back to `log_level = 1` only on permanent errors.
   - **Verified Impact**: **0 failures across `168,000+` cumulative container creations** up to `40,000` live concurrent containers, while cluster creation throughput nearly doubled (`565/s -> 1,068.7/s`).

3. **Observability — Edge `5xx` Structured Error Logging** ([`crates/stratabox-edge/src/router/`](../crates/stratabox-edge/src/router/))
   - Added structured `tracing::error!` logging (`edge_id`, `op`, `resource_id`, `status`, `code`, `message`) across all Edge mutation/exec/snapshot handlers whenever a `5xx` response is returned — enabling immediate root-cause identification of both the eBPF `EAGAIN` contention and the `98%` host CPU admission watermark during Round 2.

4. **Host Compatibility — `stratabox doctor` on Ubuntu 24.04 (`erofs-utils 1.7.1`) & Built-In Guest Drivers** ([`crates/stratabox-daemon/src/doctor/probes.rs`](../crates/stratabox-daemon/src/doctor/probes.rs), [`crates/stratabox-daemon/src/doctor/vm_probes.rs`](../crates/stratabox-daemon/src/doctor/vm_probes.rs))
   - Added `--help` fallback when `mkfs.erofs --version` is unsupported by Ubuntu 24.04's `erofs-utils 1.7.1`, plus built-in (`=y`) guest driver detection for slim MicroVM kernels, bringing all 10 GCP Edges to **0 `FAIL` checks**.

5. **Slim Custom Firecracker Guest Kernel (`7.0.0-stratabox-microvm`)** ([`deploy/firecracker-kernel/microvm.config`](../deploy/firecracker-kernel/microvm.config), [`deploy/firecracker-kernel/build-vmlinux.sh`](../deploy/firecracker-kernel/build-vmlinux.sh))
   - Replaced the `67.72 MiB` Ubuntu generic kernel + `.ko` modules with a reproducible `15.75 MiB` (`-76.7%`) Firecracker guest kernel with all 46 required drivers built-in (`=y`).
   - **Verified Impact**: Cut single-VM cold-boot host RAM by **`2.2×` (`~138 → ~63 MiB`)**, boosted 10-Edge 1k/2k cold-boot throughput by **`+74.7% / +85.8%` (`131.7 / 120.4 /s`)**, and halved 4k cold-boot `p50` (`3,064 → 1,494 ms`).

6. **Multi-Edge Cross-Node MicroVM Snapshot Template Power-of-k Scheduling** ([`crates/stratabox-proto/src/models/fleet.rs`](../crates/stratabox-proto/src/models/fleet.rs), [`crates/stratabox-control/src/placement.rs`](../crates/stratabox-control/src/placement.rs), [`crates/stratabox-control/src/apiserver/sandboxes.rs`](../crates/stratabox-control/src/apiserver/sandboxes.rs))
   - Extended `EdgeHeartbeatSnapshot` with `cached_snapshots` and `PlacementSelectRequest` with `required_snapshot_id`, enabling `ApiServer` to load-balance `from_snapshot_id` and `POST /v1/snapshots/{id}/clone` across all snapshot-bearing Edges via Power-of-k + `503` retry with graceful single-owner fallback.
   - **Verified Impact**: `100%` (`599/599`) subset snapshot affinity on 3/10 Edges (`0` leaked to the remaining 7), **`189.5 /s`** 1k clone throughput (`2.51×` vs R1 cold boot), **`567 ms`** `p50` at 4k VMs (`5.4×` faster), and **`4,535` live MicroVMs** consuming only **`~19 MiB` physical host RAM/VM** (`49.69–54.07 GiB` free per 64 GiB Edge).

---

## 5. Post-Report Architecture Upgrades & Bare-Metal Scale-Out

- **Shared Per-Edge Global Cgroup v2 eBPF Firewall *(Implemented in [`crates/stratabox-sandbox/src/network/ebpf/`](../crates/stratabox-sandbox/src/network/ebpf/))*:** Eliminated per-container `BPF_PROG_LOAD` completely by loading **1 global pair of cgroup v2 eBPF programs** (`connect4`/`connect6` + `udp4`/`udp6`) per Edge keyed by `bpf_get_current_cgroup_id()` over `BPF_MAP_TYPE_HASH_OF_MAPS` (`LPM_TRIE` inner maps + `::ffff:a.b.c.d` IPv4-mapped IPv6 bypass protection), paired with pure-Rust `AF_NETLINK (NETLINK_ROUTE)` veth setup and once-per-node NAT bootstrap.
- **Bounded Snapshot Heavy-I/O Semaphore & Cross-Node UFFD $\rightarrow$ File Clone *(Implemented in [`crates/stratabox-edge/src/config.rs`](../crates/stratabox-edge/src/config.rs) & `crates/stratabox-sandbox/src/uffd/remote`)*:** Added per-Edge `max_concurrent_snapshots` heavy-I/O `Semaphore` (default `4`) to bound simultaneous `pause`, `create_snapshot`, `fork`, and background materialization disk writes, plus 256 KiB sparse `SEEK_DATA`/`SEEK_HOLE` chunk export (SharedDir, Peer-Edge HTTP `Range`, and AWS SigV4 S3 `Range`) where a cold Edge boots the 1st clone via `UFFD` demand paging while background-materializing sparse `vm.mem` so 2nd..Nth clones share host Page Cache via `file` (`MAP_PRIVATE`).
- **Bare-Metal / High-Core MicroVM Clone Scale-Out + Idle Guest CPU Tuning**: Now that file-backed slim-kernel clones consume only `~19 MiB` host RAM/VM (`> 49 GiB` free RAM at `4,535` live VMs), the sole remaining ceiling on `n2-standard-16` is nested-KVM idle vCPU scheduling (`28:1` overcommit hitting the `98%` host CPU watermark). Running on bare-metal `x86_64` or `aarch64` hosts (no nested-KVM tax) and combining aggressive idle auto-pause with `file`-backed resume unlocks **`20,000+` MicroVMs** on the same 640 GiB RAM footprint.
