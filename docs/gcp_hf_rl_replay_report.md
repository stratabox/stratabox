# StrataBox GCP Multi-Track Hugging Face RL Trajectory Replay Benchmark Report

> **Date**: 2026-11-30  
> **Cloud Topology**: Google Cloud Platform (`us-central1-a`, `1 × n2-standard-16` Control Plane + `1 × c2d-standard-16` LoadGen/NFSv4 + `5 × n2-standard-32` Edge Fleet = `160` Edge vCPUs / `640 GiB` Edge RAM)  
> **Host OS & Kernel**: Ubuntu 24.04 LTS (`Linux 7.0.0-1018-gcp`, unified cgroup v2, loop-free file-backed EROFS, Landlock, AppArmor, eBPF)  
> **Guest MicroVM Kernel**: [`7.0.0-stratabox-microvm`](../deploy/firecracker-kernel/microvm.config) (`15.75 MiB`, 46 built-in drivers, 0 `.ko` modules)  
> **Hypervisors & Runtime**: Firecracker `v1.18.0` + `Jailer v1.18.0` (`MicroVm`), QEMU `8.2.2` + `/dev/vhost-vsock` (`FullVm`), static `x86_64-unknown-linux-musl` `stratabox-agent`  
> **Benchmark Harness & Raw Artifacts**: [`deploy/gcp-hf-replay/`](../deploy/gcp-hf-replay/) (`results/*.json`)

---

## 1. Executive Summary

Whereas synthetic microbenchmarks (`echo`, `sleep`, uniform rootfs layouts) validate raw control-plane concurrency, real reinforcement learning (RL) post-training and evaluation pipelines subject sandbox infrastructure to heavy, skewed runtime working sets: symbolic algebra (`sympy`/`numpy`), competitive C++20 compilation (`g++ -O2 -std=c++20`), multi-gigabyte `conda` software-engineering repositories (`SWE-smith`, `SWE-Gym`, `SWE-rebench`) running multi-turn `bash`/`str_replace`/`pytest` loops, stateful root CLI tasks (`Terminal-Bench`, `CyberGym`), and kernel-crash reproducers (`live-kbench` Syzkaller C programs).

To empirically validate StrataBox across all four execution backends (`FnCall`, `Container`, `MicroVm`, `FullVm`) and both RL operational regimes — **Mode 1 (Online-RL Rollout Pacing, 4–5 s simulated LLM generation think-time with cgroup v2 `memory.high` + `freezer` auto-pause)** and **Mode 2 (Zero-Think-Time Pure Replay, 0 s wait back-to-back throughput saturation)** — we executed end-to-end trajectory replays from **9 public Hugging Face datasets** across **24 real Docker Hub OCI images** converted into shared 256 KiB-chunked EROFS layers on a 5-Edge (`160` Edge vCPU / `640 GiB` RAM) GCP Spot cluster.

### Headline Empirical Results (5-Edge Cluster: `160` Edge vCPUs / `640 GiB` Edge RAM)

| Track & Backend | Real HF Datasets & OCI Environments | Mode 1: Online-RL Pacing (4–5 s Think Time) | Mode 2: Zero-Think-Time Max Throughput (0 s Wait) | Physical RAM / Live Sandbox | Edge Mean / Peak CPU | Leaked |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| **Track A1 (`FnCall` Warm Python TIR)** | `AI-MO/NuminaMath-TIR` (`1,000`) + `JoeYing/ReTool-SFT` (`300`) (`1,927` cells) | `c=512`: **`68.20 QPS`**, `100.0%` warm, e2e `p50=471.2 ms` / `p99=3,274.0 ms` | `c=256`: **`147.48 QPS`**, `100.0%` warm, e2e `p50=462.2 ms` / `p99=3,543.6 ms` | Constant pool (`4` slots/edge) | `3.8%` / `8.8%` (M1)<br>`8.6%` / `21.7%` (M2) | `0` |
| **Track A2-Py (`FnCall` 2-Stage Judge)** | `PrimeIntellect/SYNTHETIC-1` + `open-r1/verifiable-coding-problems-python` (`400` rollouts, `2,544` calls) | `c=512`: **`438.05 QPS`**, `100.0%` warm, `p50=1.60 ms` / `p99=170.6 ms` (`265` AC) | `c=256`: **`1,127.12 QPS`**, `100.0%` warm, `p50=10.16 ms` / `p99=495.6 ms` (`265` AC) | Constant pool (`4` slots/edge) | `1.5%` / `2.4%` (M1)<br>`3.6%` / `12.0%` (M2) | `0` |
| **Track A2-CPP (`Container` C++20 Judge)** | `open-r1/codeforces-cots` + `open-r1/codeforces` (`150` tasks on `gcc:13-bookworm` EROFS) | `c=150`: `150/150` created (`p50=296.1 ms`), `149/150` compiled (`p50=2,563.6 ms`), `99` AC, `149` auto-resumed (`p50=1.0 ms`) | `c=140`: **`33.13 traj/s`** (`4.53 s` wall), `create p50=231.5 ms`, `compile p50=2,595.3 ms` (`99` AC) | `118.18 MiB` (M1)<br>`202.48 MiB` (M2) | `28.0%` / `40.2%` (M1)<br>`49.2%` / `62.8%` (M2) | `0` |
| **Track B1 (`Container` SWE High-Fanout)** | `Kwai-Klear/SWE-smith-66k` + `SWE-bench/SWE-smith` (`5` `jyangballin/swesmith.*` EROFS layers) | **`1,024/1,024` live** in `16.19 s` (**`63.26/s`**, `create p50=286.7 ms`, `skew=1.094x`), `5,970` steps (`exec p50=39.4 ms`), `5,581` auto-resumes (`p50=1.0 ms`), **`128/128` frozen `SYS_openat2` diff reads** (`p50=7.42 ms`, `auto-resumed=false`) | `c=160` (`320` trajs): **`247.57 traj/min`** (`77.55 s` wall), **`117.38 steps/s` sustained** (`836.1 steps/s` burst), `exec p50=13.65 ms` | **`42.01 MiB`** (@ `1,024` live, M1)<br>**`201.76 MiB`** (@ `160` live, M2) | `17.1%` / `95.3%` (M1)<br>`21.4%` / `90.3%` (M2) | `0` |
| **Track B2 (`Container` SWE Low-Fanout 85-Turn)** | `SWE-Gym` (`8` `xingyaoww/*` images) + `nebius/SWE-rebench` (`6` `swerebench/*` images, 50–85 turns) | `c=96` (`18` turns): `96/96` live (`skew=1.111x`), `1,728/1,728` steps ok (`exec p50=17.7 ms`), `1,663` auto-resumes (`p50=1.0 ms`), **`32/32` frozen `SYS_openat2` diff reads** (`p50=3.42 ms`, `auto-resumed=false`) | `c=14` (`14` trajs, up to `85` turns): `14/14` completed (`751/751` steps ok, `exec p50=7.22 ms`, `file_edit p50=2.34 ms`) | `84.90 MiB` (M1)<br>`107.42 MiB` (M2) | `10.8%` / `61.0%` (M1)<br>`2.7%` / `9.2%` (M2) | `0` |
| **Track C1 (`MicroVm` 5-Edge Snapshot Clone)** | `yoonholee/terminalbench-trajectories` (`200`) + `Elfsong/cybergym-tasks` (`30`) (`4` `alexgshaw/*` snapshots) | `c=400`: **`400/400` live clones in `2.67 s` (`149.8/s`**, **`clone p50=144.47 ms`**), `1,590` turns (`p50=263.0 ms`), `40/40` `pause()` reclaimed **`3,754.45 MiB`** (`wake p50=84.5 ms`) | `c=100` (`230` trajs): **`230/230` cloned (`clone p50=100.14 ms`**, `p99=280.9 ms`), `1,108` turns (`p50=73.53 ms`), teardown `p50=8.14 ms` | **`34.89 MiB`** (@ `400` live, M1)<br>**`38.50 MiB`** (@ `100` live, M2) | `24.8%` / `59.5%` (M1)<br>`8.1%` / `22.0%` (M2) | `0` |
| **Track C2 (`FullVm` QEMU/KVM Kernel Isolation)** | `live-kbench/live-kbench` (`40` real `syzbot` Syzkaller C syscall reproducers on `base/gcc-13`) | `c=96`: **`96/96` live FullVMs in `6.26 s`** (`create p50=1,955.3 ms`), `96/96` `gcc -pthread` compiled (`p50=478.2 ms`), `2/96` guest panics contained (`5/5` host Edges healthy), `16/16` QMP `pause()` reclaimed **`5,776.48 MiB`** (`wake p50=161.5 ms`) | `c=50` (`100` evals): **`100/100` booted (`create p50=1,956.2 ms`)**, `100/100` `gcc` compiled (`p50=206.8 ms`), `2/100` guest panics contained (`5/5` host Edges healthy) | **`236.93 MiB`** (@ `96` live, M1)<br>**`268.88 MiB`** (@ `46` live, M2) | `13.8%` / `40.2%` (M1)<br>`17.6%` / `37.8%` (M2) | `0` |

### Key Architectural Validations

1. **4.8x RAM Compression Between Mode 1 (Online RL) and Mode 2 (Continuous Replay) on Identical SWE Images**: On the same `1–2.5 GiB` `SWE-smith` repositories (`memory_limit_mb = 1024`), active zero-think-time Python/`pytest` execution in Mode 2 consumed **`201.76 MiB`** per live container (`31.53 GiB` across `160` sandboxes), whereas Mode 1 (`think_time_s = 5.0`, `idle_auto_pause_ms = 3500`) held **`1,024` simultaneous live SWE containers** in **`42.01 MiB`** per container (`42.01 GiB` total across `640 GiB` cluster RAM, leaving `> 560 GiB` `MemAvailable`), reclaiming **`83.25 GiB`** cumulatively across `10,322` cgroup v2 `memory.high` + `freezer` cycles with **`1.0 ms` p50 transparent auto-resume**.
2. **Zero-Wake `SYS_openat2` Frozen Workspace Inspection**: Across `128` paused `SWE-smith` containers and `32` paused `SWE-Gym`/`SWE-rebench` containers (`160/160` total), reading `/workspace/patch.diff` and computing OverlayFS `upperdir` `diff_files` directly from host `SYS_openat2(RESOLVE_IN_ROOT)` succeeded in **`3.42–7.42 ms` p50** (`6.12–12.36 ms` p50 for full `diff_files`) with **`100%` `x-stratabox-auto-resumed: false`** and `160/160` containers remaining frozen afterward.
3. **256 KiB Chunked `EROFS+FUSE` Sparse Paging Cuts Remote Image Transfer by `96.58%`**: Across `6` real multi-gigabyte `SWE-Gym` `--multi-device` images (`2.35–3.09 GiB` EROFS, `55,210–91,437` files per image), full filesystem `stat`/`readdir` traversal fetched **`0` remote 256 KiB data chunks** on every image, cold multi-turn OpenHands + `pytest` replay touched only **`2.38%–4.51%` (`mean 3.12%`)** of 256 KiB data chunks (**`3.42%` total bytes including `meta.erofs`**), and second-sandbox replay over the warm NVMe L2 chunk cache fetched **`0` additional remote chunks**.
4. **Hardware Fault Containment Under Real Kernel Panics (`live-kbench`)**: Executing real upstream `syzbot` C syscall reproducers inside `FullVm` QEMU/KVM triggered genuine guest kernel hangs/panics in `2/96` (Mode 1) and `2/100` (Mode 2) VMs while `5/5` host Edge nodes maintained `0` errors, `< 0.7%` Control Plane CPU, and `0` leaked resources after teardown.

---

## 2. Cluster Topology & Storage Layout

All benchmarks executed sequentially on a dedicated 7-VM cluster in `us-central1-a` (`< 0.3 ms` intra-zone RTT) with Prometheus scraping `stratabox-control` (`:18080/metrics`), all five `stratabox-edge` daemons (`:19001/metrics`), and `node_exporter` (`:9100/metrics`) at **2-second** resolution.

| Role | GCP Instance Spec | Count | Storage & Kernel Configuration |
| :--- | :--- | :---: | :--- |
| **Control Plane** (`sbx-hf-ctrl`) | `n2-standard-16` (`16` vCPU, `64 GiB` RAM) | `1` | `stratabox-daemon control --poll-interval-ms 500 --placement-k 2`, NFSv4 `/mnt/shared-3fs` client |
| **LoadGen + Shared Store** (`sbx-hf-loadgen`) | `c2d-standard-16` (`16` vCPU, `64 GiB` RAM) | `1` | `2 × 375 GiB` (`750 GiB`) Local NVMe RAID-0 XFS backing `/mnt/shared-3fs` (32-thread NFSv4 server), Docker Engine (`mirror.gcr.io`), HF Parquet cache, Prometheus `:9090` |
| **Edge Compute Fleet** (`sbx-hf-edge-01..05`) | `n2-standard-32` (`32` vCPU, `128 GiB` RAM, Intel Ice Lake, nested KVM) | `5` | `Linux 7.0.0-1018-gcp`; `edge-01..04` equipped with `4 × 375 GiB` (`1.5 TB`) Local NVMe SSDs (`edge-05` on matched 3-volume PD layout within regional N2 NVMe quota):<br>• **Vol-A (`/var/lib/stratabox/store`)**: XFS `reflink=1,ftype=1` holding `images/`, NVMe L2 chunk cache, `7.0.0-stratabox-microvm` `vmlinux`, and Firecracker Jailer chroot `/var/lib/stratabox/store/jl` on the same filesystem (`st_dev`) for zero-copy hardlink DAX<br>• **Vol-B (`/var/lib/stratabox/runtime`)**: XFS `pquota,reflink=1,ftype=1,isize=512` (`OverlayFS` `upperdir`/`workdir` + snapshots)<br>• **Vol-C**: `64 GiB` swap + `zswap` (`zstd`/`zsmalloc`, `25%` pool)<br>• **Admission**: `--max-sandboxes 1024 --memory-mb 1048576 --cpu-cores 32 --pids-max 512 --shared-3fs-dir /mnt/shared-3fs` |

---

## 3. Dataset & OCI Image Corpus

All benchmark inputs were ingested directly from public Hugging Face Parquet shards and public Docker Hub repositories (zero synthetic sleep loops or mock repositories):

| Track | Hugging Face Datasets | Sampled Scale | Docker Hub / EROFS Layers Published to `/mnt/shared-3fs` |
| :--- | :--- | :--- | :--- |
| **A1** | `AI-MO/NuminaMath-TIR` + `JoeYing/ReTool-SFT` | `1,300` multi-turn TIR trajectories (`1,927` stateful prefix-replayed Python cells) | Host-mounted read-only `/usr` Python 3.12 (`sympy`, `numpy`, `scipy`, `pandas`, `mpmath`) inside `FnCallPool` |
| **A2-Py** | `open-r1/verifiable-coding-problems-python` (`5,164` problems) joined with `PrimeIntellect/SYNTHETIC-1` | `400` DeepSeek-R1 rollouts (`260` `score=1.0`, `140` `score=0.0` fail/TLE, `3,523` unit tests) | Stateless `FnCallPool` with `ITIMER_REAL` per-test timeout guard |
| **A2-CPP** | `open-r1/codeforces-cots` joined with `open-r1/codeforces` (`2,174` problems) | `150` C++20 solutions (`775` official tests) | `mirror.gcr.io/library/gcc:13-bookworm` -> `base/gcc-13` |
| **B1** | `Kwai-Klear/SWE-smith-mini_swe_agent_plus-trajectories-66k` joined with `SWE-bench/SWE-smith` (`59,136` envs) | `400` multi-turn trajectories (`28–71` turns, median `36.0`) | `5` `jyangballin/swesmith.x86_64.*` (`pygments`, `oauthlib`, `pandas`, `cantools`, `flake8`; `8.15 GiB` OCI -> `18.50 GiB` 256 KiB-chunked EROFS) |
| **B2** | `SWE-Gym/OpenHands-Sampled-Trajectories` + `SWE-Gym/SWE-Gym` and `nebius/SWE-rebench-openhands-trajectories` + `nebius/SWE-rebench` | `14` long-horizon trajectories (`up to 85` turns) across `14` distinct repositories | `8` `xingyaoww/sweb.eval.x86_64.*` (`moto`, `mypy`, `conan`, `pydantic`) + `6` `swerebench/sweb.eval.x86_64.*` (`reframe`, `rally`, `cfdm`, `sdf-xarray`, `apischema`, `sqlglot`; `19.13 GiB` OCI -> `41.81 GiB` EROFS + `6` `--multi-device` stacks) |
| **C1** | `yoonholee/terminalbench-trajectories` + `Elfsong/cybergym-tasks` | `200` multi-turn Bash trajectories + `30` CyberGym tasks | `4` `alexgshaw/<task>:20251031` images (`adaptive-rejection-sampler`, `bn-fit-modify`, `break-filter-js-from-html`, `build-cython-ext`) seeded as Firecracker snapshots (`snap-tbench-*`) on `5/5` Edges |
| **C2** | `live-kbench/live-kbench` | `40` `syzbot` kernel bugs with Syzkaller C syscall reproducers | `base/gcc-13` mounted via `virtio-pmem` / EROFS inside QEMU `FullVm` |

---

## 4. Detailed Track Results

### 4.1 Track A: `FnCall` Warm Python TIR & Competitive Coding Judges (`A1`, `A2-Py`, `A2-CPP`)

| Metric | A1 TIR (Mode 1) | A1 TIR (Mode 2) | A2-Py Judge (Mode 1) | A2-Py Judge (Mode 2) | A2-CPP `Container` (Mode 1) | A2-CPP `Container` (Mode 2) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Concurrency (`c`) / Think Time** | `512` / `4.0 s` | `256` / `0.0 s` | `512` / `4.0 s` | `256` / `0.0 s` | `150` / `4.0 s` | `140` / `0.0 s` |
| **Total Invocations / Sandboxes** | `1,927` calls | `1,927` calls | `2,544` calls (`400` rollouts) | `2,544` calls (`400` rollouts) | `150` containers | `150` containers |
| **Wall Clock (`s`)** | `28.25 s` | `13.07 s` | `5.81 s` | `2.26 s` | `9.13 s` | `4.53 s` |
| **Sustained Throughput** | `68.20 QPS` | **`147.48 QPS`** | `438.05 QPS` | **`1,127.12 QPS`** | `16.43 traj/s` | **`33.13 traj/s`** |
| **Warm Worker Hit Rate** | `100.0%` | `100.0%` | `100.0%` | `100.0%` | — | — |
| **Create / E2E Latency `p50` / `p95` / `p99`** | `471.2` / `3,002.8` / `3,274.0 ms` | `462.2` / `2,652.8` / `3,543.6 ms` | `1.60` / `11.42` / `170.6 ms` | `10.16` / `348.5` / `495.6 ms` | `296.1` / `446.6` / `471.0 ms` | `231.5` / `374.6` / `395.9 ms` |
| **Server Exec / `g++` Compile `p50` / `p99`** | `avg 89.0 ms` / `p99 3,001.7 ms` | `avg 87.8 ms` / `p99 3,001.0 ms` | `avg 6.38 ms` / `p99 142.9 ms` | `avg 6.41 ms` / `p99 149.0 ms` | `2,563.6` / `4,152.6 ms` (`149/150` ok) | `2,595.3` / `3,685.4 ms` (`149/150` ok) |
| **Stage-1 Filtering / Verdict Accuracy** | `1,704` exit-0 / `223` self-corr/TLE | `1,703` exit-0 / `224` self-corr/TLE | `274/400` S1 pass -> `265` AC | `274/400` S1 pass -> `265` AC | `99/150` AC, `149` auto-resumed (`p50=1.0 ms`) | `99/150` AC (`test p50=139.3 ms`) |
| **Control Plane Mean / Peak CPU** | `0.16%` / `0.49%` | `0.34%` / `0.63%` | `0.47%` / `0.30%` | `1.35%` / `0.63%` | `0.14%` / `0.47%` | `0.14%` / `0.43%` |

**Observations**:
- **Two-Stage Gate Efficiency (`A2-Py`)**: Rejecting syntax/sample-failing R1 rollouts (`126/400` = `31.5%`) in Stage 1 saved `~1,000` downstream unit-test executions while delivering `1,127.12 QPS` at `10.16 ms` p50 (`1.60 ms` p50 in Mode 1).
- **Warm Pool Slot Queueing (`A1`)**: Default `EdgeNodeConfig` initializes `fncall_pool_size = 4` slots per daemon (`20` warm Python slots cluster-wide). On symbolic `sympy` algebra (`avg 88 ms` CPU/call, tail up to `2.5 s` `ITIMER_REAL` cap), `20` slots achieve `20 / 0.088 s ≈ 227 QPS` theoretical ceiling (`147.48 QPS` measured including tail stragglers) while using only `8.6%` Edge CPU. Exposing `--fncall-pool-size 32` (`160` slots across 5 Edges) scales `A1` linearly by `~6–8×` on existing hardware without additional nodes.

---

### 4.2 Track B: Multi-Turn SWE Agent Containers (`SWE-smith`, `SWE-Gym`, `SWE-rebench`) & `SYS_openat2`

| Metric | B1 `SWE-smith` Mode 1 (`c=256`) | B1 `SWE-smith` Mode 1 (`c=1,024`) | B1 `SWE-smith` Mode 2 (`c=160`) | B2 `SWE-Gym`+`rebench` Mode 1 (`c=96`) | B2 `SWE-Gym`+`rebench` Mode 2 (`c=14`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Live Sandboxes / Trajectories** | `256/256` live (`6` turns) | **`1,024/1,024` live** (`6` turns) | `160` peak (`320/320` trajs, `36` turns) | `96/96` live (`18` turns) | `10` peak (`14/14` trajs, up to `85` turns) |
| **Burst Create Throughput & Skew** | `3.53/s` (cold NFS sync), `1.04x` | **`63.26/s`** (`16.19 s`), **`1.094x`** | `create p50 = 305.0 ms` | `1.37/s` (14-image cold sync), `1.111x` | `create p50 = 88.25 ms` (warm) |
| **Create Latency `p50` / `p95` / `p99`** | `62.60 s` / `71.45 s` / `72.02 s` | **`286.7 ms`** / `1,038.1 ms` / `1,488.2 ms` | `305.0 ms` / `546.7 ms` / `1,109.0 ms` | `51.70 s` / `68.16 s` / `70.15 s` | `88.25 ms` / `15.00 s` / `15.19 s` |
| **Turn `exec` Latency `p50` / `p95` / `p99`** | `32.88` / `177.3` / `613.5 ms` | **`39.41`** / `534.2` / `854.2 ms` | **`13.65`** / `478.6` / `1,682.5 ms` | **`17.71`** / `1,172.6` / `8,647.6 ms` | **`7.22`** / `582.4` / `8,011.5 ms` |
| **Steps Succeeded / Throughput** | `1,501` steps | `5,970` steps | **`9,103` steps (`247.6 traj/min`, `117.4 steps/s`)** | `1,728 / 1,728` steps (`100%`) | `751 / 751` steps (`100%`, `114` file edits @ `p50=2.34 ms`) |
| **Auto-Resumed Turns & Wake Latency** | `1,461` (`p50=1.0 ms`, `p95=10.0 ms`) | `5,581` (`p50=1.0 ms`, `p95=12.0 ms`) | `0` (`idle_auto_pause_ms=0`) | `1,663` (`p50=1.0 ms`, `p95=2.0 ms`) | `0` (`idle_auto_pause_ms=0`) |
| **Cluster Physical RAM Delta** | `13.74 GiB` (`54.98 MiB`/sbx) | **`42.01 GiB` (`42.01 MiB`/sbx)** | `31.53 GiB` (`201.76 MiB`/sbx) | `7.96 GiB` (`84.90 MiB`/sbx) | `1.05 GiB` (`107.42 MiB`/sbx) |
| **Edge Mean / Peak CPU (`ctrl` CPU)** | `28.6%` / `86.9%` (`0.10%`) | `17.1%` / `95.3%` (`0.27%`) | `21.4%` / `90.3%` (`0.59%`) | `10.8%` / `61.0%` (`0.10%`) | `2.7%` / `9.2%` (`0.11%`) |

#### Zero-Wake `SYS_openat2` Frozen Diff Verification

At the end of both Mode 1 waves (`B1 c=1,024` and `B2 c=96`), the runner sampled `128` (`B1`) and `32` (`B2`) paused SWE containers without waking their cgroup v2 `freezer` state:

| Probe | Sampled Paused Containers | `x-stratabox-auto-resumed: false` | Post-Read Still `Paused` | `/files/read` (`patch.diff`) `p50` / `p99` | `/diff_files` (`upperdir` scan) `p50` / `p99` | Subsequent Auto-Resume `p50` / `p99` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Track B1 (`SWE-smith`)** | `128` (`111` idle-paused + `17` explicit) | **`128 / 128` (`100%`)** | **`128 / 128` (`100%`)** | `7.42 ms` / `12.60 ms` (`368 KiB`) | `12.36 ms` / `31.39 ms` | `1.00 ms` / `3.00 ms` |
| **Track B2 (`SWE-Gym` + `SWE-rebench`)** | `32` (`32` naturally idle-paused) | **`32 / 32` (`100%`)** | **`32 / 32` (`100%`)** | `3.42 ms` / `10.70 ms` (`677 KiB`) | `6.12 ms` / `15.04 ms` | `1.00 ms` / `1.69 ms` |

---

### 4.3 256 KiB Chunked `EROFS+FUSE` (`--multi-device`) Sparse Paging & Shared-3FS Finding

To isolate exact 256 KiB chunk demand paging over VPC NFSv4 on `Linux 7.0.0-1018-gcp`, `measure_erofs_fuse_256k.py` mounted all `6` real `SWE-Gym` `--multi-device` images (`meta.erofs` prefetched locally + `data.blob` served via `/dev/fuse` with `FOPEN_DIRECT_IO` and `max_readahead = 0` backed by an NVMe L2 chunk cache) and executed `os.walk`/`lstat` across the entire rootfs followed by `22–25` real OpenHands trajectory turns (with `/workspace/<alias> -> /testbed` symlinks and `pytest` execution):

| Real `SWE-Gym` Image (`xingyaoww/sweb.eval.x86_64.*`) | Files / Logical Size | `meta.erofs` | `data.blob` (`256 KiB` Chunks) | Full `stat` Walk Chunks | Cold Replay Touched Chunks | Cold `data.blob` Sparse % | Total EROFS Sparse % (`meta+blob`) | Warm L2 Extra Remote Chunks |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `conan-io_s_conan-13403` | `57,616` / `2.69 GiB` | `6.40 MiB` | `2.20 GiB` (`8,998`) | **`0`** (`1.15 s`) | `214 / 8,998` (`53.5 MiB`) | **`2.378%`** | **`2.655%`** | **`0`** (`910` L2 hits) |
| `python_s_mypy-5617` | `55,210` / `2.66 GiB` | `6.15 MiB` | `2.18 GiB` (`8,941`) | **`0`** (`1.12 s`) | `240 / 8,941` (`60.0 MiB`) | **`2.684%`** | **`2.951%`** | **`0`** (`1,022` L2 hits) |
| `pydantic_s_pydantic-5662` (2-seg) | `89,246` / `3.22 GiB` | `9.82 MiB` | `2.79 GiB` (`11,420`) | **`0`** (`1.79 s`) | `303 / 11,420` (`75.8 MiB`) | **`2.653%`** | **`2.987%`** | **`0`** (`1,360` L2 hits) |
| `getmoto_s_moto-5417` | `70,725` / `2.93 GiB` | `7.89 MiB` | `2.43 GiB` (`9,938`) | **`0`** (`1.45 s`) | `303 / 9,938` (`75.8 MiB`) | **`3.049%`** | **`3.356%`** | **`0`** (`1,130` L2 hits) |
| `pydantic_s_pydantic-8525` (2-seg) | `91,437` / `3.31 GiB` | `9.85 MiB` | `2.87 GiB` (`11,750`) | **`0`** (`1.81 s`) | `404 / 11,750` (`101.0 MiB`) | **`3.438%`** | **`3.761%`** | **`0`** (`2,140` L2 hits) |
| `getmoto_s_moto-6470` (2-seg) | `72,790` / `2.99 GiB` | `8.14 MiB` | `2.50 GiB` (`10,256`) | **`0`** (`1.48 s`) | `462 / 10,256` (`115.5 MiB`) | **`4.505%`** | **`4.807%`** | **`0`** (`2,506` L2 hits) |
| **6-Image Mean** | `72,837` / `2.97 GiB` | `8.04 MiB` | `2.50 GiB` (`10,217`) | **`0`** | `321` (`80.3 MiB`) | **`3.118%`** | **`3.419%`** (**`96.58%` saved**) | **`0`** |

**Production Finding on `shared_3fs_dir` Single-File Discovery (`catalog.rs:204`)**:
During cold burst creation in Track B1 (`c=256`, `72.54 s`) and Track B2 (`c=96`, `70.18 s`) over `--shared-3fs-dir /mnt/shared-3fs`, `nfsd` read counters recorded `92.5 GB` (`B1`) and `162.0 GB` (`B2`) across the 5 Edges because `Shared3fsStorageProvider::ensure_synced_from_3fs_inner` (`crates/stratabox-daemon/src/storage_sync/catalog.rs:268`) invokes `LinuxStorageProvider::register_erofs_image` (`crates/stratabox-storage/src/provider/catalog.rs:204`), which computes `sha256_file(&final_erofs)` across the entire remote `.erofs` file on first registration per Edge even though `Shared3fsLayerMeta` already carries `meta.sha256`. Once registered in the in-memory catalog, the immediately following `c=1,024` wave provisioned all `1,024` SWE containers in `16.19 s` (`create p50 = 286.7 ms`). Passing the pre-verified `meta.sha256` from `Shared3fsLayerMeta` directly into `register_erofs_image` (or defaulting shared-3FS imports to `PrefetchedMultiDevLayer` + `ChunkedBackingStore` FUSE `--blobdev`) eliminates this one-time cold-registration full-file scan.

---

### 4.4 Track C: `MicroVm` Snapshot-Clone (`Terminal-Bench` + `CyberGym`) & `FullVm` Kernel Isolation (`live-kbench`)

| Metric | C1 `MicroVm` Clone (Mode 1) | C1 `MicroVm` Clone (Mode 2) | C2 `FullVm` QEMU (Mode 1) | C2 `FullVm` QEMU (Mode 2) |
| :--- | :---: | :---: | :---: | :---: |
| **Target / Completed Sandboxes** | **`400 / 400`** simultaneous live | **`230 / 230`** (`100` concurrent) | **`96 / 96`** simultaneous live | **`100 / 100`** (`46` peak live) |
| **Wave Boot Wall / Rate** | **`2.67 s` (`149.8 clones/s`)** | `33.02 s` total (`1,108` turns) | **`6.26 s` (`15.3 VMs/s`)** | `11.91 s` total (`100` evals) |
| **Create / Clone Latency `p50` / `p95` / `p99`** | **`144.47`** / `843.56` / `1,198.1 ms` | **`100.14`** / `246.16` / `280.91 ms` | **`1,955.3`** / `2,217.8` / `2,241.2 ms` | **`1,956.2`** / `2,260.2` / `2,364.9 ms` |
| **Turn `exec` / `gcc` Compile `p50` / `p99`** | `263.01 ms` / `8,248.4 ms` (`8 s` cap) | **`73.53 ms`** / `8,026.9 ms` | `gcc p50=478.2 ms` / `repro p50=2,515.6 ms` | `gcc p50=206.8 ms` / `repro p50=2,514.0 ms` |
| **Guest Survival & Host Health** | `1,590` turns ok, `5/5` Edges healthy | `1,108` turns ok, `5/5` Edges healthy | `96/96` compiled, **`94/96` guest survived (`2` panics isolated), `5/5` host Edges healthy** | `100/100` compiled, **`98/100` guest survived (`2` panics isolated), `5/5` host Edges healthy** |
| **Explicit `pause()` -> Auto-Resume** | `40/40` ok: `pause p50=462.8 ms` -> **`wake p50=84.5 ms`** (**`3,754.45 MiB` freed**) | — | `16/16` ok: `pause p50=1,162.8 ms` -> **`wake p50=161.5 ms`** (**`5,776.48 MiB` freed**) | — |
| **Physical Host RAM / Live VM** | **`34.89 MiB`** (`384 MiB` spec) | **`38.50 MiB`** (`384 MiB` spec) | **`236.93 MiB`** (`512 MiB` spec) | **`268.88 MiB`** (`512 MiB` spec) |
| **Teardown `p50` & Leaked Sandboxes** | `305.45 ms` (`1.15 s` wall) / **`0`** | `8.14 ms` / **`0`** | `370.95 ms` (`0.70 s` wall) / **`0`** | `3.55 ms` / **`0`** |

---

## 5. Comparison Against Analytical Cluster Sizing Laws

The 5-Edge GCP cluster (`160` Edge vCPUs, `640 GiB` Edge RAM) matches the **Tier M** reference hardware envelope (`160` Edge vCPUs, `640 GiB` RAM). Comparing empirical multi-track measurements against the analytical sizing formulas yields tight agreement and three actionable calibration refinements:

| Parameter | Analytical Prediction | Live 5-Edge GCP Empirical Result | Assessment & Calibration Takeaway |
| :--- | :---: | :---: | :--- |
| **`Container` SWE Physical RAM (Mode 1 Online RL)** | `~18–45 MiB` (paused/paged) | **`42.01 MiB / sandbox`** @ `1,024` live (`54.98 MiB` @ `256` live) | Within predicted envelope; includes `~25 GiB`/node shared EROFS page cache amortized across `~205` containers/node. |
| **`Container` SWE Physical RAM (Mode 2 Pure Replay)** | `~180–350 MiB` (active `pytest`) | **`201.76 MiB / sandbox`** (`B1`) / **`202.48 MiB`** (`A2-CPP`) | Matches analytical Mode 2 active RSS (`4.8×` higher than Mode 1, confirming why static `memory_limit_mb` admission must be decoupled from physical `MemAvailable` watermarks). |
| **`MicroVm` Clone Physical RAM (`384 MiB` Guest Spec)** | `~19 MiB` (idle) – `~45 MiB` (active Bash) | **`34.89 MiB`** (Mode 1, `400` live) / **`38.50 MiB`** (Mode 2) | `15.75 MiB` `7.0.0-stratabox-microvm` kernel + file-backed `MAP_PRIVATE` snapshot clone achieves **`11.0×` memory overcommit** vs `384 MiB` guest specification, with `84.5 ms` p50 auto-resume after VMM `pause()`. |
| **`FullVm` Physical RAM (`512 MiB` Guest Spec)** | `~265 MiB` | **`236.93 MiB`** (Mode 1, `96` live) / **`268.88 MiB`** (Mode 2) | Within `1.5%–10%` of baseline `265 MiB`; QMP/state `pause()` reclaims `361 MiB`/VM and wakes in `161.5 ms` p50. |
| **Control Plane CPU (`1 × n2-standard-16`)** | `< 25%` up to `40k` sandboxes | **`0.09% – 1.35%` mean CPU** (`61.6 GiB` free RAM) | Stateless `PlacementEngine` + `ApiServer` remained `< 1.4%` CPU across every burst, `1,127 QPS` `FnCall`, and `1,024` live SWE containers. |
| **`FnCall` Heavy Symbolic TIR (`sympy`) QPS** | CPU-bound (`~800–1,200 QPS` if all `160` vCPUs saturated) | **`147.48 QPS`** (`A1` `sympy`, `20` warm slots) vs **`1,127.12 QPS`** (`A2-Py` unit tests) | Bounded by hardcoded `fncall_pool_size = 4` slots/Edge (`20` cluster slots), not host CPU (`8.6%` busy). Adding `--fncall-pool-size <N>` CLI configurability unlocks full host core saturation for CPU-heavy TIR. |
| **EROFS 256 KiB Sparse Read Ratio (`SWE-Gym`)** | `4.2% – 13.3%` (DSec literature range) | **`3.12%` (`data.blob`) / `3.42%` (`meta+blob`)** | Even sparser than DSec's `4.2%` lower bound on `2.4–3.1 GiB` `SWE-Gym` conda images (`96.58%` remote I/O saved); requires skipping redundant `sha256_file` re-reads on `shared_3fs_dir` sync (`catalog.rs:204`). |

---

## 6. Reproducibility & Cluster Teardown Verification

All provisioning, kernel/NVMe/NFSv4 deployment, dataset ingestion, benchmark execution, and teardown scripts are maintained under [`deploy/gcp-hf-replay/`](../deploy/gcp-hf-replay/):

```bash
# 1. Provision 1x ctrl + 1x loadgen/NFSv4 + 5x n2-standard-32 Edges in GCP
./deploy/gcp-hf-replay/infra/01_provision_hf_cluster.sh
./deploy/gcp-hf-replay/infra/02_deploy_hf_cluster.sh

# 2. Ingest real Hugging Face Parquet slices, convert 24 Docker Hub images to EROFS, and seed snapshots
./deploy/gcp-hf-replay/infra/03_ingest_hf_and_oci.sh

# 3. Execute Suite 1 (Tracks A1, A2-Py, A2-CPP, C1, C2 + 256 KiB EROFS+FUSE) and Suite 2 (Tracks B1, B2)
./deploy/gcp-hf-replay/infra/04_run_suite1_ac_and_fuse.sh
./deploy/gcp-hf-replay/infra/05_run_suite2_b.sh

# 4. Tear down all GCP instances, Cloud NAT/Router, and firewall rules (verified 0 remaining instances)
./deploy/gcp-hf-replay/infra/99_teardown_hf_cluster.sh
```
