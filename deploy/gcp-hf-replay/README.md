# StrataBox Multi-Track Hugging Face RL Trajectory Replay Suite

Automated GCP Spot provisioning, real Hugging Face dataset + Docker Hub OCI -> EROFS ingestion, and multi-backend RL rollout replay toolkit backing [`docs/gcp_hf_rl_replay_report.md`](../../docs/gcp_hf_rl_replay_report.md).

## 1. Cluster Topology & Workload Coverage

Default configuration (`config.env.example`) provisions a 7-VM cluster in `us-central1-a` (`160` Edge vCPUs, `640 GiB` Edge RAM):

| Role | Default Instance | Count | Configuration |
| :--- | :--- | :---: | :--- |
| **Control Plane** (`sbx-hf-ctrl`) | `n2-standard-16` (`16` vCPU, `64 GiB`) | `1` | Stateless `stratabox-control` (`:18080`, Power-of-k `k=2`, `500 ms` watcher poll) |
| **LoadGen + Shared Store** (`sbx-hf-loadgen`) | `c2d-standard-16` (`16` vCPU, `64 GiB`) + `2 × 375 GiB` NVMe | `1` | `750 GiB` RAID-0 NVMe XFS exporting `/mnt/shared-3fs` over 32-thread VPC NFSv4, Docker Engine (`mirror.gcr.io`), HF Parquet cache, Prometheus (`:9090`, `2 s` scrape) |
| **Edge Fleet** (`sbx-hf-edge-01..05`) | `n2-standard-32` (`32` vCPU, `128 GiB`, nested KVM) + `4 × 375 GiB` NVMe | `5` | `Linux 6.14+ / 7.0+` loop-free EROFS, Vol-A (`store` + Firecracker `jl` hardlink DAX), Vol-B (`runtime` XFS `pquota`), Vol-C (`64 GiB` swap + `zswap`), `max_sandboxes=1024` |

The benchmark suite replays real trajectories from **9 public Hugging Face datasets** across **24 real Docker Hub OCI images** under both **Mode 1 (Online-RL Pacing, 4–5 s simulated LLM think-time with cgroup v2 `memory.high` + `freezer` auto-pause)** and **Mode 2 (Zero-Think-Time Max-Throughput Replay)**:

- **Suite 1 (`prep_track_ac.py` + `track_ac_runner.py` + `infra/measure_erofs_fuse_256k.py`)**:
  - **Track A1 (`FnCall` Warm Python TIR)**: `AI-MO/NuminaMath-TIR` + `JoeYing/ReTool-SFT` stateful multi-turn symbolic math cells (`sympy`, `numpy`, `scipy`, `mpmath`).
  - **Track A2-Py (`FnCall` Two-Stage Judge)**: `PrimeIntellect/SYNTHETIC-1` + `open-r1/verifiable-coding-problems-python` DeepSeek-R1 passing and failing/TLE coding rollouts.
  - **Track A2-CPP (`Container` C++20 Judge)**: `open-r1/codeforces-cots` + `open-r1/codeforces` compiled with `g++ -O2 -std=c++20` on `gcc:13-bookworm` EROFS.
  - **Track C1 (`MicroVm` Multi-Edge Snapshot Clone)**: `yoonholee/terminalbench-trajectories` + `Elfsong/cybergym-tasks` over 4 `alexgshaw/<task>:20251031` Firecracker `7.0.0-stratabox-microvm` (`15.75 MiB`) snapshot templates across all 5 Edges.
  - **Track C2 (`FullVm` QEMU/KVM Kernel Isolation)**: `live-kbench/live-kbench` `syzbot` Syzkaller C syscall reproducers compiled and executed over `AF_VSOCK`.
  - **256 KiB `EROFS+FUSE` Sparse Paging (`measure_erofs_fuse_256k.py`)**: Raw `/dev/fuse` (`FOPEN_DIRECT_IO`, `max_readahead=0`) `--blobdev` demand-paging profiler measuring exact 256 KiB chunk working sets on `--multi-device` `SWE-Gym` images.
- **Suite 2 (`prep_track_b.py` + `track_b_runner.py`)**:
  - **Track B1 (`Container` SWE High-Fanout & Frozen `SYS_openat2`)**: `Kwai-Klear/SWE-smith-mini_swe_agent_plus-trajectories-66k` + `SWE-bench/SWE-smith` (`jyangballin/swesmith.x86_64.*`) up to `1,024` simultaneous live multi-turn SWE containers plus zero-wake `SYS_openat2` frozen `/workspace/patch.diff` and `diff_files` verification (`x-stratabox-auto-resumed: false`).
  - **Track B2 (`Container` SWE Low-Fanout Long-Horizon)**: `SWE-Gym/OpenHands-Sampled-Trajectories` + `SWE-Gym/SWE-Gym` (`xingyaoww/*`) and `nebius/SWE-rebench-openhands-trajectories` + `nebius/SWE-rebench` (`swerebench/*`, up to 85 turns).

---

## 2. Prerequisites

1. Authenticated `gcloud` CLI (`gcloud auth login && gcloud config set project <PROJECT_ID>`).
2. Local StrataBox release artifacts built at workspace root (`make build` producing `target/release/{stratabox,stratabox-daemon}`, static `target/x86_64-unknown-linux-musl/release/stratabox-agent`, `/usr/local/bin/firecracker`, and `var/firecracker/{jailer,vmlinux}`).

---

## 3. End-to-End Execution

```bash
# 1. Configure target GCP project and optional zone / proxy parameters
cp deploy/gcp-hf-replay/config.env.example deploy/gcp-hf-replay/config.env
$EDITOR deploy/gcp-hf-replay/config.env

# 2. Provision the 7-VM GCP Spot cluster (ctrl, loadgen/NFSv4, 5x nested-KVM Edges)
./deploy/gcp-hf-replay/infra/01_provision_hf_cluster.sh

# 3. Upload release bundle once, configure NVMe Vol-A/B/C + NFSv4 + Prometheus, and verify `stratabox doctor`
./deploy/gcp-hf-replay/infra/02_deploy_hf_cluster.sh

# 4. Ingest HF Parquet slices, convert 24 Docker Hub OCI images to 256 KiB EROFS, and seed 5-Edge snapshots
./deploy/gcp-hf-replay/infra/03_ingest_hf_and_oci.sh

# 5. Run Suite 1 (Tracks A1, A2-Py, A2-CPP, C1, C2 + 256 KiB EROFS+FUSE) and Suite 2 (Tracks B1, B2) sequentially
./deploy/gcp-hf-replay/infra/04_run_suite1_ac_and_fuse.sh
./deploy/gcp-hf-replay/infra/05_run_suite2_b.sh

# 6. Tear down all GCP VMs, disks, Cloud NAT/Router, and firewall rules (verifies 0 remaining instances)
./deploy/gcp-hf-replay/infra/99_teardown_hf_cluster.sh
```

---

## 4. Output Artifacts (`results/`)

| File | Description |
| :--- | :--- |
| `initial_fleet.json` | Initial 5-Edge `/v1/watcher/fleet` health and capacity snapshot prior to workload execution |
| `track_ac_manifest.json` | Track A & C HF dataset slice counts, imported OCI -> EROFS layer digests, and 5-Edge Firecracker snapshot seeds |
| `track_b_manifest.json` | Track B1 & B2 HF trajectory counts, 19 SWE Docker Hub -> EROFS layer sizes, and 6 `--multi-device` 256 KiB chunk manifests |
| `track_ac_results.json` | Complete Mode 1 & Mode 2 latency, throughput, accuracy, pause/wake reclamation, and Prometheus deltas for Tracks A1, A2-Py, A2-CPP, C1, and C2 |
| `track_b_results.json` | Complete Mode 1 (`c=256 -> c=1,024`) & Mode 2 (`c=160` / 85-turn) results, `160/160` zero-wake `SYS_openat2` frozen diff verifications, and NFS/storage telemetry for Tracks B1 and B2 |
| `erofs_fuse_256k_results.json` | Per-image 256 KiB `/dev/fuse` `--blobdev` sparse-paging telemetry across 6 real `SWE-Gym` images (`0` chunks on `stat` walk, `3.12%` cold `data.blob` chunks, `0` remote chunks on warm L2 replay) |
| `suite1_prometheus_telemetry.json`, `suite2_prometheus_telemetry.json` | 2-second Prometheus node CPU, `MemAvailable`, swap, and network rate summaries across all cluster nodes |
| `nfsd_before_suite2.txt`, `nfsd_after_suite2.txt` | Raw Linux kernel `/proc/net/rpc/nfsd` server wire I/O counters before and after Suite 2 |
