# StrataBox 生产级存储架构、镜像流水线与 Edge 生命周期运维方案

> **适用角色**：存储架构师、平台研发（镜像/制品链）、基础设施 SRE、Edge 节点运维工程师  
> **参考范围**：涵盖 `crates/stratabox-{storage,edge,daemon,sandbox,proto}/`、`Makefile` 及 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md)。  
> **标注约定**：面向大规模多租户生产环境的演进项在正文中显式标注 **`[Gap - P0/P1/P2]`**，并在第 4 章统一归档模块落点与演进方案。

---

## 目录

1. [生产存储分层与本地磁盘规划](#1-生产存储分层与本地磁盘规划)
   - [1.1 存储栈架构与挂载拓扑](#11-存储栈架构与挂载拓扑)
   - [1.2 性能基准参考（按需加载、共享页缓存与回收）](#12-性能基准参考按需加载共享页缓存与回收)
   - [1.3 生产级 NVMe 磁盘分区与文件系统规划](#13-生产级-nvme-磁盘分区与文件系统规划)
   - [1.4 关键防爆盘机制：配额硬限额、inode 防护与挂载表防泄漏](#14-关键防爆盘机制配额硬限额inode-防护与挂载表防泄漏)
2. [镜像与层级（Layer）生产构建、分发与回收流水线](#2-镜像与层级layer生产构建分发与回收流水线)
   - [2.1 `mkfs.erofs`、离线 Compaction 与脱敏 `pack_diff`](#21-mkfserofs离线-compaction-与脱敏-pack_diff)
   - [2.2 端到端镜像 CI 构建与供应链签名流水线](#22-端到端镜像-ci-构建与供应链签名流水线)
   - [2.3 内容寻址分发架构（On-Prem 3FS 与云端 S3/OSS）](#23-内容寻址分发架构on-prem-3fs-与云端-s3oss)
   - [2.4 Edge 节点热点预热（Pre-warm）策略](#24-edge-节点热点预热pre-warm策略)
   - [2.5 冷层与 L2 缓存垃圾回收（GC）策略](#25-冷层与-l2-缓存垃圾回收gc策略)
3. [Edge 节点生命周期、准入与孤儿资源治理](#3-edge-节点生命周期准入与孤儿资源治理)
   - [3.1 本地准入控制（`503 RESOURCE_EXHAUSTED`）机制与边界](#31-本地准入控制503-resource_exhausted机制与边界)
   - [3.2 TTL 回收、Idle Auto-Pause 与透明 Auto-Resume 机制](#32-ttl-回收idle-auto-pause-与透明-auto-resume-机制)
   - [3.3 `aether` 断连检测转 `FAILED` 与 `(rollout_id, step_seq, idempotency_key)` 命令回放](#33-aether-断连检测转-failed-与-rollout_id-step_seq-idempotency_key-命令回放)
   - [3.4 生产参数推荐值与场景化调优指南](#34-生产参数推荐值与场景化调优指南)
   - [3.5 孤儿资源治理：从 `Makefile clean-orphans` 升级至生产安全巡检体系](#35-孤儿资源治理从-makefile-clean-orphans-升级至生产安全巡检体系)
4. [存储与 Edge 生命周期生产 Gap 清单](#4-存储与-edge-生命周期生产-gap-清单)

---

## 1. 生产存储分层与本地磁盘规划

### 1.1 存储栈架构与挂载拓扑

结合 `crates/stratabox-storage/src/`、`crates/stratabox-daemon/src/{node/,storage_sync/}` 与 `crates/stratabox-sandbox/src/{vm/,firecracker/,jailer/}`，StrataBox 在 Edge 节点上的存储栈由以下 5 个核心组件构成：

1. **Trait 边界与装饰器链**：
   - 核心接口为 `stratabox_proto::traits::StorageProvider`（`crates/stratabox-proto/src/traits.rs`）。
   - 单机核心实现为 `LinuxStorageProvider`（`crates/stratabox-storage/src/provider/`）。
   - 在 `RunningEdgeNode::start()`（`crates/stratabox-daemon/src/node/`）中，外层由 `Shared3fsStorageProvider`（`crates/stratabox-daemon/src/storage_sync/`）包装，用于与集群共享 POSIX 目录（`--shared-3fs-dir`）同步层元数据（`<slug>.meta.json`）及 `.erofs` / `.meta.erofs` + `.data.blob` 文件。
   - **`ChunkedBackingStore`、OverlayBD (`ZFile + LSM-Tree`)、`ublk` (`io_uring`)、原生 S3 HTTP `Range` 与 L2 水位驱逐**：
     - Container（`FnCall` / `Container`）保持零 `/dev/loop` 的原生文件后端 EROFS + `/dev/fuse`（`fuse.stratabox`，默认 `DEFAULT_FUSE_WORKERS = 4`，`FUSE_MAX_IO_PAGES = 64` 即 256 KiB）+ `overlayfs` 路径；MicroVM / FullVM 可写块盘由原生 Rust **OverlayBD 引擎**（`crates/stratabox-storage/src/overlaybd/`：32 KiB 帧级随机访问 zstd `ZFile` + 4 KiB 块级 `LsmBlockIndex` 数据区间与 `Discard` 墓碑索引 + WAL 持久化 `ActiveRwLayer`）驱动，并经纯 Rust **`ublk` 用户态块驱动**（`crates/stratabox-storage/src/ublk_dev/`：基于 `io_uring` `IORING_OP_URING_CMD` 与 `/dev/ublk-control` 暴露 `/dev/ublkbN`，在未加载 `ublk_drv` 的宿主机上自动透明回退至 `LoopFuse` `/dev/loopN`）挂载给 Hypervisor。
     - `ChunkedBackingStore`（`crates/stratabox-storage/src/backing/`）原生支持共享 POSIX/3FS 目录（含 `LocalDirBackend::with_contiguous_blobs(true)` 单文件连续 `blobs/<blob_slug>/data.blob` 模式）以及零额外外部 SDK 依赖的 **S3 / `hf://` / `http(s)://` HTTP `Range: bytes=offset-end` (`206 Partial Content`)** 256 KiB 按需拉取后端（`src/backing/s3`，通过 `STRATABOX_REMOTE_URI` / `STRATABOX_S3_*` / `HF_ENDPOINT` 自动初始化；匿名模式下自动剥离 `Host` 与 `x-amz-*` 签名头以透传跨域 `302` CDN 重定向，并在 `HEAD` 返回 `403` 时自动切换 `GET Range: bytes=0-0` 探测对象长度），内置引用计数钉住保护的 **`85% -> 70%` 高低水位 L2 LRU 驱逐器**（`L2ChunkEvictor`），并在遇到未预构建 OCI 镜像引用时由 `src/oci.rs` 执行 singleflight **Auto OCI-to-EROFS 远程缓存自动构建与回填**。

2. **不可变 EROFS 叠层与 OverlayFS 组合（Container 路径）**：
   - `prepare_rootfs_blocking()`（`provider/`）严格按优先级从高到低展开 `lowerdir`：
     ```text
     lowerdir = toolkit_K : ... : toolkit_1 : workspace_N : ... : workspace_1 : base_top : ... : base_bottom
     ```
   - `LayerBacking`（`provider/`）支持 4 种后端：`ErofsSingle`（单文件 `.erofs`）、`ErofsMultiDev`（`meta.erofs` + `--blobdev` 虚拟/实体 `data.blob`）、`Directory`、`CompositeStack`（底到顶多段基础层）。
   - **Linux 6.12+/7.0 无 Loop 原生文件后端挂载**：`mount_erofs_file_backed()`（`erofs.rs`）直接调用 `mount(2)`（`fstype="erofs"`, `MS_RDONLY | MS_NODEV`），无需 `-o loop`；多设备模式传 `-o device=<blob_path>`。所有同节点沙箱通过 `active_layer_mounts` 按 `<safe_layer_slug>-<sha256_12>` 索引共享**唯一**内核只读 EROFS 挂载点，实现 100% 宿主机 Page Cache 复用。
   - **OverlayFS 可写层**：`mount_overlayfs()`（`erofs.rs`）固定携带 `index=off,metacopy=off`，可写暂存区支持 `ScratchBackend`（`provider/`）：
     - `ScratchBackend::LocalExt4`（默认）：位于 `<mounts_root>/sandboxes/<sbx_slug>/{upper,work}`；
     - `ScratchBackend::Tmpfs { default_size_mb }`：在 `<sandbox_root>/scratch_tmpfs` 挂载 `tmpfs`（`size=<quota>m,mode=0755`, `MS_NOSUID | MS_NODEV`，下限 `16m`），再建 `upper`/`work`。
   - **`tmpfs` 回退机制（关键运维约束）**：`is_on_tmpfs()`（`fs_util/`）检测 `TMPFS_MAGIC (0x01021994)`。因为 Linux 7.0 file-backed EROFS 要求镜像文件位于块设备文件系统，且 `mknod(S_IFCHR, 0:0)` whiteout 需非 `nodev` 挂载，若 `--work-dir` 误指向 `/tmp`（`tmpfs`），`LinuxStorageProvider` 会自动回退到 `/var/tmp/stratabox-storage-ext4-<uuid>`（持 `.owner.lock`），`ChunkedBackingStore` 会回退到 `/var/tmp/stratabox-l2-ext4-<tag>`。**生产环境必须将 `--work-dir` 显式指向独立的本地块设备文件系统（ext4/XFS），杜绝隐式回退到 `/var/tmp`。**

3. **256 KiB 按需拉取与 L2 缓存（`ChunkedBackingStore`）**：
   - 分块粒度由 `ON_DEMAND_CHUNK_BYTES = 262_144`（256 KiB，`crates/stratabox-proto/src/constants.rs`）定义。
   - 遵循三原则（`backing/`）：
     - **元数据本地预取**：`prefetch_metadata()` 仅拉取紧凑的 `meta.erofs` 与 `layer_manifest.json`，`stat()`/`readdir()` 触发 `0` 次远端数据块读取；
     - **按需 256 KiB 块拉取**：`ChunkedFuseBlob` 开启 `FOPEN_DIRECT_IO` 且 `FuseInitOut.max_readahead = 0`（`fuse_dev/`），防止 VFS 预读冷文件，按需拦截 `FUSE_READ`；
     - **Singleflight + 原子持久化 L2 Cache**：通过 `DashMap<(String, u32), Arc<Mutex<()>>>` 合并并发同块缺页，写入临时文件后原子 `rename(2)` 至 `<local_l2_dir>/chunks/<blob_slug>/chunk_XXXXXX.bin`，L2 命中路径无锁 `pread`（`read_exact_at`）。

4. **MicroVM / FullVM 块存储（`OverlayBD` + `ublk`）与共享只读层路径**：
   - **只读层零拷贝页缓存共享**：`MountedRootfs.pmem_layer_files` 指向宿主机 EROFS 文件；`prepare_pmem_layer_file()`（`crates/stratabox-sandbox/src/vm/`）确保 2 MiB 对齐（若源文件只读不可扩展则缓存副本至 `/var/tmp/stratabox-pmem-aligned`），通过 Firecracker `"pmem"`（`read_only: true`）或 QEMU `virtio-pmem-pci`（`memory-backend-file,share=on,readonly=on`）挂载进 Guest，Guest 内以 `mount -t erofs -o ro,dax`（`fsdax`）直接映射宿主机 Page Cache。
   - **原生 OverlayBD (`ZFile + LSM-Tree + ActiveRwLayer`) 与 `ManagedBlockDevice` (`ublk` / `LoopFuse`)**：
     - **分层只读块栈 (`OverlayBdStack`)**：每个只读 VM 磁盘层由紧凑的 4 KiB 粒度 `LsmBlockIndex`（支持 `Data` 数据区间与屏蔽下层数据的 `Discard` 零墓碑）与 32 KiB 逻辑帧随机访问压缩 `ZFile`（不可压缩帧自动退化为 `ZFILE_FLAG_RAW`，全零帧省略为 `ZFILE_FLAG_ZERO`）组成；`prepare_rootfs` 阶段仅预取 `layer_meta.json` 与 `zfile_toc.bin`（触发 `0` 次远端 256 KiB 数据块读取），运行期通过 `BackingStoreCore::read_chunk_subrange` 按 256 KiB 聚合拉取并复用 `L2ChunkEvictor`（挂载期间由 `LayerPinGuard` 钉住所有父层 `ZFile` blob）。
     - **崩溃安全可写顶层 (`ActiveRwLayer`)**：持久化于 `<sandbox_root>/overlaybd_rw/{active_data.bin,active_index.wal}`，支持守护进程热升级重启后回放 WAL 恢复脏 4 KiB 块与 `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` 丢弃墓碑，并按 `scratch_quota_mb` 强制执行物理脏字节硬配额（超限返回 `ENOSPC`）；未显式指定 VM 块层时，自动复用本地预格式化的空白 ext4 OverlayBD 模板（`mkfs.ext4 -q -F -b 4096 -E lazy_itable_init=0,lazy_journal_init=0,nodiscard`，关闭后台 `[ext4lazyinit]`）。
     - **`ublk` (`IORING_OP_URING_CMD`) 与自动回退**：`ManagedBlockDevice::attach`（默认 `BlockBackendMode::Auto`）在 `/dev/ublk-control` 可读写时通过 `SQE128 | CQE32` `io_uring` 环挂载 `/dev/ublkbN`（开启 `UBLK_F_USER_RECOVERY | UBLK_F_USER_RECOVERY_REISSUE`，支持 `quiesce_for_hot_upgrade()` 与 `START_USER_RECOVERY` / `END_USER_RECOVERY` 零停机接管），否则自动回退至 `LoopFuseBlockDevice`（`FuseServer` + `/dev/loopN`），同时关闭块设备预读（`read_ahead_kb = 0`）避免冷块读放大；同时完全兼容历史 `CowBlockDevice` API。
     - **`OverlayBdSandboxSidecar` 零冷读快照导出与 `O(dirty)` 增量层提交**：`<sandbox_root>/overlaybd_volume.json` 实时同步 `ActiveRwLayer` 脏区间 `dirty_ranges`；Firecracker 快照导出（`snapshot_block_device_sparse`）自动识别 `has_remote_backing == true` 的 sidecar，仅拷贝脏字节区间而对未触达远端 LBA 执行 `0` 次读取；`snapshot_vm_overlaybd` 仅打包脏块与墓碑生成增量 `ZFile + LsmBlockIndex` 层并直种本地 L2 缓存。
   - **可选独立 Docker 盘**：当 `CreateSandboxRequest.enable_docker_disk == true` 时，格式化 `<sandbox_root>/docker_var_lib.ext4`（默认 `docker_disk_mb = 256`，下限 `64 MiB`）挂载为 Guest 内 `/var/lib/docker`。
   - **Firecracker Jailer 硬链接与非 `MS_NODEV` 约束**：`FirecrackerJailerConfig`（`crates/stratabox-sandbox/src/jailer/`）默认 `chroot_base_dir = "/var/tmp/stratabox-jailer"`，将 `vmlinux` 与只读 EROFS `pmem` 层通过同卷硬链接注入 `<chroot_base_dir>/firecracker/<jail_id>/root`，并在阶段化挂载 `/dev/ublkbN` 或 `/dev/loopN` 块设备前校验 chroot 挂载点不含 `MS_NODEV`（可通过 `stratabox doctor` 预检 `ublk` 就绪度与 chroot `MS_NODEV` 状态）。

```mermaid
flowchart TB
    subgraph Remote["集群共享存储 / 云对象存储层"]
        S3["对象存储 S3/OSS (原生 AWS SigV4 HTTP Range 206 Partial Content)"]
        FS3["On-Prem 3FS / POSIX 共享目录 (--shared-3fs-dir)"]
    end

    subgraph EdgeNode["Edge 物理机存储拓扑 (私有 Mount NS: CLONE_NEWNS + MS_SLAVE)"]
        subgraph VolImmut["NVMe 卷 A: 不可变层 + 85%->70% L2 Evictor + Jailer 同卷 (/var/lib/stratabox/store)"]
            Images["images/ (*.erofs, Auto OCI-to-EROFS Cache, vm_upper_template_*.ext4)"]
            L2["l2-cache/chunks/{blob}/chunk_*.bin (256 KiB 原子 L2 缓存 + 引用计数 LRU 驱逐)"]
            Kernels["firecracker/{vmlinux,jailer,modules/}"]
            Jailer["jailer/firecracker/{jail_id}/root (与 images/vmlinux 同卷硬链接零拷贝)"]
            PmemAligned["pmem-aligned/ (2 MiB 对齐缓存)"]
        end

        subgraph VolRW["NVMe 卷 B: 沙箱可写暂存 + 快照盘 (/var/lib/stratabox/runtime, 开启 prjquota)"]
            MntRoot["mounts/ (MS_PRIVATE 绑定根)"]
            ROLayers["mounts/layers/{slug}-{sha12} (共享文件后端 EROFS 只读挂载, 0 /dev/loop)"]
            FuseSrv["mounts/fuse_cow/mnt (fuse.stratabox: 4 workers, 256 KiB DIO)"]
            SbxCtr["mounts/sandboxes/{sbx}/scratch/{upper,work} + merged (OverlayFS + Frozen openat2 I/O)"]
            SbxVm["mounts/sandboxes/{sbx}/overlaybd_rw + overlaybd_volume.json + /dev/ublkbN (或 /dev/loopN)"]
            Snaps["snapshots/ (256 KiB 稀疏 SEEK_DATA/SEEK_HOLE 快照 + UFFD->File 物化)"]
            HostRt["host_runtime/{sbx}/aether.sock + state.json (绝不挂入 merged_dir)"]
        end

        subgraph VolSwap["NVMe 卷 C / 独立分区: Swap & Reclaim"]
            SwapDev["裸 NVMe Swap 分区 (服务 container pause() memory.reclaim)"]
        end
    end

    FS3 -.->|"Shared3fsStorageProvider 同步/发布"| Images
    S3 -.->|"ChunkedBackingStore S3 Range 256KiB 按需拉取"| L2
    L2 -->|"FUSE_READ (max_readahead=0)"| FuseSrv
    Images -->|"mount(2) -t erofs (无 loop)"| ROLayers
    FuseSrv -->|"-o device={fuse_blob}"| ROLayers
    FuseSrv -->|"LOOP_CONFIGURE (LO_FLAGS_AUTOCLEAR)"| SbxVm
    ROLayers -->|"lowerdir=tk:ws:base"| SbxCtr
    Images -.->|"同文件系统 hardlink"| Jailer
    Kernels -.->|"同文件系统 hardlink"| Jailer
```

---

### 1.2 性能基准参考（按需加载、共享页缓存与回收）

以下基准数据引用自 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md)（10 × `n2-standard-16` GCP Spot 规模化集群，共 192 vCPUs / 768 GiB RAM，Ubuntu 24.04 LTS HWE `Linux 7.0+`、精简 `15.75 MiB` `7.0.0-stratabox-microvm` 内核、`Firecracker v1.18.0`、`QEMU 8.2+`）及论文 `arXiv:2609.22978` §4.4 稀疏读取特征，作为生产容量与磁盘 IOPS 规划的定量依据：

| 评测维度 | 传统全量模式瓶颈 | StrataBox 集群实测基线 | 对生产存储规划的指导意义 |
| :--- | :--- | :--- | :--- |
| **256 KiB 分块按需加载与元数据预取**（论文 §4.4 `4.2%–13.3%` 稀疏工作集） | `tar.gz` 全量拉取解压：100% 镜像跨网传输与本地解压写放大 | 预取紧凑 `meta.erofs` 实现 `stat()`/`readdir()` **`0` 远端数据块读取**；仅按需拉取实际触达的 `4.2%–13.3%` 256 KiB 块（消减 `>86%` 冷数据写入），同节点后续沙箱 100% 命中本地无锁 L2 缓存 | L2 Cache 盘需优先保障 **256 KiB 随机/混合读 IOPS** 而非极高写耐久，避免盲目全量预拉挤占带宽与磨损度。 |
| **Composable EROFS 多层共享与突发吞吐**（10 节点容器创建风暴） | 逐沙箱独立解压导致本地盘写放大与 `/dev/loop` 竞争 | 10 节点 4k 容器突发创建峰值 **`1,068.7 /s`**（0 错误），持续扩容至 **`40,000 / 40,000`** 并发容器（`477.9 /s`，倾斜度 `1.00x`），同层共享唯一无 `/dev/loop` 文件后端只读 EROFS 挂载 | 不可变层在单节点零重复落盘，本地盘写负载高度集中在每沙箱 `upperdir`（如 Python `__pycache__` copy-up）与 VM `cow_upper_dirty.bin`。 |
| **高密共享页缓存物理内存占用**（10 节点 640 GiB Edge RAM） | 私有拷贝与胖内核导致单沙箱物理内存随并发线性膨胀 | **`40,000` 并发容器**单沙箱物理内存仅 **`~13 MiB`**；`15.75 MiB` 精简内核 `MicroVm` 冷启占 **`~63 MiB`/VM**（1k 突发 **`131.7 /s`**），10 节点文件后端快照克隆占 **`~19 MiB`/VM**（1k 突发 **`189.5 /s`**，4k `p50 = 567 ms`，峰值 **`4,535` 台**仍余 `49.7–54.1 GiB`/节点空闲内存） | 通过 `PlacementEngine` 结合 `cached_layers` 与 `cached_snapshots` Power-of-k 亲和调度聚簇同层/同快照沙箱，将容器与 MicroVM 内存密度推近极限。 |
| **批量 Pause 内存回收与透明 Auto-Resume**（10 节点实测） | 空闲沙箱长期霸占匿名页与 VMM 常驻内存 | Container 300 并发批次 `pause()` `p50 = 357.3 ms`、透明 **`Auto-Resume p50 = 2.0 ms`**（`p99 = 16.0 ms`）；Firecracker `MicroVm` 50 并发批次 `pause()` `p50 = 631.4 ms`（释放 **100% VMM RAM**，回收 **`6.26 GiB`**）、**`Auto-Resume p50 = 218.5 ms`**；`FullVm` 30 并发批次 `pause()` `p50 = 973.5 ms`（回收 `8.56 GiB`）、**`Auto-Resume p50 = 241.5 ms`** | 容器 `pause()` 依赖独立高速 NVMe Swap + `zswap` 承接 `memory.reclaim` + `MADV_PAGEOUT`；MicroVM `pause()` 依赖高吞吐本地 NVMe（推荐多盘 RAID-0 与写盘并发限流）支撑快照落盘与按需恢复。 |

---

### 1.3 生产级 NVMe 磁盘分区与文件系统规划

#### 1.3.1 隔离原则

生产 Edge 节点（以典型双 NVMe 或三 NVMe 裸金属服务器为例，如 2×3.84 TB 企业级 U.2/PCIe 4.0 NVMe + OS 系统盘）必须将 **OS 根盘、不可变只读镜像/L2 缓存、不可信沙箱可写区、Swap 回收区** 在物理块设备或独立分区层级彻底解耦，防止任意单一故障域（例如不可信沙箱写满 `upperdir`、或高频 `pause()` Swap 风暴）拖垮宿主机 OS 或 `sshd`/`systemd`/监控 Agent。

#### 1.3.2 推荐分区与目录映射布局

| 挂载点 / 设备 | 物理介质建议 | 文件系统 | 挂载选项（关键参数） | 承载的 StrataBox 数据与路径 | 核心设计理由 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/` (OS 盘) | 2×480 GB SATA/NVMe RAID1 | `ext4` | `defaults,noatime` | 操作系统、`stratabox-daemon`、`/var/log`、`/var/tmp`（仅留兜底，禁止放生产沙箱数据） | 彻底与沙箱 I/O、空间耗尽及 inode 耗尽隔离。 |
| `/var/lib/stratabox/store` | 独立 NVMe #1（如 `/dev/nvme0n1p1`，2–3 TB，高读性能） | `ext4` 或 `xfs` | `noatime,nodiratime,discard=async`（ext4 可加 `data=ordered`） | 不可变 `.erofs` / `meta.erofs`、`l2-cache/`、`firecracker/{vmlinux,jailer,modules}`、`jailer/`（通过 `--firecracker-chroot-base /var/lib/stratabox/store/jailer` 或更短路径 `/var/lib/stratabox/store/jl` 指定） | **关键**：将不可变 EROFS、`vmlinux` 与 `jailer` chroot 放在**同一文件系统**，保证 `jailer/` 零拷贝硬链接成功，不触发 `EXDEV` 退化，维持跨 VM 100% `MAP_SHARED` 页缓存共享；与沙箱可写盘物理分离，防止写满 `upperdir` 影响只读层缓存。**路径长度约束（`SUN_LEN < 108` B，`jailer/`）**：须保证 `<base>/firecracker/<jail_id>/root/vsock.sock` 总长 `< 108` 字节（`/var/lib/stratabox/store/jailer` 为 31 字节，配合常规 32 位 uid + `-g<N>` 约 90–95 字节安全；若需更宽余可用短目录 `/var/lib/stratabox/store/jl`）。 |
| `/var/lib/stratabox/runtime` | 独立 NVMe #2（如 `/dev/nvme1n1p1`，2–3 TB，高写耐久 DWPD≥3） | **首选 `xfs`**（推荐，原生动态 inode + 高效 `pquota`）或 **`ext4`**（开启 `project,quota`） | XFS：`noatime,nodiratime,pquota`；<br/>ext4：`noatime,nodiratime,prjquota` | `--work-dir /var/lib/stratabox/runtime`：包含 `storage/mounts/sandboxes/<sbx>/{upper,work,merged}`、`cow_upper_dirty.bin`、`docker_var_lib.ext4`、`storage/staging/`、`runtime/<sbx>/aether.sock`、`snapshots/`（Firecracker Full/Diff 内存快照） | **防爆盘核心隔离区**：强制启用项目配额（`pquota`/`prjquota`）约束单沙箱 `upperdir` 字节数与 inode；XFS 支持 `reflink=1`（`FICLONE`），可加速 Firecracker 快照模板与 CoW 磁盘克隆（`uffd::clone_disk_cow`）；与 OS/只读层隔离。 |
| `swap`（无挂载点） | 独立 NVMe 分区（如 `/dev/nvme2n1` 或专用 NVMe #3，容量 = 物理 RAM × `0.5`–`1.0`） | `linux-swap` | `pri=100,discard=pages` | 承接 Container `pause()` 时 `cgroup.freeze` + `memory.swap.max=max` + `process_madvise(MADV_PAGEOUT)` + `memory.reclaim` 换出的冷匿名页 | **注意**：切勿在 `upperdir` 所在文件系统上建 swapfile（避免文件系统锁竞争与爆盘连坐）；容器运行态 cgroup 固定设 `memory.swap.max = 0`（`container/`），仅在 `pause()` 时由 `reclaim/` 临时打开 `max`，故 Swap 仅承受冻结/恢复流量，零日常抖动。 |
| `/mnt/3fs`（可选，On-Prem 集群） | 3FS / 高性能分布式 POSIX 存储客户端挂载 | 3FS FUSE / 专用挂载 | 只读或读写按节点角色划分（Builder 节点可写，纯推理/Rollout 节点建议只读或受控写） | `--shared-3fs-dir /mnt/3fs/stratabox-layers` | `Shared3fsStorageProvider` 跨节点发现与发布层。 |

> **关于 `work_dir` 与 `store` 拆分的路径说明**：当前 `RunningEdgeNode::start()`（`node/`）把 `storage_root = config.work_dir.join("storage")` 作为 `LinuxStorageProvider` 的单一根目录，导致 `images/`（不可变层）、`staging/` 和 `mounts/sandboxes/`（可写 `upperdir`）目前默认共处 `--work-dir/storage` 下 `[Gap - P1]`。在源码拆分 `--images-dir` / `--l2-cache-dir` / `--scratch-dir` 配置前，运维层可通过**将 `work_dir/storage/images` 独立挂载或绑定挂载到 NVMe 卷 A**（或使 `/var/lib/stratabox/runtime/storage/images` 独立挂载点，同时让 `--firecracker-chroot-base` 指向同卷 A 的 `jailer` 子目录）实现物理隔离；但注意不要使用跨卷软链接指向 `mounts/`，避免 `init_private_mounts_root` 与 `canonicalize` 路径混淆。

#### 1.3.3 生产级格式化与 `/etc/fstab` 配置模板

```bash
# 1. 格式化 NVMe 卷 A（不可变层、L2 Cache 与 Firecracker Jailer 同卷）
#    L2 Cache 含海量 256 KiB chunk 小文件，ext4 建议调低 bytes-per-inode 到 16384 或使用 XFS 动态 inode
mkfs.xfs -f -L stratabox-store \
  -m crc=1,finobt=1,reflink=1 \
  -i size=512 \
  /dev/nvme0n1p1

# 2. 格式化 NVMe 卷 B（沙箱可写 upperdir / CoW 脏盘 / 快照盘）
#    必须开启 reflink=1（加速快照克隆）与 ftype=1（OverlayFS 硬前置要求，XFS 默认开启）
mkfs.xfs -f -L stratabox-rt \
  -m crc=1,finobt=1,reflink=1 \
  -n ftype=1 \
  -i size=512 \
  /dev/nvme1n1p1

#    若选用 ext4 作为卷 B，必须显式启用 project + quota 特性，并调密 inode（-i 8192 防小文件炸弹）：
#    mkfs.ext4 -F -L stratabox-rt -b 4096 -i 8192 -O project,quota,dir_index,extent /dev/nvme1n1p1

# 3. 格式化独立 NVMe Swap 分区（供容器 pause() memory.reclaim 使用）
mkswap -L stratabox-swap /dev/nvme2n1
```

`/etc/fstab` 持久化挂载片段：

```fstab
# StrataBox 不可变层 + L2 Cache + Firecracker Jailer (同文件系统保障零拷贝 hardlink)
LABEL=stratabox-store  /var/lib/stratabox/store    xfs   defaults,noatime,nodiratime,logbufs=8,logbsize=256k  0 2

# StrataBox 沙箱可写区 (开启 pquota 强制单沙箱空间与 inode 配额)
LABEL=stratabox-rt     /var/lib/stratabox/runtime  xfs   defaults,noatime,nodiratime,pquota,logbufs=8,logbsize=256k  0 2

# 容器 Pause/Resume 专用 NVMe Swap 分区（配合 vm.swappiness=1 + cgroup memory.swap.max=0 运行态）
LABEL=stratabox-swap   none                        swap  defaults,pri=100,discard=pages  0 0
```

> **OverlayFS 与 XFS `ftype=1` 强制校验**：上线装机检查必须执行 `xfs_info /var/lib/stratabox/runtime | grep 'ftype=1'`；若 `ftype=0`，OverlayFS 的 `d_type` 失效会导致 whiteout 删除异常与目录遍历损坏。

---

### 1.4 关键防爆盘机制：配额硬限额、inode 防护与挂载表防泄漏

不可信 AI Agent / RL 沙箱中极易出现无限写日志（`yes > /tmp/a`、`dd if=/dev/zero`）、恶意小文件炸弹（`for i in $(seq 1 1000000); do touch /tmp/$i; done`）或递归编译产物写满宿主机磁盘，进而引发整个 Edge 节点雪崩。需从以下三个层面构建硬防线：

#### 1.4.1 沙箱 `upperdir` 与磁盘空间硬限额

| 场景 / 后端 | 当前源码实现状态 | 生产硬限额方案 | 限制与运维注意事项 |
| :--- | :--- | :--- | :--- |
| **Container + `LocalExt4`**（默认模式） | **`[当前已内置]` 原生硬配额**：`LinuxStorageProvider`（`quota/`, `provider/`）已将 `{upper,work}` 收拢至独立 `scratch/` 父目录，Mode A 通过 `ProjectIdPool (10000..=65000)` + `FS_XFLAG_PROJINHERIT` + `quotactl(Q_XSETQLIM / Q_SETQUOTA)` 强制执行 `scratch_quota_mb` 字节硬限额（`bhard`）与 inode 硬限额（`ihard`）；若底层卷未挂载 `pquota`/`prjquota`，自动回退 Mode B（`-N <inodes>` + `LO_FLAGS_AUTOCLEAR` loopback ext4）。 | **生产推荐挂载独立 XFS `pquota,ftype=1` NVMe 卷** 以运行零环回开销的 Mode A 原生项目配额。 | 1. 安全性由 `crates/stratabox-sandbox/src/seccomp/`（拦截 `SYS_quotactl` 与 `XFS_IOC_SWAPEXT` `0x586d`）兜底；<br/>2. `scratch/{upper,work}` 共享同一 `projid` 杜绝 copy-up 跨项目 `EXDEV`；<br/>3. `cleanup_rootfs` 自动归还 `projid` 并清零配额。 |
| **Container + `Tmpfs`** | **源码已实现字节限额**（`mount_tmpfs_scratch` 传 `size=<quota>m,mode=0755`，`erofs.rs`），但：① `stratabox edge` CLI 未暴露 `--scratch-backend=tmpfs` `[Gap - P1]`；② 未传 `nr_inodes=` `[Gap - P1]`。 | **方案 B：短生命周期 / 无盘高密场景使用 `Tmpfs`**。要求 `size=<quota>m,nr_inodes=<N>,mode=0755`，适合单沙箱写入 `< 512 MiB`、高频创建销毁的任务。 | `tmpfs` 文件页计入宿主机 RAM/Swap 及对应 cgroup v2 `memory.current`（若沙箱写满 `upperdir` 会触发自身 cgroup OOM 而非打崩宿主机）；必须将 `scratch_quota_mb` 纳入节点内存预算。 |
| **MicroVM / FullVM** | **`[当前已内置]` 物理脏字节硬配额**：`ActiveRwLayer`（`overlaybd/active_rw.rs`）严格统计物理脏 4 KiB 块字节数并强制执行 `scratch_quota_mb`（或 `default_scratch_quota_mb`）硬上限，超界立即返回 `ENOSPC`，`discard` 通过 `fallocate(FALLOC_FL_PUNCH_HOLE)` 回收槽位；`docker_var_lib.ext4` 为固定大小（默认 `256 MiB`）。 | **卷级总容量预留 + `fsize` rlimit**。通过 Firecracker `jailer --resource-limit fsize=<bytes>` 限制 VMM 快照文件上限，并按 `max_sandboxes × (scratch_quota_mb + docker_disk_mb + snapshot_mem_mb)` 核算 `/var/lib/stratabox/runtime` 容量。 | 需结合 `DEFAULT_MAX_DIFF_CHAIN_DEPTH = 8` 核算多轮 Firecracker `Diff` 与 `Full` 内存快照上限，同时确保 `--firecracker-chroot-base` 所在分区不带 `nodev` 挂载标志。 |

**XFS `pquota` 运维手动验证与工程接入参考（与内核 `quotactl` 等价）**：

```bash
# 校验卷 B 已激活项目配额计数与强制执行（Accounting: ON, Enforcement: ON）
xfs_quota -x -c 'state' /var/lib/stratabox/runtime

# 示例：为单沙箱目录（upper + work 的共同父目录）绑定唯一 projid=10042 并限制 4 GiB 空间 + 100,000 inodes
# 注：当前源码 provider/ 直接在 sandboxes/<sbx_slug>/ 下并列建 {upper,work,merged}；
#     此处引入独立 scratch/ 子目录承载 {upper,work} 是工程落地 pquota（STG-01）时的推荐改造结构，
#     既保证 upper 与 work 共享同一 projid（防止 OverlayFS copy-up 跨项目 rename 报 EXDEV），又与 merged 挂载点隔离。
SANDBOX_SCRATCH="/var/lib/stratabox/runtime/storage/mounts/sandboxes/sbx-demo/scratch"
mkdir -p "${SANDBOX_SCRATCH}/upper" "${SANDBOX_SCRATCH}/work"
xfs_quota -x -c "project -s -p ${SANDBOX_SCRATCH} 10042" /var/lib/stratabox/runtime
xfs_quota -x -c "limit -p bsoft=3800m bhard=4096m isoft=90000 ihard=100000 10042" /var/lib/stratabox/runtime

# 巡检 Top 空间/inode 消费沙箱项目
xfs_quota -x -c 'report -pbih' /var/lib/stratabox/runtime
```

> **OverlayFS + `prjquota` 配置注意事项**：切勿只给 `upper/` 设置 `projid` 而漏掉 `work/`！内核 OverlayFS 在原子创建临时文件并 `rename` 进 `upper/` 时，若 `work/` 与 `upper/` 的 `projid` 不一致，Linux 内核会拒绝跨项目 `rename` 并返回 `EXDEV`，导致容器内写文件莫名失败。正确做法是对 `upper` 与 `work` 的共同父目录设置 `FS_XFLAG_PROJINHERIT`。

#### 1.4.2 inode 耗尽与命令输出爆盘防护

1. **四层 inode 纵深防护**：
   - **文件系统层**：卷 B 使用 XFS（动态分配 inode，上限受磁盘空间百分比 `imaxpct=25` 控制）或 ext4 格式化时指定 `-i 8192`（每 8 KiB 分配 1 个 inode，避免默认 16 KiB 在高密小文件下先耗尽 inode）。
   - **单沙箱硬配额层**：Container 在挂载了 `pquota`/`prjquota` 的 XFS 卷上已内置 `FS_IOC_FSSETXATTR` + `Q_XSETQLIM` 项目级硬配额（`quota/project_quota.rs`）；`tmpfs` 补齐 `nr_inodes=65536` `[Gap - P1]` 可进一步拦截小文件炸弹。
   - **命令输出截断层**：源码 `chronus` 侧已强制执行 `DEFAULT_MAX_STDOUT_BYTES = 16 MiB`（`constants.rs`），防止 `yes` 等失控输出打爆管道、日志或 RPC 内存（`MAX_RPC_FRAME_BYTES = 64 MiB`）。
   - **宿主机准入/监控熔断层（当前已内置）**：`LinuxHostResourceProbe`（`host_probe.rs`）周期采样磁盘剩余空间、空闲 inode、`MemAvailable` 与 Swap 水位，超阈值时 `AdmissionController` 自动拒绝新沙箱并返回 `503 RESOURCE_EXHAUSTED` 触发控制面改派其他节点。

#### 1.4.3 挂载表（`mountinfo`）、`/dev/loop` 与 FUSE 防泄漏设计

**源码已落地的 4 重内核级防泄漏护栏**：
1. **进程级私有 Mount Namespace**（`ops_cli/`）：`stratabox-daemon edge`/`cluster`/`bench` 在创建 Tokio 多线程运行时**之前**（单线程阶段），立即执行 `unshare(CLONE_NEWNS)` + `mount("/", MS_SLAVE | MS_REC)`。所有 `erofs`、`overlayfs`、`tmpfs`、`fuse.stratabox` 挂载均被禁锢在该私有命名空间中，绝不污染宿主机 `shared:1` 挂载树；即便 daemon 遭遇 `SIGKILL` 或 OOM，内核也会在最后一个持有该命名空间的进程退出后**原子自动卸载全部挂载**。
2. **`MS_PRIVATE` 绑定根 + RAII 逆序卸载**（`erofs/`, `provider/`）：`mounts_root` 自绑定并设为 `MS_PRIVATE | MS_REC`（热升级重接时自动复用既有挂载点而不重复堆叠 `MS_BIND`）；优雅退出或 `Drop` 按严格拓扑逆序清理：`overlayfs` → `/dev/ublkbN` / `/dev/loopN` → `tmpfs` → 只读 `erofs` → `FuseServer::shutdown()`（先写 `/sys/fs/fuse/connections/<minor>/abort` 唤醒阻塞读线程再卸载）→ `mounts_root`。
3. **共享只读 EROFS 挂载去重**（`provider/`）：同节点多个沙箱共用同一 `<safe_slug>-<sha256_12>` 挂载点，挂载表条目数仅与节点**不同只读层数 + 活跃沙箱数**呈线性关系，而非 `沙箱数 × 层数`。
4. **`ublk` 与 Loop 设备自动回收**（`ublk_dev/`, `cow_block/`）：`UblkDevice` 在 `detach()` / `Drop` 中执行 `STOP_DEV + DEL_DEV`（热升级时经 `quiesce_for_hot_upgrade()` 进入 `UBLK_S_DEV_QUIESCED` 供新进程 `recover_ublk` 接管）；`LoopFuseBlockDevice` 与 `CowBlockDevice` 绑定 `/dev/loopN` 时设置 `LO_FLAGS_AUTOCLEAR` 并持有 `O_CLOEXEC` keepalive FD；重启启动阶段由 `gc_stale_mounts_and_loops()`（`erofs/gc.rs`）统一清理死亡进程的孤儿 `/dev/ublkb*`、`/dev/loop*` 及残留挂载点。

**生产高密节点的隐藏瓶颈与内核调优**：
- **冷只读层挂载累积问题 `[Gap - P1]`**：`active_layer_mounts` 只在显式 `delete_layer` 时卸载，长期运行节点若拉取过数万个不同任务镜像，只读 EROFS 挂载点会持续累积，逼近内核 `fs.mount-max`（默认 `100000`）并占用内核 slab（`dentry`/`inode` cache）。必须配套第 2.5 节的引用计数冷层自动卸载机制，并在宿主机监控 `/proc/<daemon_pid>/mountinfo` 行数（建议单节点预警阈值 `4,000`，硬上限 `10,000`）。
- **`ublk_drv` 内核模块预加载与 FUSE 回退调优**：
  - 生产高密 MicroVM/FullVM 节点推荐预加载 `modprobe ublk_drv`（使 `/dev/ublk-control` 就绪，由 `stratabox doctor` 自动校验），走纯 `io_uring` `IORING_OP_URING_CMD` 的 `/dev/ublkbN` 路径以绕过 FUSE 与 `/dev/loop` 竞争；若运行于未开启 `CONFIG_BLK_DEV_UBLK` 的受限内核而回退至 `LoopFuse`，建议配置 `options loop max_loop=1024`；
  - `FuseServer` 当前默认 `DEFAULT_FUSE_WORKERS = 4`、`max_background = 64`、`congestion_threshold = 48`（`fuse_dev/`），超高并发 256 KiB 多设备 EROFS `--blobdev` 冷读场景可进一步暴露 worker 线程配置（`[Gap - P1]`）。

---

## 2. 镜像与层级（Layer）生产构建、分发与回收流水线

### 2.1 `mkfs.erofs`、离线 Compaction 与脱敏 `pack_diff`

在设计生产流水线前，必须严格对齐源码中已经固化且经过内核测试验证的构建约束：

1. **`mkfs.erofs` 精确行为（`crates/stratabox-storage/src/erofs.rs`）**：
   - 依赖二进制：`/usr/bin/mkfs.erofs`（`erofs-utils >= 1.7`，Ubuntu 24.04 LTS 集群实测 `1.7.1+`）。
   - 默认参数（`ErofsBuildOptions::default()`）：
     ```text
     /usr/bin/mkfs.erofs --quiet --ovlfs-strip=0 --chunksize=262144 -T1700000000 [--blobdev=<data.blob>] <output.erofs> <source_dir>
     ```
   - **关键源码行为约束**：
     - `--ovlfs-strip=0`（`strip_overlayfs_meta = false`）：**绝对不可省略**！否则 `mkfs.erofs` 会剥离 `c 0:0` whiteout 与 `trusted.overlay.opaque="y"` xattr，导致下层已删除文件在叠加后“幽灵复活”。
     - `-T1700000000`：固定统一 UNIX 时间戳，确保相同文件树产出 **Bit-for-Bit 确定性 SHA-256**，为内容寻址（CAS）去重打下基础。
     - **压缩与 256 KiB Chunk 互斥**（`erofs.rs`）：若设置了 `compressor`（如 `-zzstd` / `-zlz4`），则不传 `--chunksize=262144`；默认 `compressor = None` 以生成 256 KiB 对齐的未压缩 chunk 索引，确保 `virtio-pmem` DAX 直接页映射与 `ChunkedBackingStore` 256 KiB 精确切片读 `[Gap - P2]`。

2. **离线 Base 层 Compaction 与 OCI 转换（`compactor.rs` & `layer_cli/`）**：
   - `plan_compaction_groups()` 按 `COMPACTION_THRESHOLD_BYTES = 3 GiB`（`3_221_225_472 B`）自底向上贪心合并连续 OCI 层（单层 `> 3 GiB` 独立成组），显著压缩 OverlayFS `lowerdir` 栈深（避免触发内核 `OVL_MAX_STACK = 500` 及深栈 `lookup` 性能退化），同时完整保留跨组 whiteout。
   - 现有离线构建与发布 CLI（`stratabox-daemon layer` / `stratabox layer`）：
     - `stratabox layer import-oci --source <docker:ref|oci_dir|tar> --output-dir <dir> --layer-id <id> [--multi-device] [--chunk-size 262144] [--threshold-bytes 3221225472] [--shared-3fs-dir <dir>]`
     - `stratabox layer publish-dir --source <dir|tar|oci_dir|docker:ref> --layer-id <id> --kind <base|toolkit|workspace> --out-remote-dir <dir> [--chunk-size 262144] [--image-ref <ref>] [--pull-if-missing]`：基于 `LocalDirBackend::with_contiguous_blobs(true)` 为每层输出紧凑的 5 文件连续布局（`blobs/<blob_slug>/{data.blob,blob_manifest.json}` + `layers/<slug>/{meta.erofs,layer_id.txt,layer_manifest.json}`，零 `chunk_*.bin` 碎片），规避 Hugging Face Hub 单目录 10,000 文件上限并直接适配 `hf upload-large-folder <org>/<repo> <dir> --repo-type=dataset`
     - `stratabox layer build --source <dir> --output <out.erofs> [--blobdev <data.blob>] [--chunk-size 262144]`
     - `stratabox layer compact --output-dir <dir> --threshold-bytes 3221225472 --layer id1=path1 --layer id2=path2 ...`
     - `stratabox layer import --storage-root <dir> [--shared-3fs-dir <dir>] --layer-id <id> --kind <base|workspace|toolkit> --source <dir|tar|erofs>`
   - **OCI 转换细节（`layer_cli/`）**：转换工具会在最底层自动补齐最小 rootfs 骨架目录（防止宿主机 `/lib*` glibc 混入 musl/Alpine 镜像），并在最顶层注入静态壳 `/.stratabox/bin/sh`，同时提取 `OciRuntimeConfig`（`Env`/`WorkingDir`/`User`/`Entrypoint`/`Cmd`/`Labels`）持久化为 `<slug>.oci-manifest.json`，Edge 启动时由 `load_startup_oci_manifests()` 自动加载。

3. **`pack_diff` 在线打包与强制敏感信息脱敏（`provider/` & `scrub.rs`）**：
   - 适用于环境构建 Agent（Builder Sandbox）在沙箱内完成依赖安装/代码检出后，通过 `POST /v1/sandboxes/{id}/pack_diff` 将 `upper_dir` 封装为不可变 `Workspace` 或 `Toolkit` 层。
   - 严格三阶段脱敏（`scrub_staged_upper()`，全过程基于 `lstat` 不跟随软链接，防软链接逃逸）：
     1. 精确路径（经 `sanitize_relative_path` 拒绝 `..` 穿越）与 glob 通配符（`req.scrub_paths`，支持 `*`/`**`/`?`）；
     2. 属主 UID 匹配 `req.scrub_builder_uid`（保留 `c 0:0` whiteout 节点，除非被 `scrub_paths` 显式点名）；
     3. 内置无条件清除列表 `DEFAULT_LEAK_FILENAMES`（`.bash_history`、`.ash_history`、`.zsh_history`、`.python_history`、`.lesshst`、`.git-credentials`、`.netrc`）及任意子目录下的 `.git/logs`，并在 staging 阶段跳过所有 Unix Domain Socket。
   - **当前适用范围**：当前 `EdgeDaemon::pack_diff` 仅支持带宿主机 OverlayFS `upper_dir` 的沙箱，对 Firecracker 快照克隆沙箱返回 `400 INVALID_ARGUMENT`（`service/`）；VM 块级增量快照 `snapshot_vm_block` 仅在 `LinuxStorageProvider` Rust API 存在，尚未暴露 HTTP 端点 `[Gap - P2]`。

---

### 2.2 端到端镜像 CI 构建与供应链签名流水线

```mermaid
flowchart LR
    subgraph CI["1. 离线构建与安全门禁 (Build & Sign CI)"]
        Src["OCI 镜像 / Git Repo / Builder Sandbox pack_diff"]
        Convert["stratabox layer import-oci --multi-device --chunk-size 262144 --threshold-bytes 3221225472"]
        Scrub["pack_diff 三重脱敏 + 密文/Answer 二次扫描 (gitleaks / regex gate)"]
        Split["256 KiB Chunk 切分 + Chunk SHA-256 + ChunkedLayerManifest"]
        Sign["Cosign / KMS Ed25519 签名 Manifest + Meta EROFS [Gap - P0/P1]"]
    end

    subgraph Dist["2. 分级内容寻址分发层"]
        CAS["对象存储 CAS (S3/OSS): cas/chunks/{h0..2}/{sha256} + manifests/{layer}/{digest}.json"]
        OnPrem3FS["On-Prem 3FS 共享集群 (高带宽主存储)"]
        Syncer["Cloud Burst 热点同步器 (Top 30 TB -> Cloud S3, 更新 cloud_synced_layers)"]
    end

    subgraph Edge["3. Edge 节点消费与预热"]
        Verify["验签 + 块级 SHA-256 校验 [Gap - P0]"]
        MetaWarm["元数据预热 (meta.erofs + manifest), 上报 cached_layers"]
        L2Cache["本地 NVMe L2 Cache (热 chunk 预热 / 按需 256KiB 补齐)"]
        Mount["file-backed EROFS 共享挂载 (ro, 0 /dev/loop)"]
    end

    Src --> Convert --> Split
    Src --> Scrub --> Split
    Split --> Sign --> OnPrem3FS
    Sign --> CAS
    OnPrem3FS --> Syncer --> CAS
    OnPrem3FS --> Verify
    CAS --> Verify
    Verify --> MetaWarm --> L2Cache --> Mount
```

#### 生产 CI 构建标准规范

1. **OCI 基础层（`Base`）标准化构建任务（GitLab CI / GitHub Actions / Tekton）**：
   - 运行在独立无状态的特权构建机（安装 `erofs-utils >= 1.8`、本地非 `tmpfs` ext4/XFS 工作目录 `/var/tmp/ci-erofs`）。
   - 示例构建流水线脚本：
     ```bash
     set -euo pipefail
     IMAGE_REF="registry.internal/swe/python:3.12-bookworm"
     LAYER_ID="base/python:3.12-20261126"
     OUT_DIR="/var/lib/ci-builder/out/${LAYER_ID//[:\/]/_}"

     # 1. 离线转换 + <=3 GiB 连续层合并 + 256 KiB multi-device EROFS 编译
     stratabox layer import-oci \
       --source "docker:${IMAGE_REF}" \
       --pull-if-missing \
       --output-dir "${OUT_DIR}" \
       --layer-id "${LAYER_ID}" \
       --multi-device \
       --chunk-size 262144 \
       --threshold-bytes 3221225472 \
       --manifest-out "${OUT_DIR}/oci-manifest.json"

     # 2. 产物静态审计：确认生成的 .erofs 具备有效魔数且未丢失白名单骨架
     sha256sum "${OUT_DIR}"/*.erofs "${OUT_DIR}"/*.blob "${OUT_DIR}/oci-manifest.json" > "${OUT_DIR}/SHA256SUMS"

     # 3. 供应链签名（规划态与 Edge 验签配合 [Gap - P0]）
     # cosign sign-blob --key env://STRATABOX_COSIGN_KEY \
     #   --output-signature "${OUT_DIR}/SHA256SUMS.sig" \
     #   --output-certificate "${OUT_DIR}/SHA256SUMS.crt" \
     #   "${OUT_DIR}/SHA256SUMS"
     ```
2. **Builder 沙箱 `pack_diff` 安全构建规范（防 RL Reward Hacking）**：
   - Builder 阶段必须以独立专用 UID（如 `builder:1000`，已在 `bootstrap/` 预置）运行构建/校验逻辑，将最终交付文件 `chown` 给 `root:0` 或任务用户，随后调用 `pack_diff` 时**强制设置**：
     - `scrub_builder_uid: Some(1000)`：一键清除所有残留的 builder 临时脚本、中间答案和工具；
     - `scrub_paths` 组织级默认基线：`["/tmp/*", "/var/tmp/*", "/root/.cache/*", "/root/.ssh/*", "**/.env", "**/gold_patch*", "**/eval_tests*"]`；
   - **发布前二次扫描门禁**：对 `pack_diff` 产出的 `.erofs` 在只读挂载后运行无状态密文/特征扫描（如 `gitleaks` / 任务答案哈希碰撞检查），通过后再签发并发布到集群共享存储。

3. **完整性校验与签名验证改造要求 `[Gap - P0]`**：
   - 现状审计：`ChunkedBackingStore::publish_raw_blob()`（`backing/`）已在 `ChunkDescriptor.sha256` 中记录了每个 256 KiB chunk 的 SHA-256，但 `fetch_chunk()`（`backing/`）读回 chunk 后**未校验哈希**；`Shared3fsStorageProvider::ensure_synced_from_3fs()` 也仅校验文件存在，**未验证签名与 `meta.sha256`**。
   - 生产准入要求：
     - Manifest 签名：Edge 加载远端 `layer_manifest.json` / `<slug>.meta.json` 前，必须用节点本地只读公钥环（`/etc/stratabox/trust/layer-pubkeys.pem`）校验 Ed25519 / Cosign 签名，验签失败直接拒绝挂载并告警。
     - Chunk 级校验：`fetch_chunk()` 拉取每个 256 KiB chunk 后、原子 `rename` 落盘 L2 Cache **之前**，必须实时计算 SHA-256 并比对 `ChunkDescriptor.sha256`（对 256 KiB 数据，现代 x86_64 SHA-NI 硬件加速耗时 `< 0.08 ms`，几乎零开销），不一致则重试远端拉取并上报静默数据损坏指标。

---

### 2.3 内容寻址分发架构（On-Prem 3FS 与云端 S3/OSS）

#### 当前实现 vs 生产内容寻址（CAS）对比

| 维度 | 当前源码实现 | 生产目标架构（CAS + 分级存储） |
| :--- | :--- | :--- |
| **存储寻址键** | `Shared3fsStorageProvider` 按 `safe_layer_slug(layer_id)` 命名文件（`storage_sync/`）；`ChunkedBackingStore` 支持分块目录 `blobs/<blob_slug>/chunk_XXXXXX.bin` 及连续单文件 `blobs/<blob_slug>/data.blob`（`with_contiguous_blobs(true)` / `layer publish-dir`）。 | **全内容寻址（Content-Addressable Storage）**：所有 256 KiB chunk 按自身内容摘要存储为 `cas/chunks/<sha256[0..2]>/<sha256>`；逻辑标签 `layer_id` 仅指向不可变 `manifest/<sha256>.json`。 |
| **同标签覆盖风险** | 若 `overwrite=true` 覆盖同一 `layer_id`，`Shared3fsStorageProvider` 会替换共享目录同名 `.erofs`，可能与正在同步的其他节点产生竞态。 | **不可变对象 + 原子指针切换**：对象存储中的 chunk 与 `meta.erofs` 永远只写不改（WORM），彻底消除并发读脏页；Edge 通过 `<safe_slug>-<sha256_12>` 挂载键（`provider/` 已有雏形）平滑共存新旧版本。 |
| **跨镜像去重** | 不同镜像相同的基础库 256 KiB chunk 分别存在各自 `blobs/<slug>/` 下，无跨镜像去重。 | 跨千级任务镜像共享同一 `cas/chunks/<sha256>` 池，对象存储容量与 Edge L2 Cache 命中率可再提升 30%–60%。 |
| **网络协议与缓存淘汰** | **已内置双后端 + L2 水位驱逐 + 自动 OCI 缓存**：支持 3FS / POSIX 挂载目录与原生 AWS SigV4 **S3 HTTP `Range: bytes=offset-end` (`206 Partial Content`)**（`backing/s3/`，节点内 singleflight 合并），配套 **85% → 70%** 高低水位引用计数 L2 LRU 驱逐器（`backing/evictor.rs`）与 **Auto OCI-to-EROFS 远程缓存**（`oci.rs`）。 | 跨镜像全局 CAS 共享池 + RDMA 3FS 直通 + 传输层块级 zstd 压缩。 |

#### On-Prem 到 Cloud-Burst 热点同步流（对接 `PlacementConfig.cloud_synced_layers`）

源码 `crates/stratabox-control/src/placement.rs` 已预留 `cloud_synced_layers: BTreeSet<String>` 过滤逻辑（论文 §3.4：当 On-Prem 集群利用率超过 `CLOUD_BURST_UTIL_THRESHOLD = 0.80` 时，仅当请求的所有 `required_layers` 属于云同步集或目标云节点 `cached_layers`，才允许调度至 `is_cloud == true` 的云节点）。生产运维需部署独立的 **Layer Sync Controller** `[Gap - P1]`：
1. 持续统计过去 24h 控制面 `CreateSandboxRequest` 中各层引用频次，选出 Top-K 热点集合（如论文中的 30 TB 预算）；
2. 将新增热点层的 `meta.erofs` 及关联的 `cas/chunks/*` 异步增量同步至云端同 Region 的 S3/OSS Bucket（支持跨厂商多云 Bucket）；
3. 同步校验通过后，调用控制面配置热更新接口（需补齐 HTTP API 封装 `PlacementEngine::set_cloud_synced_layers()` `[Gap - P1]`），使突发流量立即具备云端调度资格。

---

### 2.4 Edge 节点热点预热（Pre-warm）策略

结合论文 §4.4 稀疏读取特征（运行时实际读取仅占镜像总块的 `4.2%–13.3%`）与 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md) 10 节点高并发基线（Warm L2 支撑 **`1,068.7 /s`** 容器突发创建与 `40,000` 并发驻留），生产环境应采用 **两级预热（Two-Tier Pre-warming）** 策略，避免盲目全量拉取导致磁盘写放大与带宽洪峰：

| 预热层级 | 预热内容 | 单镜像体积量级 | 触发时机与机制 | 收益与开销 |
| :--- | :--- | :--- | :--- | :--- |
| **L1：元数据预热（Metadata-Only）** | `meta.erofs` + `layer_manifest.json` + `oci-manifest.json` | 数十 KiB – 数 MiB（通常 `< 1%` 总镜像大小） | ① 新 Edge 节点上线加入集群前，预拉全量高频 `Base`/`Toolkit` 元数据；<br/>② CI 发布新公共 `Base`/`Toolkit` 后由控制面/推送通道触发全网 Edge 异步拉取。 | 几乎零带宽与磁盘开销；Edge 立即在 `EdgeHeartbeatSnapshot.cached_layers` 中宣告可用，容器首次 `stat()`/`readdir()` 0 远端读。 |
| **L2：热点工作集 Chunk 预热（Working-Set Pre-warm）** | 仅拉取前 5%–15% 热点 256 KiB chunks（或经 `hydrate_file()` 预热关键解释器/依赖库如 `/usr/bin/python3`、`site-packages`） | 约原始镜像体积的 `4.2%–13.3%` | ① 大规模 RL Rollout / 压测批次启动前 1–2 分钟，由任务编排器向目标 Edge 池下发预热指令（调用 `ChunkedBackingStore::hydrate_file` 或基于历史热点 chunk 索引清单并行预热 `[Gap - P2]`）；<br/>② 同批次任务通过 `PlacementEngine` 亲和性调度到同一组 Edge，利用首波沙箱的 singleflight 缺页自然填充 L2 Cache，后续同节点沙箱 100% 命中 Warm L2。 | 避免全量 `hydrate_all()` 带来的 `>86%` 冷数据浪费，直接支撑 10 节点集群 `1,068.7 /s` 级容器突发创建吞吐。 |

> **限速保护**：Edge 节点后台预热任务必须配置独立带宽令牌桶（如单节点上限 `200 MiB/s`、并发 `<= 8`），优先级低于在线沙箱缺页 I/O，严禁预热流量抢占活跃沙箱的 NVMe IOPS 与网络带宽。

---

### 2.5 冷层与 L2 缓存垃圾回收（GC）策略

**当前内置能力与存储层 GC 演进边界**：
- **本地 L2 缓存已内置引用计数钉住 + `85% -> 70%` 高低水位 LRU 驱逐器（`L2ChunkEvictor`，`backing/evictor.rs`）**：自动追踪分块字节与访问顺序（不依赖 `noatime` 文件系统 `atime`），当磁盘或 L2 预算突破 **85% 高水位**时淘汰无活跃沙箱钉住（refcount == 0）的冷 256 KiB chunk 直至回到 **70% 低水位**；
- `delete_layer_blocking()`（`provider/`）仅在外部调用 `DELETE /v1/layers/{id}` 时删除单个层，后续可补充活跃引用 `409` 拦截与只读 EROFS 冷挂载空闲自动卸载 `[Gap - P1]`；
- `Shared3fsStorageProvider::delete_layer` 面向集群级共享存储需配合独立分布式 GC 协调器，避免多节点并发删除冲突 `[Gap - P1]`。

#### 2.5.1 Edge 节点本地两级 GC 设计

1. **L2 块缓存（`l2-cache/chunks/`）水位 LRU 驱逐（已内置于 `L2ChunkEvictor`）**：
   - 默认触发水位：高水位 **85%** 触发自动回收，按 LRU 顺序驱逐未被引用的 256 KiB chunk 文件直至降至低水位 **70%**（可通过 `StorageConfig::with_l2_watermarks(high_pct, low_pct)` 与 `with_max_l2_bytes` 定制）。
   - 引用钉住保护：活跃沙箱挂载期间对应 `blob_slug` 被引用计数钉住（pinned），绝不误删正在使用的热块，且启动时自动忽略 `.tmp` 临时文件重建缓存索引。
2. **只读 EROFS 挂载点与 `images/` 引用计数（Refcount）GC**：
   - 为 `active_layer_mounts` 增加 `AtomicUsize` 引用计数（`prepare_rootfs` 时对每个 lower layer `+1`，`cleanup_rootfs` 时 `-1`）及 `last_unreferenced_at` 时间戳。
   - **卸载策略**：当 `refcount == 0` 且持续空闲超过 `erofs_umount_idle_ttl`（建议 `30 分钟`），或节点总 EROFS 挂载数超过 `2,000` 时，按 LRU 顺序安全 `umount2(0)` 卸载冷层挂载点并从 `active_layer_mounts` 移除，防止内核 mount 表与 dentry slab 膨胀。
   - **本地镜像文件回收**：仅当 `refcount == 0`、无活跃挂载且磁盘超过水位时，回收本地缓存的单文件 `.erofs` / `meta.erofs` 副本（同步从 `cached_layers` 中移除，使下次 `EdgeHeartbeatSnapshot` 准确反映缓存状态）。

#### 2.5.2 远端共享存储（3FS / S3 / OSS）分布式 Mark-and-Sweep GC

面向集群级共享存储，严禁由单个 Edge 节点直接物理删除远端共享对象！必须由控制面独立 **Storage GC Coordinator** `[Gap - P1]` 按三阶段执行：

1. **阶段 1 — Mark（全局标记）**：
   - 收集全部存活根集合（GC Roots）：
     - ① `Watcher` 汇总的当前所有健康/失联窗口内 Edge 上活跃沙箱引用的 `base_layer` / `workspace_layers` / `toolkit_layers`；
     - ② `PlacementConfig.cloud_synced_layers` 与静态白名单基础镜像（如 `base:default`、`base:microvm`、`base:fullvm` 及标记为 `pinned` 的版本）；
     - ③ 保留窗口内（如最近 `7 天`）由 CI 或 `pack_diff` 新创建的层及其 `CompositeStack` / `BlockSnapshotManifest.parent_snapshots` 祖先链。
   - 遍历上述根集合对应的所有 Manifest，标记其引用的全部 `meta.erofs` 与 `cas/chunks/<sha256>` 为可达。
2. **阶段 2 — Quarantine / Tombstone（隔离软删除）**：
   - 对未标记对象先写入 Tombstone 标记（或对象存储打标签 `gc-state=pending-delete`），静默保留 **72 小时**（防止在途构建或刚恢复通信的 Edge 节点读写冲突）；期间若被新引用则自动摘除 Tombstone。
3. **阶段 3 — Sweep（物理清扫）**：
   - 隔离期满且二次校验无新引用后，分批限速物理删除未引用 chunk 与孤儿 manifest（S3/OSS 可配合 Bucket Lifecycle Rule 自动清理带 `gc-state=pending-delete` 标签的过期对象），并输出回收空间审计报告。

---

## 3. Edge 节点生命周期、准入与孤儿资源治理

### 3.1 本地准入控制（`503 RESOURCE_EXHAUSTED`）机制与边界

结合 `crates/stratabox-edge/src/admission.rs` 与 `crates/stratabox-edge/src/service/`，节点本地准入控制的核心机制与容量边界如下：

#### 已验证的正确机制
1. **同步原子预留与零泄漏回滚**：`AdmissionController::try_admit_sandbox()`（`admission.rs`）在 `parking_lot::Mutex` 临界区内同步完成全部能力校验与槽位/内存扣减，并返回 `SandboxReservationGuard` RAII 守卫；若后续异步 `prepare_rootfs`、`runtime.spawn`、初始 `Aether Ping` 失败或客户端中途断开取消 Future，`Drop` 自动归还 `(1 slot, memory_limit_mb)`，彻底消除 TOCTOU 竞态与配额泄漏。
2. **明确返回 `503 RESOURCE_EXHAUSTED` + `edge_id`**：任一准入失败（`supported_backends` 不支持、`hardware_tags` 不匹配、`active_sandboxes >= max_sandboxes`、`reserved_memory_mb + memory_limit_mb > memory_capacity_mb`、`FnCall` 的 `GpuMode::Shared`/`ExclusiveMig` 缺少 `"gpu"`/`"mig"` 标签）均返回 `503 RESOURCE_EXHAUSTED` 且填充 `edge_id`，驱动 `ApiServer` 将该节点加入 `exclude_edges` 并重试 `PlacementEngine::select`（最多 `DEFAULT_MAX_PLACEMENT_RETRIES = 4` 次，`constants.rs`）。

#### 生产运维必须规避的 4 个源码细节与风险
1. **`FnCall` 与长生命周期沙箱共享 `active_sandboxes` 槽位，但不扣减 `reserved_memory_mb`**（`admission.rs`）：
   - 当某节点混部大量 `FnCall` 突增请求时，可能占满 `max_sandboxes` 导致容器创建返回 `503`；反之大量并发 `FnCall` 不计入 `reserved_memory_mb`，若无独立池化隔离可能引起宿主机内存抖动。**生产建议将高并发 `FnCall` 池与重型 `MicroVm`/`FullVm` 分池部署，或为 `FnCall` 预留独立内存余量。**
2. **`Paused` 沙箱不释放 `active_sandboxes` 与 `reserved_memory_mb`**（`service/`, `admission.rs`）：
   - 虽然 `pause()` 通过 `memory.reclaim`（Container）或销毁 VMM（Firecracker）释放了绝大部分物理内存，但准入计数器直到 `Stopped`/`Failed` 才调用 `release_admission_once()`。
   - **调优推论**：若希望在生产中利用 `idle_auto_pause_ms` 兑现 2x–3x 内存超卖红利，必须按超卖系数调高 Edge 的 `--memory-mb`（参见 3.4 节公式），或改造准入器将 `Paused` 沙箱内存按折算系数（如 `0.1`）计入 `[Gap - P1]`。
3. **宿主机真实五维资源水位准入熔断（当前已内置，`host_probe.rs` + `admission.rs`）**：
   - `LinuxHostResourceProbe` 周期探测 `/proc/stat` 真实 CPU 利用率、`/proc/meminfo`（`MemAvailable` / `SwapFree`）与 `statvfs(<work_dir>)`（磁盘剩余字节与空闲 inode 比例），上报至心跳并接入 `AdmissionController`（`HostWatermarkThresholds`），在物理资源承压时主动返回 `503 RESOURCE_EXHAUSTED` 触发调度器改派。
4. **`EdgeInner.sandboxes` 终态墓碑有界回收（当前已内置，`config.rs` + `service/`）**：
   - 沙箱进入 `Stopped` / `Failed` 终态后，由后台回收器按 `terminal_retention`（默认 `15 分钟`）与 `max_retained_terminal_sandboxes`（默认 `4,096`）自动淘汰终态记录并清理无引用 `CommandLog` 锁，避免长期高吞吐运行下的内存累积。

---

### 3.2 TTL 回收、Idle Auto-Pause 与透明 Auto-Resume 机制

#### 状态转换与定时巡检机制

```mermaid
stateDiagram-v2
    [*] --> Creating: try_admit_sandbox() 成功
    Creating --> Running: prepare_rootfs + spawn + 初始 Aether Ping 成功
    Creating --> [*]: 失败或超时 (create_timeout_ms=120s), 立即回滚并 remove
    Running --> Paused: 显式 pause() 或空闲 >= idle_auto_pause_ms (in_flight_ops==0)
    Paused --> Running: 显式 resume() 或数据面请求触发透明 Auto-Resume
    Running --> Stopping: DELETE / 空闲 >= ttl_running_stop (300s) / 存活 >= ttl_max_lifetime (14400s)
    Paused --> Stopping: DELETE / 存活 >= ttl_max_lifetime (14400s, Paused 不触发 ttl_running_stop)
    Running --> Failed: check_health_once(1s) 或 RPC 断连/EOF/崩溃
    Paused --> Failed: resume() 返回 SandboxFailed
    Stopping --> Stopped: runtime.stop + cleanup_rootfs + release_admission_once
    Failed --> [*]: 已清理 runtime/rootfs/admission (terminal_retention=15m 自动回收)
    Stopped --> [*]: 已清理 runtime/rootfs/admission (terminal_retention=15m 自动回收)
```

1. **TTL 回收器（`reap_expired_once()`, `service/`）**：
   - 后台扫描间隔：`EdgeConfig.ttl_check_interval` 默认 **`250 ms`**（设为 `Duration::ZERO` 禁用；注意当前 `stratabox edge` CLI 未暴露该参数 `[Gap - P1]`）。
   - **`ttl_running_stop`（默认 `300 s`，`constants.rs`）**：
     - 仅检查 `state == Running` 且 `in_flight_ops == 0` 的沙箱；
     - 任何数据面操作进入和离开均通过 `ActiveOpGuard`（`state/`）刷新 `last_active_at_ms`，防止长命令执行期间被误杀；
     - 停止前执行二次检查（Double-check）防范竞态。
     - **关键注意**：`Paused` 态沙箱**不会**触发 `ttl_running_stop`！若开启 `idle_auto_pause_ms < ttl_running_stop * 1000`，沙箱会先进入 `Paused` 态并一直存活到 `ttl_max_lifetime` 到期才回收！因此**开启 `idle_auto_pause_ms` 时必须合理设置 `ttl_max_lifetime`（切忌设为 `0` 禁用）**，否则暂停态沙箱将永久占满 `max_sandboxes` 槽位与快照磁盘空间！
   - **`ttl_max_lifetime`（默认 `14,400 s` = 4 小时，`constants.rs`）**：
     - 绝对硬寿命上限，覆盖 `Running` 与 `Paused` 两种状态，自 `created_at_ms` 计时，不可刷新，到期强制 `stop_record()`。
   - **`idle_auto_pause_ms`（默认 `None`）**：
     - 在同一 reaper 循环中触发，仅针对 `Running`、`in_flight_ops == 0` 且未触发停止阈值的沙箱执行 `auto_pause_if_idle()`（`service/`）；若 `runtime.pause()` 期间恰有新请求到达（`in_flight_ops > 0`），自动立即补调 `runtime.resume()` 防止请求被永久冻结。

2. **透明 Auto-Resume 与冻结态容器 `openat2` 零唤醒文件 I/O（`service/dataplane`, `service/frozen_fs`）**：
   - **触发 Auto-Resume 的范围**：`exec`、`pty`（WebSocket PTY）、`stream/{start,input,poll,kill}`、`http`、`port/{port}`（Preview 隧道）、`sessions/{id}/close`，以及 **`MicroVm`/`FullVm` 的 `files/*` 操作**（因 VM 文件位于客户机块设备内）。
   - **冻结态 `Paused` 容器零唤醒快速路径（Zero-Wake Frozen I/O）**：对处于 `Paused` 态的 **`Container` 沙箱**，所有文件与归档操作（`files/{read,write,raw,batch_write,list,stat,delete,download_tar,tar_stream}`、`diff_files`、`pack_diff`）直接在宿主机针对 `merged_dir` 调用 Linux **`openat2(..., RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`** 完成（严格阻断软链/魔术链接越界逃逸），耗时仅 **`~0.1 ms`**，**全程不解冻 cgroup、不触发 Swap 页换入**，响应头返回 `x-stratabox-auto-resumed: false`。此外 `GET /sandboxes/{id}` 与 `PATCH /network_rules` 同样不触发唤醒。
   - **并发一致性**：Fast-path 无锁判断 `Running`；需唤醒时获取每沙箱异步锁 `record.lifecycle_lock` 执行双检锁，确保 N 个并发请求至多触发 **1 次** `runtime.resume()`。
   - **可观测响应头**：Edge 路由器（`router/`）自动在响应中注入：
     - `x-stratabox-auto-resumed: true|false`（`HEADER_AUTO_RESUMED`）
     - `x-stratabox-auto-resume-ms: <uint>`（`HEADER_AUTO_RESUME_MS`）
     同时 `ExecResponse` JSON 体携带 `auto_resumed` 与 `auto_resume_ms` 字段，供上层 SDK 与 SLI 监控分离“纯命令耗时”与“唤醒开销”（10 节点批量压测基线：Container `p50 = 2.0 ms` / `p99 = 16.0 ms`，Firecracker MicroVM 批量 `p50 = 218.5 ms` / `p99 = 353.0 ms`）。

---

### 3.3 `aether` 断连检测转 `FAILED` 与 `(rollout_id, step_seq, idempotency_key)` 命令回放

#### 1. `aether` 控制通道健康监控与转 `FAILED`（`service/`）
- **连接池与超时常量**（`state/`, `service/`）：
  - 每沙箱空闲连接池上限 `MAX_POOLED_AETHER_STREAMS = 8`；
  - `PING_RPC_TIMEOUT = 5 s`、`STREAM_RPC_TIMEOUT = 30 s`、`FILE_RPC_TIMEOUT = 60 s`、`RPC_GRACE_MARGIN_MS = 5,000 ms`（`exec`/`http_proxy` 的 RPC 超时 = 请求 `timeout_ms + 5000 ms`）。
- **后台健康巡检（`check_health_once()`）**：
  - 周期：`health_check_interval` 默认 **`1,000 ms`**（1 秒）。
  - 防误杀保护：跳过 `in_flight_ops > 0` 的沙箱与持有 `lifecycle_lock` 的沙箱；记录 `(SandboxState, lifecycle_gen)` 单调版本号，确保并发 `Running(g) -> Paused(g+1) -> Running(g+2)` 不会让陈旧的探测结果发生 ABA 误杀。
  - 双步探测：先调用 `runtime.is_alive()` 检查进程/VMM 存活，再对非 `FnCall` 沙箱发 `AetherRpcRequest::Ping`（**不刷新 `last_active_at_ms`**，避免干扰 `ttl_running_stop`）。
  - **高密节点隐患 `[Gap - P1]`**：`check_health_once()` 当前采用 `for record in candidates` **串行遍历**！若节点上有 10 个沙箱陷入内核 D 态或僵尸僵死导致 `Ping` 触发 `5 s` 超时，单轮巡检将被拖长至 `50 s+`，显著延迟其他崩溃沙箱的故障感知。生产需改造为有界并发（如 `FuturesUnordered` / `Semaphore(16)`）。
- **转 `FAILED` 的原子清理动作（`mark_failed_locked()`）**：
  - 任何 `is_alive == false`、`connect_aether` 失败、传输错误、EOF 或 RPC 超时且 `is_alive == false`，均通过 `transition_running_to_failed(expected_gen)` 校验版本后进入 `Failed` 终态：
  - 立即清空 `idle_streams` → `runtime.stop`（`cgroup.kill=1` / 杀 VMM / 清 veth/TAP/nftables）→ `storage.cleanup_rootfs`（卸 overlayfs / 解绑 loop / 删 `upper`/`work`）→ 删除 `host_runtime_dir` → `release_admission_once` 归还准入槽位与内存；后续调用返回 `502 SANDBOX_FAILED`。

#### 2. `(rollout_id, step_seq, idempotency_key)` 幂等命令回放（`state/`, `service/`）
- **适用范围**：当前仅对 `POST /v1/edge/sandboxes/{id}/exec` 生效（`file_write` / `stream_start` 等暂不支持幂等回放）。
- **复合回放键计算规则（`ExecRequest::replay_key` + `CommandLog::key_for`）**：
  - `(Some(r), Some(seq), Some(k))` → `"{r}:{seq}:{k}"`（RL Rollout 推荐标准三元组）
  - `(None, None, Some(k))` → `"idem:{k}"`
  - `(Some(r), None, Some(k))` → `"{r}:_:{k}"`
  - `(None, Some(seq), Some(k))` → `"_:{seq}:{k}"`
  - 未提供 `idempotency_key` 时返回 `None`，走普通非幂等执行。
- **并发单飞（Singleflight）与重放行为**：
  - 针对相同 `replay_key` 的并发重复请求（如网关超时重试），通过 `inflight_locks` 的 per-key `tokio::sync::Mutex` 串行化，仅实际向 `aether`/`chronus` 下发 **1 次**执行；
  - 执行成功后记录完整 `CommandLogEntry`（含 `stdout`/`stderr`）；后续重复提交直接返回缓存结果且置 `replayed_from_log = true`。
- **生产部署隐患 `[Gap - P1]`**：
  1. `CommandLog` 为**纯内存且无界存储**（`entries: Vec`、`by_key`、`inflight_locks` 均无容量上限和淘汰策略）。若单条 `ExecResponse` 接近 `16 MiB` 上限，一个执行 200 步的长沙箱就可能令 Edge 进程额外占用数 GiB 内存！建议生产限制每沙箱 `CommandLog` 最大条目数（如 `256`）与总字节数（如 `32 MiB`）采用环形缓冲/LRU 淘汰，并将大输出外溢到只读临时文件或缩短保留窗口；
  2. 开启 `preserve_sandboxes_on_shutdown` + `recover_on_startup` 时，`EdgeDaemon` 可通过原子 `state.json` 在热升级后零中断重接存活沙箱（`runtime/reattach`）；但内存态 `CommandLog` 本身不会跨进程保留，若宿主机整机断电宕机则需由上层 RL 框架结合 `pack_diff` 或跨节点 VM 快照重建恢复。

---

### 3.4 生产参数推荐值与场景化调优指南

#### 3.4.1 Edge 节点核心参数生产推荐矩阵

> **注**：标有 `(*)` 的参数当前已在 `EdgeConfig`/`StorageConfig`/`SandboxRuntimeConfig` 结构体中存在，但尚未暴露为 `stratabox edge` CLI 参数或配置文件项，需按第 4 章 `[Gap - P1]` 补齐暴露。

| 参数 / 配置项 | 源码默认值（位置） | 场景 A：RL Rollout 高吞吐短任务（Container 池） | 场景 B：SWE / Agent 交互长会话（Container / MicroVM 混部） | 场景 C：强隔离多租户 MicroVM 池（Firecracker + Jailer） | 调优原则与安全边界 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `--max-sandboxes` | `64`（`ops_cli/`） | `128 – 256`（64C/256G 物理机） | `64 – 128` | `64 – 160`（受 `/dev/loop` 与 TAP 约束） | 结合 `loop.max_loop`、`fs.inotify`、单节点 `active_sandboxes` 与 `FnCall` 共享槽位特性核算。 |
| `--memory-mb` | `65536`（`ops_cli/`） | `PhysRAM × 0.85`（无 Pause）或 `× 1.5`（开启 Auto-Pause + NVMe Swap） | `PhysRAM × 1.8 – 2.2`（开启 `idle_auto_pause_ms` + 等比 NVMe Swap） | `PhysRAM × 1.5 – 2.5`（MicroVM Pause 释放 100% VMM RAM，配合 UFFD） | **硬底线**：至少预留 `15%`（不少于 `16 GiB`）物理 RAM 给 OS、EROFS Page Cache、`FuseServer` 与 `EdgeDaemon` 本身；开启超卖必须配套充足 NVMe Swap 或 MicroVM 快照盘。 |
| `--cpu-cores` | `16`（`ops_cli/`） | 实际物理逻辑核数（如 `64` / `128`） | 实际逻辑核数 | 实际逻辑核数 | 影响心跳 `cpu_utilization` 与 `PlacementEngine` 单沙箱 CPU 准入校验。 |
| `--pids-max` | CLI `256`（`ops_cli/`）；库默认 `512`（`cgroup/`） | `256` | `512`（编译/多进程 pytest 需较高并发） | `512`（宿主机 VMM 侧） | 防 fork 炸弹；需同步保障宿主机 `kernel.pid_max >= max_sandboxes * pids_max * 2`（建议 `4194304`）。 |
| `ttl_running_stop`（请求级） | `300 s`（`constants.rs`） | `180 – 300 s` | `600 – 1800 s`（或配合 `idle_auto_pause_ms`） | `300 – 900 s` | 避免僵尸会话长期占槽；短任务收紧以加速资源周转。 |
| `ttl_max_lifetime`（请求级） | `14400 s` = 4h（`constants.rs`） | `1800 – 3600 s`（30m–1h） | `14400 – 28800 s`（4h–8h） | `7200 – 14400 s`（2h–4h） | **强制非 0**！特别是开启 `idle_auto_pause_ms` 时，这是回收长期 Paused 沙箱的唯一安全阀。 |
| `idle_auto_pause_ms`（请求级） | `None`（`models/`） | 不开启或 `60000`（60s） | `30000 – 60000`（30s–60s，覆盖 LLM 思考等待间隙） | `45000 – 120000`（45s–120s，平衡批量快照写盘 `p50 = 631 ms` 开销与 100% VMM RAM 回收收益） | 避免设 `< 15000 ms` 导致频繁 pause/resume 抖动（thrashing）放大 NVMe 磨损与延迟。 |
| `scratch_quota_mb`（请求级） | `None`（`models/`） | `2048`（2 GiB） | `4096 – 8192`（4–8 GiB） | `2048 – 8192`（映射 VM CoW 盘容量） | Container 在挂载了 `pquota` 的 XFS 卷上自动启用内核硬配额（`quota/project_quota.rs`）；设置合理上限防范单沙箱爆盘。 |
| `ttl_check_interval` `(*)` | `250 ms`（`config.rs`） | `1000 ms`（1s） | `1000 ms`（1s） | `1000 – 2000 ms` | 生产环境 `250 ms` 扫全量 `DashMap` 过于激进且无必要，调至 `1000 ms` 可降低 75% 锁/CPU 空转开销。 |
| `health_check_interval` `(*)` | `1000 ms`（`config.rs`） | `3000 – 5000 ms` | `3000 – 5000 ms` | `5000 ms` | 结合并发巡检改造 `[Gap - P1]`，降低高密度下每秒高频 UDS/vsock Ping 带来的上下文切换开销。 |
| `create_timeout_ms`（请求级） | `120000 ms`（`constants.rs`） | `30000 – 60000 ms` | `60000 – 120000 ms` | `60000 – 120000 ms` | 包含首次 Cold L2 元数据拉取与 VM 引导时间；过短易在并发冷启动风暴时触发误回滚。 |
| `vm_writable_disk_mb` / `docker_disk_mb` `(*)` | `256` / `256 MiB`（`provider/`） | N/A | `2048` / `4096 MiB` | `4096` / `8192 MiB` | 默认 `256 MiB` 仅适合测试！真实 SWE/Docker-in-VM 场景极易 `ENOSPC`，生产需提升至 `2–8 GiB`（因 CoW 稀疏写入，物理占用仅取决于实际脏块数）。 |
| `--firecracker-jailer-mode` | `auto`（`ops_cli/`） | `required`（若启用 MicroVM） | `required` | **`required`**（严禁生产回退 unjailed） | 生产必须强制 `required` 并指定 `--firecracker-chroot-base /var/lib/stratabox/store/jailer`（须确保 `<base>/firecracker/<jail_id>/root/vsock.sock` `< 108` B `SUN_LEN`，追求更宽余可用 `/var/lib/stratabox/store/jl`）。 |

#### 3.4.2 内存超卖与 Swap / 快照容量测算公式

对于开启 `idle_auto_pause_ms` 的生产 Edge 节点（以物理内存 $M_{\text{phys}}$、单沙箱平均内存上限 $M_{\text{sbx}}$、稳态活跃占比 $\alpha \in (0, 1]$ 计）：

- **安全 `memory_capacity_mb` 上限**：
  $$M_{\text{admit}} \le \frac{M_{\text{phys}} - M_{\text{os\_cache}}}{\alpha + (1 - \alpha) \cdot r_{\text{resid}}}$$
  其中 $M_{\text{os\_cache}} = \max(16\text{ GiB},\ 0.15 \cdot M_{\text{phys}})$；Container 冻结并经 `MADV_PAGEOUT` + `memory.reclaim` 换出后残余常驻比例取工程保守值 $r_{\text{resid}} \approx 0.10$（覆盖残余内核/cgroup 结构并留安全余量）；Firecracker MicroVM 冻结后 VMM 进程终止，$r_{\text{resid}} = 0$。
- **NVMe Swap 最小容量（Container 池）**：
  $$S_{\text{swap}} \ge 1.25 \times (1 - \alpha) \times M_{\text{admit}}$$
- **快照盘最小容量（MicroVM 池）**：
  $$D_{\text{snap}} \ge 1.5 \times \text{max\_sandboxes} \times M_{\text{sbx}} \times \text{dirty\_ratio}$$
  （`Full` 快照按实际稀疏脏页写入，最坏按 `1.0 × memory_limit_mb` 预留防瞬时全部 pause）。

---

### 3.5 孤儿资源治理：从 `Makefile clean-orphans` 升级至生产安全巡检体系

#### 3.5.1 `Makefile clean-orphans` 与内置 `orphan_gc` 机制对比

首先对比仓库已有的两套清理代码：
1. **Rust 内置启动自愈（`crates/stratabox-storage/src/orphan_gc/`）**：设计非常严谨，已实现：
   - 对 `/var/tmp/stratabox-storage-ext4-*` 与 `/tmp/stratabox-fncall-pool-*`（`gc_orphan_fallback_ext4_dirs()` / `gc_orphan_fncall_pool_dirs()`）通过 `.owner.lock` 的内核 `flock(LOCK_EX | LOCK_NB)` + `(dev, ino)` 校验 + `/proc/self/mountinfo` + `/sys/block/loop*/loop/backing_file` + 无锁旧目录 `DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD`（300s）宽限期 + `O_NOFOLLOW` 防软链接攻击；
   - 对 `/sys/fs/cgroup/stratabox-*` 通过 `/var/tmp/stratabox-cgroup-locks/<name>.lock` 的 `flock(2)` + 子树全量 `cgroup.procs` 空检查 + `cgroup.events` `populated 0` 检查 + post-order `rmdir`。
   - **局限**：仅在 `LinuxStorageProvider::with_config()` 启动（及 `RunningEdgeNode` 优雅退场）时执行；不覆盖非 `tmpfs` 回退目录（即固定 `--work-dir` 下的遗留沙箱目录）、Jailer 目录、宿主网络接口（`dv*`/`dt*`）与宿主机 `nftables` 表（`stratabox_vm_dt*`）。
2. **`Makefile` `clean-orphans` 目标**：虽已为 `stratabox-storage-ext4-*`、`/tmp/stratabox-fncall-pool-*` 与 `stratabox-*` cgroup 补充了 `flock -n` 校验，但**仍严禁直接用于运行着活跃 `stratabox-daemon` 的生产节点**，主要原因在于以下 **4 项架构边界**：
   - **高危漏洞 #1（Firecracker Jailer 跨 Mount Namespace 盲区致误杀活跃微虚拟机目录）**：`stratabox-daemon edge` 在启动前调用了 `unshare(CLONE_NEWNS)` 私有挂载命名空间（`ops_cli/`），`jailer` 自身也运行在独立 mount namespace 中。`Makefile` 对 `/var/tmp/stratabox-jailer/firecracker/*` **仅查宿主机根命名空间的 `/proc/self/mountinfo`**（既看不到私有命名空间内挂载，也未核验 `/proc/<pid>/cmdline` 中活跃 `firecracker`/`jailer --id` 或宽限期），在活跃 MicroVM 运行时执行会直接 `rm -rf` 删掉运行中的 chroot 目录！同理，对于刚建/尚未完成锁发布或无 `.owner.lock` 的旧目录，仅靠 `/proc/self/mountinfo` 亦无跨命名空间保护与宽限期。
   - **高危漏洞 #2（无条件删除活跃进程 bootstrap 缓存）**：`Makefile` 直接 `rm -f /var/tmp/stratabox-bootstrap-base-cache-*.erofs*`，未核对文件名中的 `<pid>` 在 `/proc/<pid>` 是否存活（相比之下 `bootstrap/` 检查了 `/proc/<pid>`）。
   - **盲区 #3（硬编码默认路径且未覆盖宿主机网络与全部临时前缀）**：仅扫描默认 `/var/tmp/stratabox-jailer/firecracker/*`（不感知生产自定义 `--firecracker-chroot-base`），且完全漏掉了以下源码实证产生的宿主机残留资源：
     - 宿主机 Container `veth` 接口：`dv<pid%1000>_<seq>`（`network/`）；
     - 宿主机 VM `TAP` 接口：`dt<pid%1000>_<seq>`（`network/`）及其绑定的宿主机 `nftables` 表 `inet stratabox_vm_<ifname>`（`network/`）；
     - 临时文件与目录：`/var/tmp/stratabox-node-*`、`/var/tmp/stratabox-cluster-*`、`/var/tmp/stratabox-l2-ext4-*`、`/var/tmp/stratabox-compact-*`、`/var/tmp/stratabox-oci-import-*`、`/var/tmp/stratabox-layer-upload-*.tar`、`/var/tmp/stratabox-pmem-aligned`、`/var/tmp/stratabox-cgroup-locks/*.lock`、`/tmp/stratabox-fc-*`、`/tmp/stratabox-edge-runtime/*`；
     - 固定 `--work-dir`（如 `/var/lib/stratabox/runtime`）下在 daemon `SIGKILL` 后遗留的 `storage/mounts/sandboxes/*` 与 `runtime/stratabox-*` 目录；
     - 僵死 `/dev/loop*` 设备与 FUSE 连接 `/sys/fs/fuse/connections/*`。
   - **盲区 #4（无 `--dry-run`、无防软链接校验与监控指标）**：无法区分“只读巡检”与“清理动作”，也无法向 Prometheus 上报泄漏趋势告警。

#### 3.5.2 生产级“零误杀运行中沙箱”六大安全判据

所有生产级宿主机孤儿治理工具必须严格遵循 **Fail-Closed（存疑即跳过）** 原则，同时满足以下 6 条判据方可触发删除：

1. **内核 `flock(2)` 非阻塞探针优先**：存在 `.owner.lock`（`stratabox-storage-ext4-*`、`/tmp/stratabox-fncall-pool-*`）或 `/var/tmp/stratabox-cgroup-locks/<name>.lock` 时，必须用 `flock -n -x` 探针验证；返回争用即代表归属进程存活，**绝对跳过**。
2. **全进程跨 Mount Namespace 挂载检查**：**禁止仅查 `/proc/self/mountinfo`**！必须遍历宿主机上所有存活进程的 `/proc/[0-9]*/mountinfo` 以及 `/sys/block/loop*/loop/backing_file`，确认待删路径未出现在任何进程的挂载点、挂载源、`lowerdir=`/`upperdir=`/`workdir=`/`device=` 选项或 loop 后端文件中。
3. **进程句柄与 PID 存活验证**：
   - 针对 `stratabox-jailer/firecracker/<jail_id>`：检查所有存活 `firecracker` / `jailer` 进程的 `/proc/<pid>/cmdline`、`/proc/<pid>/root` 与 `/proc/<pid>/fd/*`，任一命中 `<jail_id>` 即跳过；
   - 针对固定 `--work-dir` 下的 `storage/mounts/sandboxes/*` 与 `runtime/*`：**仅当归属该 `--work-dir` 的 `stratabox-daemon` 进程确认不在运行（或由 daemon 自身启动前自愈阶段执行）** 时才允许清理，运行中禁止外部脚本直接 `rm` 活跃 daemon 的工作目录；
   - 针对宿主机 TAP (`dt<p>_<seq>`) 与对应 `nftables` 表 `stratabox_vm_dt<p>_<seq>`：通过 `/sys/class/net/<if>/carrier`、`operstate`、遍历 `/proc/[0-9]*/fdinfo/*` 中的 `iff: <ifname>`（检查是否有 Firecracker/QEMU 打开该 TAP）以及宿主机上是否有存活的 `stratabox-daemon` 进程满足 `pid % 1000 == <p>` 四重核验——只要任意活跃 `stratabox-daemon` 满足 `pid % 1000 == <p>`（因暂停态 VM 会保留 TAP 直到 `stop()`，此时无 Firecracker 打开 fd 但归属 daemon 仍活着！），**必须跳过该 TAP 及对应 nft 表**！
   - 针对宿主机 Container `veth` (`dv<p>_<seq>`)：若对端 netns 仍存在且有进程持有（`ip -o link show <if>` 显示 `UP` / `@if<N>` 对端存在，或存在存活 `stratabox-daemon` 满足 `pid % 1000 == <p>`），跳过；仅当接口已失去活跃 peer 且归属 `stratabox-daemon` 确认死亡后才删除。
4. **cgroup v2 三重空态校验**：仅当对应 `flock` 未被持有、目标及所有子目录 `cgroup.procs` 全为空、且 `cgroup.events` 均报告 `populated 0` 时，方从最深叶节点向上执行 `rmdir`（严禁 `rm -rf` cgroupfs！）。
5. **保守宽限期（Grace Period）+ 防软链接**：对于无锁文件的临时文件/目录（如 `stratabox-layer-upload-*.tar`、`stratabox-oci-import-*`、`stratabox-compact-*`、`/tmp/stratabox-fc-*`），必须要求非软链接（`! -L`）、无打开 FD（`fuser` / `/proc/*/fd` 未引用）且 `mtime` 超过宽限期（默认 **`15 分钟`**）。
6. **可观测性闭环**：默认支持 `--dry-run` 仅审计上报，并向 Prometheus `node_exporter` textfile 目录输出 `stratabox_orphan_resources{kind="..."}` 与 `stratabox_orphan_cleaned_total{kind="..."}` 指标；一旦单节点连续 2 次巡检出现孤儿清理 > 0，触发 SRE 告警排查泄漏根因。

#### 3.5.3 生产级安全定时巡检与清理脚本（可直接落地）

保存为 `/usr/local/sbin/stratabox-orphan-gc.sh`（`chmod 0750`，`root:root`）：

```bash
#!/usr/bin/env bash
# StrataBox 生产级孤儿资源安全巡检与清理脚本
# 用法:
#   stratabox-orphan-gc.sh --dry-run [--work-dir /var/lib/stratabox/runtime] [--prom-file /var/lib/node_exporter/textfile_collector/stratabox_orphans.prom]
#   stratabox-orphan-gc.sh --apply   [--work-dir /var/lib/stratabox/runtime] [--grace-mins 15]
set -euo pipefail
shopt -s nullglob

MODE="dry-run"
WORK_DIR=""
JAILER_BASE="${STRATABOX_FIRECRACKER_CHROOT_BASE:-/var/tmp/stratabox-jailer}"
GRACE_MINS=15
PROM_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply)   MODE="apply"; shift ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --jailer-base) JAILER_BASE="$2"; shift 2 ;;
    --grace-mins) GRACE_MINS="$2"; shift 2 ;;
    --prom-file) PROM_FILE="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] [stratabox-orphan-gc] [%s] %s\n' "$(date -u +%FT%TZ)" "$MODE" "$*"; }

# 收集所有存活进程的 mountinfo（覆盖私有 CLONE_NEWNS 命名空间）、打开路径、命令行与 loop backing 快照
TMP_STATE="$(mktemp -d /run/stratabox-gc-state.XXXXXX)"
trap 'rm -rf "$TMP_STATE"' EXIT

ALL_MOUNTS="${TMP_STATE}/all_mountinfo.txt"
ALL_LOOPS="${TMP_STATE}/all_loops.txt"
ALL_PROC_PATHS="${TMP_STATE}/all_proc_paths.txt"
ALL_CMDLINES="${TMP_STATE}/all_cmdlines.txt"
LIVE_DAEMON_PIDS="${TMP_STATE}/daemon_pids.txt"
LIVE_DAEMON_MOD1000="${TMP_STATE}/daemon_mod1000.txt"
LIVE_TAP_IFFS="${TMP_STATE}/live_tap_iffs.txt"

: > "$ALL_MOUNTS"
: > "$ALL_PROC_PATHS"
: > "$ALL_CMDLINES"
: > "$LIVE_DAEMON_PIDS"
: > "$LIVE_DAEMON_MOD1000"
: > "$LIVE_TAP_IFFS"

for pdir in /proc/[0-9]*; do
  pid="${pdir#/proc/}"
  [[ -r "${pdir}/mountinfo" ]] && cat "${pdir}/mountinfo" >> "$ALL_MOUNTS" 2>/dev/null || true
  [[ -r "${pdir}/cmdline" ]] && { tr '\0' ' ' < "${pdir}/cmdline" 2>/dev/null || true; echo; } >> "$ALL_CMDLINES"
  readlink "${pdir}/cwd" "${pdir}/root" "${pdir}"/fd/* >> "$ALL_PROC_PATHS" 2>/dev/null || true
  # 收集当前被任意进程持有的 TUN/TAP 接口名（fdinfo 中的 iff: 行）
  grep -h '^iff:' "${pdir}"/fdinfo/* 2>/dev/null | awk '{print $2}' >> "$LIVE_TAP_IFFS" || true

  # 注：Linux /proc/<pid>/comm 受 TASK_COMM_LEN(16) 截断为 15 字符，"stratabox-daemon" 显示为 "stratabox-daemo"
  if [[ -r "${pdir}/comm" ]]; then
    comm="$(cat "${pdir}/comm" 2>/dev/null || true)"
    if [[ "$comm" == "stratabox-daemo" || "$comm" == "stratabox" ]]; then
      echo "$pid" >> "$LIVE_DAEMON_PIDS"
      echo "$((10#${pid} % 1000))" >> "$LIVE_DAEMON_MOD1000"
    fi
  fi
done
sort -u -o "$LIVE_DAEMON_MOD1000" "$LIVE_DAEMON_MOD1000"
sort -u -o "$LIVE_TAP_IFFS" "$LIVE_TAP_IFFS"

: > "$ALL_LOOPS"
for bf in /sys/block/loop*/loop/backing_file; do
  [[ -r "$bf" ]] && cat "$bf" >> "$ALL_LOOPS" 2>/dev/null || true
done

path_is_referenced_anywhere() {
  local p="$1"
  local canon
  canon="$(readlink -f "$p" 2>/dev/null || echo "$p")"
  # 检查全宿主机跨 mount namespace 的 mountinfo、loop backing_file 以及任意存活进程打开的 fd/cwd/root
  if grep -Fq "$p" "$ALL_MOUNTS" || grep -Fq "$canon" "$ALL_MOUNTS"; then
    return 0
  fi
  if grep -Fq "$p" "$ALL_LOOPS" || grep -Fq "$canon" "$ALL_LOOPS"; then
    return 0
  fi
  if grep -Fq "$p" "$ALL_PROC_PATHS" || grep -Fq "$canon" "$ALL_PROC_PATHS"; then
    return 0
  fi
  return 1
}

is_older_than_grace() {
  local p="$1"
  local now mtime age_secs grace_secs
  now="$(date +%s)"
  mtime="$(stat -c %Y "$p" 2>/dev/null || echo "$now")"
  grace_secs=$((GRACE_MINS * 60))
  age_secs=$((now - mtime))
  [[ "$age_secs" -ge "$grace_secs" ]]
}

declare -A FOUND=(
  [ext4_fallback]=0 [fncall_pool]=0 [bootstrap_cache]=0 [temp_staging]=0 [jailer]=0
  [cgroups]=0 [net_veth]=0 [net_tap]=0 [nft_vm_tables]=0
)
declare -A CLEANED=(
  [ext4_fallback]=0 [fncall_pool]=0 [bootstrap_cache]=0 [temp_staging]=0 [jailer]=0
  [cgroups]=0 [net_veth]=0 [net_tap]=0 [nft_vm_tables]=0
)

# 1. 清理带 `.owner.lock` 属主锁的目录：/var/tmp/stratabox-storage-ext4-* 与 /tmp/stratabox-fncall-pool-*
#    （与 orphan_gc::gc_orphan_fallback_ext4_dirs / gc_orphan_fncall_pool_dirs 保持同等防误杀强度）
clean_owner_locked_dir() {
  local d="$1" key="$2" label="$3"
  [[ -d "$d" && ! -L "$d" ]] || return 0
  local lock_file="${d}/.owner.lock"
  if [[ -f "$lock_file" && ! -L "$lock_file" ]]; then
    if ! flock -n -x "$lock_file" true 2>/dev/null; then
      return 0  # 活跃进程持锁，跳过
    fi
  else
    is_older_than_grace "$d" || return 0
  fi
  path_is_referenced_anywhere "$d" && return 0
  FOUND[$key]=$((FOUND[$key] + 1))
  log "orphan ${label}: $d"
  if [[ "$MODE" == "apply" ]]; then
    if [[ -f "$lock_file" && ! -L "$lock_file" ]]; then
      flock -n -x "$lock_file" rm -rf --one-file-system "$d" && CLEANED[$key]=$((CLEANED[$key] + 1)) || true
    else
      rm -rf --one-file-system "$d" && CLEANED[$key]=$((CLEANED[$key] + 1)) || true
    fi
  fi
}

for d in /var/tmp/stratabox-storage-ext4-*; do
  clean_owner_locked_dir "$d" "ext4_fallback" "ext4 fallback dir"
done
for d in /tmp/stratabox-fncall-pool-*; do
  clean_owner_locked_dir "$d" "fncall_pool" "fncall pool dir"
done

# 2. 清理死 PID 遗留的 /var/tmp/stratabox-bootstrap-base-cache-<pid>.erofs*
for f in /var/tmp/stratabox-bootstrap-base-cache-*.erofs*; do
  [[ -f "$f" && ! -L "$f" ]] || continue
  base="$(basename "$f")"
  pid_part="${base#stratabox-bootstrap-base-cache-}"
  pid_part="${pid_part%%.erofs*}"
  if [[ "$pid_part" =~ ^[0-9]+$ ]] && [[ -d "/proc/${pid_part}" ]]; then
    continue  # 属主进程仍存活
  fi
  path_is_referenced_anywhere "$f" && continue
  FOUND[bootstrap_cache]=$((FOUND[bootstrap_cache] + 1))
  log "orphan bootstrap cache: $f"
  if [[ "$MODE" == "apply" ]]; then
    rm -f "$f" && CLEANED[bootstrap_cache]=$((CLEANED[bootstrap_cache] + 1)) || true
  fi
done

# 3. 清理超宽限期的无锁临时 staging 目录/文件（OCI 导入、流式上传、离线 compaction、L2 ext4 回退、unjailed fc sock）
for item in \
  /var/tmp/stratabox-layer-upload-*.tar \
  /var/tmp/stratabox-oci-import-* \
  /var/tmp/stratabox-compact-* \
  /var/tmp/stratabox-l2-ext4-* \
  /var/tmp/stratabox-node-* \
  /var/tmp/stratabox-cluster-* \
  /tmp/stratabox-fc-*; do
  [[ -e "$item" && ! -L "$item" ]] || continue
  is_older_than_grace "$item" || continue
  path_is_referenced_anywhere "$item" && continue
  FOUND[temp_staging]=$((FOUND[temp_staging] + 1))
  log "orphan temp staging: $item"
  if [[ "$MODE" == "apply" ]]; then
    rm -rf --one-file-system "$item" && CLEANED[temp_staging]=$((CLEANED[temp_staging] + 1)) || true
  fi
done

# 4. 清理 Firecracker Jailer 残留目录（跨命名空间 mount + 进程 cmdline/root 双检 + 宽限期）
if [[ -d "${JAILER_BASE}/firecracker" ]]; then
  for jd in "${JAILER_BASE}/firecracker"/*; do
    [[ -d "$jd" && ! -L "$jd" ]] || continue
    jid="$(basename "$jd")"
    # 若任意存活进程命令行指向此 jail_id，跳过（root/fd 已在 path_is_referenced_anywhere 覆盖）
    if grep -Fq "$jid" "$ALL_CMDLINES"; then
      continue
    fi
    is_older_than_grace "$jd" || continue
    path_is_referenced_anywhere "$jd" && continue
    FOUND[jailer]=$((FOUND[jailer] + 1))
    log "orphan firecracker jail dir: $jd"
    if [[ "$MODE" == "apply" ]]; then
      rm -rf --one-file-system "$jd" && CLEANED[jailer]=$((CLEANED[jailer] + 1)) || true
    fi
  done
fi

# 5. 清理空且无锁的 /sys/fs/cgroup/stratabox-* 目录树（与 orphan_gc/ 语义完全对齐）
for cg in /sys/fs/cgroup/stratabox-*; do
  [[ -d "$cg" && ! -L "$cg" ]] || continue
  cg_name="$(basename "$cg")"
  cg_lock="/var/tmp/stratabox-cgroup-locks/${cg_name}.lock"
  if [[ -f "$cg_lock" && ! -L "$cg_lock" ]]; then
    if ! flock -n -x "$cg_lock" true 2>/dev/null; then
      continue  # 活跃 CgroupManager 持锁，跳过
    fi
  fi
  # 全子树检查：任意节点有 PID 或 populated != 0 或读取失败 -> Fail-Closed 跳过
  busy=0
  while IFS= read -r sub; do
    if [[ ! -r "${sub}/cgroup.procs" ]] || [[ -s "${sub}/cgroup.procs" ]]; then
      busy=1; break
    fi
    if [[ -r "${sub}/cgroup.events" ]] && ! grep -qx 'populated 0' "${sub}/cgroup.events" 2>/dev/null; then
      busy=1; break
    fi
  done < <(find "$cg" -depth -type d 2>/dev/null)
  [[ "$busy" -eq 0 ]] || continue

  FOUND[cgroups]=$((FOUND[cgroups] + 1))
  log "orphan empty cgroup tree: $cg"
  if [[ "$MODE" == "apply" ]]; then
    if find "$cg" -depth -type d -exec rmdir {} + 2>/dev/null; then
      CLEANED[cgroups]=$((CLEANED[cgroups] + 1))
      [[ -f "$cg_lock" && ! -L "$cg_lock" ]] && rm -f "$cg_lock" || true
    fi
  fi
done

# 6. 清理宿主机残留 Container veth (dv<pid%1000>_<seq>) 与 VM TAP (dt<pid%1000>_<seq>) + nftables 表
while IFS= read -r ifname; do
  [[ -n "$ifname" ]] || continue
  if [[ "$ifname" =~ ^dv([0-9]+)_[0-9]+$ ]]; then
    mod="${BASH_REMATCH[1]}"
    # 保守判据：若存在同 pid%1000 桶的存活 daemon，跳过
    grep -qx "$mod" "$LIVE_DAEMON_MOD1000" && continue
    # 若 carrier 仍为 1（对端存活），跳过
    carrier="$(cat "/sys/class/net/${ifname}/carrier" 2>/dev/null || echo 0)"
    [[ "$carrier" == "1" ]] && continue
    FOUND[net_veth]=$((FOUND[net_veth] + 1))
    log "orphan host veth: $ifname"
    if [[ "$MODE" == "apply" ]]; then
      ip link del "$ifname" 2>/dev/null && CLEANED[net_veth]=$((CLEANED[net_veth] + 1)) || true
    fi
  elif [[ "$ifname" =~ ^dt([0-9]+)_[0-9]+$ ]]; then
    mod="${BASH_REMATCH[1]}"
    # 关键：Paused VM 会保留 TAP 直到 stop()，因此同 pid%1000 桶有存活 daemon 时绝不删除！
    grep -qx "$mod" "$LIVE_DAEMON_MOD1000" && continue
    # 二次确认无进程持有该 TAP fd
    grep -qx "$ifname" "$LIVE_TAP_IFFS" && continue
    FOUND[net_tap]=$((FOUND[net_tap] + 1))
    log "orphan host VM tap: $ifname"
    if [[ "$MODE" == "apply" ]]; then
      ip link del "$ifname" 2>/dev/null && CLEANED[net_tap]=$((CLEANED[net_tap] + 1)) || true
      nft delete table inet "stratabox_vm_${ifname}" 2>/dev/null || true
    fi
  fi
done < <(ls -1 /sys/class/net 2>/dev/null || true)

# 7. 清理对应 TAP 已不存在的残留宿主机 nftables 表 (inet stratabox_vm_dt*)
if command -v nft >/dev/null 2>&1; then
  while IFS= read -r tbl; do
    [[ "$tbl" =~ ^stratabox_vm_(dt([0-9]+)_[0-9]+)$ ]] || continue
    tap_if="${BASH_REMATCH[1]}"
    mod="${BASH_REMATCH[2]}"
    [[ -e "/sys/class/net/${tap_if}" ]] && continue
    grep -qx "$mod" "$LIVE_DAEMON_MOD1000" && continue
    FOUND[nft_vm_tables]=$((FOUND[nft_vm_tables] + 1))
    log "orphan VM nftables table: inet $tbl"
    if [[ "$MODE" == "apply" ]]; then
      nft delete table inet "$tbl" 2>/dev/null && CLEANED[nft_vm_tables]=$((CLEANED[nft_vm_tables] + 1)) || true
    fi
  done < <(nft list tables inet 2>/dev/null | awk '{print $3}')
fi

# 8. 可选：若指定了固定 --work-dir 且确认宿主机上零存活 stratabox-daemon 进程，审计其中遗留的 sandboxes 目录
if [[ -n "$WORK_DIR" && -d "$WORK_DIR" && ! -s "$LIVE_DAEMON_PIDS" ]]; then
  for stale_sbx in "${WORK_DIR}/storage/mounts/sandboxes"/* "${WORK_DIR}/runtime"/stratabox-*; do
    [[ -e "$stale_sbx" && ! -L "$stale_sbx" ]] || continue
    path_is_referenced_anywhere "$stale_sbx" && continue
    FOUND[temp_staging]=$((FOUND[temp_staging] + 1))
    log "post-crash work_dir orphan (no daemon running): $stale_sbx"
    if [[ "$MODE" == "apply" ]]; then
      rm -rf --one-file-system "$stale_sbx" && CLEANED[temp_staging]=$((CLEANED[temp_staging] + 1)) || true
    fi
  done
fi

# 输出 Prometheus textfile 指标（原子替换）
if [[ -n "$PROM_FILE" ]]; then
  tmp_prom="${PROM_FILE}.tmp.$$"
  {
    echo "# HELP stratabox_orphan_resources_found Orphan host resources detected in last GC scan"
    echo "# TYPE stratabox_orphan_resources_found gauge"
    for k in "${!FOUND[@]}"; do
      echo "stratabox_orphan_resources_found{kind=\"${k}\"} ${FOUND[$k]}"
    done
    echo "# HELP stratabox_orphan_resources_cleaned Orphan host resources cleaned in last GC run"
    echo "# TYPE stratabox_orphan_resources_cleaned gauge"
    for k in "${!CLEANED[@]}"; do
      echo "stratabox_orphan_resources_cleaned{kind=\"${k}\"} ${CLEANED[$k]}"
    done
    echo "# HELP stratabox_orphan_gc_last_run_timestamp_seconds Unix timestamp of last orphan GC run"
    echo "# TYPE stratabox_orphan_gc_last_run_timestamp_seconds gauge"
    echo "stratabox_orphan_gc_last_run_timestamp_seconds $(date +%s)"
  } > "$tmp_prom"
  mv -f "$tmp_prom" "$PROM_FILE"
fi

log "summary found=(ext4=${FOUND[ext4_fallback]} fncall=${FOUND[fncall_pool]} boot=${FOUND[bootstrap_cache]} tmp=${FOUND[temp_staging]} jailer=${FOUND[jailer]} cg=${FOUND[cgroups]} veth=${FOUND[net_veth]} tap=${FOUND[net_tap]} nft=${FOUND[nft_vm_tables]}) cleaned=(ext4=${CLEANED[ext4_fallback]} fncall=${CLEANED[fncall_pool]} boot=${CLEANED[bootstrap_cache]} tmp=${CLEANED[temp_staging]} jailer=${CLEANED[jailer]} cg=${CLEANED[cgroups]} veth=${CLEANED[net_veth]} tap=${CLEANED[net_tap]} nft=${CLEANED[nft_vm_tables]})"
```

#### 3.5.4 systemd 定时巡检与清理单元配置

`/etc/systemd/system/stratabox-orphan-gc.service`：

```ini
[Unit]
Description=StrataBox Safe Host Orphan Resource GC
After=local-fs.target

[Service]
Type=oneshot
# 注：--jailer-base 须与 Edge 的 --firecracker-chroot-base 一致（确保 <base>/firecracker/<jail_id>/root/vsock.sock < 108 B SUN_LEN，可选短路径 /var/lib/stratabox/store/jl）
ExecStart=/usr/local/sbin/stratabox-orphan-gc.sh \
  --apply \
  --work-dir /var/lib/stratabox/runtime \
  --jailer-base /var/lib/stratabox/store/jailer \
  --grace-mins 15 \
  --prom-file /var/lib/node_exporter/textfile_collector/stratabox_orphans.prom
Nice=19
IOSchedulingClass=idle
TimeoutStartSec=120s
```

`/etc/systemd/system/stratabox-orphan-gc.timer`：

```ini
[Unit]
Description=Run StrataBox Safe Host Orphan Resource GC every 10 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=10min
RandomizedDelaySec=60s
Persistent=true

[Install]
WantedBy=timers.target
```

> **联动 `stratabox doctor`**：日常巡检可结合 `stratabox doctor --json` 的第 9 项检查 `orphan_resources`（`crates/stratabox-daemon/src/doctor/`）。`check_orphan_resources_with_locks_in()` **已内置只读 `flock(LOCK_SH | LOCK_NB)` 探针**（检查 `stratabox-storage-ext4-*`、`/tmp/stratabox-fncall-pool-*` 与 `stratabox-cgroup-locks/*.lock`）、cgroup 活跃检查及 `/proc/<pid>/cmdline` 活跃 `firecracker`/`jailer --id` 检测，因此与运行中集群共存时会安全忽略活跃条目并返回 `PASS`（打印 `active live cluster entries ignored`）。但需注意其两项生产局限：① `doctor/` 硬编码仅扫描默认 `/var/tmp/stratabox-jailer/firecracker`（不感知生产自定义 `--firecracker-chroot-base`）；② 未覆盖宿主机 `dv*`/`dt*` 网卡、`inet stratabox_vm_dt*` nftables 表及固定 `--work-dir` 下的历史残留，因此生产仍需以本巡检脚本及 `stratabox_orphan_resources_found` 指标作为完整兜底。

---

## 4. 存储与 Edge 生命周期生产 Gap 清单

下表汇总存储与 Edge 生命周期维度的生产演进项，按 **P0** / **P1** / **P2** 分级并标明对应源码模块与工程落地方案：

| 编号 | 级别 | 模块 / 源码位置 | 当前行为边界 | 生产环境风险 | 工程落地方案 |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **STG-01** | **`[当前已内置]`** | `stratabox-storage`<br/>`quota/`, `provider/` | **已内置**：`ScratchBackend::LocalExt4` 自动启用 XFS `pquota` / ext4 `prjquota`（无项目配额支持时自动回退 loopback ext4），严格执行 `scratch_quota_mb` 字节与 inode 硬限额。 | —（生产推荐挂载独立 XFS `pquota,ftype=1` NVMe 卷） | 已闭环。 |
| **STG-02** | **`[当前已内置]`** | `stratabox-storage`<br/>`backing/s3/`, `oci.rs` | **已内置**：`ChunkedBackingStore` 原生支持 AWS SigV4 `s3://`、免凭证 Hugging Face 数据集 `hf://`（含 `HF_ENDPOINT`）及通用 `http(s)://` **HTTP `Range: bytes=offset-end` (`206 Partial Content`)** 256 KiB 按需拉取（`STRATABOX_REMOTE_URI` / `STRATABOX_S3_*`）与 singleflight **Auto OCI-to-EROFS 远程缓存**。 | — | 已闭环。 |
| **EDGE-01** | **`[当前已内置]`** | `stratabox-edge`, `stratabox-sandbox`<br/>`state/`, `runtime/reattach/` | **已内置**：① Reaper 周期淘汰终态 `SandboxRecord`（默认 900s / 2048 条）；② 支持 `containerd-shim` 风格原子 `state.json` + 启动 `recover_sandboxes()` 实时 `Ping` 热升级重接与崩溃残留自愈。 | — | 已闭环。 |
| **STG-03** | **`[SHA-256 已内置 / 验签演进]`** | `stratabox-storage`<br/>`backing/`, `storage_sync/` | 跨节点快照块已强制校验 SHA-256；镜像 Manifest 与 `.erofs` 入库尚缺非对称数字签名验证。 | 远端存储遭恶意篡改时存在供应链风险。 | 引入 Manifest Ed25519 / Cosign 验签与只读公钥环配置。 |
| **EDGE-02** | **`[当前已内置]`** | `stratabox-edge`<br/>`host_probe.rs`, `admission.rs` | **已内置**：周期采集宿主机真实 CPU/`MemAvailable`/Swap/`statvfs` 磁盘剩余空间与空闲 inode 率，五维超水位直接返回 `503 RESOURCE_EXHAUSTED`。 | — | 已闭环。 |
| **STG-04** | **`[L2 LRU 已内置 / P1]`** | `stratabox-storage`<br/>`backing/evictor.rs`, `provider/` | **L2 Cache 引用计数钉住 + `85% -> 70%` 高低水位 LRU 驱逐器已内置**；`active_layer_mounts` 冷层空闲自动 `umount` 与 `delete_layer` 活跃引用 `409` 保护待扩展。 | 超多镜像变体下内核 mount 表可能缓慢增长。 | 为 `active_layer_mounts` 增加空闲自动 `umount`；`delete_layer` 在活跃引用 `> 0` 时返回 `409 Conflict`。 |
| **STG-05** | **`[Gap - P1]`** | `stratabox-control`, `stratabox-daemon`<br/>`placement.rs`, `storage_sync/` | 无分布式共享层（3FS/S3）Mark-and-Sweep GC；`cloud_synced_layers` 无自动化热点同步器与控制面热更新 HTTP 接口。 | 共享存储被历史 `pack_diff` 与废弃镜像撑大；混合云突发需靠节点缓存或 S3 按需拉取。 | 建设控制面独立 Storage GC Coordinator（Mark → 72h Tombstone → Sweep）与 Top-K 热点云同步器。 |
| **EDGE-03** | **`[Gap - P1]`** | `stratabox-edge`<br/>`state/` | `CommandLog` 当前存内存且尚无单沙箱总字节环形上限（终态与无引用锁清理已内置）。 | 超长会话高频大输出可能增加 Edge 内存占用。 | 为 `CommandLog` 增加每沙箱条数上限（`256`）与字节上限（`32 MiB`）环形淘汰或本地 WAL 溢出。 |
| **EDGE-04** | **`[Gap - P1]`** | `stratabox-edge`<br/>`service/`, `admission.rs` | ① `check_health_once()` 串行轮询所有 `Running` 沙箱；<br/>② `Paused` 沙箱全额占用 `reserved_memory_mb`，未按折算系数释放超卖准入额度。 | 高密节点故障检测延迟可能放大；需手动按超分比调大 `--memory-mb`。 | ① 改造 `check_health_once()` 为有界并发（如并发度 `16`）；<br/>② `AdmissionController` 区分 `running_reserved_mb` 与 `paused_reserved_mb`。 |
| **EDGE-05** | **`[Gap - P1]`** | `stratabox-daemon`, `stratabox-edge`<br/>`node/` | 守护进程级热升级保活已内置（`preserve_sandboxes_on_shutdown`）；整机下线尚缺独立 HTTP Cordon/Drain API（Day-1 通过 Sidecar `503` 排空）。 | 需依赖本机 Sidecar 配合排空。 | 新增 `POST /v1/edge/cordon` 与心跳 `schedulable` 字段。 |
| **CFG-01** | **`[Gap - P1]`** | `stratabox-daemon`, `stratabox-storage`<br/>`ops_cli/`, `node/`, `erofs.rs`, `jailer/` | 部分内部存储与生命周期调优项尚未暴露为统一 TOML 配置文件参数。 | 深度定制需通过 Rust 配置结构体传入。 | 为 `stratabox edge` 新增 `--config /etc/stratabox/edge.toml` 支持并补齐 `mount_tmpfs_scratch` `nr_inodes=`。 |
| **OPS-01** | **`[Gap - P1]`** | `Makefile`, `doctor/`, `network/` | `Makefile clean-orphans` 仅查 `/proc/self/mountinfo`（仅限停服维护期执行）；`doctor` 默认扫描标准路径。 | 运行中误执行 `make clean-orphans` 可能影响私有挂载。 | 生产在线运行期统一使用 3.5.3 节 `stratabox-orphan-gc.sh` 安全巡检脚本与 systemd timer。 |
| **STG-06** | **`[Gap - P1]`** | `stratabox-storage`<br/>`fuse_dev/` | `FuseServer` 默认固定 `4` 个 worker 线程（`DEFAULT_FUSE_WORKERS = 4`）。 | 超高并发冷读时可进一步放宽线程数。 | 将 FUSE worker 数、队列深度与拥塞阈值暴露为可配置参数。 |
| **STG-07** | **`[Gap - P2]`** | `stratabox-storage`<br/>`erofs.rs` | `mkfs.erofs` 的 `-z<compressor>` 与 `--chunksize=262144` 为互斥分支，按需分块层当前以未压缩格式传输。 | 远端对象存储流量较 zstd 压缩大 `2x–3x`。 | 在对象存储传输层对每个 256 KiB chunk 独立 zstd 压缩，Edge 拉取解压后写入本地未压缩 L2 Cache。 |
| **STG-08** | **`[当前已内置]`** | `stratabox-sandbox`, `stratabox-edge`<br/>`runtime/snapshots`, `uffd/remote`, `service/snapshots` | **已内置**：`SEEK_DATA`/`SEEK_HOLE` 256 KiB 稀疏快照发布至 SharedDir / Peer-Edge HTTP `Range` / S3 `Range`；冷节点第 1 克隆 `UFFD` 按需缺页启动 + 后台稀疏物化 $\rightarrow$ 第 2..N 克隆自动切换 `file` (`MAP_PRIVATE`) 共享页缓存；支持 `POST /v1/sandboxes/{id}/fork` (`1..128`) 与 `max_concurrent_snapshots` I/O 信号量。 | — | 已闭环。 |
| **STG-09** | **`[Gap - P2]`** | `stratabox-storage`<br/>`backing/`, `compactor.rs` | `hydrate_file*()` 与 `compact_layers()` 为显式调用原语，缺少基于访问热度画像的自动预热编排。 | 需结合 CI/CD 执行预热。 | 采集 `FUSE_READ` 首次访问 chunk bitmap 自动生成热点预热清单。 |
| **STG-10** | **`[当前已内置]`** | `stratabox-storage`<br/>`overlaybd/`, `ublk_dev/`, `provider/` | **已内置**：MicroVM / FullVM 块存储采用原生 Rust **OverlayBD (`ZFile` 32 KiB 随机访问 zstd 帧 + 4 KiB `LsmBlockIndex` + WAL `ActiveRwLayer`)** + **`ublk` (`io_uring` `IORING_OP_URING_CMD`, `UBLK_F_USER_RECOVERY`)** `/dev/ublkbN` 驱动（无 `/dev/ublk-control` 时透明回退 `LoopFuse` `/dev/loopN`），配套 `OverlayBdSandboxSidecar` 零冷读稀疏快照导出与 `O(dirty_blocks)` `snapshot_vm_overlaybd` 增量提交。 | —（生产节点推荐 `modprobe ublk_drv` 并确保 `--firecracker-chroot-base` 非 `nodev` 挂载） | 已闭环。 |
