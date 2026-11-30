# StrataBox 生产级宿主机基线、虚拟化与纵深安全运维方案

> **文档定位**：本文档面向负责 StrataBox 生产集群 Edge 算力节点与 Control Plane 宿主机部署、内核调优、虚拟化运维及多租户纵深安全加固的平台运维与安全工程师。  
> **架构与安全约定**：文中所有路径、内核原语、AppArmor Profile 名称、CLI 参数、环境变量、系统调用号与错误码均对应仓库实现；处于多租户规模化演进路线图中的能力显式标记为 **`[Gap - P0/P1/P2]`**，并配套立即可落地的生产运维缓解措施。

---

## 1. 宿主机 OS 与内核基线标准

### 1.1 宿主机形态与操作系统基线

StrataBox Edge 节点同时承载 `FnCall`、`Container`、`MicroVm`（Firecracker + KVM）与 `FullVm`（QEMU + KVM）四层后端，**生产环境强制推荐采用裸金属物理机（Bare Metal）**（避免嵌套虚拟化带来的 KVM 性能劣化与嵌套中断开销）。

| 基线维度 | 生产推荐标准 | 最低硬性要求 | 实现模块与参考依据 |
| :--- | :--- | :--- | :--- |
| **硬件虚拟化** | `x86_64`（Intel VT-x / AMD-V）或 `aarch64`（ARMv8/v9 EL2，Grace / Graviton4）物理裸金属，`systemd-detect-virt == none` | 容器/FnCall-only 节点可无 KVM；运行 `MicroVm`/`FullVm` 必须暴露 `/dev/kvm`（API v12） | `docs/env_report.md`、`crates/stratabox-daemon/src/doctor/` |
| **CPU 架构** | **`x86_64` 与 `aarch64` 双架构** | 原生支持 `x86_64` 与 `aarch64`（Seccomp-BPF 同时支持 `AUDIT_ARCH_X86_64` 与 `AUDIT_ARCH_AARCH64`；静态 agent 支持 `{x86_64,aarch64}-unknown-linux-musl`；QEMU 支持 `pc`/`q35` 与 `virt,gic-version=max`） | `crates/stratabox-sandbox/src/{seccomp/,vm/,firecracker/}` |
| **操作系统** | Ubuntu 24.04 LTS（带 HWE Linux 7.0+ 内核） | 支持 cgroup v2 Unified Hierarchy + AppArmor + Landlock + nftables 的现代 Linux 发行版 | `docs/env_report.md` |
| **Linux 内核版本** | **Linux `>= 6.12`**（推荐 6.12 LTS / 7.0+） | 硬性下限 `>= 5.19`（低于 `6.12` 时 `stratabox doctor` 报 `WARN`，且 EROFS 需退回 loop 挂载、缺失 Landlock ABI v6+ 域隔离） | `crates/stratabox-daemon/src/doctor/`、`crates/stratabox-sandbox/src/seccomp/` |
| **LSM 激活链** | `lockdown,capability,landlock,yama,apparmor,bpf` | 必须包含 `capability,landlock,apparmor,bpf`（通过 `/sys/kernel/security/lsm` 验证） | `docs/env_report.md`、`crates/stratabox-sandbox/src/seccomp/` |
| **本地工作盘文件系统** | 独立 NVMe `ext4` 分区挂载于 `/var/lib/stratabox` 与 `/var/tmp/stratabox-jailer` | **严禁使用 `tmpfs` 或 `nfs` 作为 `work_dir` / `chroot_base_dir`**（需支持 `overlayfs` whiteout、EROFS 文件镜像及 `jailer` 硬链接零拷贝页缓存共享） | `docs/env_report.md`、`crates/stratabox-sandbox/src/jailer/` |

#### 核心内核特性与最低版本依赖矩阵

| 内核特性 / 系统调用 | 最低内核版本 | 源码使用位置 | 缺失后果 |
| :--- | :--- | :--- | :--- |
| 无 loop 文件直挂 EROFS（File-backed EROFS） | **Linux 6.12+** | `crates/stratabox-storage/src/erofs.rs`、`doctor/` | 退回 `/dev/loopN` 挂载，`doctor` 报 `WARN`，高密场景受 loop 设备数量限制 |
| Landlock LSM ABI v6+（`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET \| LANDLOCK_SCOPE_SIGNAL`） | **Linux 6.12+**（ABI v8 见 Linux 7.0） | `crates/stratabox-sandbox/src/seccomp/` | 降级至低版本 ABI，失去抽象 Unix Socket 与跨沙箱信号域隔离 |
| `/dev/userfaultfd`（特权设备按需缺页） | **Linux 6.1+** | `crates/stratabox-sandbox/src/uffd/`、`firecracker/` | 无法在 `vm.unprivileged_userfaultfd=0` 下使用 UFFD 懒加载恢复快照，退回全量文件加载 |
| cgroup v2 `memory.reclaim` 主动内存回收 | **Linux 5.19+** | `crates/stratabox-sandbox/src/cgroup/`、`reclaim/` | 容器 `pause()` 仅依赖 `MADV_PAGEOUT`，回收不彻底 |
| `cgroup.kill` 原子进程组击杀 | **Linux 5.14+** | `crates/stratabox-sandbox/src/cgroup/` | 退回遍历 PID + `SIGKILL`，存在 fork 竞态残留风险 |
| `PR_SCHED_CORE` (`62`) Core Scheduling | **Linux 5.14+** | `crates/stratabox-sandbox/src/qos.rs` | `QoSClass::LS` 沙箱无法启用超线程 SMT 核级隔离（抗 Spectre/MDS 侧信道） |
| `close_range(..., CLOSE_RANGE_CLOEXEC)` | **Linux 5.11+** | `crates/stratabox-agent/src/chronus/`、`container/` | 需 fallback 逐个关闭 FD，降低控制通道 FD 清洗效率 |
| `process_madvise(MADV_PAGEOUT / MADV_WILLNEED)` | **Linux 5.10+** | `crates/stratabox-sandbox/src/reclaim/` | 暂停/恢复热身失效，冷启动延迟劣化 |
| `cgroup.freeze` + `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` | **Linux 5.2+ / 4.17+** | `crates/stratabox-sandbox/src/cgroup/`、`network/` | 无法冻结沙箱或无法加载内核态 eBPF 出向防火墙 |

---

### 1.2 内核模块与设备节点基线矩阵

#### A. 宿主机内核模块（Host Kernel Modules）

| 内核模块 | 设备/接口 | 所属层/组件 | 生产必需性 | 实现模块与说明 |
| :--- | :--- | :--- | :--- | :--- |
| `erofs` | `/proc/filesystems` (`erofs`) | 镜像层只读挂载（Container / FnCall / VM） | **强依赖（必装）** | `crates/stratabox-storage/src/erofs.rs` |
| `overlay` | `/proc/filesystems` (`overlay`) | 沙箱可写合并层（多 lowerdir + whiteout） | **强依赖（必装）** | `crates/stratabox-storage/src/provider/` |
| `tun` | `/dev/net/tun`（R/W） | MicroVM / FullVM TAP 网卡 | **强依赖（必装）** | `doctor/`、`crates/stratabox-sandbox/src/network/` |
| `nf_tables`, `nft_nat`, `nft_masq`, `nf_conntrack` | `nft` CLI / Netlink | 宿主机 NAT（`table ip stratabox_nat`）、容器 `table inet stratabox_fw`、VM `table inet stratabox_vm_*` | **强依赖（必装）** | `doctor/`、`network/` |
| `fuse` | `/dev/fuse` | `stratabox-storage` 256 KiB 分块按需拉取（EROFS `--blobdev` 与 VM CoW 块盘） | **强依赖（必装）** | `crates/stratabox-storage/src/fuse_dev/` |
| `loop` | `/dev/loop-control` | 低版本内核 EROFS 挂载及 ext4/CoW 块设备回退 | **推荐预加载** | `crates/stratabox-storage/src/cow_block/` |
| `kvm`, `kvm_intel` 或 `kvm_amd` | `/dev/kvm`（API v12，R/W） | `MicroVm`（Firecracker）与 `FullVm`（QEMU） | **VM 节点必装** | `doctor/`、`firecracker/`、`vm/` |
| `vhost_vsock` | `/dev/vhost-vsock` | `FullVm`（QEMU）宿主机与 Guest `AF_VSOCK` 控制通道 | **FullVm 节点必装** | `doctor/`、`vm/` |
| `ublk_drv` | `/dev/ublk-control` | 高性能用户态块设备（规划中） | **预加载（面向演进）** | **实现说明**：当前 `crates/stratabox-storage` 基于纯 Rust `/dev/fuse`（`fuse_dev/`）+ `/dev/loopN` 实现按需块拉取与 CoW 盘，原生 `ublk` 零拷贝守护进程为后续演进项 **`[Gap - P2]`** |

#### B. Guest VM 内核与 initramfs 模块基线（MicroVM / FullVM）

- **生产首选精简内置内核（`7.0.0-stratabox-microvm`，`15.75 MiB`）**：通过 [`deploy/firecracker-kernel/build-vmlinux.sh`](../../deploy/firecracker-kernel/build-vmlinux.sh) 与 [`microvm.config`](../../deploy/firecracker-kernel/microvm.config) 将 46 项核心驱动（`virtio-mmio`、`vsock`、`erofs`、`overlay`、`virtio-pmem`/`fsdax`、`virtio-balloon`、`damon` 等）全部编译为内置（`=y`），无需加载任何 `.ko` 模块（`stratabox doctor` 核验 `built-in drivers ok`），单 MicroVM 冷启动宿主机物理内存占用较通用内核降低 `2.2×`（`~63 MiB`/VM，文件快照克隆仅 `~19 MiB`/VM，见 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md)）。
- **模块化发行版 Guest 内核兼容回退**：当指向模块化内核时，Firecracker 与 QEMU 在启动时会自动扫描 `var/firecracker/modules.txt` 或宿主机模块目录并注入 `.ko` 至 initramfs（见 `crates/stratabox-sandbox/src/vm/` `GUEST_MODULE_CANDIDATES`）。此时 Guest 内核 `vmlinux` 与 `.ko` 的 `vermagic=` **必须严格版本一致**，否则 `insmod` 失败导致 `vsock` 或根文件系统挂载中断：

1. **核心模块（模块化内核按 `vm/` 精确 `insmod` 顺序）**：
   - `vsock.ko` → `vmw_vsock_virtio_transport_common.ko` → `vmw_vsock_virtio_transport.ko`（Guest ↔ Host `AF_VSOCK` 通信）
   - `nd_btt.ko` → `nd_pmem.ko` → `nd_virtio.ko` → `virtio_pmem.ko` → `dax_pmem.ko`（EROFS 只读层 `virtio-pmem` DAX 直通；模块化内核下缺失的 `pmem`/`dax` 模块由运行时从宿主机 `/lib/modules/<guest_kver>/kernel/` 补齐，或提前打包进 `var/firecracker/modules/`）
   - `erofs.ko` → `overlay.ko`（Guest 内组合根文件系统）
2. **可选增强模块**：
   - `virtio_dma_buf.ko`、`virtio-gpu.ko`（GPU / 图形透传场景）
   - `damon.ko`、`damon_vaddr.ko`、`damon_paddr.ko`、`damon_sysfs.ko`、`damon_reclaim.ko`（精简内核 `7.0.0-stratabox-microvm` 已内置 `=y`；配合 `/.stratabox/bin/stratabox-damon-reclaimd` + `virtio-balloon` Order-9 2 MiB `free_page_reporting` 实现无暂停冷页回收；若 Guest 内核未编译 DAMON，运行时自动降级至 `mglru_cgroup_reclaim`，见 `crates/stratabox-sandbox/src/reclaim/`）。

---

### 1.3 cgroup v2、安全 LSM 与虚拟化组件基线

1. **cgroup v2 Unified Hierarchy**：
   - 宿主机必须禁用 cgroup v1 混合挂载，保证 `/sys/fs/cgroup/cgroup.controllers` 存在且至少包含 `cpu`、`memory`、`pids`（推荐同时启用 `cpuset`、`io`）。
   - Edge 启动时会按节点创建独立父切片 `/sys/fs/cgroup/stratabox-<edge_slug>-<8hex>`（默认兜底 `/sys/fs/cgroup/stratabox`），并通过 `/var/tmp/stratabox-cgroup-locks/<name>.lock` 的排他 `flock(2)` 保护；严格遵循 cgroup v2 **"no internal processes"** 原则——父目录写入 `+cpu +cpuset +memory +pids +io` 后自身不驻留任何进程，所有沙箱落入叶子 cgroup（`crates/stratabox-sandbox/src/cgroup/`、`crates/stratabox-daemon/src/node/`）。
2. **AppArmor 与非特权 UserNS 限制**：
   - 保持 Ubuntu 24.04 LTS+ 默认的 `kernel.apparmor_restrict_unprivileged_userns = 1`。StrataBox 的特权守护进程在降权前完成命名空间搭建，并在子进程 `execve` 前通过 `/proc/self/attr/apparmor/exec` 切换至 `stratabox-sandbox` Profile（含 `deny userns,`），从而在不影响沙箱启动的同时封堵沙箱内嵌套非特权 userns 逃逸路径（`crates/stratabox-sandbox/src/seccomp/`）。
3. **Hypervisor 与辅助二进制版本基线**：
   - **Firecracker + Jailer**：实测基线 `v1.18.0`（`/usr/local/bin/firecracker` 与 `/var/lib/stratabox/firecracker/jailer` 或 `var/firecracker/jailer`），且 Firecracker 与 `jailer` 主次版本必须完全匹配。
   - **QEMU/KVM**：`qemu-system-x86_64` 或 `qemu-system-aarch64`（`8.2+`，`aarch64` 自动使用 `-M virt,gic-version=max`，见 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md)）与 `qemu-img`（用于 `FullVm` 创建每沙箱独立 `qcow2` CoW 叠加层，见 `crates/stratabox-sandbox/src/vm/`）。
   - **静态链接 `stratabox-agent`**：必须使用 `x86_64-unknown-linux-musl` 或 `aarch64-unknown-linux-musl` 编译为 **100% 静态 ELF**（无 `PT_INTERP` 与 `DT_NEEDED`），因为该二进制会被只读挂载至任意发行版根文件系统内的 `/.stratabox/bin/stratabox-agent` 执行；动态链接会导致不同 glibc 镜像启动失败（`doctor/` 报 `WARN`）。
   - **存储、GPU 与网络工具链**：`mkfs.erofs`（`erofs-utils >= 1.7`，Ubuntu 24.04 LTS 集群实测 `1.7.1+`）、`nft`（`nftables >= 1.0.9`，宿主机 NAT 每节点一次性引导，容器 `veth`/路由完全通过纯 Rust `AF_NETLINK` 编程零 `ip` 子进程）、`apparmor_parser`；GPU/MIG 节点可选预装 `sccache` 以加速 `FnCall` 共享编译缓存池（`CompilerCachePool`）。
   - **Unix Socket 路径长度约束（108 字节 `SUN_LEN`）**：Firecracker `jailer` 在 `<chroot_base>/firecracker/<jail_id>/root/{api,vsock}.sock` 下创建套接字，因此 `--firecracker-chroot-base` 必须保持短路径（默认 `/var/tmp/stratabox-jailer`，建议生产不超过 28 字符）并位于 `ext4` 分区上。

---

### 1.4 `stratabox doctor` 九项健康门禁对照表

`stratabox doctor`（定义于 `crates/stratabox-daemon/src/doctor/`）在 `< 1s` 内执行 9 项无损宿主机体检，支持 `--json` 结构化输出。**注意退出码语义**：仅当 `failed > 0` 时返回退出码 `1`，存在 `WARN` 时仍返回 `0`。因此在生产 VM 节点的装机验收与 `systemd` 启动门禁中，必须结合 `--json` 对 `kvm`、`firecracker_microvm`、`static_musl_agent` 等关键项的 `WARN` 升级为阻断。

| # | Check ID | 校验内容与目标路径 | `PASS` 条件 | `WARN` 条件 | `FAIL` 条件（直接阻断） |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `kernel_cgroup_v2` | `/proc/sys/kernel/osrelease` + `/sys/fs/cgroup/cgroup.controllers` | 内核 `>= 6.12` 且含 `cpu`/`memory`/`pids` | 内核 `< 6.12`（但 cgroup v2 正常） | cgroup v2 未挂载或缺少 `cpu`/`memory`/`pids` 任一控制器 |
| 2 | `kvm` | `/dev/kvm` 存在性及 R/W 权限 | `/dev/kvm` 可读写 | 缺失或不可读写（无法跑 VM） | —（仅 `WARN`，VM 节点需脚本升级阻断） |
| 3 | `net_tun_nft` | `/dev/net/tun` R/W + `nft` 可执行文件 | 二者均可用 | — | `/dev/net/tun` 不可读写或缺少 `nft` |
| 4 | `mkfs_erofs` | `mkfs.erofs --version` | 命令存在且执行成功 | — | `mkfs.erofs` 缺失或执行失败 |
| 5 | `static_musl_agent` | `stratabox-agent` ELF 头（`PT_INTERP` / `DT_NEEDED`） | 100% 静态 ELF（musl） | 存在但为动态链接 ELF（生产建议升级阻断） | 未找到 `stratabox-agent` 二进制 |
| 6 | `firecracker_microvm` | `firecracker`、`jailer`、`vmlinux`、Guest `.ko` 及 `vermagic` | 全组件就绪且 `vermagic` 匹配 | 任一组件缺失或 `vermagic` 不匹配 | —（MicroVM 节点需脚本升级阻断） |
| 7 | `qemu_fullvm` | `qemu-system-{x86_64,aarch64}` + `/dev/vhost-vsock` | 二者均就绪 | 任一缺失 | —（FullVM 节点需脚本升级阻断） |
| 8 | `docker_daemon` | `docker info`（1.5s 超时） | Docker 守护进程可达 | `docker` 缺失或 daemon 不可达（仅影响 OCI 导入） | — |
| 9 | `orphan_resources` | `/var/tmp/stratabox-storage-ext4-*`、`/var/tmp/stratabox-jailer/firecracker/*`、`/sys/fs/cgroup/stratabox-*` | 残留计数均为 `0` | 发现孤儿目录/cgroup（提示 `make clean-orphans`） | — |

---

## 2. 自动化装机基线与内核调优（可直接落地）

### 2.1 生产级 `sysctl.conf` 模板（`/etc/sysctl.d/99-stratabox-edge.conf`）

> **容器 `pause`/`resume` 内存回收与 Swap/zswap 原理说明**：  
> 依据 `crates/stratabox-sandbox/src/cgroup/` 与 `reclaim/`，活跃运行态容器强制锁定 `memory.swap.max = 0` 以保证延迟确定性；当触发 `pause()` 时，运行时按序执行：`cgroup.freeze = 1` → `memory.swap.max = "max"` → 对可读 VMA 执行 `process_madvise(MADV_PAGEOUT)`（单块上限 64 MiB）→ 写入 `memory.reclaim` 主动回收匿名页与文件页；`resume()` 时先 `process_madvise(MADV_WILLNEED)` 预热再解冻并恢复 `memory.swap.max = "0"`。  
> **若宿主机关闭 Swap（`swapoff -a`），匿名内存页将无处换出，`pause()` 的匿名页回收率为 0%**。因此生产 Edge 节点必须配置 **zswap（内存压缩缓存）+ 高速独立 NVMe Swap**，并将全局 `vm.swappiness` 调至合理低值（`10`），做到"活跃沙箱零换出（`memory.swap.max=0` 硬兜底），暂停沙箱高速换出到 zswap/NVMe 并在恢复时毫秒级 `MADV_WILLNEED` 回填"。

```ini
# /etc/sysctl.d/99-stratabox-edge.conf
# StrataBox Production Edge Node Kernel & Security Baseline
# Apply via: sysctl --system

# 1. 进程、文件句柄、内存映射与 inotify 高密并发基线
# 高密沙箱集群（单机 64~512 沙箱 * 256+ pids）防止 PID 耗尽
kernel.pid_max = 4194304
kernel.threads-max = 2097152

# 全局文件句柄与异步 I/O 上限（支撑高密 FUSE / UFFD / epoll / vsock / veth）
fs.file-max = 2097152
fs.nr_open = 2097152
fs.aio-max-nr = 1048576

# 多沙箱内 IDE/语言服务/测试框架与宿主机文件监控
fs.inotify.max_user_instances = 8192
fs.inotify.max_user_watches = 1048576
fs.inotify.max_queued_events = 65536

# Firecracker/QEMU 大量 guest RAM mmap、Python/JVM/Node.js 沙箱必需
vm.max_map_count = 1048576

# 高密命名空间上限（每个 Container/FnCall 消耗 6 类命名空间）
user.max_pid_namespaces = 65536
user.max_mnt_namespaces = 65536
user.max_net_namespaces = 65536
user.max_ipc_namespaces = 65536
user.max_uts_namespaces = 65536
user.max_cgroup_namespaces = 65536

# 2. 网络转发、NAT Conntrack 与 Socket 缓冲区调优
# 必须开启 IPv4 转发以支撑 10.233.0.0/16 veth/TAP 沙箱经 table ip stratabox_nat 出网
net.ipv4.ip_forward = 1
# 禁用 ICMP 重定向与源路由，降低内网流量劫持风险
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2

# 高密沙箱出向连接跟踪表（注意：nf_conntrack_buckets 需通过 modprobe 参数 hashsize 设为 262144）
net.netfilter.nf_conntrack_max = 1048576
net.netfilter.nf_conntrack_tcp_timeout_established = 1800
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 60

# Socket 队列与缓冲（支撑高并发 API / 沙箱出网 / 镜像层拉取）
net.core.somaxconn = 32768
net.core.netdev_max_backlog = 32768
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.optmem_max = 1048576
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_max_syn_backlog = 16384
net.ipv4.tcp_tw_reuse = 1
net.ipv4.ip_local_port_range = 15000 65000
net.ipv4.neigh.default.gc_thresh1 = 4096
net.ipv4.neigh.default.gc_thresh2 = 8192
net.ipv4.neigh.default.gc_thresh3 = 16384

# 3. 内存管理与容器 pause/resume Swap 回收调优
# 活跃容器已由 cgroup memory.swap.max=0 禁止换出；设 swappiness=10 避免宿主机守护进程
# 被非必要换出，同时允许 pause() 期间 process_madvise(MADV_PAGEOUT) + memory.reclaim
# 将冻结容器匿名页高效刷入 zswap/NVMe swap。
vm.swappiness = 10
# 降低大块预读开销，加快 MADV_WILLNEED 精准回填随机页
vm.page-cluster = 0
# 适度提高脏页后台刷盘敏感度，防止高密 overlayfs 写入导致突发 IO 抖动
vm.dirty_background_ratio = 5
vm.dirty_ratio = 15
vm.overcommit_memory = 0
# 保留足量最小空闲内存防止高密 VM 分配瞬间触发宿主机 OOM
vm.min_free_kbytes = 524288

# 4. 宿主机纵深安全加固基线
# 强制封堵非特权进程创建嵌套 user namespace（与 AppArmor stratabox-sandbox 协同）
kernel.apparmor_restrict_unprivileged_userns = 1
# 禁止非特权 userfaultfd 系统调用（防内核 UAF 竞争条件利用）；
# StrataBox 宿主机进程直接通过 /dev/userfaultfd 为 Firecracker 供应 UFFD 缺页服务
vm.unprivileged_userfaultfd = 0
# 禁用非特权 eBPF（Edge 进程以 CAP_BPF 加载 CgroupEbpfFirewall，沙箱内严禁 bpf()）
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
# 隐藏内核符号与 dmesg，防内核地址泄漏（KASLR 绕过）
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
# 限制非父子进程 ptrace
kernel.yama.ptrace_scope = 1
# 禁用 Magic SysRq 与 core dump 到可写共享路径的符号链接攻击
kernel.sysrq = 0
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
```

#### NVMe Swap 与 `zswap` 启用脚本（配合 `pause`/`resume` 容器内存回收）

```bash
#!/usr/bin/env bash
set -euo pipefail

# 1. 启用 zswap（使用 lz4/zstd 压缩 + zsmalloc，将暂停容器的匿名页优先高速压缩至内存池，
#    冷页再透明回写至 NVMe swap，兼顾极速 resume 与高压缩比）
echo 1         > /sys/module/zswap/parameters/enabled
echo zstd      > /sys/module/zswap/parameters/compressor
echo zsmalloc  > /sys/module/zswap/parameters/zpool
echo 25        > /sys/module/zswap/parameters/max_pool_percent
echo 1         > /sys/module/zswap/parameters/shrinker_enabled 2>/dev/null || true

# 持久化至 GRUB（生产需加入 GRUB_CMDLINE_LINUX_DEFAULT 并 update-grub）:
# zswap.enabled=1 zswap.compressor=zstd zswap.zpool=zsmalloc zswap.max_pool_percent=25

# 2. 创建并挂载独立 NVMe Swap 分区或连续文件（示例：64 GiB，容量按单机暂停容器总内存规划）
SWAP_FILE="/var/lib/stratabox/swapfile"
if ! swapon --show=NAME --noheadings | grep -qx "${SWAP_FILE}"; then
    mkdir -p /var/lib/stratabox
    fallocate -l 64G "${SWAP_FILE}"
    chmod 0600 "${SWAP_FILE}"
    mkswap "${SWAP_FILE}"
    swapon --priority 100 "${SWAP_FILE}"
    grep -q "${SWAP_FILE}" /etc/fstab || echo "${SWAP_FILE} none swap sw,pri=100 0 0" >> /etc/fstab
fi

# 3. 调整 nf_conntrack 哈希桶数以匹配 nf_conntrack_max=1048576（1:4 比例）
echo "options nf_conntrack hashsize=262144" > /etc/modprobe.d/stratabox-conntrack.conf
```

---

### 2.2 生产级 `systemd` 服务单元模板

以下服务单元使用的全部 CLI 选项与环境变量均 100% 对齐 `crates/stratabox-daemon/src/ops_cli/` 与 `crates/stratabox-sandbox/src/jailer/`。

#### A. 启动前强校验包装脚本（`/usr/local/libexec/stratabox-edge-preflight.sh`）

由于 `stratabox doctor` 在 `/dev/kvm` 或 `firecracker`/`jailer` 缺失时仅报 `WARN` 且退出码为 `0`（`doctor/`），生产 VM 节点**不应仅凭退出码放行**，建议通过以下门禁脚本解析 `stratabox doctor --json`（字段结构见 `DoctorReport` / `DoctorCheck`：`name`、`status` 大写 `"PASS"|"WARN"|"FAIL"`、`message`）做硬性准入：

```bash
#!/usr/bin/env bash
set -euo pipefail

# REQUIRE_VM_CHECKS=1 时，要求 kvm / firecracker_microvm / static_musl_agent 必须为 PASS
REQUIRE_VM_CHECKS="${STRATABOX_REQUIRE_VM_CHECKS:-1}"

REPORT_JSON="$(/usr/local/bin/stratabox doctor --json || true)"
if [ -z "${REPORT_JSON}" ]; then
    echo "FATAL: stratabox doctor --json produced empty output." >&2
    exit 1
fi
echo "${REPORT_JSON}" | jq -r '.checks[] | "[\(.status)] \(.name): \(.message)"'

# 1. 任何 FAIL 项直接拒绝启动
FAILED_CNT="$(echo "${REPORT_JSON}" | jq -r '.failed')"
if [ "${FAILED_CNT}" -gt 0 ]; then
    echo "FATAL: stratabox doctor reported ${FAILED_CNT} failed check(s)." >&2
    exit 1
fi

# 2. 生产强校验：static_musl_agent 必须为 PASS（杜绝动态链接 agent 进入生产）
AGENT_STATUS="$(echo "${REPORT_JSON}" | jq -r '.checks[] | select(.name == "static_musl_agent") | .status')"
if [ "${AGENT_STATUS}" != "PASS" ]; then
    echo "FATAL: stratabox-agent must be a 100% static musl ELF (current=${AGENT_STATUS})." >&2
    exit 1
fi

# 3. 若为 VM 算力节点，强制要求 kvm 与 firecracker_microvm 为 PASS
if [ "${REQUIRE_VM_CHECKS}" = "1" ]; then
    for check_name in kvm firecracker_microvm; do
        st="$(echo "${REPORT_JSON}" | jq -r --arg name "${check_name}" '.checks[] | select(.name == $name) | .status')"
        if [ "${st}" != "PASS" ]; then
            echo "FATAL: VM node preflight failed: ${check_name} status=${st}." >&2
            exit 1
        fi
    done
fi

# 4. 验证挂载传播（确认工作目录所在文件系统为 ext4/xfs 而非 tmpfs）
for dir in "${STRATABOX_WORK_DIR:-/var/lib/stratabox/work}" "${STRATABOX_FIRECRACKER_CHROOT_BASE:-/var/tmp/stratabox-jailer}"; do
    mkdir -p "${dir}"
    fstype="$(findmnt -no FSTYPE -T "${dir}")"
    if [ "${fstype}" != "ext4" ] && [ "${fstype}" != "xfs" ]; then
        echo "FATAL: ${dir} resides on unsupported filesystem '${fstype}' (require ext4 or xfs)." >&2
        exit 1
    fi
done

# 5. 确保宿主机 SSRF / 元数据防火墙表已加载
if [ -f /etc/nftables.d/stratabox-host-guard.nft ]; then
    /usr/sbin/nft -f /etc/nftables.d/stratabox-host-guard.nft
fi
```

#### B. `/etc/stratabox/edge.env`（权限 `0600`，属主 `root:root`）

```bash
RUST_LOG=info,stratabox_edge=info,stratabox_sandbox=info
STRATABOX_EDGE_ID=edge-prod-az1-01
# 强制仅绑定本机回环地址，严禁直接明文暴露于物理网卡（参见 [Gap - P0-1] 与 §3.3）；
# 对外通过 WireGuard 专网隧道 + 本机 Envoy/Nginx Sidecar（10.99.1.21:19080）提供控制面接入，
# 待原生 Rustls mTLS 落地后切换为 https://<mgmt_ip>:19443（与 Doc 01 拓扑对齐）。
STRATABOX_EDGE_LISTEN=127.0.0.1:19001
STRATABOX_EDGE_PUBLIC_ENDPOINT=http://10.99.1.21:19080
STRATABOX_WORK_DIR=/var/lib/stratabox/work
STRATABOX_SHARED_3FS_DIR=/mnt/3fs/stratabox-layers
STRATABOX_AGENT_BIN=/usr/local/bin/stratabox-agent

# 节点容量与每容器默认安全上限
STRATABOX_MAX_SANDBOXES=128
STRATABOX_MEMORY_MB=196608
STRATABOX_CPU_CORES=64
STRATABOX_PIDS_MAX=256

# Firecracker 强隔离参数（生产强制 required，禁止默认 auto 静默降级为 root 无 jailer 运行！）
STRATABOX_FIRECRACKER_JAILER_MODE=required
STRATABOX_FIRECRACKER_JAILER=/var/lib/stratabox/firecracker/jailer
STRATABOX_FIRECRACKER_KERNEL=/var/lib/stratabox/firecracker/vmlinux
STRATABOX_FIRECRACKER_JAILER_UID=65534
STRATABOX_FIRECRACKER_JAILER_GID=65534
STRATABOX_FIRECRACKER_CHROOT_BASE=/var/tmp/stratabox-jailer
STRATABOX_FIRECRACKER_DIFF_SNAPSHOTS=true
STRATABOX_FIRECRACKER_SNAPSHOT_UFFD=true

# 开启 preflight 对 KVM / Firecracker 的强门禁
STRATABOX_REQUIRE_VM_CHECKS=1
```

#### C. `/etc/systemd/system/stratabox-edge.service`

```ini
[Unit]
Description=StrataBox Edge Sandbox & Storage Runtime Daemon
Documentation=https://github.com/openstrata/stratabox
After=network-online.target local-fs.target apparmor.service nftables.service
Wants=network-online.target apparmor.service
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=/etc/stratabox/edge.env

# 关键：必须开启 Delegate=yes，将 cgroup v2 子树管理权委托给 stratabox-edge，
# 防止 systemd daemon-reload 或资源记账冲突覆盖沙箱叶子 cgroup 配置。
Delegate=yes

# 进程与资源硬上限（面向 128+ 并发沙箱与 FUSE/UFFD/vsock 大量文件描述符）
LimitNOFILE=1048576
LimitNPROC=infinity
LimitMEMLOCK=infinity
TasksMax=infinity

# 保护宿主控制守护进程，确保 OOM 优先回收沙箱叶子 cgroup 而非 Edge Daemon
OOMScoreAdjust=-900

# 最小化必需 Capabilities 边界（显式剥离 CAP_SYS_MODULE / CAP_SYS_BOOT / CAP_SYS_TIME / CAP_SYS_RAWIO）
# 注：Edge 需以 root 持有以下能力以完成 mount/overlay/erofs、cgroup v2、netns/veth/TAP/nft、
# cgroup eBPF、AppArmor 加载、jailer 降权、/dev/userfaultfd 缺页服务、sched_setscheduler 调度
# (CAP_SYS_NICE，见 qos.rs)、内存锁定 (CAP_IPC_LOCK，配合 LimitMEMLOCK) 及允许合法容器内
# uid=0 服务绑定 <1024 端口 (CAP_NET_BIND_SERVICE，因容器继承父进程 CapBnd)；尚未完成特权拆分 [Gap - P1-1]。
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_ADMIN CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_SYS_CHROOT CAP_MKNOD CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_KILL CAP_SYS_RESOURCE CAP_NET_RAW CAP_MAC_ADMIN CAP_AUDIT_WRITE CAP_SYS_NICE CAP_IPC_LOCK CAP_NET_BIND_SERVICE

# 启动前执行 stratabox doctor 门禁与宿主机防火墙加载
ExecStartPre=/usr/local/libexec/stratabox-edge-preflight.sh

ExecStart=/usr/local/bin/stratabox-daemon edge \
    --edge-id ${STRATABOX_EDGE_ID} \
    --listen ${STRATABOX_EDGE_LISTEN} \
    --public-endpoint ${STRATABOX_EDGE_PUBLIC_ENDPOINT} \
    --work-dir ${STRATABOX_WORK_DIR} \
    --shared-3fs-dir ${STRATABOX_SHARED_3FS_DIR} \
    --max-sandboxes ${STRATABOX_MAX_SANDBOXES} \
    --memory-mb ${STRATABOX_MEMORY_MB} \
    --cpu-cores ${STRATABOX_CPU_CORES} \
    --pids-max ${STRATABOX_PIDS_MAX} \
    --hardware-tag cpu \
    --hardware-tag kvm \
    --agent-bin ${STRATABOX_AGENT_BIN} \
    --firecracker-jailer-mode ${STRATABOX_FIRECRACKER_JAILER_MODE} \
    --firecracker-jailer-bin ${STRATABOX_FIRECRACKER_JAILER} \
    --firecracker-jailer-uid ${STRATABOX_FIRECRACKER_JAILER_UID} \
    --firecracker-jailer-gid ${STRATABOX_FIRECRACKER_JAILER_GID} \
    --firecracker-chroot-base ${STRATABOX_FIRECRACKER_CHROOT_BASE} \
    --firecracker-diff-snapshots ${STRATABOX_FIRECRACKER_DIFF_SNAPSHOTS} \
    --firecracker-snapshot-uffd ${STRATABOX_FIRECRACKER_SNAPSHOT_UFFD} \
    --ready-file /run/stratabox/edge-ready.json

RuntimeDirectory=stratabox
RuntimeDirectoryMode=0700

# 优雅停机：先给主进程 SIGTERM 执行沙箱 teardown 与 unmount，超时后清理进程组
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=60
Restart=on-failure
RestartSec=3

StandardOutput=journal
StandardError=journal
SyslogIdentifier=stratabox-edge

[Install]
WantedBy=multi-user.target
```

> **运维注意**：`stratabox-daemon edge` 在 Tokio 运行时初始化之前会自动调用 `unshare(CLONE_NEWNS)` + `mount("/", MS_SLAVE | MS_REC)`（见 `crates/stratabox-daemon/src/ops_cli/`），从而保证 Edge 内部对 `overlayfs`/`erofs` 的挂载绝不反向传播至宿主机全局挂载表。因此单元文件中**不要**设置 `MountFlags=private` 覆盖宿主机共享存储（如 `/mnt/3fs`）的新增挂载可见性，保留默认的 `MS_SLAVE` 单向同步即可。

#### D. `/etc/systemd/system/stratabox-control.service`（无特权控制面服务）

Control Plane 仅处理 HTTP 控制请求、IAM 鉴权、Watcher 心跳轮询与 Placement 调度，**不需要任何 root 权限或内核能力**。

```ini
[Unit]
Description=StrataBox Control Plane (IAM + Watcher + Placement + ApiServer)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# 使用独立无特权系统账号运行（装机时 useradd --system --no-create-home --shell /usr/sbin/nologin stratabox）
User=stratabox
Group=stratabox
# /etc/stratabox/control.env 权限必须为 0600，属主 stratabox:stratabox
EnvironmentFile=/etc/stratabox/control.env

LimitNOFILE=262144
LimitNPROC=65536
TasksMax=65536
OOMScoreAdjust=-500

# 全面启用 systemd 进程沙箱加固
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
SystemCallArchitectures=native
RuntimeDirectory=stratabox-control
RuntimeDirectoryMode=0700

# 注意 [Gap - P0-2]：当前 CLI 仅支持通过 --root-token 传参（无 env/file 读取），
# 会短暂可见于 /proc/<pid>/cmdline。宿主机必须以 hidepid=2,gid=proc 挂载 /proc，
# 且生产对外入口必须经由 TLS 反向代理（Envoy/Nginx）终止 HTTPS！
ExecStart=/usr/local/bin/stratabox-daemon control \
    --listen ${STRATABOX_CONTROL_LISTEN} \
    --seed-edge ${STRATABOX_SEED_EDGE_1} \
    --seed-edge ${STRATABOX_SEED_EDGE_2} \
    --root-token ${STRATABOX_ROOT_TOKEN} \
    --poll-interval-ms 500 \
    --placement-k 2 \
    --ready-file /run/stratabox-control/ready.json

Restart=always
RestartSec=2
TimeoutStopSec=30
StandardOutput=journal
StandardError=journal
SyslogIdentifier=stratabox-control

[Install]
WantedBy=multi-user.target
```

---

### 2.3 宿主机初始化自动化清单（Cloud-Init / Ansible 关键落地步骤）

以下为可直接并入生产 Ansible Playbook 或裸金属 cloud-init 的完整初始化流程（按执行先后顺序排列）：

#### 步骤 1：内核模块持久化与基础软件包安装

```yaml
# ansible/roles/stratabox_edge/tasks/01-packages-and-modules.yml
- name: Install required host tooling
  apt:
    update_cache: yes
    name:
      - erofs-utils
      - nftables
      - iproute2
      - util-linux
      - apparmor
      - apparmor-utils
      - qemu-system-x86
      - qemu-utils
      - auditd
      - audispd-plugins
      - jq
    state: present

- name: Configure persistent kernel modules for StrataBox
  copy:
    dest: /etc/modules-load.d/stratabox.conf
    mode: "0644"
    content: |
      erofs
      overlay
      tun
      fuse
      loop
      nf_tables
      nf_conntrack
      kvm
      vhost_vsock
      ublk_drv

- name: Load kernel modules immediately (best-effort ublk_drv)
  shell: |
    set -e
    for m in erofs overlay tun fuse loop nf_tables nf_conntrack kvm vhost_vsock; do
      modprobe "$m"
    done
    modprobe kvm_intel 2>/dev/null || modprobe kvm_amd 2>/dev/null || true
    modprobe ublk_drv 2>/dev/null || true
```

#### 步骤 2：预部署并持久化 AppArmor Profile（`/etc/apparmor.d/stratabox-sandbox`）

> **为什么要宿主机预加载而非完全依赖运行时动态加载？**  
> 查看 `crates/stratabox-sandbox/src/seccomp/` 可知：无论宿主机是否预加载，`AppArmorProfileLease::acquire()` 启动时都会调用 `apparmor_parser -r -K` 刷新内核中的 `stratabox-sandbox` Profile；但若未预加载（`already_loaded == false`），最后一个租约 `Drop` 时会自动执行 `apparmor_parser -R` 将其卸载。通过宿主机预部署 `/etc/apparmor.d/stratabox-sandbox` 使 `already_loaded == true`，可保证 Edge 重启或优雅停机窗口内核态 Profile 永不被卸载，同时便于配置管理与 `auditd` 统一审计。

```apparmor
# /etc/apparmor.d/stratabox-sandbox
# 与 crates/stratabox-sandbox/src/seccomp/apparmor.rs::render_stratabox_apparmor_profile() 严格对齐
# 如宿主机为 Ubuntu 24.04（AppArmor 4.0）请改用 abi <abi/4.0>,
abi <abi/5.0>,
include <tunables/global>

profile stratabox-sandbox flags=(attach_disconnected,mediate_deleted) {
  allow capability,
  allow file rwlkm /{**,},
  allow ix /**,
  allow network,
  allow unix,
  allow signal,
  allow ptrace,
  allow mqueue,
  allow io_uring,

  deny userns,
  deny mount,
  deny umount,
  deny pivot_root,

  deny capability sys_admin,
  deny capability sys_module,
  deny capability sys_rawio,
  deny capability sys_boot,
  deny capability sys_time,
  deny capability mknod,
  deny capability mac_admin,
  deny capability mac_override,
  deny capability bpf,
  deny capability perfmon,
  deny capability syslog,
  deny capability audit_control,
  deny capability audit_read,
  deny capability net_admin,

  deny /proc/kpagecgroup wlkm,
  deny /proc/kcore wlkm,
  deny /proc/kallsyms wlkm,
  deny /proc/kpageflags rwlkm,
  deny /proc/kpagecount rwlkm,
  deny /proc/keys rwlkm,
  deny /proc/key-users rwlkm,
  deny /proc/kmsg rwlkm,
  deny /proc/sysrq-trigger wlkm,
  deny /proc/*/pagemap rwlkm,
  deny /proc/*/task/*/pagemap rwlkm,
  deny /proc/*/mem rwlkm,
  deny /proc/*/task/*/mem rwlkm,
  deny /proc/*/clear_refs rwlkm,
  deny /proc/sys/** wlkm,
  deny /sys/** wlkm,
  deny /sys/firmware/** rwlkm,
  deny /sys/kernel/security/** rwlkm,
  deny /sys/kernel/debug/** rwlkm,
  deny /sys/kernel/tracing/** rwlkm,
  deny /sys/fs/bpf/** rwlkm,
  deny /.stratabox/** wlkm,
  deny /etc/shadow rwlkm,
  deny /etc/gshadow rwlkm,
  deny /var/log/stratabox/** rwlkm,
  deny /run/stratabox/** rwlkm,
  deny /**/aether.sock rwlkm,
  deny /**/aether.log rwlkm,
  deny /**/chronus.sock rwlkm,
  deny /**/chronus.log rwlkm,
}
```

加载并验证：

```bash
apparmor_parser -r /etc/apparmor.d/stratabox-sandbox
grep -E '^stratabox-sandbox ' /sys/kernel/security/apparmor/profiles
# 期望输出：stratabox-sandbox (enforce)
```

> **安全加固提示**：当前源码 `seccomp/` 在运行时调用 `load_apparmor_profile_text` 时仍会以 `apparmor_parser -r -K` 刷新同名的内置 profile（其中包含 `allow ptrace,` 与 `allow io_uring,`）。彻底封堵 `io_uring` 与 `ptrace` 需同步修改源码 Seccomp 与 AppArmor 模板（见第 4 章 **`[Gap - P1-3]`**）。

#### 步骤 3：准备 `var/firecracker` 与 `/var/lib/stratabox/firecracker` 制品并核验 `vermagic`

1. 制品落盘目录与权限：
   - `/usr/local/bin/firecracker`（`0755`，`root:root`）
   - `/usr/local/bin/stratabox`、`/usr/local/bin/stratabox-daemon`（`0755`，`root:root`）
   - `/usr/local/bin/stratabox-agent`（`0755`，`root:root`，必须通过 `file` 与 `readelf -l` 确认 `statically linked` 且无 `INTERP`）
   - `/var/lib/stratabox/firecracker/`（若从仓库目录运行则同步至 `var/firecracker/`）：
     - `jailer`（`0755`，与 `firecracker` 版本严格一致，如 `v1.18.0`）
     - `vmlinux`（`0644`，与 `modules/*.ko` 同源编译）
     - `modules.txt`（声明 Guest 内核版本号，须与 `.ko` 的 `vermagic` 严格一致）
     - `modules/`（至少包含 `vsock.ko`、`vmw_vsock_virtio_transport_common.ko`、`vmw_vsock_virtio_transport.ko`、`erofs.ko`、`overlay.ko`；若 Guest 内核版本与宿主机不同，还需包含 `nd_btt.ko`、`nd_pmem.ko`、`nd_virtio.ko`、`virtio_pmem.ko`、`dax_pmem.ko` 及可选 `damon*.ko`）
2. 自动化制品完整性校验脚本：

```bash
#!/usr/bin/env bash
set -euo pipefail

FC_DIR="/var/lib/stratabox/firecracker"
AGENT_BIN="/usr/local/bin/stratabox-agent"

# 1. 验证 stratabox-agent 100% 静态 musl ELF
if readelf -l "${AGENT_BIN}" | grep -q "INTERP"; then
    echo "ERROR: ${AGENT_BIN} is dynamically linked!" >&2
    exit 1
fi

# 2. 验证 firecracker 与 jailer 版本匹配
FC_VER="$(/usr/local/bin/firecracker --version | head -n1 | awk '{print $2}')"
JL_VER="$("${FC_DIR}/jailer" --version | head -n1 | awk '{print $2}')"
if [ "${FC_VER}" != "${JL_VER}" ]; then
    echo "ERROR: Firecracker (${FC_VER}) != Jailer (${JL_VER}) version mismatch!" >&2
    exit 1
fi

# 3. 验证 vmlinux 与 Guest .ko 的 vermagic 一致性
KVER="$(cat "${FC_DIR}/modules.txt" | tr -d '[:space:]')"
for ko in vsock.ko vmw_vsock_virtio_transport_common.ko vmw_vsock_virtio_transport.ko erofs.ko overlay.ko; do
    MOD_VER="$(modinfo -F vermagic "${FC_DIR}/modules/${ko}" | awk '{print $1}')"
    if [ "${MOD_VER}" != "${KVER}" ]; then
        echo "ERROR: ${ko} vermagic (${MOD_VER}) != modules.txt (${KVER})!" >&2
        exit 1
    fi
done

# 4. 校验 SHA256SUMS（由内部制品库签名下发）
(cd "${FC_DIR}" && sha256sum -c SHA256SUMS)
echo "OK: All Firecracker & agent artifacts verified (v${FC_VER}, guest kernel ${KVER})."
```

#### 步骤 4：挂载传播与文件系统标志核查

```bash
# 1. 检查根挂载、工作目录、jailer chroot 目录的文件系统类型、挂载标志与传播属性
findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS,PROPAGATION / /tmp /var/tmp /var/lib/stratabox

# 生产验收红线：
# - /var/lib/stratabox 与 /var/tmp/stratabox-jailer 所在分区必须为 ext4（或 xfs），禁止 tmpfs；
# - /var/tmp/stratabox-jailer 所在分区绝对不能挂载 nodev 或 noexec（Firecracker jailer 需在 chroot/dev 下
#   mknod /dev/kvm、/dev/net/tun、/dev/urandom 并执行硬链接进入的 firecracker 二进制）；
# - /tmp 若为 tmpfs + nosuid,nodev 属正常现象（Container/FnCall 启动时会在 <root>/dev 独立挂载不带 nodev
#   的 tmpfs，见 container/ / fncall/），但严禁将 work_dir 或 chroot_base_dir 设在 /tmp 下；
# - / 为 shared 属 systemd 默认行为，stratabox-daemon edge 启动时已执行 unshare(CLONE_NEWNS) + MS_SLAVE，
#   可通过以下方式抽检运行中的 Edge 挂载命名空间是否与 PID 1 隔离：
#   [ "$(readlink /proc/$(pidof -s stratabox-daemon)/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ]

# 2. 加固 /proc 挂载（针对 Control Plane 节点或需隐藏跨进程 cmdline 的主机）
# 在 /etc/fstab 确认 /proc 含 hidepid=2,gid=proc（注意：Edge 节点若开启 hidepid，Edge 自身以 root 运行不受影响）
```

#### 步骤 5：部署宿主机防 SSRF / 元数据与横向移动兜底防火墙（`/etc/nftables.d/stratabox-host-guard.nft`）

> **纵深防御双保险说明**：  
> `crates/stratabox-sandbox/src/network/` 已在全局单对 cgroup v2 eBPF 程序（`connect4`/`connect6` + `udp4`/`udp6`）及 VM 防火墙中内置 `PROTECTED_DENY_CIDRS_V4`（默认阻断云元数据 `169.254.0.0/16`、兄弟沙箱网段 `10.233.0.0/16`、RFC1918 内网及 `::ffff:a.b.c.d` IPv4-mapped IPv6 绕过）。  
> 在此基础上，利用 `nftables` 多链同 Hook 按优先级升序执行的语义，在宿主机 `priority -30` 额外部署独立的 `table inet stratabox_host_guard`（与 StrataBox 自身表完全隔离），可在宿主机网络栈提供独立于守护进程的第二道内核级兜底护栏：

```nft
#!/usr/sbin/nft -f
# /etc/nftables.d/stratabox-host-guard.nft
# StrataBox 宿主机纵深网络兜底表（优先级 -30，先于 stratabox_nat(-20) 与 stratabox_vm_*(-10) 执行）

table inet stratabox_host_guard
flush table inet stratabox_host_guard

table inet stratabox_host_guard {
    set protected_cidrs_v4 {
        type ipv4_addr
        flags interval
        elements = {
            169.254.0.0/16,   # AWS/GCP/Azure/Alibaba Cloud IMDS (169.254.169.254) & Link-Local
            100.64.0.0/10,    # CGNAT / 云厂商内网元数据（如阿里云 100.100.100.200）
            10.0.0.0/8,       # 生产内网/VPC（按需剔除明确允许的内部 PyPI/DNS 代理 IP）
            172.16.0.0/12,
            192.168.0.0/16,
            224.0.0.0/4,      # Multicast
            240.0.0.0/4       # Reserved
        }
    }

    set protected_cidrs_v6 {
        type ipv6_addr
        flags interval
        elements = {
            fe80::/10,        # IPv6 Link-Local
            fc00::/7,         # ULA 私有网段
            fd00:ec2::254/128 # AWS IPv6 IMDS
        }
    }

    # 按需替换为生产允许沙箱访问的内部白名单服务（如内部过滤 DNS 代理、只读 PyPI 缓存）
    set allowed_internal_dns_v4 {
        type ipv4_addr
        elements = { 10.100.0.53 }
    }

    chain forward {
        type filter hook forward priority -30; policy accept;

        # 仅匹配来自 StrataBox 沙箱子网（10.233.0.0/16）的转发流量
        ip saddr 10.233.0.0/16 ip daddr @allowed_internal_dns_v4 meta l4proto { udp, tcp } th dport 53 accept

        # 1. 绝对禁止任何沙箱之间（容器 veth / VM TAP）通过宿主机转发横向互访
        ip saddr 10.233.0.0/16 ip daddr 10.233.0.0/16 counter drop

        # 2. 绝对禁止沙箱访问云元数据与受保护内网段（防 SSRF）
        ip saddr 10.233.0.0/16 ip daddr @protected_cidrs_v4 counter drop

        # 3. 封堵来自沙箱接口（dv* / dt*）的所有未受控 IPv6 转发（弥补 eBPF 仅勾住 IPv4 的缺口）
        iifname "dv*" ip6 daddr @protected_cidrs_v6 counter drop
        iifname "dt*" ip6 daddr @protected_cidrs_v6 counter drop
        iifname "dv*" meta nfproto ipv6 counter drop
        iifname "dt*" meta nfproto ipv6 counter drop
    }

    chain input {
        type filter hook input priority -30; policy accept;

        # 保护宿主机自身管理面端口（SSH 22、Control API 18080、Edge 回环 19001、Sidecar 19080、
        # 未来原生 mTLS 19443）不被容器/VM 沙箱直接访问（与 Doc 01 的 table inet stratabox_mgmt_guard 独立分表）
        ip saddr 10.233.0.0/16 tcp dport { 22, 18080, 19001, 19080, 19443 } counter drop
        iifname "dv*" meta nfproto ipv6 counter drop
        iifname "dt*" meta nfproto ipv6 counter drop
    }
}
```

---

## 3. 四层后端安全分级与纵深防御运维

### 3.1 四层后端纵深防御架构与威胁模型分级

```mermaid
flowchart TD
    Req["租户 API 请求 (Bearer Token -> Control Plane IAM)"] --> Decide{"威胁模型分级决策"}
    Decide -->|"同租户可信只读函数<br/>极速 <10ms 调用"| Fn["FnCall 后端<br/>(6x NS + pivot_root + RO Landlock +<br/>AppArmor + Seccomp + Lo-only eBPF)<br/>共享宿主内核 & 暖 Python 槽位"]
    Decide -->|"受信任/半信任租户<br/>CI / 代码评测 / 工具链"| Ctr["Container 后端<br/>(6x NS + pivot_root + 隐匿 FD3 +<br/>23x /proc 掩蔽 + 15 Caps Drop +<br/>AppArmor + Landlock v8 + Seccomp +<br/>Cgroup eBPF + netns nftables)"]
    Decide -->|"不可信多租户代码 / LLM Agent<br/>任意二进制 / 强隔离合规"| uVM["MicroVm 后端 (Firecracker + KVM)<br/>(独立 Guest 内核 + virtio-pmem DAX +<br/>jailer chroot/UID 65534/CapEff=0/Seccomp2 +<br/>AF_VSOCK + 宿主 TAP nftables)"]
    Decide -->|"完整 OS / 自定义内核模块 /<br/>Docker-in-VM / BIOS 镜像"| FVM["FullVm 后端 (QEMU + KVM)<br/>(独立 Guest 内核 + CoW qcow2 +<br/>vhost-vsock + 宿主 TAP nftables)<br/>警告: 当前 QEMU 以 root 无 jailer 运行"]

    Fn --> HostGuard["宿主机安全底座<br/>(cgroup v2 + PR_SCHED_CORE + nftables priority -30 + auditd)"]
    Ctr --> HostGuard
    uVM --> HostGuard
    FVM --> HostGuard
```

#### 四层后端隔离强度与生产准入矩阵

| 维度 | `FnCall` | `Container` | `MicroVm`（Firecracker） | `FullVm`（QEMU） |
| :--- | :--- | :--- | :--- | :--- |
| **隔离边界** | 共享宿主内核（6x NS，无 userns） | 共享宿主内核（6x NS，无 userns） | **KVM 硬件虚拟化 + 独立 Guest 内核** | **KVM 硬件虚拟化 + 独立 Guest 内核** |
| **控制通道** | 匿名 Unix 管道/暖进程协议 | 宿主机 `aether.sock` 经 `--listen-fd 3` 隐匿传入 + `socketpair` | `AF_VSOCK`（Firecracker mux UDS） | `/dev/vhost-vsock`（Guest CID） |
| **文件系统防护** | `pivot_root` + Landlock `/` 及系统目录**严格只读**（仅 `/workspace`,`/tmp`,`/root` 可写） | `pivot_root` + RO `/.stratabox` + 23 `/proc` & 6 `/sys` 掩蔽 + Landlock v8 | 只读 EROFS `virtio-pmem` DAX + 独立 `ext4` overlay；`jailer` `pivot_root` | 只读 EROFS 或每沙箱 `qcow2` CoW 叠加层（**警惕 `STRATABOX_VM_DISK_DIRECT=1` `[Gap - P0-3]`**） |
| **进程/权限收敛** | 剥离 15 Caps + AppArmor + Seccomp + 固定槽位 `512 MiB` / `2 cores` / `128 pids` | 剥离 15 Caps + AppArmor + Seccomp + cgroup v2（**警惕 `STRATABOX_PIDS_MAX` 未设上限 `[Gap - P0-5]`**） | **`jailer` 降权 UID/GID `65534` + `CapEff=0` + Firecracker Seccomp Level 2** | **当前无 jailer / 无 `-runas` / 无 `-sandbox on`，以宿主机 `root` 运行 `[Gap - P0-6]`** |
| **网络隔离** | `CLONE_NEWNET` 仅 `lo` + 默认拒绝 `CgroupEbpfFirewall` | `CgroupEbpfFirewall`（IPv4）+ `netns` `table inet stratabox_fw` + `/30` veth | 宿主机按 TAP 独立 `table inet stratabox_vm_<tap>`（`input` + `forward`，暂停态亦生效） | 宿主机按 TAP 独立 `table inet stratabox_vm_<tap>` |
| **默认/核心风险** | 同槽位复用 warm Python 解释器仅清理 `os.environ`/`sys.path`/`cwd`，**未重置 `sys.modules` 与 C 扩展全局内存** `[Gap - P2-2]` | 沙箱内默认 `uid=0` 映射宿主 UID 0（无 `CLONE_NEWUSER`）`[Gap - P0-5]`；内核漏洞面暴露 | 默认 `JailerMode::Auto` 可能静默降级；多 VM 共享单一 `65534:65534` UID `[Gap - P0-7]`；Guest 含 `nokaslr` | QEMU root 权限面极大；`env["vm_image"]` 允许读取任意宿主路径 `[Gap - P0-3]` |
| **生产推荐适用场景** | **仅限单一租户内部**可信/半可信无状态 Python 短函数（严禁跨租户混用槽位） | 单租户内部 CI/CD、受信任代码评测、受控开发沙箱 | **多租户不可信代码、LLM 自主 Agent、公开 SaaS 代码执行（首选生产强隔离后端）** | **仅限平台白名单镜像**（经管理员预校验、禁止租户自填 `vm_image`），用于需完整 OS/Docker-in-VM 的隔离任务 |

#### 强制启用 KVM 硬件虚拟化（`MicroVm`）的红线规则

在多租户生产环境中，只要满足以下**任意一条**，平台侧必须在 API 网关 / IAM 策略层拒绝 `Container` / `FnCall` 请求，强制路由至启用了 `--firecracker-jailer-mode required` 的 **`MicroVm`**：
1. **不可信代码来源**：执行来自外部终端用户、AI/LLM 自动生成、或未经审计的第三方依赖（`pip`/`npm`/`cargo` install 任意包）与原生二进制 ELF。
2. **多租户混部**：不同安全域/客户组织共享同一台物理 Edge 节点。
3. **高敏感数据处理**：沙箱内处理受监管 PII/金融凭证，需要避免同机侧信道或共享宿主内核 CVE 波及（并配合 `QoSClass::LS` 启用 `PR_SCHED_CORE` SMT 核隔离）。
4. **需要沙箱内高权限操作**：任务需要沙箱内使用 `mount`、`iptables`、Docker 守护进程或自定义内核参数（严禁放宽 Container 的 Seccomp/AppArmor，必须切换至 `MicroVm` 或受控 `FullVm`）。

---

### 3.2 纵深防御机制与生产合规巡检清单

运维与安全团队应按以下 6 个防线维度建立周期性无损巡检基线（所有检查均与 `crates/stratabox-sandbox` / `crates/stratabox-agent` 实现逐一对应）：

#### 防线 1：控制面隐匿通道与反窃听（`container/`, `aether/`, `chronus/`, `reaper.rs`）

- **源码机制**：
  - 宿主在 `SYS_clone` 前创建 `host_runtime_dir`（权限 `0700`，`container/`）并绑定 `aether.sock`（权限 `0600`）和 `aether.log`（FD 1/2）；将监听 socket 重定位至 **FD 3**（仅对 FD 3 清除 `FD_CLOEXEC`），调用 `close_range(6, u32::MAX, 0)`，随后执行 `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)`（`container/`），彻底将 `host_runtime_dir/aether.sock` 脱离沙箱挂载树。
  - PID 1 成为僵尸收割进程并立即关闭自身 FD 3，fork PID 2 运行 `/.stratabox/bin/stratabox-agent aether --listen-fd 3 --reaper --init-user <user>`（`container/`）。
  - `aether` 与 `chronus` 启动后立即调用 `prctl(PR_SET_DUMPABLE, 0)`（`reaper.rs`、`chronus/`），阻止沙箱内即使为 `uid=0`（已无 `CAP_SYS_PTRACE`）的用户进程读取 `/proc/2/fd/*` 或窃取 socket。
  - `aether ↔ chronus` 采用匿名 `socketpair(AF_UNIX, SOCK_STREAM, SOCK_CLOEXEC)`，复制至 `>= 16` 的 FD 经 `--ipc-fd` 传递；`chronus` 在 `exec` 用户命令前的 `pre_exec_setup` 执行 `setpgid(0, 0)`、`close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)`（仅放行 `>= 32` 的可选 `state_fd`）并仅对用户子进程恢复 `PR_SET_DUMPABLE = 1`（`chronus/`）。
  - `/.stratabox` 挂载为只读 `tmpfs`（`MS_RDONLY | MS_NOSUID | MS_NODEV`），内含只读绑定挂载的 `/.stratabox/bin/{stratabox-agent,bash,sh}`，防止租户篡改 `/bin/bash` 劫持执行；命令输出受 `DEFAULT_MAX_STDOUT_BYTES`（`16 MiB`）硬限流防内存打爆。
- **生产巡检项**：
  1. 宿主机抽查运行中容器的 `host_runtime_dir` 权限为 `0700`，`aether.sock` 权限为 `0600`；
  2. 检查沙箱内 PID 2（`aether`）的 `/proc/<host_pid>/status` 中 `Dumpable` / `Seccomp` 及 `CapEff`：确认不存在 `CAP_SYS_PTRACE` 且 `Seccomp: 2`；
  3. 确认容器内无法看到 `aether.sock` 或修改 `/.stratabox/bin/bash`。

#### 防线 2：`pivot_root` 与 `/proc`、`/sys`、`/etc` 掩蔽（`container/`, `seccomp/`）

- **源码机制**：
  - 掩蔽 **23 个去重 `/proc` 敏感路径**（`MASKED_PROC_PATHS` 8 项 + `EXTRA_MASKED_PROC_PATHS` 23 项并集：`/proc/kcore`、`/proc/kpagecgroup`、`/proc/kpageflags`、`/proc/kpagecount`、`/proc/kallsyms`、`/proc/keys`、`/proc/key-users`、`/proc/timer_list`、`/proc/sysrq-trigger`、`/proc/kmsg`、`/proc/sched_debug`、`/proc/pagetypeinfo`、`/proc/slabinfo`、`/proc/vmallocinfo`、`/proc/iomem`、`/proc/ioports`、`/proc/acpi`、`/proc/scsi`、`/proc/asound`、`/proc/bus`、`/proc/fs`、`/proc/irq`、`/proc/driver`），以只读空文件/空 tmpfs 绑定覆盖，避免沙箱内 `grep -rn x /proc` 卡死或泄漏内核物理页/cgroup 信息。
  - `/sys` 整体只读挂载并额外掩蔽 **6 个高危子目录**（`EXTRA_MASKED_SYS_PATHS`：`/sys/firmware`、`/sys/kernel/security`、`/sys/kernel/debug`、`/sys/kernel/tracing`、`/sys/fs/bpf`、`/sys/fs/pstore`）。
  - 当 bare rootfs 回退绑定宿主机 `/etc` 时，掩蔽 `/etc/shadow` 与 `/etc/gshadow`（`EXTRA_MASKED_ETC_PATHS`）。
- **生产巡检项**：
  - 定期在金丝雀沙箱内验证 `wc -c < /proc/kpagecgroup` 返回 `0`、`/sys/fs/bpf` 与 `/sys/kernel/debug` 内容为空且写入报错 `EROFS`/`EACCES`。

#### 防线 3：Capabilities、AppArmor、Landlock ABI v8 与 Seccomp-BPF（`seccomp/`）

- **源码机制**：
  - **Capabilities**：清空 Ambient，并从 `CapBnd`/`CapEff`/`CapPrm`/`CapInh` 剥离 15 项高危能力（`DROPPED_CAPABILITIES`：`CAP_SYS_ADMIN`、`CAP_SYS_MODULE`、`CAP_SYS_RAWIO`、`CAP_SYS_PTRACE`、`CAP_SYS_BOOT`、`CAP_SYS_TIME`、`CAP_MKNOD`、`CAP_AUDIT_CONTROL`、`CAP_AUDIT_READ`、`CAP_NET_ADMIN`、`CAP_BPF`、`CAP_PERFMON`、`CAP_MAC_ADMIN`、`CAP_MAC_OVERRIDE`、`CAP_SYSLOG`）。
    - *运维审计注意*：`CAP_NET_RAW`、`CAP_SYS_RESOURCE`、`CAP_DAC_OVERRIDE` 当前仍保留在容器 `uid=0` 集合中（见 **`[Gap - P1-3]`**），需通过网络隔离与 cgroup 限额补位。
  - **AppArmor**：强制转换至 `stratabox-sandbox`（`flags=(attach_disconnected,mediate_deleted)`），阻断 `userns`、`mount`、`umount`、`pivot_root`、`/proc/*/pagemap`、`/proc/*/mem`、`/**/aether.{sock,log}`、`/**/chronus.{sock,log}` 等。
  - **Landlock ABI v8**：启用全部 16 位文件系统访问掩码（`LANDLOCK_ALL_FS_V8`）及 ABI v6+ 域隔离（`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL`）；Container 根路径授予 `LANDLOCK_RW_WORKSPACE_RIGHTS`（显式剔除 `MAKE_CHAR`、`MAKE_BLOCK`、`IOCTL_DEV`）；FnCall 将 `/`、`/bin`、`/usr`、`/etc`、`/.stratabox` 锁死为 `LANDLOCK_RO_EXEC_DIR_RIGHTS`。
  - **Seccomp-BPF（`x86_64` & `aarch64` 双架构 Denylist）**：按架构精确校验 `AUDIT_ARCH_X86_64`（封杀 x32 ABI `nr >= 0x40000000`）或 `AUDIT_ARCH_AARCH64`（`DENIED_SYSCALLS_X86_64` 与 `DENIED_SYSCALLS_AARCH64`），对高危系统调用无条件返回 `EPERM`（含 `mount`、`umount2`、`pivot_root`、`open_tree`/`move_mount`/`fsopen`/`fsconfig`/`fsmount`/`fspick`/`mount_setattr` 新挂载 API、`unshare`、`setns`、`bpf`、`perf_event_open`、`init_module`/`finit_module`/`delete_module`、`kexec_load`/`kexec_file_load`、`open_by_handle_at`、`pidfd_getfd`、`process_vm_readv`/`process_vm_writev`、`swapon`/`swapoff`、`quotactl`、`acct`、`reboot`）；并对 **`SYS_ioctl`** 检查 `arg1` 低 32 位与低 16 位，精准阻断 **`XFS_IOC_SWAPEXT`（`0x586d` / `_IOWR('X', 109, struct xfs_swapext)`）** 防文件 extent 置换作弊（reward-hacking）。
    - *运维审计注意*：Denylist 尚未封禁 `io_uring_setup`、`userfaultfd`、`keyctl`/`add_key`、`ptrace`（见 **`[Gap - P1-3]`**）。

#### 防线 4：Firecracker `jailer` 强隔离运行时核验（`jailer/`）

StrataBox 内置 `inspect_process_jail_security(pid)` 验证器；生产宿主机巡检必须对所有存活 `firecracker` 进程验证以下 6 项不变量：
1. **非特权身份**：`/proc/<pid>/status` 中 `Uid` 与 `Gid` 四元组全部等于配置的非特权 ID（默认 `65534`），**绝不允许为 `0`**；
2. **零有效能力**：`CapEff: 0000000000000000` 且 `CapPrm: 0000000000000000`；
3. **全线程 Seccomp 过滤**：遍历 `/proc/<pid>/task/*/status`，**所有线程**均须满足 `Seccomp: 2`（拒绝 `--no-seccomp`）；
4. **独立 `pivot_root` 禁闭**：`stat -c '%d:%i' /proc/<pid>/root` 必须与宿主机 `/` 的 `dev:ino` 不同，且 `/proc/<pid>/ns/mnt` 不同于 PID 1；
5. **最小化设备暴露**：chroot `root/dev/` 下仅允许 `/dev/kvm`、`/dev/net/tun`（经 `TUNSETOWNER`/`TUNSETGROUP` 赋权）、`/dev/urandom`；
6. **硬链接页缓存共享验证**：只读 EROFS pmem 层硬链接进 jail 后与宿主机层文件 `inode` 一致（保证跨 MicroVM 100% `MAP_SHARED` 页缓存复用）。

#### 防线 5：纯 Rust Netlink、全局单对 Cgroup v2 eBPF 防火墙与 L7 Time-Machine 防污染网关（`network/`, `time_machine/`）

- **网络隔离与防污染架构**：
  - 沙箱子网统一分配自 `10.233.0.0/16` 的 `/30` 点对点网段（Container 为 `dv<pid%1000>_<seq>` veth，完全通过纯 Rust `AF_NETLINK (NETLINK_ROUTE)` 套接字配置 veth/IP/路由，零 `ip` 子进程开销；VM 为 `dt<pid%1000>_<seq>` TAP），由宿主机单次引导的 `table ip stratabox_nat`（`priority -20`，零每容器 `nft` 子进程）执行出向 masquerade。
  - **Container 全局单对 Cgroup v2 eBPF**：每台 Edge 节点仅加载 **1 对全局 cgroup v2 eBPF 程序**（`connect4`/`connect6` + `udp4`/`udp6`），通过 `bpf_get_current_cgroup_id()` 索引 `BPF_MAP_TYPE_HASH_OF_MAPS` 查找每沙箱独立的 `LPM_TRIE` 内部表（实现零每沙箱 `BPF_PROG_LOAD` 系统调用，内置 `PROTECTED_DENY_CIDRS_V4` 阻断 `169.254.0.0/16` IMDS / `10.233.0.0/16` 兄弟沙箱 / RFC1918，并防止 `::ffff:a.b.c.d` IPv4-mapped IPv6 绕过），叠加沙箱 netns 内防火墙纵深防护。
  - **L7 Time-Machine 防污染代理网关（`knowledge_cutoff` & `blocked_repos`）**：针对 RL/SWE 评测防测试集答案穿越，当请求指定 `knowledge_cutoff`（ISO-8601）或 `blocked_repos` 时，Edge 将沙箱出向流量强制收敛至本机 L7 Time-Machine 网关并注入一次性能力 Token，按时间戳过滤晚于截止时间的 PyPI（PEP 691 JSON + PEP 503 HTML）与 npm packument 版本（自动回滚 `dist-tags.latest`），并跨 HTTP / HTTPS `CONNECT`（含 TLS SNI 嗅探）精准拦截目标 Git 仓库、API 与归档下载。
  - **MicroVM / FullVM**：宿主机按 TAP 创建独立 `table inet stratabox_vm_<tap>`（`priority -10`），在 `input` 链封堵 Guest→Host 访问（仅放行显式 `host_ip/32` 规则），在 `forward` 链按逐包匹配规则（**刻意不放行全局 `ct state established`**，使 `PATCH /v1/sandboxes/{id}/network_rules` 吊销规则后立即切断现存 TCP 长连接，且在 `Paused` 状态亦可热更新）。
  - **DNS 解析行为**：`resolve_default_dns_servers` 按 `请求指定 → /run/systemd/resolve/resolv.conf → /etc/resolv.conf → ["1.1.1.1", "8.8.8.8"]` 顺序选择；当且仅当存在非空出向白名单时自动放行上游 DNS UDP+TCP `:53`（无网络模式 `NO_NETWORK` 零 DNS 规则）。
- **生产强加固要求（弥补源码缺口）**：
  1. **防云元数据 `169.254.169.254` SSRF 与容器间横向移动**：必须部署第 2.3 节的宿主机 `table inet stratabox_host_guard`（`priority -30`）；严禁无防护直接放开 `0.0.0.0/0`！
  2. **防 DNS 隧道数据外泄**：生产 Edge 节点不得让沙箱直连公网 `1.1.1.1`/`8.8.8.8`（否则开启任意出网规则即自动放行 `:53`，可被用于 DNS Tunneling 外泄数据，见 **`[Gap - P1-6]`**）。应将宿主机 `/etc/resolv.conf` 或沙箱 DNS 指向内部**受控过滤 DNS（如 CoreDNS + RPZ / 仅解析允许域名 + 查询速率限制 + 查询日志审计）**，并在 `stratabox_host_guard` 中仅放行指向该内部 DNS 代理的 `:53` 流量。
  3. **长生命周期沙箱 CDN IP 漂移管控**：`ServiceEndpointRegistry` 仅在编译规则时解析域名（60s TTL 缓存），不会后台自动刷新已下发的 `nftables`/eBPF 规则；生产中对接入公网 CDN 域名的长期沙箱建议走固定出口正向代理（HTTP/CONNECT Proxy）配合 `--service-rule` 静态内网 IP 管控。

#### 防线 6：生产无损安全巡检脚本与红队回归验证

以下只读脚本可集成至监控定时任务（只读不干扰任何在线沙箱）：

```bash
#!/usr/bin/env bash
# /usr/local/libexec/stratabox-sec-audit.sh (只读无损巡检)
set -euo pipefail
FAIL=0

echo "=== [1] Host Sysctl & LSM Guard ==="
for kv in \
  "kernel.apparmor_restrict_unprivileged_userns=1" \
  "vm.unprivileged_userfaultfd=0" \
  "kernel.unprivileged_bpf_disabled=1" \
  "kernel.kptr_restrict=2"; do
    k="${kv%%=*}"; expect="${kv#*=}"
    got="$(sysctl -n "$k" 2>/dev/null || echo missing)"
    [ "$got" = "$expect" ] || { echo "FAIL: $k=$got (expect $expect)"; FAIL=$((FAIL+1)); }
done
grep -qE '^stratabox-sandbox \(enforce\)' /sys/kernel/security/apparmor/profiles \
    || { echo "FAIL: AppArmor profile stratabox-sandbox not enforced"; FAIL=$((FAIL+1)); }

echo "=== [2] Host SSRF / Metadata Guard Table ==="
nft list table inet stratabox_host_guard >/dev/null 2>&1 \
    || { echo "FAIL: nftables table inet stratabox_host_guard missing!"; FAIL=$((FAIL+1)); }

echo "=== [3] Firecracker Jailer Runtime Verification ==="
HOST_ROOT_ID="$(stat -c '%d:%i' /)"
for pid in $(pgrep -x firecracker || true); do
    [ -r "/proc/${pid}/status" ] || continue
    uid_line="$(awk '/^Uid:/{print $2,$3,$4,$5}' "/proc/${pid}/status")"
    cap_eff="$(awk '/^CapEff:/{print $2}' "/proc/${pid}/status")"
    proc_root_id="$(stat -c '%d:%i' "/proc/${pid}/root" 2>/dev/null || echo unknown)"
    if echo "${uid_line}" | grep -qw "0"; then
        echo "FAIL: Firecracker PID ${pid} running as UID 0 (unjailed)! Uid=${uid_line}"
        FAIL=$((FAIL+1))
    fi
    if [ "${cap_eff}" != "0000000000000000" ]; then
        echo "FAIL: Firecracker PID ${pid} retains capabilities: CapEff=${cap_eff}"
        FAIL=$((FAIL+1))
    fi
    if [ "${proc_root_id}" = "${HOST_ROOT_ID}" ]; then
        echo "FAIL: Firecracker PID ${pid} shares host / rootfs (no pivot_root)!"
        FAIL=$((FAIL+1))
    fi
    for tstatus in /proc/${pid}/task/*/status; do
        sc="$(awk '/^Seccomp:/{print $2}' "${tstatus}" 2>/dev/null || echo 0)"
        if [ "${sc}" != "2" ]; then
            echo "FAIL: Firecracker PID ${pid} thread ${tstatus} Seccomp=${sc} (expect 2)"
            FAIL=$((FAIL+1))
        fi
    done
done

echo "=== [4] Unsanctioned Root QEMU Alert ==="
for pid in $(pgrep -x qemu-system-x86_64 || true); do
    echo "WARN: FullVm QEMU PID ${pid} running as $(ps -o user= -p "${pid}" 2>/dev/null || echo exited) (audit vm_image source per Gap P0-3/P0-6)"
done

echo "=== [5] Orphan Resource Check ==="
/usr/local/bin/stratabox doctor --json | jq -r '.checks[] | select(.name == "orphan_resources") | "\(.status): \(.message)"'

[ "${FAIL}" -eq 0 ] && echo "AUDIT PASS" || { echo "AUDIT FAILED (${FAIL} violations)"; exit 1; }
```

- **预发/灰度环境红队回归**：每次升级宿主机内核、AppArmor 或 StrataBox 版本前，必须在隔离测试节点运行仓库内置红队 E2E 测试套件（`tests/e2e/`）：
  - `test_07_red_team_security_checks`：自动验证全部 6 项红队攻防（隐匿通道 `aether.sock` 不可见/不可连、`/proc/kpagecgroup` 读 0 字节、Seccomp 阻断 `mount`/`unshare`/`XFS_IOC_SWAPEXT`、`/.stratabox/bin/bash` 防篡改、16 MiB 输出防打爆、Landlock/AppArmor 阻断）；
  - `test_03_real_firecracker_microvm_and_qemu_fullvm_lifecycle`：验证 Firecracker `jailer` UID/CapEff/Seccomp/pivot_root 与 `pause`/`resume` 快照隔离。

---

### 3.3 密钥/Token 轮换、宿主机审计（`auditd`）与安全响应流程

#### A. 密钥与 IAM Token 管理与轮换策略

**当前实现机制（`crates/stratabox-control/src/iam/`、`crates/stratabox-edge/src/router/`）**：
- `IamService` 对 Token 计算 SHA-256 哈希后在内存 `DashMap` 执行常量时间比对，并默认开启**零配置嵌入式 SQLite WAL 直写持久化**（`src/iam/sqlite_store`，通过 `STRATABOX_IAM_DB_PATH` 配置，默认 `{state_dir}/iam.sqlite3`），单节点重启后自动完整恢复层次化 Project、配额与已签发 Token；数据面直连提供短时效 **HMAC-SHA256 Transfer Ticket**（`ticket.rs`）；
- **当前生产安全注意点**：
  1. 单机 SQLite WAL 已解决单节点重启持久化；跨机多副本双活共享数据库、**显式 `DELETE /v1/iam/tokens/{id}` 吊销接口与 Root Token 热轮换接口**属于规模化演进项 **`[Gap - P1]`**；
  2. Edge `/v1/edge/*` 管理口（除校验 `x-stratabox-transfer-ticket` 的数据面直连流外）默认明文 HTTP **`[Gap - P0-1]`**；
  3. `--root-token` 开发默认值硬编码为 `"stratabox-root-token"`（`crates/stratabox-proto/src/constants.rs`）。

**当前生产运维规程**：
1. **严禁使用默认 Root Token**：首次部署必须生成 `>= 256-bit` 随机高熵密钥（`openssl rand -hex 32`）写入 `/etc/stratabox/control.env`（`0600`），并经由 Vault / KMS 注入，严禁进入 Git 或明文日志。
2. **强制短生命周期租户 Token（Short-lived TTL）**：在显式吊销 API 落地前，所有租户 Token 建议通过 `POST /v1/iam/tokens` 设置短 `ttl_secs`（生产建议 **1800s~3600s**），由上层网关/STS 服务按需换发，从根源压缩凭证泄露窗口。
3. **Root Token 轮换 SOP（蓝绿滚动）**：
   - 生成新 Root Token 并下发至备控制面实例（或反向代理外置 OIDC/mTLS 鉴权层）；
   - 将网关流量切换至新实例并下线旧实例（待已签发短周期 Token 自然过期或配合网关黑名单立即拦截）；
   - 多活演进补齐共享 PG HA 与显式 Token 吊销列表（`[Gap - P1]`）。
4. **控制面 ↔ Edge 传输加密与鉴权过渡方案**：
   - 在代码落地原生 mTLS 前，通过 **WireGuard / IPsec 专网隧道** 或每台 Edge 本地 **Envoy/Nginx mTLS sidecar**（`stratabox-daemon edge --listen 127.0.0.1:19001`，由 sidecar 监听内网端口并校验 Control Plane 客户端证书）封堵 `/v1/edge/*` 未授权访问。

#### B. 宿主机安全审计规则（`/etc/audit/rules.d/60-stratabox.rules`）

```audit
## /etc/audit/rules.d/60-stratabox.rules
## Load via: augenrules --load

# 1. 监控 StrataBox 关键二进制、配置与虚拟化制品完整性变更
-w /usr/local/bin/stratabox -p wa -k stratabox_bin
-w /usr/local/bin/stratabox-daemon -p wa -k stratabox_bin
-w /usr/local/bin/stratabox-agent -p wa -k stratabox_bin
-w /usr/local/bin/firecracker -p wa -k stratabox_vmm
-w /var/lib/stratabox/firecracker/ -p wa -k stratabox_vmm
-w /etc/stratabox/ -p rwxa -k stratabox_conf

# 2. 监控 AppArmor 策略、nftables 防火墙与 sysctl 基线篡改
-w /etc/apparmor.d/stratabox-sandbox -p wa -k stratabox_mac
-w /usr/sbin/apparmor_parser -p x -k stratabox_mac
-w /etc/nftables.d/stratabox-host-guard.nft -p wa -k stratabox_fw
-w /etc/sysctl.d/99-stratabox-edge.conf -p wa -k stratabox_sysctl

# 3. 审计可疑内核模块加载与提权尝试（结合 Seccomp/AppArmor 告警日志）
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k stratabox_kmod
-a always,exit -F arch=b64 -S kexec_load,kexec_file_load -k stratabox_kexec
-a always,exit -F arch=b64 -S bpf -F auid!=4294967295 -k stratabox_bpf_user

# 4. 审计 Firecracker / QEMU 异常启动（用于追踪非 jailer 或 FullVm 路径挂载）
-a always,exit -F arch=b64 -S execve -F path=/usr/bin/qemu-system-x86_64 -k stratabox_qemu_exec
-a always,exit -F arch=b64 -S execve -F path=/var/lib/stratabox/firecracker/jailer -k stratabox_jailer_exec
```

同时需将宿主机 `journald` 中的 `audit`（AppArmor `DENIED` 与 Seccomp `type=SECCOMP` 记录）、`stratabox-edge`、`stratabox-control` 日志实时采集至中心 SIEM，对以下事件配置 **P0 实时告警**：
- `audit: type=1400 ... apparmor="DENIED" ... profile="stratabox-sandbox"` 高频触发（逃逸探测信号）；
- `audit: type=1326 ... syscall=16`（尝试 `XFS_IOC_SWAPEXT` 等被拦截系统调用）；
- `nftables` `stratabox_host_guard` 丢包计数器非零增长（沙箱尝试访问 `169.254.169.254` 或横向探测）。

#### C. 安全事件应急响应与漏洞处置流程（对接 `SECURITY.md`）

1. **逃逸/异常入侵止血 SOP（宿主机运维 5 分钟响应）**：
   - **Step 1 — 断网隔离**：优先通过控制面 API 将涉事沙箱网络策略更新为空白名单（`PATCH /v1/sandboxes/{id}/network_rules`，请求体 `{"network_rules": {}, "custom_network_allowlist": []}`，定义见 `crates/stratabox-proto/src/routes.rs` 与 `models/`），秒级切断出向及现存 TCP 流，避免触发销毁丢失现场。
   - **Step 2 — 冻结取证**：若怀疑沙箱逃逸或恶意挖矿/扫描，优先执行 `POST /v1/sandboxes/{id}/pause` 或向对应叶子 cgroup 写入 `echo 1 > /sys/fs/cgroup/stratabox-.../<sandbox>/cgroup.freeze` 冻结全部进程；保留 `/proc/<pid>/status`、`/var/log/audit/audit.log`、宿主 `dmesg` 及只读层/upperdir 镜像哈希。
   - **Step 3 — 原子清场与节点摘除**：取证完毕后通过 `DELETE /v1/sandboxes/{id}` 销毁（内部执行 `cgroup.kill = 1` 原子击杀）；如怀疑发生宿主内核级逃逸，**立即从控制面摘除该 Edge 节点，禁止新调度，迁移/重建整机 OS 后方可重新入池**。
2. **漏洞上报与协同修复（严格遵循仓库 [`SECURITY.md`](../../SECURITY.md)）**：
   - **严禁**在公开 GitHub Issue 中披露沙箱逃逸、权限提升、控制面越权、内存损坏或网络隔离绕过漏洞；
   - 通过 **GitHub Private Vulnerability Reporting** 或发送加密邮件至 **`openstrata@gmail.com`** 秘密上报（包含复现步骤、PoC、受影响后端 `FnCall`/`Container`/`MicroVm`/`FullVm`、内核/Firecracker/QEMU 版本与危害评估）；
   - 项目安全团队承诺 **48 小时内确认受理**，随后进入分级评估、私密补丁验证与协调披露（Coordinated Disclosure）；
   - 宿主机高危 CVE（如 Linux Kernel / KVM / Firecracker / QEMU / AppArmor / musl 漏洞）须纳入平台补丁 SLO：**Critical 24h 内灰度验证并滚动排水升级 Edge 节点，High 72h 内完成，Medium 14d 内完成**。

---

## 4. 安全与宿主机运行时生产 Gap 清单

以下汇总多租户生产环境下的安全与宿主机运行时演进项，按风险优先级分为 `P0`（上线关键项）、`P1`（规模化与合规必需）、`P2`（高阶演进）。

### 4.1 `[Gap - P0]` 上线阻断级安全缺口（多租户生产前必须修复或强隔离缓解）

| 编号 | 级别 | 缺口描述与涉及模块 | 安全与稳定性风险 | 上线前运维缓解措施 | 目标工程修复方向 |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **P0-1** | `[Ticket 已内置 / P0]` | **Edge `/v1/edge/*` 管理口明文 HTTP（大文件直连已内置 HMAC-SHA256 Transfer Ticket）**<br/>`crates/stratabox-edge/src/{router/,ticket.rs}` | 管理接口需防止未授权主机直接调用；大文件直连 `/files/raw` 与 `/files/tar_stream` 已通过 `x-stratabox-transfer-ticket` 做短时效 HMAC 鉴权 | Edge 仅监听 `127.0.0.1:19001`，前置 WireGuard 隧道 + Envoy/Nginx Sidecar（`:19080`）仅信任 Control Plane；搭配宿主机 `stratabox_host_guard` `input` 链封锁 `{22,18080,19001,19080,19443}` | 在 `stratabox-edge` 与 `stratabox-control` 间内置原生双向 TLS（mTLS，如 `:19443`） |
| **P0-2** | `[SQLite WAL 已内置 / 多活 P1]` | **IAM 单机嵌入式 SQLite WAL 已内置；默认口令替换、密钥文件读取与 Token 吊销 API 待扩展**<br/>`crates/stratabox-control/src/iam/`, `ops_cli/` | 单节点重启通过 `STRATABOX_IAM_DB_PATH` 自动恢复项目树与 Token；跨节点双活与即时吊销需扩展共享存储与吊销接口 | 强制随机 256-bit Root Token、`/proc` 挂载 `hidepid=2`、所有签发 Token 强制短 TTL（`<= 1h`）、对外由 API 网关统一 TLS + 黑名单拦截 | 扩展多活共享 PostgreSQL HA、新增 `DELETE /v1/iam/tokens/{id}` 与双密钥 Root 轮换、支持密钥文件读取 |
| **P0-3** | `[当前已内置]` | **`FullVm` 宿主磁盘镜像白名单校验与强制 CoW `qcow2` 隔离已内置**<br/>`crates/stratabox-sandbox/src/vm/` | 已移除宿主盘直写旁路，默认通过 `STRATABOX_VM_IMAGE_ALLOWLIST_DIRS`（空则全拒）+ `canonicalize()` 软链逃逸校验 + `S_IFREG`/魔数校验拦截未授权路径 | 仅在隔离专有池按需配置白名单目录 | 配合 `P0-6` QEMU 进程沙箱化后开放受控多租户 `FullVm` |
| **P0-4** | `[当前已内置]` | **全局单对 Cgroup v2 eBPF（`connect4`/`connect6` + `udp4`/`udp6`）默认阻断 IMDS / RFC1918 / `10.233.0.0/16` 兄弟沙箱及 L7 Time-Machine 防污染已内置**<br/>`crates/stratabox-sandbox/src/network/`, `stratabox-edge/src/time_machine/` | 内置 `PROTECTED_DENY_CIDRS_V4` + `BPF_MAP_TYPE_HASH_OF_MAPS` (`LPM_TRIE`) + `::ffff:a.b.c.d` 防绕过与 L7 Time-Machine（`knowledge_cutoff` & `blocked_repos`） | 同时保持第 2.3 节 `/etc/nftables.d/stratabox-host-guard.nft`（`priority -30`）双保险 | 持续扩展 eBPF 拦截审计计数 |
| **P0-5** | `[钳制已内置 / Phase 2 UserNS]` | **`STRATABOX_PIDS_MAX` 硬钳制与越权环境变量清洗已内置；Container / FnCall `CLONE_NEWUSER` 规划演进**<br/>`crates/stratabox-sandbox/src/container/`, `fncall/` | `clamp_sandbox_pids_max`/`clamp_fncall_pids_max` 与 `sanitize_{container,fncall}_tenant_env` 已内置；沙箱内 `uid=0` 仍需 `MicroVm` 隔离不可信负载 | 不可信工作负载强制走 `MicroVm` | 为 Container/FnCall 落地 `CLONE_NEWUSER` 独立 UID 映射（ID-mapped mounts） |
| **P0-6** | `[Gap - P0]` | **QEMU `FullVm` 以 `root` 无沙箱运行（无 `jailer`、无 `-runas`、无 `-chroot`、无 `-sandbox on`）**<br/>`crates/stratabox-sandbox/src/vm/` | 一旦 QEMU 设备模拟层（virtio/PCI/QMP）出现漏洞，攻击者直接获得宿主机 `uid=0` 完整权限，且 QMP socket 未显式设 `0600` | 生产仅在隔离专有池向内部受信任镜像开放 `FullVm`，并通过 `auditd` 监控所有 `qemu-system-{x86_64,aarch64}` 启动参数 | 为 QEMU 启用 `-runas <per-vm-uid>`、`-chroot`、`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`、独立 AppArmor profile 及 QMP `0600` |
| **P0-7** | `[Gap - P0]` | **Firecracker 默认 `JailerMode::Auto` 静默降级，且所有 MicroVM 共享单一 `65534:65534` UID/GID**<br/>`crates/stratabox-sandbox/src/jailer/` | (1) 若宿主机误删 `jailer`，`Auto` 模式会静默退回 `root` 无禁闭启动 Firecracker；(2) 所有 MicroVM 进程同属 `uid=65534` 且 `new_pid_ns=false`，若一 VM 突破 Firecracker 进程层，可向同机其他 `65534` MicroVM 发送信号或尝试 ptrace | `edge.env` 强制配置 `--firecracker-jailer-mode required`；开启 `kernel.yama.ptrace_scope=1` 与 `/proc` `hidepid=2` | 生产默认改为 `Required`；在 `jailer/` 实现每沙箱独立 UID/GID 池（如 `100000..165535`）动态分配，彻底隔离跨 VM 宿主进程归属 |
| **P0-8** | `[当前已内置]` | **Container `LocalExt4` `upperdir` 磁盘空间与 inode 硬配额已内置（XFS `pquota` + loopback ext4 自动回退）**<br/>`crates/stratabox-storage/src/{quota/,provider/}` | 已通过 `ProjectIdPool` + `FS_XFLAG_PROJINHERIT` + `quotactl`（或 loopback ext4 自动回退）严格执行 `scratch_quota_mb` 容量与 inode 硬限额 | 生产挂载独立 XFS `pquota,ftype=1` NVMe 卷运行零开销原生配额模式 | 已闭环 |

### 4.2 `[Gap - P1]` 规模化运维与安全合规必需补齐项

| 编号 | 级别 | 缺口描述与涉及模块 | 风险影响 | 运维缓解措施 | 目标工程修复方向 |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **P1-1** | `[Gap - P1]` | **Edge Daemon 整体以 `root` 身份运行（无特权助手拆分）**<br/>`crates/stratabox-daemon/src/node/` | HTTP 解析、JSON 反序列化、Tar/OCI 解析与特权挂载/eBPF 运行在同一 `root` 地址空间，扩大了控制面/数据面 RCE 爆炸半径 | `systemd` 配置最小化 `CapabilityBoundingSet`（剥离 `SYS_MODULE`/`SYS_RAWIO`/`SYS_TIME`/`SYS_BOOT`）与前置鉴权代理 | 拆分无特权 HTTP/API 进程与受限特权 helper（或按需拉起专用特权执行器） |
| **P1-2** | `[Gap - P1]` | **缺少 cgroup v2 `io.max` IOPS/BPS 块设备限流**<br/>`crates/stratabox-sandbox/src/cgroup/` | `cgroup/` 虽启用 `+io` 控制器但未向叶子 cgroup 写入 `io.max`，单租户高并发随机刷盘可打满 NVMe IOPS 导致同机噪音邻居抖动 | 采用独立 NVMe 卷隔离工作盘与系统盘，结合宿主机块设备 I/O 延迟告警及时驱逐异常沙箱 | 在 `cgroup/` 自动探测工作盘主次设备号并写入每沙箱 `io.max`（`rbps`/`wbps`/`riops`/`wiops`）限额 |
| **P1-3** | `[Gap - P1]` | **Container Seccomp 为 Denylist，未阻断 `io_uring_setup`、`userfaultfd`、`keyctl`、`ptrace`；保留 `CAP_NET_RAW`/`CAP_SYS_RESOURCE`；AppArmor 显式 `allow io_uring,` / `allow ptrace,`**<br/>`crates/stratabox-sandbox/src/seccomp/` | `io_uring` 与 `keyctl` 是近年来 Linux 内核提权 CVE 高发面；`CAP_NET_RAW` 允许在容器内构造原始数据包（ARP/ICMP 伪造） | 不可信负载强制切 `MicroVm`；宿主机设置 `vm.unprivileged_userfaultfd=0` | 在 `DENIED_SYSCALLS_{X86_64,AARCH64}` 新增 `io_uring_setup/enter/register`、`userfaultfd`、`keyctl`/`add_key`/`request_key`、`ptrace`；剥离 `CAP_NET_RAW`/`CAP_SYS_RESOURCE`；收紧 AppArmor 移除 `allow io_uring,` 与 `allow ptrace,` |
| **P1-4** | `[Gap - P1]` | **Guest 内核启动参数含 `nokaslr`，且缺少自动化 Guest 内核 / Firecracker / 镜像补丁流水线**<br/>`crates/stratabox-sandbox/src/firecracker/`, `vm/` | `nokaslr` 降低 Guest 内部内核利用门槛；静态拷贝的 `vmlinux`/`modules/*.ko`/`jailer` 难以追踪 CVE 版本与灰度回滚 | 通过制品库统一签名管理 `var/firecracker/` 与 `SHA256SUMS`，按月及高危 CVE 触发滚动排水更新 | 将 `nokaslr` 改为仅限 bench 模式可选（生产默认开启 KASLR）；建立带版本号与签名的 Guest 内核/initramfs 制品自动同步机制 |
| **P1-5** | `[Gap - P1]` | **崩溃后孤儿 `jailer` chroot、孤儿 TAP/veth 及宿主 `table inet stratabox_vm_*` 未纳入自动启动 GC**<br/>`crates/stratabox-storage/src/orphan_gc/`, `doctor/` | Edge 遭 `SIGKILL` 或宿主异常掉电后，`orphan_gc/` 仅自动清理 `stratabox-storage-ext4-*` 与空 cgroup，而残留的 `jailer` chroot 目录、网卡与 nftables 表会持续占用 inode/内核表项 | **`make clean-orphans` 仅查 `/proc/self/mountinfo`，严禁在有活跃 Edge 时运行（仅限停服维护期执行）**；在线运行期请统一使用 Doc 03 的 `stratabox-orphan-gc.sh`（带全 `/proc/*/mountinfo` + `flock` 判据）安全清理无主 `jailer`、`dt*`/`dv*` 与 `stratabox_vm_*` 表 | 扩展 `orphan_gc/`，基于 `flock` 租约与活跃 PID 校验，在 Edge 启动时自动安全回收无主 `jailer` 目录、孤儿 TAP/veth 与 `stratabox_vm_*` nftables 表 |
| **P1-6** | `[Gap - P1]` | **DNS 防隧道缺失 & 域名规则无后台动态刷新**<br/>`crates/stratabox-sandbox/src/network/` | 放行任意出网规则即自动开放到上游 DNS 的 UDP+TCP `:53`，允许 DNS 隧道外泄数据；长跑沙箱访问 CDN 域名因 IP 切换而连接中断 | 强制沙箱走内部过滤 DNS（CoreDNS + RPZ + 审计）并用 `stratabox_host_guard` 限制 `:53` 仅指向该内部 DNS | 支持内置 DNS 透明代理（仅响应白名单域名解析）及后台定时同步动态 IP 到 `CgroupEbpfFirewall` / `nftables` |
| **P1-7** | `[Gap - P1]` | **缺少结构化安全审计日志（IAM 变更、网络策略更新、沙箱创建/销毁/命令审计）**<br/>`crates/stratabox-control`, `crates/stratabox-edge` | 无法满足多租户合规留痕与事后安全溯源要求 | 启用第 3.3 节 `auditd` 规则 + `journald` 全量落盘并对接 SIEM | 在 Control Plane 与 Edge 增加 JSON 结构化安全审计事件流（含 `trace_id`、`project_id`、`token_id`、`sandbox_id`、`backend`、操作类型与结果码） |

### 4.3 `[Gap - P2]` 高阶安全与隔离演进项

| 编号 | 级别 | 缺口描述与涉及模块 | 影响与演进方向 |
| :--- | :---: | :--- | :--- |
| **P2-1** | `[Gap - P2]` | **Firecracker `jailer` `--new-pid-ns`、`--resource-limit fsize` 与 `--cgroup` 原生参数默认未启用**<br/>`crates/stratabox-sandbox/src/jailer/` | 当前因 PID 直接跟踪需求将 `new_pid_ns` 设为 `false`，`fsize_bytes` 默认 `None`，且 cgroup 在进程启动后事后 `attach_pid`（存在极短竞态窗口）。后续应通过 jailer `pid` 文件跟踪支持 `--new-pid-ns`、启用默认 `fsize` 上限并直接传入 `--parent-cgroup`。 |
| **P2-2** | `[Gap - P2]` | **`FnCall` 暖 Python 槽位跨调用进程内状态隔离不足 & 无动态资源配额**<br/>`crates/stratabox-sandbox/src/fncall/` | `WARM_PYTHON_BOOTSTRAP` 仅重置 `os.environ`、`sys.path` 与 `cwd`，未清理 `sys.modules`、全局对象或 C 扩展内存，且固定 `512 MiB`/`2 cores`/`128 pids`。演进方向：为 `FnCall` 增加按 `project_id` 隔离的槽位池（绝不跨租户复用）或调用后 `fork` 子进程执行（CoW 秒级清零内存状态）。 |
| **P2-3** | `[IPv6 eBPF 已内置 / P2]` | **`ublk` 用户态块设备尚未替代 `/dev/fuse` 路径（全局 IPv6 cgroup v2 eBPF `connect6`/`udp6` + `::ffff:a.b.c.d` 防绕过已内置）**<br/>`crates/stratabox-storage/src/fuse_dev/` | IPv4/IPv6 全局单对 cgroup v2 eBPF 钩子已在 `stratabox-sandbox/src/network/ebpf/` 内置；后续可基于宿主机已就绪的 `ublk_drv`（`/dev/ublk-control`）实现零 FUSE 上下文切换的高性能按需块存储路径。 |
| **P2-4** | `[Gap - P2]` | **机密计算（AMD SEV-SNP / Intel TDX）与镜像/制品供应链签名（Sigstore/Cosign + dm-verity）缺失** | 面向金融/政务等极高安全等级租户，可在硬件支持节点引入机密 VM 后端，并对 EROFS 基础镜像、工具层及 `vmlinux` 实施入库签名校验与运行时完整性度量。 |
