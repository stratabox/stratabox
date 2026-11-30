# StrataBox Kubernetes 生产级部署与运维实战指南

> **适用范围**：平台基础设施工程师、Kubernetes 集群管理员（CKA/SRE）、安全架构师  
> **文档定位**：本文档是《StrataBox 生产级运维部署总方案》的第 5 篇专项文档，将 **Kubernetes 专属裸金属节点池（Dedicated Bare-Metal Node Pool）** 确立为与裸金属 `systemd` 并列的一等生产部署路线，完整涵盖与 [`deploy/`](../../deploy/) 目录对齐的容器镜像构建、宿主机基线初始化、K8s 三类镜像存储链路、Kustomize 声明式编排、零中断排空升级与排障 SOP。  
> **参考范围**：涵盖 `crates/stratabox-daemon/src/{ops_cli/,node/,doctor/}`、`crates/stratabox-proto/src/{routes.rs,models/,metrics.rs}`、`crates/stratabox-control/src/{apiserver/,watcher/,metrics.rs}`、`crates/stratabox-edge/src/{router/,metrics/,service/,config.rs,state/,admission.rs}`、`crates/stratabox-sandbox/src/{cgroup/,reclaim/,jailer/,network/,vm/,container/,seccomp/}`、`crates/stratabox-storage/src/quota/` 以及 [`deploy/docker/`](../../deploy/docker/)、[`deploy/k8s/`](../../deploy/k8s/) 清单。

---

## 1. Kubernetes 生产部署架构全景

### 1.1 裸金属 `systemd` vs Kubernetes 专属节点池定位

在 [01-控制面高可用与部署拓扑](01-topology-control-plane.md) §1.3 中，我们深入剖析了把 StrataBox Edge 直接丢进普通共享业务 K8s 集群会引发的 6 类内核级冲突。**这并不代表 Kubernetes 不能承接 StrataBox 生产工作负载**——关键在于采用**“无特权控制面 + Edge 专属裸金属节点池（Dedicated Node Pool）”**分层架构：

- **Control Plane（`stratabox-control` 命名空间）**：纯用户态无特权 Rust HTTP 服务（`IAM` + `Watcher` + `PlacementEngine` + `ApiServer`），严格符合 Kubernetes Pod Security Admission（PSA）`restricted` 安全基线（非 root UID `10001`、只读根文件系统、丢弃 `ALL` Capabilities、`RuntimeDefault` Seccomp），以标准 `Deployment` + `Service` + `Ingress` + `NetworkPolicy` + `PodDisruptionBudget` + `HPA` 运行于通用管控节点。
- **Edge Runtime（`stratabox-edge` 命名空间）**：通过独占节点污点 `stratabox.io/edge=true:NoSchedule` 与池化标签 `stratabox.io/role=edge` + `stratabox.io/pool=container|microvm`，将裸金属计算节点与普通业务 Pod 物理隔离；按 **Container/FnCall 池**（`stratabox-edge-container`）与 **MicroVM 不可信多租户池**（`stratabox-edge-microvm`）独立部署 `DaemonSet`（`updateStrategy.type: OnDelete`），并经 `deploy/k8s/node-prep/` 一次性完成内核模块、sysctl、AppArmor、XFS `pquota`、Kubelet `NodeSwap` 与独立双 `nftables` 分表基线。

> **双路线选型指引**：若平台已围绕 Kubernetes / GitOps（Kustomize / ArgoCD / Flux）、Harbor/ACR/ECR 与 Prometheus Operator 标准化，采用本方案的 **K8s 专属裸金属节点池** 可无缝复用统一镜像仓库、声明式审计与监控告警体系；若追求极致精简故障面（零 kubelet/containerd 依赖），仍可选择 [Doc 01](01-topology-control-plane.md)–[Doc 03](03-storage-image-lifecycle.md) 的裸金属 `systemd` 路线。两条路线共享完全一致的 Rust 制品、内核隔离红线与 3 卷 NVMe 存储契约。

### 1.2 双命名空间生产架构全景图

```mermaid
flowchart TB
    subgraph External["Zone 1: Clients & External Ingress"]
        Client["Python SDK / Harbor / RL Rollout Workers / stratabox CLI"]
        Ingress["Nginx Ingress Controller (TLS 1.3)<br/>• stratabox-control-api: 403 Block /v1/{watcher,placement}/*, /v1/iam/{authorize,internal/*}, /metrics<br/>• stratabox-control-layers-stream: proxy-body-size=0, 660s zero-buffer (/v1/layers/{upload,import_oci})<br/>• stratabox-control-fanout: GET/DELETE rate limit only (POST /v1/sandboxes unlimited)"]
    end

    subgraph NS_Control["Namespace: stratabox-control  (PSA: restricted | UID 10001 | RO RootFS)"]
        CtrlSvc["Service: stratabox-control (ClusterIP :18080, port: http)<br/>Protected by NetworkPolicy: stratabox-control-netpol"]
        CtrlDeploy["Deployment: stratabox-control<br/>stratabox --log-format=json control --listen=0.0.0.0:18080<br/>GET /healthz | GET /metrics | PDB + HPA (Phase 2)"]
        CtrlSecret["Secret: stratabox-control-secrets<br/>Key: STRATABOX_ROOT_TOKEN (>= 256-bit, Vault/ESO)"]
        CtrlDeploy --- CtrlSecret
        CtrlSvc --> CtrlDeploy
    end

    subgraph NS_Edge["Namespace: stratabox-edge  (PSA: privileged | Taint: stratabox.io/edge=true:NoSchedule)"]
        Headless["Headless Service: stratabox-edge-headless<br/>(clusterIP: None, port: edge-gw :19080 -> Prometheus Discovery)"]

        subgraph NodeCtr["Dedicated Bare-Metal Pool A (stratabox.io/role=edge, stratabox.io/pool=container)"]
            subgraph PodCtr["DaemonSet: stratabox-edge-container (hostNetwork + hostPID + OnDelete)"]
                InitCtr["initContainer: preflight<br/>/etc/stratabox/preflight.sh<br/>doctor --json + load split nftables"]
                GwCtr["Sidecar: edge-gateway (nginx:1.27-alpine :19080)<br/>Non-Root UID 101 | 503 Cordon Gate | 660s Upload<br/>preStop: gateway-prestop.sh (hold until :19001 exits)"]
                EdgeCtr["Main: stratabox-edge (127.0.0.1:19001)<br/>edge-entrypoint.sh -> stratabox --log-format=json edge<br/>--work-dir=/var/lib/stratabox/runtime | preStop: prestop-drain.sh"]
                GcCtr["Sidecar: orphan-gc (/etc/stratabox/orphan-gc-loop.sh)<br/>15m zero-FP /proc/*/mountinfo + flock GC | 30s re-register"]
                InitCtr -.->|"Gate PASS"| EdgeCtr
                GwCtr -->|"127.0.0.1:19001"| EdgeCtr
            end
            HostCtr["Host Resources: /sys/fs/cgroup (Bidirectional) | /sys/fs/bpf | /dev<br/>Vol-A /var/lib/stratabox/store | Vol-B runtime (XFS pquota, Bidirectional)<br/>Vol-C NVMe Swap + Kubelet NodeSwap (LimitedSwap)<br/>nftables: stratabox_host_guard (-30) + stratabox_mgmt_guard (0)"]
            PodCtr --- HostCtr
        end

        subgraph NodeUvm["Dedicated Bare-Metal Pool B (stratabox.io/role=edge, stratabox.io/pool=microvm)"]
            subgraph PodUvm["DaemonSet: stratabox-edge-microvm (hostNetwork + hostPID + OnDelete)"]
                InitUvm["initContainer: preflight<br/>Force kvm=PASS, firecracker_microvm=PASS, SUN_LEN<108B"]
                GwUvm["Sidecar: edge-gateway (:19080)<br/>503 Cordon/Drain + gateway-prestop.sh"]
                EdgeUvm["Main: stratabox-edge (127.0.0.1:19001)<br/>--firecracker-jailer-mode=required (UID/GID 65534)<br/>--firecracker-chroot-base=/var/lib/stratabox/store/jl"]
                GcUvm["Sidecar: orphan-gc (15m GC + 30s re-register)"]
                InitUvm -.->|"Gate PASS"| EdgeUvm
                GwUvm -->|"127.0.0.1:19001"| EdgeUvm
            end
            HostUvm["Host Resources: /dev/kvm + /dev/vhost-vsock<br/>/var/lib/stratabox/store/firecracker ({firecracker,jailer,vmlinux,modules/})<br/>Same-FS Hardlink (MAP_SHARED) + SUN_LEN < 108 B"]
            PodUvm --- HostUvm
        end

        Headless -.-> GwCtr
        Headless -.-> GwUvm
    end

    subgraph SharedFS["Shared Immutable Layer Backing Store (Prod Overlay)"]
        FS3["--shared-3fs-dir=/mnt/3fs/stratabox-layers<br/>(On-Prem 3FS HostPath / JuiceFS CSI / CephFS / EFS·NAS RWX PVC)"]
    end

    subgraph Obs["Observability Plane (Prometheus Operator + Loki/Vector)"]
        SM["ServiceMonitors: stratabox-control (:18080/metrics)<br/>+ stratabox-edge (:19080/metrics via Headless Svc)"]
        PR["PrometheusRule: stratabox-alerts<br/>(P0/P1/P2 on real stratabox_control_* & stratabox_edge_* metrics)"]
        Loki["Loki / Vector / FluentBit (JSON stdout from --log-format=json)"]
    end

    Client -->|"HTTPS 443 + Bearer Token"| Ingress
    Ingress -->|"HTTP/1.1 Keep-Alive"| CtrlSvc
    CtrlDeploy -->|"Internal HTTP http://<NODE_IP>:19080 (/v1/edge/*)"| GwCtr
    CtrlDeploy -->|"Internal HTTP http://<NODE_IP>:19080 (/v1/edge/*)"| GwUvm
    EdgeCtr -.->|"Startup & 30s/60s Re-Register<br/>POST /v1/watcher/edges/register"| CtrlSvc
    EdgeUvm -.->|"Startup & 30s/60s Re-Register<br/>POST /v1/watcher/edges/register"| CtrlSvc

    HostCtr --- FS3
    HostUvm --- FS3
    SM -.->|"Scrape /metrics"| CtrlSvc
    SM -.->|"Scrape /metrics"| Headless
    SM --> PR
    CtrlDeploy -.->|"JSON stdout"| Loki
    EdgeCtr -.->|"JSON stdout"| Loki
    EdgeUvm -.->|"JSON stdout"| Loki
```

### 1.3 双命名空间安全与编排契约

| 维度 | `stratabox-control` 命名空间 | `stratabox-edge` 命名空间 |
| :--- | :--- | :--- |
| **Pod Security Admission** | `enforce/audit/warn: restricted`（`deploy/k8s/base/namespaces.yaml`） | `enforce/audit/warn: privileged`（生产 RBAC 仅限平台管理员变更） |
| **容器运行身份与权限** | `runAsNonRoot: true`、`runAsUser/Group: 10001`、`readOnlyRootFilesystem: true`、`allowPrivilegeEscalation: false`、`capabilities.drop: ["ALL"]`、`seccompProfile: RuntimeDefault` | `preflight`/`stratabox-edge`/`orphan-gc` 为 `privileged: true`（管理 cgroup v2、私有 mount ns、eBPF/nftables 与 Firecracker `jailer` 降权至 `65534:65534`）；同 Pod `edge-gateway` Sidecar 严格非 root（UID `101`、只读根文件系统、drop `ALL`） |
| **节点调度隔离** | 通用管控节点（`topologySpreadConstraints` + `podAntiAffinity` 跨 AZ/节点打散） | `nodeSelector`: `stratabox.io/role=edge` + `stratabox.io/pool=container\|microvm`；`tolerations`: `stratabox.io/edge=true:NoSchedule`；`priorityClassName: system-node-critical` |
| **网络与防火墙隔离** | Pod 网络 + `NetworkPolicy`（`stratabox-control-netpol`，仅放行 `ingress-nginx`、`monitoring` 与 Edge 管理网段） | `hostNetwork: true` + `hostPID: true` + `dnsPolicy: ClusterFirstWithHostNet`；主进程仅绑定 `127.0.0.1:19001`，外部经 `:19080` + 独立双分表 `stratabox_mgmt_guard`/`stratabox_host_guard` 接入 |
| **发布策略** | `RollingUpdate`（`maxSurge: 1`, `maxUnavailable: 0`；Phase 1 单活锁 `replicas: 1`） | **强制 `OnDelete`** + `terminationGracePeriodSeconds: 3600` + `prestop-drain.sh` & `gateway-prestop.sh` 503 协同排空 |

---

## 2. 普通 K8s DaemonSet 兼容性冲突与 6 项内核运行时方案

把普通无状态应用那一套 `DaemonSet` 模板直接照搬给 StrataBox Edge，会在启动、高并发压测或集群升级时连续触发 **6 类内核与运行时级故障**。下面逐一从 Rust 源码出发说明冲突根因与实施方案：

### 解法 1：Cgroup v2 嵌套与容器命名空间隔离

- **内核与运行时约束**：
  - `RunningEdgeNode::start()`（`crates/stratabox-daemon/src/node/`）会在宿主机根 cgroup v2 下创建独立实例父切片 `/sys/fs/cgroup/stratabox-<edge_id>-<uuid8>`，并由 `CgroupManager::new()`（`crates/stratabox-sandbox/src/cgroup/`）先在 `/var/tmp/stratabox-cgroup-locks/<name>.lock` 拿排他 `flock(2)` 租约，再向 `cgroup.subtree_control` 写入 `+cpu +cpuset +memory +pids +io`，随后为每个沙箱建立叶目录操控 `cgroup.freeze`、`cgroup.kill`、`memory.reclaim` 与 `cpu.idle`。
  - 普通容器挂载的 `/sys/fs/cgroup` 往往是只读或虚拟化 cgroup namespace 子树，写入 `subtree_control` 会立即报 `EROFS`/`EBUSY`；此外，若 Edge 节点与普通业务 Pod 混部，StrataBox 在根 cgroup 建子树绕开了 `kubepods.slice`，不仅会破坏 `kubelet` 内存驱逐记账，还会让沙箱 QoS 隔离原语 `PR_SCHED_CORE`（SMT 核隔离）与 `kubelet` 静态 `CPUManager` 争抢调度域。
- **硬核解法**：
  1. **统一 `cgroupDriver: systemd`**（[`deploy/k8s/node-prep/kubelet-swap-cgroup.yaml`](../../deploy/k8s/node-prep/kubelet-swap-cgroup.yaml)），设 `podPidsLimit: -1`（由 StrataBox 经叶 cgroup `pids.max` + `GAP-P0-05` 钳制精准控并发）并预留 `systemReserved`/`kubeReserved`。
  2. **双向挂载宿主机根 cgroup、`/var/tmp` 与 `/tmp`**：Edge DaemonSet 将 `/sys/fs/cgroup`、`/var/tmp` 与 `/tmp`（`host-tmp`，覆盖 `fncall/`/`firecracker/` 临时工作目录）均以 `mountPropagation: Bidirectional` 挂载入主容器，并同步挂载进 `orphan-gc` Sidecar（`edge-gateway` 仍使用独立 `nginx-tmp` `emptyDir`），确保 `CgroupParentLock` 的 `/var/tmp/stratabox-cgroup-locks/*.lock` 锁视图与全局孤儿清扫在主容器与 GC 间完全一致。
  3. **独占污点隔离**：通过 `stratabox.io/edge=true:NoSchedule` 清空普通业务 Pod，由 StrataBox `AdmissionController`（含 `GAP-P0-10` 实时宿主机 CPU/`MemAvailable`/Swap/Disk/Inode 五维水位熔断）统一掌握整机物理资源。

### 解法 2：Kubelet Swap 与容器 `pause`/`resume` 内存回收

- **内核与运行时约束**：
  - 活跃期容器沙箱锁定 `memory.swap.max = 0`（`crates/stratabox-sandbox/src/cgroup/`）杜绝延迟抖动；当触发手动或空闲自动 `pause()` 时，`pause_container_cgroup()`（`crates/stratabox-sandbox/src/reclaim/`）会依次执行：① `cgroup.freeze = 1` → ② `memory.swap.max = max` → ③ `process_madvise(MADV_PAGEOUT)` → ④ 写入 `memory.reclaim` 主动回收物理页，恢复前再用 `MADV_WILLNEED` 预取实现毫秒级透明 Auto-Resume（10 节点集群 300 并发批量恢复实测 `p50 = 2.0 ms` / `p99 = 16.0 ms`，见 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md)）。
  - **传统 K8s 节点默认 `failSwapOn: true` 强制 `swapoff -a`**——关掉 Swap 后，容器 `pause()` 无法换出匿名页（如 Python/Node 进程堆内存），物理内存回收率暴跌 80%+！
- **硬核解法（K8s `>= 1.28` `NodeSwap`）**：
  1. 宿主机保留 **独立 NVMe Swap 分区 + `zswap`**（`prep-edge-node.sh` 自动启用 `zstd` + `zsmalloc`、`max_pool_percent=25` + `shrinker_enabled=1`，配合 `99-stratabox-edge.conf` 中的 `vm.swappiness=10`）。
  2. Edge 专属节点应用 [`deploy/k8s/node-prep/kubelet-swap-cgroup.yaml`](../../deploy/k8s/node-prep/kubelet-swap-cgroup.yaml)：
     ```yaml
     cgroupDriver: systemd
     failSwapOn: false
     featureGates:
       NodeSwap: true      # K8s 1.28–1.29 必填，1.30–1.33 默认 Beta，>= 1.34 已 GA 可移除
     memorySwap:
       swapBehavior: LimitedSwap
     ```
     `LimitedSwap` 允许宿主机长期开启 Swap 且 `kubelet` 稳定启动，同时限制普通系统 Pod 使用 Swap；而位于根 `/sys/fs/cgroup/stratabox-*` 的容器沙箱仍能精准做到“运行期 `swap.max=0`、暂停期 `swap.max=max`”。
  3. 叠加 `GAP-P0-10` 实时采集 `/proc/meminfo` 的 `SwapFree` 水位熔断（默认 `< 5%` 自动返回 `503 RESOURCE_EXHAUSTED`），彻底防止 Swap 写满导致宿主机卡顿。

### 解法 3：网络栈与防火墙冲突（`hostNetwork: true` + `ClusterFirstWithHostNet` + 独立双分表）

- **内核与运行时约束**：
  - `crates/stratabox-sandbox/src/network/` 直接在宿主机网络命名空间通过纯 Rust `AF_NETLINK (NETLINK_ROUTE)` 为 Container 创建 per-sandbox `netns` + `/30` `veth`（`dv*`）、为 MicroVM/FullVM 创建 `tap`（`dt*`），单节点一次性引导 `table ip stratabox_nat`（`priority -20`）和 `table inet stratabox_vm_*`（`priority -10`），并挂载全局单对 cgroup v2 eBPF 程序（`connect4`/`connect6` + `udp4`/`udp6`，基于 `BPF_MAP_TYPE_HASH_OF_MAPS` + `LPM_TRIE`，零每沙箱 `BPF_PROG_LOAD`）。
  - 若让 Edge 跑在普通 CNI Pod netns 内，会产生 **veth → Pod NAT → CNI eBPF/veth → 宿主机 NAT** 双层 NAT 与 MTU 碎片，还会与 Cilium/Calico 的 eBPF/nftables 链相互覆盖或抢占钩子。
- **硬核解法**：
  1. **强制 `hostNetwork: true` + `dnsPolicy: ClusterFirstWithHostNet`**：
     - `hostNetwork: true` 让沙箱网络直连宿主机默认网络栈，消除 CNI 双层 NAT 与钩子冲突。
     - **切记配齐 `dnsPolicy: ClusterFirstWithHostNet`**：K8s 在 `hostNetwork: true` 时默认退回 `Default`（只读宿主机 `/etc/resolv.conf`），会令 Edge 无法解析集群内 `stratabox-control.stratabox-control.svc.cluster.local`！显式开启 `ClusterFirstWithHostNet` 才能同时兼顾宿主网络与 CoreDNS 解析。
  2. **四表严格分治 + 源码 `GAP-P0-04` 双保险**：
     - `table inet stratabox_host_guard`（`priority -30`，[`stratabox-host-guard.nft`](../../deploy/k8s/node-prep/stratabox-host-guard.nft)）：阻断 `169.254.0.0/16` IMDS、RFC1918、`10.233.0.0/16` 兄弟沙箱互访、`dv*`/`dt*` 未受控 IPv6，以及沙箱访问宿主机/K8s 控制口 `{22, 2379, 2380, 6443, 10250, 10255, 18080, 19001, 19080, 19443}`；
     - `table inet stratabox_mgmt_guard`（`priority 0`，[`stratabox-mgmt-guard.nft`](../../deploy/k8s/node-prep/stratabox-mgmt-guard.nft)）：严格与 `stratabox_host_guard` 独立分表（防止互相 `flush`），强制 `:19001` 仅限 `lo`，`:19080`/`:19443` 仅放行 Control Plane 与监控网段；
     - 配合 Rust 运行时已落地的 **`GAP-P0-04`**（eBPF 字节码硬拦 `169.254/16` + LPM `LPM_FLAG_DENY` 阻断 6 段受保护 CIDR 超网绕过 + Container/VM `nftables` 前置丢弃），构建宿主机 + 运行时双重纵深防线。
  3. **`NetworkPolicy` 的 `hostNetwork` 关键细节**：因为 Edge Pod 使用 `hostNetwork: true`，其向 Control Plane 发起注册或被 Control Plane 回调时使用的源/目的 IP 是**物理节点管理 IP**（而非 `stratabox-edge` Pod CIDR），因此 [`deploy/k8s/base/control/networkpolicy.yaml`](../../deploy/k8s/base/control/networkpolicy.yaml) 同时配置了 `namespaceSelector` 与 `ipBlock`，生产 Overlay（[`patch-networkpolicy-prod.yaml`](../../deploy/k8s/overlays/prod-baremetal-k8s/patch-networkpolicy-prod.yaml)）进一步收紧为专属 Edge 管理 VLAN CIDR（如 `10.30.0.0/16`）。

### 解法 4：挂载传播与 3 卷本地 NVMe 持久化（防删盘 + XFS `pquota` + `MAP_SHARED` + `SUN_LEN < 108 B`）

- **内核与运行时约束**：
  1. `enter_private_mount_namespace()`（`crates/stratabox-daemon/src/ops_cli/`）在 Tokio 启动前强制调用 `unshare(CLONE_NEWNS)` + `mount("/", MS_SLAVE | MS_REC)`，随后动态挂载大量 EROFS、OverlayFS 与 FUSE 设备；若不设 `mountPropagation: Bidirectional`，卸载传播受阻易留僵尸挂载点。
  2. `EdgeNodeConfig::new_ephemeral()` 默认 `clean_work_dir_on_drop = true`（`ops_cli/`），省略 `--work-dir` 会在退出时清空整个工作目录，且无法触发 `GAP-P0-09` 的 `heal_persistent_work_dir()` 启动期 `.edge.lock` 崩溃残留自愈（`node/`）。
  3. **`GAP-P0-08`**（`crates/stratabox-storage/src/quota/`）为容器沙箱构建统一的 `scratch/{upper,work}` 父目录并施加 `FS_XFLAG_PROJINHERIT` + `quotactl` 块/inode 硬配额（防跨 Project ID rename 报 `EXDEV`）；若 `--work-dir` 卷未启用 XFS `pquota`，虽会自动回退至带 `-N <inodes>` 的 `LO_FLAGS_AUTOCLEAR` loopback ext4 镜像，但高密部署会消耗大量 `/dev/loopN` 并增加 I/O 放大。
  4. Firecracker `jailer`（`crates/stratabox-sandbox/src/jailer/`）要求 `vmlinux`、只读 EROFS 与 `--firecracker-chroot-base` 同文件系统以零拷贝硬链接保 100% `MAP_SHARED` 页缓存，且 `<base>/firecracker/<jail_id>/root/vsock.sock` 必须严格小于 Linux `sockaddr_un.sun_path` **108 字节**上限。
- **硬核解法**：
  - **`edge-entrypoint.sh` 硬安全门禁**：启动前显式校验 `--work-dir` 非空且不得为 `/` 或 `/tmp`，否则直接 `exit 1` 拒绝启动。
  - **3 卷独立本地 NVMe 契约**：
    - **Vol-A `/var/lib/stratabox/store`**（`ext4`/`xfs`）：存不可变层、L2 Cache、`/var/lib/stratabox/store/firecracker/` 与 `--firecracker-chroot-base=/var/lib/stratabox/store/jl`（27 字节，留足余量保证 `<base>/firecracker/<jail_id>/root/vsock.sock < 108 B`，且与 `vmlinux`/层同卷零拷贝硬链接）；
    - **Vol-B `/var/lib/stratabox/runtime`**（独立 XFS `pquota,ftype=1`，挂载 **`mountPropagation: Bidirectional`**）：显式传 `--work-dir=/var/lib/stratabox/runtime`，原生命中 Mode A XFS Project Quota 与 `.edge.lock` 自愈；
    - **Vol-C 独立 NVMe Swap 分区**：宿主机 `swapon` + `zswap` 专供容器暂停换出。

### 解法 5：Stateful Edge 在 K8s 上的零中断升级与节点排空

- **内核与运行时约束**：
  - `wait_for_shutdown_signal()`（`crates/stratabox-daemon/src/ops_cli/`）收到 `SIGTERM` 后立即触发 `node.shutdown().await` → `shutdown_blocking_cleanup()`（`crates/stratabox-edge/src/service/`），**立刻销毁该节点全部活跃容器/MicroVM**。
  - K8s `DaemonSet` 默认 `RollingUpdate` 或直接执行裸 `kubectl drain` 会无差别发 `SIGTERM`，瞬间杀光在线沙箱。
- **硬核解法（`OnDelete` + 双容器协同 `preStop` + Sidecar 503 排空）**：
  1. **强制 `updateStrategy.type: OnDelete`**：更新 `DaemonSet` 镜像/配置后绝不自动重启任何存量 Edge Pod，严格由 SRE/脚本按节点逐批删 Pod 升级。
  2. **同 Pod `edge-gateway` Sidecar（`:19080` → `127.0.0.1:19001`）实现 503 摘流**：
     - 共享 `emptyDir` 卷 `/var/run/stratabox-drain`；一旦出现 `/var/run/stratabox-drain/cordoned` 文件，Nginx 仅对 **`POST /v1/edge/sandboxes`** 与 **`POST /v1/edge/fncall/invoke`** 返回标准 JSON `503 RESOURCE_EXHAUSTED`。
     - Control Plane `ApiServer`（`crates/stratabox-control/src/apiserver/`）收到 `503` 自动将该 `edge_id` 加入 `exclude_edges` 并**零感知重试到其他健康节点**（最多 `DEFAULT_MAX_PLACEMENT_RETRIES = 4` 次），同时 `GET /v1/edge/heartbeat`、`/metrics` 及所有存量沙箱 `/v1/edge/sandboxes/{id}/*` 保持畅通。
  3. **双容器协同 `preStop` + `terminationGracePeriodSeconds: 3600`**：
     - K8s 终止 Pod 时会**并行**执行所有容器的 `preStop` 钩子：
       - `preflight.sh` 在启动前已对共享 `emptyDir` 执行 `chmod 0777 /var/run/stratabox-drain`，确保非 root 运行的 `edge-gateway`（UID `101`）也能安全协同读写排空标记；
       - `stratabox-edge` 执行 `/etc/stratabox/prestop-drain.sh`：自动写入 `/var/run/stratabox-drain/cordoned` 并每 5s 轮询 `http://127.0.0.1:19001/v1/edge/heartbeat`，直到 `active_sandboxes == 0`（超时上限 `STRATABOX_DRAIN_TIMEOUT_SECS=3540`）后才放行 `SIGTERM`；
       - `edge-gateway`（以 `-e /dev/stderr` 运行，兼容 `readOnlyRootFilesystem: true`）执行 `/etc/stratabox/gateway-prestop.sh`：容错确保排空标记存在，并**持续保活 Nginx**（上限 `3560s`）直到 `127.0.0.1:19001/healthz` 关闭才退出——避免 Nginx 提前退出导致排空期间存量沙箱失联！
  4. **单批排空并发红线**：受 `DEFAULT_MAX_PLACEMENT_RETRIES = 4` 限制（`GAP-P1-01` 原生 `schedulable` 字段落地前），**同时处于 503 排空态的 Edge 节点数严禁超过 3 台**。

### 解法 6：服务发现与动态注册闭环（现状透明标注与 Phase 2 演进）

- **内核与运行时约束**：
  - Control Plane `WatcherService`（`crates/stratabox-control/src/watcher/`）靠 `--seed-edge` 或运行时 `POST /v1/watcher/edges/register`（`RegisterEdgeRequest { edge_id, endpoint, is_cloud }`，`models/`）感知 Edge 节点。由于当前 `Watcher` 路由表驻留内存（`GAP-P1-02`），Control Plane Pod 重建后若无自动重注册，已运行的 Edge 会从舰队视图消失。
- **硬核解法（自动注册 + 单一周期自愈 + Headless 监控发现）**：
  1. **启动与周期自愈注册**：Edge 通过 Downward API 注入 `NODE_NAME`（`spec.nodeName`）与 `NODE_IP`（`status.hostIP`），以 `--edge-id=$(NODE_NAME) --public-endpoint=http://$(NODE_IP):19080` 启动，并由以下闭环向 `http://stratabox-control.stratabox-control.svc.cluster.local:18080/v1/watcher/edges/register` 幂等注册：
     - `edge-entrypoint.sh` 启动期异步等本地 `/v1/edge/heartbeat` 就绪后完成首次带重试注册（K8s DaemonSet 中显式设置 `STRATABOX_CONTROL_REREGISTER_INTERVAL_SECS: "0"`，避免与 Sidecar 重复轮询）；
     - `stratabox-edge` `postStart` 钩子调用 `/etc/stratabox/edge-register.sh --once` 立即注册；
     - 同 Pod `orphan-gc` Sidecar 作为单一保活者每 `30s` 调用 `/etc/stratabox/edge-register.sh --once` 兜底续注册（`edge-register.sh` 入口内置 `/var/run/stratabox-drain/cordoned` 排空守卫，排空态自动跳过），**Control Plane 滚动重建后 30 秒内全集群 Edge 自动重新入网**！
  2. **Prometheus 自动发现**：[`deploy/k8s/base/edge/service-headless.yaml`](../../deploy/k8s/base/edge/service-headless.yaml) 提供 `clusterIP: None` 的 `stratabox-edge-headless`（端口 `edge-gw: 19080`），供 `ServiceMonitor/stratabox-edge` 零配置抓取每台 Edge 的 `/metrics`。
  3. **现状边界与 Phase 2 演进**：单实例 Control Plane 已内置嵌入式 SQLite WAL 持久化 `IAM`（挂载 RWO PVC 并配置 `STRATABOX_IAM_DB_PATH` 后 Pod 重建不丢租户与 Token），`Watcher` 依赖上述 30s 自动重注册恢复路由表；Phase 2 接入共享 PostgreSQL HA 与 etcd 15s Lease（`DELETE /v1/watcher/edges/{id}`）后，即可全面开启 Control Plane 多活 `HPA` 与秒级无感节点摘除。

---

## 3. Kubernetes 环境下三类镜像的存储位置与分发链路

在 Kubernetes 中运行 StrataBox 时，“镜像保存到哪里”涉及**三类完全不同生命周期与性能约束的镜像/制品**，切忌混为一谈：

```mermaid
flowchart LR
    subgraph Cat1["1. 平台组件容器镜像"]
        Reg["GitHub Container Registry (GHCR)<br/>ghcr.io/stratabox/stratabox-{control,edge}<br/>(或企业私有 Harbor / ACR / ECR)"]
        Containerd["K8s 节点 containerd imagefs"]
        Reg -->|"kubelet pull (Public / ghcr-pull-secret)"| Containerd
    end

    subgraph Cat2["2. 沙箱业务 EROFS 层与 pack_diff 产物"]
        Shared["跨节点共享仓 (--shared-3fs-dir)<br/>/mnt/3fs/stratabox-layers<br/>• 裸金属: On-Prem 3FS HostPath<br/>• 云/通用 K8s: JuiceFS CSI (S3/OSS)<br/>  或 CephFS / EFS·NAS RWX PVC"]
        LocalStore["节点本地 Vol-A (NVMe ext4/xfs)<br/>/var/lib/stratabox/store<br/>不可变 EROFS + 256 KiB L2 Cache<br/>(Pod 重建 100% 复用)"]
        LocalRT["节点本地 Vol-B (NVMe XFS pquota)<br/>/var/lib/stratabox/runtime<br/>OverlayFS scratch/{upper,work} + snapshots"]
        Shared <-->|"Shared3fsStorageProvider<br/>双向同步 + 按需拉取"| LocalStore
        LocalStore -->|"EROFS RO Lower"| LocalRT
    end

    subgraph Cat3["3. MicroVM / FullVM 内核与 OS 镜像"]
        ObjStore["内部对象存储 / 制品库<br/>(S3 / OSS / MinIO + SHA256SUMS)"]
        HostFC["节点本地 Vol-A 同文件系统<br/>/var/lib/stratabox/store/firecracker/<br/>• firecracker + jailer (同版本)<br/>• vmlinux + modules/*.ko (vermagic 匹配)<br/>• 白名单 FullVM qcow2 (受 ALLOWLIST 约束)"]
        Jailer["/var/lib/stratabox/store/jl<br/>零拷贝硬链接 (100% MAP_SHARED)<br/>SUN_LEN < 108 B"]
        ObjStore -->|"节点初始化 / initContainer<br/>SHA-256 校验落盘"| HostFC
        HostFC -->|"hardlink (同盘)"| Jailer
    end
```

### 3.1 三类镜像存储全景对照表

| 镜像类别 | 具体制品 | 保存位置与持久化介质 | K8s 接入方式 | 关键工程约束与现状说明 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 平台组件镜像** | `ghcr.io/stratabox/stratabox-control`、`ghcr.io/stratabox/stratabox-edge`（内含静态 musl `stratabox-agent`、可选预装同版本 `firecracker`+`jailer` 以及 `preflight`/`orphan-gc` 脚本）、`nginx:1.27-alpine` | 由 [`deploy/docker/`](../../deploy/docker/) 构建并推送至 **GitHub Container Registry（`ghcr.io`）**（企业内网也可推送/同步至 Harbor / ACR / ECR）→ 各节点 containerd `imagefs` | Overlay `kustomization.yaml` 的 `images:` 段锁定不可变 Release Tag 或 `digest: sha256:...`；私有包场景在双命名空间挂载 `ghcr-pull-secret` | `Dockerfile.{control,edge}` 已内嵌 `org.opencontainers.image.source="https://github.com/stratabox/stratabox"`；`Dockerfile.edge` 构建期强制 `readelf` 校验 `stratabox-agent` 0 `PT_INTERP`/0 `DT_NEEDED`，且同一 Edge 镜像被主容器、`preflight` InitContainer、`orphan-gc` Sidecar 复用 |
| **2. 沙箱业务 EROFS 层与 `pack_diff` 产物** | OCI 转换的不可变 `.erofs` 基础/工作区/工具链层、沙箱提交的 `pack_diff` 增量层、可写层与快照 | **两级存储**：<br/>① **跨节点共享仓**：对象存储直连（`STRATABOX_REMOTE_URI` 支持 `s3://`、`hf://` + `HF_ENDPOINT` 与 `https://` HTTP `Range`）或共享 POSIX 目录 `/mnt/3fs/stratabox-layers`（裸金属 **3FS** / **JuiceFS CSI / CephFS / EFS·NAS RWX PVC**）<br/>② **节点本地双 NVMe**：`/var/lib/stratabox/store`（L2 256 KiB 块缓存与本地层）+ `/var/lib/stratabox/runtime`（XFS `pquota` 可写层与本地快照） | 裸金属生产 Overlay（`prod-baremetal-k8s`）以 `hostPath`（`mountPropagation: HostToContainer`）挂 `/mnt/3fs/stratabox-layers` 并注入 `--shared-3fs-dir`，或直接在 Pod `env` 注入 `STRATABOX_REMOTE_URI` / `STRATABOX_S3_*` | **对象存储直连与共享 POSIX 双模式（`GAP-P0-11` 已内置）**：`RunningEdgeNode` 自动从 `STRATABOX_REMOTE_URI` / `STRATABOX_S3_*` 初始化 256 KiB HTTP `Range` (`206 Partial Content`) 拉取器（支持 AWS SigV4 `s3://`、免凭证 Hugging Face `hf://` 及 `http(s)://` 静态网关），亦可同时挂载 JuiceFS CSI / 3FS RWX PVC 作为 `--shared-3fs-dir`；本地 `hostPath` `/var/lib/stratabox/store` 让 Pod 重建后保留热 L2 缓存 |
| **3. MicroVM / FullVM 内核与 OS 镜像** | Guest `vmlinux` + 匹配 `vermagic` 的 `modules/*.ko`（`vsock`/`erofs`/`overlay`/`pmem`），可选宿主覆盖同版本 `firecracker` + `jailer`；以及白名单 FullVM `qcow2` | **节点本地 Vol-A NVMe**：<br/>• `/var/lib/stratabox/store/firecracker/`（MicroVM 内核/模块与可选宿主覆盖二进制）<br/>• `/var/lib/stratabox/store/vm-images/`（可选只读 FullVM 白名单目录） | 宿主机 `hostPath: /var/lib/stratabox/store` 挂入 Edge Pod；由节点初始化脚本或自定义 `initContainer` 从内部对象存储校验 `SHA256SUMS` 同步落盘；GHCR 官方 Edge 镜像已内置 `/usr/local/bin/{firecracker,jailer}`，仅当镜像内未预装时才自动链接 `hostPath` | ① MicroVM `vmlinux`、EROFS 层与 `--firecracker-chroot-base=/var/lib/stratabox/store/jl` **必须同文件系统**，以零拷贝硬链接保持 100% `MAP_SHARED` 页缓存复用且 `< 108 B` `SUN_LEN`；<br/>② **`GAP-P0-03` 已落地**：`Dockerfile.edge` 默认不设 `STRATABOX_VM_IMAGE_ALLOWLIST_DIRS`（全拒绝租户 `vm_image` 宿主路径）；仅专有 FullVM 池按需显式设置只读白名单目录，且始终强制 CoW `qcow2` overlay |

### 3.2 在云 K8s 中使用 JuiceFS CSI / RWX PVC 替代裸金属 3FS 的 Patch 示例

如果你的 K8s 集群运行在公有云（EKS / ACK / GKE）或没有部署 3FS，只需将 `prod-baremetal-k8s` 中 `shared-3fs-layers` 卷由 `hostPath` 替换为对接对象存储（如 S3/OSS）的 **JuiceFS CSI / CephFS / EFS·NAS RWX PVC**，命令行参数 `--shared-3fs-dir=/mnt/3fs/stratabox-layers` 保持完全不变：

```yaml
# 示例：创建跨 Edge 节点共享的 RWX PVC（以 JuiceFS CSI 对接 S3/OSS 为例）
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: stratabox-shared-layers
  namespace: stratabox-edge
spec:
  accessModes:
    - ReadWriteMany
  storageClassName: juicefs-sc   # 或 cephfs / efs-sc / alicloud-nas
  resources:
    requests:
      storage: 10Ti
---
# 在自定义 Overlay Patch 中将 DaemonSet 的 volumes.shared-3fs-layers 指向该 PVC：
# volumes:
#   - name: shared-3fs-layers
#     persistentVolumeClaim:
#       claimName: stratabox-shared-layers
```

---

## 4. 从零到生产端到端部署实操手册

### 4.1 交付物目录树总览（与仓库 100% 对齐）

```text
deploy/
├── docker/
│   ├── Dockerfile.control                  # 多阶段非 root (UID 10001) Control Plane 镜像，含 OCI Labels 与 /dev/tcp HEALTHCHECK
│   ├── Dockerfile.edge                     # 多阶段 Edge 镜像（含 readelf 校验 100% 静态 musl stratabox-agent 与 OCI Labels）
│   └── edge-entrypoint.sh                  # 自动对接 Firecracker hostPath、强校验 --work-dir、异步注册 Control Plane
└── k8s/
    ├── node-prep/                          # K8s 专属 Edge 裸金属节点一次性初始化基线
    │   ├── prep-edge-node.sh               # 一键装机脚本（内核模块/sysctl/zswap/AppArmor/XFS pquota/nftables/打标提示）
    │   ├── kubelet-swap-cgroup.yaml        # KubeletConfiguration 补丁（systemd cgroup + K8s >=1.28 NodeSwap LimitedSwap）
    │   ├── 99-stratabox-edge.conf          # 生产内核 sysctl 基线（对齐 Doc 02 §2.1）
    │   ├── stratabox-sandbox.apparmor      # 宿主机预加载 AppArmor profile（对齐 seccomp/）
    │   ├── stratabox-host-guard.nft        # 出向 SSRF/IMDS/兄弟沙箱/IPv6/K8s 控制口防线（table inet stratabox_host_guard, -30）
    │   ├── stratabox-mgmt-guard.nft        # 管理口入站防线（独立分表 table inet stratabox_mgmt_guard, 0）
    │   ├── stratabox-edge-preflight.sh     # doctor --json 强门禁脚本（支持 container/microvm 池与 SUN_LEN 校验）
    │   └── stratabox-orphan-gc.sh          # 全 /proc/*/mountinfo + flock 零误杀孤儿清理（支持 --interval Sidecar 循环）
    ├── base/                               # Kustomize 核心基座（纯标准 K8s API + 可选 Prometheus Operator 监控）
    │   ├── kustomization.yaml
    │   ├── namespaces.yaml                 # 双命名空间 PSA（stratabox-control: restricted / stratabox-edge: privileged）
    │   ├── control/
    │   │   ├── kustomization.yaml
    │   │   ├── serviceaccount.yaml
    │   │   ├── configmap.yaml              # STRATABOX_LOG_FORMAT=json, RUST_LOG, POLL_INTERVAL_MS, PLACEMENT_K
    │   │   ├── secret.example.yaml         # Secret/stratabox-control-secrets 模板（不纳入自动 apply 防覆盖）
    │   │   ├── deployment.yaml             # PSA restricted 非 root Deployment（Phase 1 replicas: 1，含 ghcr-pull-secret 注释）
    │   │   ├── service.yaml                # ClusterIP :18080 (port: http)
    │   │   ├── pdb.yaml                    # PodDisruptionBudget (maxUnavailable: 1)
    │   │   ├── hpa.yaml                    # HPA (Phase 1 锁 1..1，Phase 2 多活放开 3..12)
    │   │   ├── ingress.yaml                # 3 条 Nginx Ingress（API 403 封堵 + Layers 660s 零缓冲 + Fan-out 仅限 GET/DELETE）
    │   │   └── networkpolicy.yaml          # stratabox-control-netpol（放行 ingress-nginx/monitoring/Edge hostNetwork CIDR）
    │   ├── edge/
    │   │   ├── kustomization.yaml
    │   │   ├── serviceaccount.yaml
    │   │   ├── configmap.yaml              # stratabox-edge-config（nginx.conf + 双 nft 表 + preflight/register/prestop/gc 脚本）
    │   │   ├── daemonset-container.yaml    # Container/FnCall 专属池 DaemonSet（OnDelete + 3 容器 + preflight）
    │   │   ├── daemonset-microvm.yaml      # MicroVM 专属池 DaemonSet（--firecracker-jailer-mode=required + /store/jl）
    │   │   └── service-headless.yaml       # Headless Service stratabox-edge-headless (:19080 供 Prometheus 发现)
    │   └── monitoring/
    │       ├── kustomization.yaml
    │       ├── servicemonitor.yaml         # Control (:18080/metrics) + Edge Headless (:19080/metrics)
    │       └── prometheusrule.yaml         # 基于真实 stratabox_control_* / stratabox_edge_* 指标的 P0/P1/P2 告警规则
    └── overlays/
        ├── dev-single-node/                # 单机 K3s/Kind-baremetal 快速开发验证 Overlay（NodePort 30080）
        │   ├── kustomization.yaml
        │   ├── secret-dev.yaml
        │   ├── patch-control-dev.yaml
        │   ├── patch-edge-container-dev.yaml
        │   └── patch-ingress-dev.yaml
        └── prod-baremetal-k8s/             # 多节点裸金属 K8s 生产 Overlay（双池 + 3FS + Monitoring + 收紧 NetPol + GHCR Digest 锁定）
            ├── kustomization.yaml
            ├── externalsecret.example.yaml # External Secrets Operator (Vault/KMS) 对接模板
            ├── patch-control-prod.yaml
            ├── patch-edge-container-prod.yaml
            ├── patch-edge-microvm-prod.yaml
            ├── patch-ingress-prod.yaml
            └── patch-networkpolicy-prod.yaml
```

### 4.2 Step 1：获取或构建生产镜像（镜像发布 / 权限配置 / Digest 锁定）

平台组件镜像默认命名空间为 **GitHub Container Registry（`ghcr.io`）**（也可按需替换为企业内部 Harbor / ACR / ECR）：
- Control Plane：`ghcr.io/stratabox/stratabox-control`
- Edge Runtime：`ghcr.io/stratabox/stratabox-edge`

#### 方式 A（生产推荐）：通过发布流水线推送至仓库并锁定 Digest

1. **构建并推送多阶段镜像至 GHCR / 私有镜像仓库**：
   - 使用 [`deploy/docker/Dockerfile.control`](../../deploy/docker/Dockerfile.control) 与 [`deploy/docker/Dockerfile.edge`](../../deploy/docker/Dockerfile.edge) 在 CI/CD 或构建机中并行构建两个镜像（其中 `edge` 可通过 `--build-arg INSTALL_FIRECRACKER=true --build-arg FIRECRACKER_VERSION=v1.18.0` 预装同版本 `firecracker` + `jailer`），推送后通过 `docker inspect --format='{{index .RepoDigests 0}}'` 获取精确的 `sha256:...` Digest。

2. **配置镜像仓库访问权限（Public 免密 vs Private `ghcr-pull-secret`）**：
   - **公开包（Public，推荐开源与免密集群）**：首次推送后（`Dockerfile.{control,edge}` 已附带 `org.opencontainers.image.source="https://github.com/stratabox/stratabox"` 自动关联仓库），在 GitHub 进入 **Packages → 分别选择 `stratabox-control` 与 `stratabox-edge` → Package settings → Danger Zone → Change visibility → Public**，K8s 节点即可免密直接拉取。
   - **私有包（Private，企业内网受控场景）**：准备拥有 `read:packages` 权限的 GitHub PAT，在 **`stratabox-control`** 与 **`stratabox-edge`** 两个命名空间**分别**创建 `ghcr-pull-secret`：
     ```bash
     kubectl apply -f deploy/k8s/base/namespaces.yaml

     for ns in stratabox-control stratabox-edge; do
       kubectl -n "${ns}" create secret docker-registry ghcr-pull-secret \
         --docker-server=ghcr.io \
         --docker-username="<github-username>" \
         --docker-password="<github-pat-with-read-packages>" \
         --dry-run=client -o yaml | kubectl apply -f -
     done
     ```
     随后在 [`deploy/k8s/base/control/deployment.yaml`](../../deploy/k8s/base/control/deployment.yaml)、[`deploy/k8s/base/edge/daemonset-container.yaml`](../../deploy/k8s/base/edge/daemonset-container.yaml) 与 [`deploy/k8s/base/edge/daemonset-microvm.yaml`](../../deploy/k8s/base/edge/daemonset-microvm.yaml)（或自定义 Overlay Patch）中取消注释 `imagePullSecrets`：
     ```yaml
     imagePullSecrets:
       - name: ghcr-pull-secret
     ```

3. **在 `deploy/k8s/overlays/prod-baremetal-k8s/kustomization.yaml` 中用 `digest` 锁定生产版本**：
   将推送产出的镜像 Digest 写入 Overlay，注释 `newTag:` 并启用 `digest:`，确保每次节点重建与扩缩拉取字节级一致的不可变制品：
   ```yaml
   # deploy/k8s/overlays/prod-baremetal-k8s/kustomization.yaml
   images:
     - name: ghcr.io/stratabox/stratabox-control
       newName: ghcr.io/stratabox/stratabox-control
       # newTag: v0.1.1
       digest: sha256:<control-image-digest>
     - name: ghcr.io/stratabox/stratabox-edge
       newName: ghcr.io/stratabox/stratabox-edge
       # newTag: v0.1.1
       digest: sha256:<edge-image-digest>
   ```

#### 方式 B（离线 / 私有仓库）：本地多阶段编译与静态 ELF 强检

若处于离线隔离环境或需推送至企业私有 Harbor / ACR / ECR，可在仓库根目录直接构建（多阶段产物与根 [`Makefile`](../../Makefile) 的 `target/release/stratabox`、`target/release/stratabox-daemon`、`target/x86_64-unknown-linux-musl/release/stratabox-agent` 完全一致）：

```bash
# 1. 构建 Control Plane 镜像（非 root UID 10001，极简 debian:bookworm-slim，默认 STRATABOX_LOG_FORMAT=json）
docker build \
  -f deploy/docker/Dockerfile.control \
  -t ghcr.io/stratabox/stratabox-control:v0.1.1 \
  .

# 2. 构建 Edge Runtime 镜像（内含 100% 静态 musl stratabox-agent + readelf 0 INTERP / 0 NEEDED 强检）
# - 离线/宿主机托管 Firecracker：默认 INSTALL_FIRECRACKER=false（从 /var/lib/stratabox/store/firecracker 挂载）
# - 镜像内预装同版本 Firecracker + jailer（与 GHCR 官方发版一致）：传 --build-arg INSTALL_FIRECRACKER=true
docker build \
  -f deploy/docker/Dockerfile.edge \
  --build-arg INSTALL_FIRECRACKER=true \
  --build-arg FIRECRACKER_VERSION=v1.18.0 \
  -t ghcr.io/stratabox/stratabox-edge:v0.1.1 \
  .

# 3. 制品安全与静态链接复验
docker run --rm --entrypoint id ghcr.io/stratabox/stratabox-control:v0.1.1
# 预期：uid=10001(stratabox) gid=10001(stratabox) groups=10001(stratabox)

docker run --rm --entrypoint /bin/bash ghcr.io/stratabox/stratabox-edge:v0.1.1 -c '
  ! readelf -l /usr/local/bin/stratabox-agent | grep -q INTERP &&
  ! readelf -d /usr/local/bin/stratabox-agent 2>/dev/null | grep -q "(NEEDED)" &&
  echo "PASS: 100% static musl stratabox-agent"
'

# 4. 推送至 GHCR 或企业私有镜像仓库（如使用私有仓库，同步修改 Overlay images[].newName）
docker push ghcr.io/stratabox/stratabox-control:v0.1.1
docker push ghcr.io/stratabox/stratabox-edge:v0.1.1
```

### 4.3 Step 2：准备 K8s Edge 专属工作节点

在每台裸金属 Edge Worker 节点（Linux `>= 6.12`、K8s `>= 1.28`、cgroup v2 Unified Hierarchy）上按顺序准备 3 卷本地 NVMe、运行基线脚本并配置 Kubelet 与节点污点：

```bash
# 1. 规划并挂载 3 卷独立本地 NVMe（按机型替换实际设备名并写入 /etc/fstab 持久化）
# Vol-A: /var/lib/stratabox/store (ext4/xfs: 不可变层 + L2 + Firecracker + jailer chroot /jl)
sudo mkfs.ext4 -F /dev/nvme1n1
sudo mkdir -p /var/lib/stratabox/store/jl /var/lib/stratabox/store/firecracker
sudo mount -o noatime /dev/nvme1n1 /var/lib/stratabox/store

# Vol-B: /var/lib/stratabox/runtime (独立 XFS 启用 ftype=1 + pquota，支撑 GAP-P0-08 容器硬配额)
sudo mkfs.xfs -f -n ftype=1 /dev/nvme2n1
sudo mkdir -p /var/lib/stratabox/runtime
sudo mount -o noatime,pquota /dev/nvme2n1 /var/lib/stratabox/runtime

# Vol-C: 独立 NVMe Swap 分区（支撑容器 pause/resume 匿名页回收）
sudo mkswap /dev/nvme3n1 && sudo swapon -p 100 /dev/nvme3n1

# 2. 运行节点一键基线脚本（先支持 --dry-run 预览，再实操执行）
# Container / FnCall 池节点：
sudo bash deploy/k8s/node-prep/prep-edge-node.sh --pool container --node-name edge-ctr-01 --dry-run
sudo bash deploy/k8s/node-prep/prep-edge-node.sh --pool container --node-name edge-ctr-01

# MicroVM 多租户池节点（强制校验 /dev/kvm，并将同版本 firecracker/jailer/vmlinux/modules 落盘至 /var/lib/stratabox/store/firecracker/）：
sudo bash deploy/k8s/node-prep/prep-edge-node.sh --pool microvm --node-name edge-uvm-01

# 3. 合并 Kubelet Swap + systemd cgroup 配置并重启 kubelet（K8s >= 1.28 NodeSwap）
# 将 deploy/k8s/node-prep/kubelet-swap-cgroup.yaml 合并至 /var/lib/kubelet/config.yaml
# （或放入 --config-dir=/etc/kubernetes/kubelet.conf.d/20-stratabox.conf）后执行：
sudo systemctl daemon-reload && sudo systemctl restart kubelet
sudo systemctl is-active kubelet

# 4. （生产多节点）挂载共享 3FS 层目录（或见 §3.2 改用 JuiceFS/CephFS/EFS·NAS RWX PVC）
# sudo mkdir -p /mnt/3fs/stratabox-layers && sudo mount ... /mnt/3fs/stratabox-layers

# 5. 在管控端为 Edge 节点打上角色/池化标签与独占污点（阻断普通业务 Pod 混部）
kubectl label node edge-ctr-01 stratabox.io/role=edge stratabox.io/pool=container --overwrite
kubectl taint node edge-ctr-01 stratabox.io/edge=true:NoSchedule --overwrite

kubectl label node edge-uvm-01 stratabox.io/role=edge stratabox.io/pool=microvm --overwrite
kubectl taint node edge-uvm-01 stratabox.io/edge=true:NoSchedule --overwrite
```

### 4.4 Step 3：配置前置组件、密钥与 Overlay 并执行 `kubectl apply -k`

两套内置 Kustomize Overlay 精准适配不同环境：

| Overlay 路径 | 适用场景 | 关键配置说明 |
| :--- | :--- | :--- |
| [`deploy/k8s/overlays/dev-single-node/`](../../deploy/k8s/overlays/dev-single-node/) | 单机 K3s / Kind-baremetal 快速开发验证 | 纯核心 K8s API（不要求 Prometheus Operator CRD）；自带开发密钥 `secret-dev.yaml`；通过 `NodePort 30080` 暴露控制面；放宽 `stratabox-edge-container` 调度限制并保留 `stratabox-edge-microvm` 门禁防 `hostPort 19080` 冲突；`orphan-gc` 默认 `dry-run` |
| [`deploy/k8s/overlays/prod-baremetal-k8s/`](../../deploy/k8s/overlays/prod-baremetal-k8s/) | 多节点裸金属 K8s 生产集群 | 组合 `base` + `base/monitoring`（`ServiceMonitor` + `PrometheusRule`）；锁定双池高密规格（Container 256 槽 / MicroVM 128 槽、192 GiB、64C）并注入 `--shared-3fs-dir=/mnt/3fs/stratabox-layers`；收紧 `NetworkPolicy` 至 Edge 管理 VLAN（`10.30.0.0/16`，按实网修改）；强制外部注入 `stratabox-control-secrets` 与 TLS 1.3 证书 `stratabox-prod-tls` |

**生产部署操作步骤（以 `prod-baremetal-k8s` 为例）**：

```bash
# 0. [生产前置] 在 ingress-nginx-controller ConfigMap 中开启 TLS 1.3、snippet 与仅限 GET/DELETE 的扇出限流区
#    （详见 deploy/k8s/base/control/ingress.yaml 顶部注释：allow-snippet-annotations: "true",
#      ssl-protocols: "TLSv1.3", http-snippet 定义 $stratabox_fanout_limit_key 与 stratabox_fanout）

# 1. 预检 Kustomize 渲染输出（确认无报错，检查镜像仓库、Ingress 域名 stratabox.prod.internal 与 NetPol CIDR 10.30.0.0/16）
kubectl kustomize deploy/k8s/overlays/prod-baremetal-k8s > /tmp/stratabox-prod.yaml
grep -E "kind:|image:|--shared-3fs-dir" /tmp/stratabox-prod.yaml | head -n 40

# 2. 先创建命名空间与高熵 Root Token Secret（严禁使用默认 stratabox-root-token！）
#    注意：Secret 名为 stratabox-control-secrets，Key 为 STRATABOX_ROOT_TOKEN（也可使用 externalsecret.example.yaml 对接 Vault/ESO）
kubectl apply -f deploy/k8s/base/namespaces.yaml

export STRATABOX_ROOT_TOKEN="$(openssl rand -hex 32)"
kubectl -n stratabox-control create secret generic stratabox-control-secrets \
  --from-literal=STRATABOX_ROOT_TOKEN="${STRATABOX_ROOT_TOKEN}" \
  --dry-run=client -o yaml | kubectl apply -f -

# 3. 注入生产 Ingress TLS 证书（若未启用 cert-manager 自动签发 stratabox-prod-tls）
kubectl -n stratabox-control create secret tls stratabox-prod-tls \
  --cert=/path/to/ingress.fullchain.pem \
  --key=/path/to/ingress.key \
  --dry-run=client -o yaml | kubectl apply -f -

# 4. 一次性应用生产 Overlay
kubectl apply -k deploy/k8s/overlays/prod-baremetal-k8s

# 5. 等待 Control Plane 与 Edge DaemonSet 全部就绪
kubectl -n stratabox-control rollout status deployment/stratabox-control --timeout=120s
kubectl -n stratabox-edge get pods -o wide
```

> **单机开发快速验证（`dev-single-node`）**：若在单节点集群试跑，只需构建 `ghcr.io/stratabox/stratabox-control:dev` 与 `ghcr.io/stratabox/stratabox-edge:dev` 镜像（与 `deploy/k8s/overlays/dev-single-node/kustomization.yaml` 的 `images:` 段完全一致）后执行 `kubectl apply -k deploy/k8s/overlays/dev-single-node`，即可通过 `http://<NODE_IP>:30080` 或 `http://stratabox.local`（Token 见 `secret-dev.yaml`）立即体验。

### 4.5 Step 4：端到端验收验证

上线放量前必须依次跑通以下 5 项验收门禁：

```bash
# 1. 在 Edge Pod 内核验 stratabox doctor --json（必须 failed == 0 且 static_musl_agent == PASS）
EDGE_POD=$(kubectl -n stratabox-edge get pods \
  -l app.kubernetes.io/name=stratabox-edge,app.kubernetes.io/component=edge-runtime \
  -o jsonpath='{.items[0].metadata.name}')

kubectl -n stratabox-edge exec "${EDGE_POD}" -c stratabox-edge -- \
  stratabox doctor --json | jq '{ok, passed, warned, failed, checks: [.checks[] | {name, status}]}'

# 2. 验证外网 Ingress 已严格 403 封堵全部内部控制面路由及 /metrics（安全红线！）
INGRESS_URL="https://stratabox.prod.internal"
for path in "/v1/watcher/fleet" "/v1/watcher/edges/register" "/v1/placement/select" "/v1/iam/authorize" "/v1/iam/internal/commit" "/metrics"; do
  code=$(curl -sk -o /dev/null -w "%{http_code}" "${INGRESS_URL}${path}")
  echo "${path} -> HTTP ${code} (expect 403)"
  [ "${code}" = "403" ] || { echo "SECURITY GATE FAILED on ${path}!"; exit 1; }
done

# 3. 验证 Control Plane 与 Edge 原生 Prometheus /metrics（GAP-P0-12）与 --log-format=json 结构化日志
#    注：Control 极简镜像不含 curl/wget，直接从 Edge Pod 内网访问 Control Service 或用 bash /dev/tcp 探测
kubectl -n stratabox-edge exec "${EDGE_POD}" -c stratabox-edge -- \
  curl -sf http://stratabox-control.stratabox-control.svc.cluster.local:18080/metrics \
  | grep -E "^stratabox_control_(fleet_edges|http_requests_total|watcher_fleet_version)"

kubectl -n stratabox-edge exec "${EDGE_POD}" -c stratabox-edge -- \
  curl -sf http://127.0.0.1:19001/metrics \
  | grep -E "^stratabox_edge_(active_sandboxes|host_mem_available_bytes|host_disk_available_bytes|host_inode_free_ratio)"

# 校验 JSON 单行日志格式（Loki / Vector 可零正则直接解析）
kubectl -n stratabox-control logs deploy/stratabox-control --tail=5 | jq -e '.level and .timestamp' >/dev/null && echo "PASS: Control JSON logs"
kubectl -n stratabox-edge logs "${EDGE_POD}" -c stratabox-edge --tail=5 | jq -e '.level and .timestamp' >/dev/null && echo "PASS: Edge JSON logs"

# 4. 核验 Watcher Fleet 已自动注册并发现全部健康 Edge 节点
kubectl -n stratabox-control exec deploy/stratabox-control -- \
  stratabox fleet --endpoint http://127.0.0.1:18080 --token "${STRATABOX_ROOT_TOKEN}"

# 5. 端到端沙箱全生命周期验证：创建 Container -> exec -> Pause -> 透明 Auto-Resume -> 销毁
SBX_ID=$(curl -sk -X POST "${INGRESS_URL}/v1/sandboxes" \
  -H "Authorization: Bearer ${STRATABOX_ROOT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"backend":"container","memory_limit_mb":512,"cpu_cores_limit":1,"scratch_quota_mb":512}' | jq -r '.sandbox_id')
echo "Created sandbox: ${SBX_ID}"

curl -sk -X POST "${INGRESS_URL}/v1/sandboxes/${SBX_ID}/exec" \
  -H "Authorization: Bearer ${STRATABOX_ROOT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"cmd":"uname -a && id"}' | jq '{exit_code, stdout}'

# 手动 Pause：核验 cgroup_reclaimed_bytes > 0（实证 Kubelet NodeSwap + memory.reclaim 生效）
curl -sk -X POST "${INGRESS_URL}/v1/sandboxes/${SBX_ID}/pause" \
  -H "Authorization: Bearer ${STRATABOX_ROOT_TOKEN}" | jq '{state, cgroup_reclaimed_bytes}'

# 直接 exec 触发透明 Auto-Resume（预期 auto_resumed: true）
curl -sk -X POST "${INGRESS_URL}/v1/sandboxes/${SBX_ID}/exec" \
  -H "Authorization: Bearer ${STRATABOX_ROOT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"cmd":"echo resumed-ok"}' | jq '{exit_code, auto_resumed, auto_resume_ms, stdout}'

# 清理测试沙箱
curl -sk -X DELETE "${INGRESS_URL}/v1/sandboxes/${SBX_ID}" \
  -H "Authorization: Bearer ${STRATABOX_ROOT_TOKEN}" | jq .
```

> 若部署了 `microvm` 专属池，将上述 `"backend":"container"` 替换为 `"backend":"microvm"` 复跑一遍，验证 Firecracker `jailer`（UID `65534`）、`/var/lib/stratabox/store/jl` 硬链接与 UFFD 懒加载 Auto-Resume 全链路通过。

---

## 5. Kubernetes 日常运维 SOP

### 5.1 Control Plane 滚动升级与回滚

Control Plane 静息态零每沙箱状态（`ApiServer::resting_sandbox_state_len() == 0`），升级期间 Edge 上全部存量沙箱不受任何影响。

> **Phase 1 单实例 SQLite WAL 持久化注意（`GAP-P0-01`）**：`IamService` 已内置嵌入式 **SQLite WAL** 直写持久化（配置 `STRATABOX_IAM_DB_PATH=/var/lib/stratabox-control/iam.sqlite3` 并挂载 RWO PVC 后，Pod 重建零丢失项目树、配额与租户 Token）；由于本地 SQLite 不支持多 Pod 并发双写，`base/control/deployment.yaml` 与 `hpa.yaml` 默认将副本数锁定为 `1`（Edge 节点由 `orphan-gc` Sidecar 每 `30s` 自动重新注册恢复路由表）。Phase 2 接入共享 PostgreSQL HA + etcd 后，可将 `deployment.yaml` 扩至 `replicas: 3` 并将 `hpa.yaml` 放开为 `minReplicas: 3, maxReplicas: 12`。

```bash
# 1. 更新镜像版本（生产推荐通过 GitOps 修改 deploy/k8s/overlays/prod-baremetal-k8s/kustomization.yaml 的 newTag）
kubectl -n stratabox-control set image deployment/stratabox-control \
  stratabox-control=ghcr.io/stratabox/stratabox-control:v0.1.1

# 2. 监控滚动状态（maxUnavailable: 0，新 Pod 通过 /healthz 后才替换旧 Pod）
kubectl -n stratabox-control rollout status deployment/stratabox-control --timeout=120s

# 3. 验收舰队发现（等待 <= 30s 即可观察全部 Edge 重新注册上线）
kubectl -n stratabox-control exec deploy/stratabox-control -- \
  stratabox fleet --endpoint http://127.0.0.1:18080 --token "${STRATABOX_ROOT_TOKEN}"

# 4. 异常秒级回滚
kubectl -n stratabox-control rollout undo deployment/stratabox-control
kubectl -n stratabox-control rollout status deployment/stratabox-control --timeout=120s
```

### 5.2 Edge 节点零中断优雅排空与逐台升级 SOP

Edge `DaemonSet`（`stratabox-edge-container` 与 `stratabox-edge-microvm`）强制采用 `updateStrategy.type: OnDelete`。更新清单后不会自动杀掉旧 Pod，必须按以下 6 步逐台（**同批并发排空节点数严禁超过 3 台**）执行零中断升级：

```bash
TARGET_NODE="edge-uvm-01"

# 定位目标节点上的 Edge Pod
TARGET_POD=$(kubectl -n stratabox-edge get pods \
  --field-selector spec.nodeName="${TARGET_NODE}" \
  -l app.kubernetes.io/name=stratabox-edge,app.kubernetes.io/component=edge-runtime \
  -o jsonpath='{.items[0].metadata.name}')

# Step 1: 先应用新的 DaemonSet 模板（因 updateStrategy=OnDelete，不会立刻杀旧 Pod）
kubectl apply -k deploy/k8s/overlays/prod-baremetal-k8s

# Step 2: 标记节点不可调度
kubectl cordon "${TARGET_NODE}"

# Step 3: 写入 Sidecar 排空标记 -> edge-gateway (:19080) 立刻对新建 POST /v1/edge/{sandboxes,fncall/invoke}
#         返回 503 RESOURCE_EXHAUSTED，Control Plane 自动 exclude_edges 透明重试到其他健康节点！
#         同时存量沙箱数据面、/v1/edge/heartbeat 与 /metrics 保持 100% 畅通。
kubectl -n stratabox-edge exec "${TARGET_POD}" -c stratabox-edge -- \
  sh -c 'date -u +"%Y-%m-%dT%H:%M:%SZ" > /var/run/stratabox-drain/cordoned'

# Step 4: 实时轮询本机 Edge 心跳，等待存量活跃沙箱归零（active_sandboxes == 0）
while true; do
  HB=$(kubectl -n stratabox-edge exec "${TARGET_POD}" -c stratabox-edge -- \
    curl -sf http://127.0.0.1:19001/v1/edge/heartbeat)
  ACTIVE=$(echo "${HB}" | jq -r '.active_sandboxes')
  PAUSED=$(echo "${HB}" | jq -r '.paused_sandboxes')
  echo "[$(date -Iseconds)] ${TARGET_NODE} (${TARGET_POD}): active_sandboxes=${ACTIVE} paused_sandboxes=${PAUSED}"
  [ "${ACTIVE}" = "0" ] && break
  sleep 10
done

# Step 5: 活跃沙箱归零后删除旧 Pod -> OnDelete DaemonSet 立即在同节点拉起新版本 Pod
#         （新 Pod 自动跑 preflight -> 启动 stratabox-edge -> 自动向 Control Plane 注册）
kubectl -n stratabox-edge delete pod "${TARGET_POD}"

kubectl -n stratabox-edge wait --for=condition=Ready pod \
  -l app.kubernetes.io/name=stratabox-edge,app.kubernetes.io/component=edge-runtime \
  --field-selector spec.nodeName="${TARGET_NODE}" --timeout=180s

# Step 6: 恢复节点可调度，再进入下一台节点
kubectl uncordon "${TARGET_NODE}"
```

> **中途取消排空（零重启恢复接流）**：若 Step 4 发现异常需要中止维护，删除标记文件并 `uncordon` 即可毫秒级恢复接收新建流量：
> ```bash
> kubectl -n stratabox-edge exec "${TARGET_POD}" -c stratabox-edge -- rm -f /var/run/stratabox-drain/cordoned
> kubectl uncordon "${TARGET_NODE}"
> ```

### 5.3 Prometheus 指标监控与 Loki JSON 日志巡检

[`deploy/k8s/base/monitoring/servicemonitor.yaml`](../../deploy/k8s/base/monitoring/servicemonitor.yaml) 与 [`prometheusrule.yaml`](../../deploy/k8s/base/monitoring/prometheusrule.yaml) 均 100% 对齐 `GAP-P0-12` 原生指标（Control `:18080/metrics`、Edge `:19080/metrics`）。常用值班巡检语句：

```promql
# 1. 健康与异常 Edge 节点数（区分本地与云端突发池）
sum by (healthy, is_cloud) (stratabox_control_fleet_edges)

# 2. 本地集群综合利用率（> 0.80 触发 Cloud-Burst）
stratabox_control_fleet_on_prem_utilization

# 3. Edge 五维宿主机水位熔断拒收率（GAP-P0-10: host_mem/host_swap/host_disk/host_inode/host_cpu）
sum by (edge_id, reason) (rate(stratabox_edge_admission_rejections_total[5m])) * 60

# 4. POST /v1/sandboxes P99 延迟（严格低基数 MatchedPath 路由标签）
histogram_quantile(0.99, sum by (le) (rate(stratabox_control_http_request_duration_seconds_bucket{route="/v1/sandboxes",method="POST"}[5m])))

# 5. Edge 节点运行时卷剩余空间比例与剩余 inode 比例
stratabox_edge_host_disk_available_bytes / clamp_min(stratabox_edge_host_disk_total_bytes, 1)
stratabox_edge_host_inode_free_ratio
```

Loki JSON 日志查询（全部组件均默认启用 `--log-format=json` / `STRATABOX_LOG_FORMAT=json`）：

```logql
# 查 Edge 启动崩溃残留自愈（GAP-P0-09）与沙箱 FAILED 告警
{namespace="stratabox-edge", container="stratabox-edge"} | json | level=~"WARN|ERROR"

# 查 edge-gateway Sidecar 503 排空与慢请求（nginx json_combined）
{namespace="stratabox-edge", container="edge-gateway"} | json | status >= 500 or request_time > 5
```

### 5.4 K8s 专属高频排障速查表

| 故障现象 | 高频根因 | 快速诊断命令 | 根治方案 |
| :--- | :--- | :--- | :--- |
| **Edge Pod 卡在 `Init:Error` / `Init:CrashLoopBackOff`** | `preflight` InitContainer 中 `stratabox doctor --json` 检出 `failed > 0`，或 MicroVM 池缺失 `/dev/kvm` / `firecracker` / `jailer` / `.ko` `vermagic` 不匹配，或 `--work-dir` 落入 `tmpfs` | `kubectl -n stratabox-edge logs <pod> -c preflight` | 按 `doctor` 日志中的 `fix_command` 修复内核模块或 `/var/lib/stratabox/store/firecracker/` 制品；核对节点是否错打了 `stratabox.io/pool=microvm` 标签 |
| **Edge 主容器 `CrashLoopBackOff`：报 `cgroup.subtree_control` `EROFS`/`EBUSY`** | 宿主机仍跑 cgroup v1 混合模式、`kubelet` 未统一 `cgroupDriver: systemd`，或 `/sys/fs/cgroup` 未配置 `mountPropagation: Bidirectional` | `kubectl -n stratabox-edge logs <pod> -c stratabox-edge`<br/>宿主机：`stat -fc %T /sys/fs/cgroup`（须为 `cgroup2fs`） | 内核参数启用 `systemd.unified_cgroup_hierarchy=1`；应用 `kubelet-swap-cgroup.yaml` 并确认 DaemonSet `/sys/fs/cgroup` 为读写 + `Bidirectional` |
| **`kubelet` 拒启：`running with swap on is not supported`** | 节点开启了 NVMe Swap 支撑容器 `pause`/`resume`，但 `kubelet` 未开启 `NodeSwap` | `journalctl -u kubelet -n 50 --no-pager` | 确认 K8s `>= 1.28`，将 `deploy/k8s/node-prep/kubelet-swap-cgroup.yaml`（`failSwapOn: false` + `memorySwap.swapBehavior: LimitedSwap`）合并进 kubelet 配置并重启 |
| **DaemonSet 创建 Pod 被拒：`mountPropagation: Bidirectional` 违规** | `stratabox-edge` 命名空间缺少 PSA `privileged` 标签，或容器未开启 `securityContext.privileged: true` | `kubectl -n stratabox-edge describe ds stratabox-edge-container` | 确认 `deploy/k8s/base/namespaces.yaml` 已生效（`pod-security.kubernetes.io/enforce: privileged`） |
| **Pod `ImagePullBackOff`** | GHCR 包仍为 Private 但未配置 `ghcr-pull-secret`，或 Overlay `images:` 未指向有效 Tag/Digest | `kubectl -n stratabox-edge describe pod <pod>` | 按 §4.2 将 GitHub Packages 设为 Public，或在 `stratabox-control` 与 `stratabox-edge` 两个命名空间分别创建 `ghcr-pull-secret` 并取消注释 `imagePullSecrets` |
| **Edge Pod 已 `Running`，但 `stratabox fleet` 列表为空或缺少该节点** | ① `stratabox-control-netpol`（`patch-networkpolicy-prod.yaml`）中 `ipBlock.cidr` 未覆盖 Edge 物理节点 IP（`hostNetwork` 流量走 Node IP 而非 Pod IP！）；② 错配 `dnsPolicy: Default` 无法解析集群 DNS；③ Control Plane 刚重启正在等待 30s 周期重注册 | `kubectl -n stratabox-edge logs <pod> -c orphan-gc --tail=20`<br/>`kubectl -n stratabox-edge exec <pod> -c stratabox-edge -- curl -sv http://stratabox-control.stratabox-control.svc.cluster.local:18080/healthz` | 核对 `dnsPolicy: ClusterFirstWithHostNet`；将 `patch-networkpolicy-prod.yaml` 的 `10.30.0.0/16` 改为实际 Edge 节点管理网段；确认 `STRATABOX_CONTROL_REGISTER_URL` 可达 |
| **Control Plane 调 Edge 超时或 `connection refused`** | ① 宿主机 `table inet stratabox_mgmt_guard` 未放行 Control Plane Pod/Node 源网段访问 `:19080`；② `--public-endpoint` 误填 `127.0.0.1` 而非 `http://$(NODE_IP):19080` | 宿主机：`sudo nft list table inet stratabox_mgmt_guard`<br/>`kubectl -n stratabox-edge exec <pod> -c edge-gateway -- ss -tlnp \| grep 19080` | 更新 `stratabox-mgmt-guard.nft`（及 `stratabox-edge-config` ConfigMap）中的 `allowed_mgmt_cidrs_v4` 覆盖 Control Plane 网段；核对 Downward API `status.hostIP` 正确 |
| **MicroVM 启动失败：报 `sun_path` 超长、`EXDEV` 或 `jailer` 模式被拒** | `--firecracker-chroot-base` 超出 `38 B` 致 `<base>/firecracker/<jail_id>/root/vsock.sock >= 108 B`；或 `vmlinux` 与 chroot 跨文件系统；或 `firecracker`/`jailer` 版本不一致 | `kubectl -n stratabox-edge logs <pod> -c stratabox-edge \| grep -E "jailer\|sun_path\|EXDEV"` | 锁定 `--firecracker-chroot-base=/var/lib/stratabox/store/jl`（27 B），确保 `firecracker`、`jailer`、`vmlinux` 均位于 `/var/lib/stratabox/store/firecracker/` 且同盘同版本 |
| **容器创建变慢、大量 `/dev/loopN` 被占用或触发 `host_disk`/`host_inode` 503 熔断** | `/var/lib/stratabox/runtime` 未挂载 XFS `pquota` 致 `GAP-P0-08` 回退 loopback ext4；或该盘容量 `< 512 MiB`/inode `< 5%` 触发 `GAP-P0-10` 熔断 | `findmnt -no FSTYPE,OPTIONS -T /var/lib/stratabox/runtime`<br/>`kubectl -n stratabox-edge logs <pod> -c orphan-gc --tail=30` | 将 `/var/lib/stratabox/runtime` 迁移至独立 XFS `pquota,ftype=1` NVMe 分区；核验 `orphan-gc` Sidecar 处于 `apply` 模式且正常清扫残留 |
| **执行 `kubectl drain` 导致活跃沙箱被瞬间强杀** | 未提前写排空标记即强驱逐，或覆盖缩短了 `terminationGracePeriodSeconds` | `kubectl -n stratabox-edge get events --sort-by=.lastTimestamp` | 严禁对未摘流 Edge 节点直接跑 `kubectl drain --force`；务必先按 §5.2 写 `/var/run/stratabox-drain/cordoned` 等 `active_sandboxes == 0` 再删 Pod |
| **Ingress 上报 500 或 `POST /v1/sandboxes` 被误限流** | 启用 `stratabox-control-fanout` Ingress 前未在 `ingress-nginx-controller` ConfigMap 中配置 `allow-snippet-annotations: "true"` 与 `http-snippet` 限流区 | `kubectl -n ingress-nginx logs deploy/ingress-nginx-controller --tail=50` | 按 [`deploy/k8s/base/control/ingress.yaml`](../../deploy/k8s/base/control/ingress.yaml) 顶部注释补全 `ingress-nginx-controller` ConfigMap（或开发环境使用 `dev-single-node` Overlay 自动跳过该 snippet） |
