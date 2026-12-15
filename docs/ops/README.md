# StrataBox 生产级运维部署总方案

> **版本定位**：StrataBox 生产就绪运维架构与全生命周期落地指南（Executive Overview & Master Index）  
> **参考范围**：涵盖 `crates/stratabox-{proto,control,edge,daemon,storage,sandbox,agent}/`、[`deploy/`](../../deploy/) 容器与 Kubernetes 编排清单、`Makefile`、`tests/e2e/`、[`SECURITY.md`](../../SECURITY.md)、`docs/{architecture,env_report,firecracker_notes}.md` 及 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md)。  
> **标注约定**：面向大规模多租户生产环境的演进项统一归档为 **`[Gap - P0/P1/P2]`**，并同步给出当前版本边界、生产运维缓解规范与目标 Crate 演进方向。

---

## 1. 文档导航与适用角色说明

《StrataBox 生产级运维部署总方案》由本总览入口、5 份深度专项文档及配套 [`deploy/`](../../deploy/) 生产制品库组成，覆盖单机验证、多可用区裸金属 `systemd`、Kubernetes 专属裸金属节点池与混合云弹性突发的完整工程闭环：

| 序号 | 专项文档 / 制品目录 | 核心主题与可落地交付物 | 主要适用角色 |
| :---: | :--- | :--- | :--- |
| **01** | [**控制面高可用、部署拓扑与发布架构**](01-topology-control-plane.md) | 3 种生产拓扑对比、裸金属 `systemd` vs 普通 K8s `DaemonSet` 对比、L4 VIP (`Keepalived`) + L7 TLS (`Nginx`) 配置、Edge WireGuard/Sidecar 加密与 `stratabox_mgmt_guard`、`stratabox` CLI/环境变量实证全表、状态持久化审计、容量测算与零停机排空升级 SOP (`upgrade_edge.sh`) | 平台架构师、基础设施工程师、发布工程/SRE |
| **02** | [**宿主机基线、虚拟化与纵深安全运维**](02-host-provisioning-security.md) | Linux `>= 6.12` 内核与宿主机/Guest `.ko` 模块矩阵、`stratabox doctor` 9 项门禁与 `preflight` 脚本、生产 `sysctl` + `zswap`/NVMe Swap、最小权限 `systemd` Unit、Ansible 清单、AppArmor `stratabox-sandbox`、防 SSRF/IMDS/横向移动 `stratabox_host_guard` (`priority -30`)、四层后端威胁分级与强制 KVM 红线、只读安全巡检 (`stratabox-sec-audit.sh`)、`auditd` 规则与 `SECURITY.md` 应急响应 | 安全工程师、宿主机/虚拟化基础设施工程师、红队/合规审计 |
| **03** | [**存储架构、镜像流水线与 Edge 生命周期治理**](03-storage-image-lifecycle.md) | `LinuxStorageProvider` + `Shared3fsStorageProvider` + `FuseServer` 实证栈、3 卷独立 NVMe 分区与 `fstab`（`store` 同卷硬链接保 `MAP_SHARED` 页缓存 / `runtime` XFS `pquota` 防爆盘 / 独立 Swap）、OCI `<= 3 GiB` 离线 Compaction 与 `pack_diff` 三重脱敏 CI 流水线、CAS 分发与两级热点预热、双层 GC、TTL/Auto-Pause/Auto-Resume/`CommandLog` 调优矩阵、六大零误杀孤儿巡检脚本 (`stratabox-orphan-gc.sh`) 与 `systemd` Timer | 存储架构师、镜像/制品链研发、Edge 节点运维工程师 |
| **04** | [**可观测性、SRE 保障与故障应急 Runbooks**](04-observability-sre-runbooks.md) | 可观测架构设计、原生 Prometheus `/metrics` 与 `--log-format json` 结构化日志落地、OTel `traceparent` 演进蓝图、锚定 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md) 10 节点集群实测基线的 9 项核心 SLI/SLO、分级 Prometheus Alerting Rules、4 套 Grafana Dashboard、6 大高频故障标准化 Runbook、RPO/RTO 矩阵、CHAOS-01~05 混沌演练用例库与 6 阶段 PRR 验收门禁 | SRE、值班 On-Call 工程师、可观测平台工程师、QA/压测工程师 |
| **05** | [**Kubernetes 生产级部署与运维实战指南**](05-kubernetes-deployment.md) | **一等生产路线（K8s 专属裸金属节点池）**：双命名空间 PSA 隔离（`stratabox-control` `restricted` vs `stratabox-edge` `privileged`）、6 大 K8s 内核/运行时硬核解法（cgroup v2 嵌套、`NodeSwap` `LimitedSwap`、`hostNetwork` + `ClusterFirstWithHostNet` + 独立双分表、`Bidirectional` 挂载传播与 `SUN_LEN < 108 B`、`OnDelete` + Sidecar 503 协同排空、动态自注册）、K8s 三类镜像存储位置与分发链路（含 JuiceFS CSI / RWX PVC 承接方案）、从零到生产实操与 K8s 专属排障速查表 | Kubernetes 平台工程师、GitOps/SRE、云原生基础设施架构师 |
| **`deploy/`** | [**生产容器镜像、节点基线与 Kustomize 清单**](../../deploy/) | [`deploy/docker/`](../../deploy/docker/)（`Dockerfile.control`、`Dockerfile.edge`、`edge-entrypoint.sh`，用于构建与发布 `ghcr.io/stratabox/stratabox-{control,edge}` 镜像）、[`deploy/k8s/node-prep/`](../../deploy/k8s/node-prep/)（`prep-edge-node.sh`、`kubelet-swap-cgroup.yaml`、`99-stratabox-edge.conf`、AppArmor、双 `nftables` 分表、`preflight` 与 `orphan-gc`）、[`deploy/k8s/base/`](../../deploy/k8s/base/) 与 [`deploy/k8s/overlays/`](../../deploy/k8s/overlays/)（`dev-single-node` + `prod-baremetal-k8s`） | 平台工程、CI/CD 与集群交付团队 |

### 按角色推荐阅读路径

- **架构决策与容量规划**：先读本文 [§2 架构全景与选型决策](#2-生产架构全景图与部署形态选型决策树) + [§3 差距总表](#3-生产就绪度差距总表production-readiness-gap-matrix) → 精读 [01](01-topology-control-plane.md)（§1、§4、§5）、[03](03-storage-image-lifecycle.md)（§1、§3.4）与 [05](05-kubernetes-deployment.md)（§1、§3）。
- **裸金属 `systemd` 装机与安全过审**：精读 [02](02-host-provisioning-security.md)（全篇）→ 联合 [01](01-topology-control-plane.md)（§2.2–§2.3 网络入口与分表）与 [03](03-storage-image-lifecycle.md)（§1.3 NVMe 磁盘分区与 §3.5 孤儿 GC）落地自动化装机模板。
- **Kubernetes 专属节点池落地与 GitOps 交付**：精读 [05](05-kubernetes-deployment.md)（全篇）→ 直接使用 [`deploy/docker/`](../../deploy/docker/)、[`deploy/k8s/node-prep/`](../../deploy/k8s/node-prep/) 与 [`deploy/k8s/overlays/`](../../deploy/k8s/overlays/) 落地部署 → 对照 [02](02-host-provisioning-security.md) 过审安全基线。
- **镜像平台与存储运维**：精读 [03](03-storage-image-lifecycle.md)（全篇）+ [05](05-kubernetes-deployment.md)（§3 K8s 三类镜像存储链路）→ 对照 [04](04-observability-sre-runbooks.md)（§1.3 存储指标与 Runbook 场景 3）。
- **SRE 上线验收与值班排障**：精读 [04](04-observability-sre-runbooks.md)（全篇）+ 本文 [§4 上线前总检清单](#4-生产上线前总检清单) → 按部署形态联动 [01](01-topology-control-plane.md)（§6 `systemd` 排空升级）或 [05](05-kubernetes-deployment.md)（§5 K8s `OnDelete` 排空升级与排障表）。

### 全方案统一规范基线（跨文档对齐约定）

为杜绝多团队协作下的配置冲突与路径漂移，5 份专项文档与 [`deploy/`](../../deploy/) 清单已严格统一以下生产契约：

| 规范项 | 生产统一标准 | 关键约束说明 |
| :--- | :--- | :--- |
| **Control Plane 入口** | L4 VIP (`443/TCP`) → L7 Nginx/Envoy（或 K8s Nginx Ingress）TLS 1.3 → Control Plane (`18080/TCP`)；内网管理口 `18443/TCP` (mTLS) | 外网 L7 网关/Ingress 必须 `403` 封堵 `/v1/watcher/*`、`/v1/placement/*`、`/v1/iam/authorize`、`/v1/iam/internal/*` 及 `/metrics`；扇出限流仅匹配 `GET`/`DELETE`，放行 `POST /v1/sandboxes` |
| **Control ↔ Edge 加密与排空通道** | Edge 仅监听 `127.0.0.1:19001`；阶段一经 **WireGuard `wg0`（或 K8s 专属管理 VLAN）+ Nginx Sidecar `:19080`**（含 503 排空开关与 `660s` 流式层上传），阶段二升级原生 **Rustls mTLS `:19443`** | `stratabox-control` 当前 `reqwest` 客户端开启 `.no_proxy()` 且未加载私有 CA/客户端证书；K8s 模式下同 Pod `edge-gateway` Sidecar 与主容器共享 `/var/run/stratabox-drain/cordoned` 标记并协同 `preStop` 等待 `active_sandboxes == 0` |
| **宿主机 `nftables` 防护分表** | 管理面入站表：`table inet stratabox_mgmt_guard`（Doc 01 / Doc 05）；<br/>出向 SSRF/IMDS/横向防线：`table inet stratabox_host_guard`（`priority -30`，Doc 02 / Doc 05） | **严禁两套规则共用表名**，防止 `flush table` 互相清空规则；同时保留 StrataBox 内置表 `table ip stratabox_nat` (`-20`) 与 `table inet stratabox_vm_*` (`-10`)，叠加运行时内核态 eBPF 与 `nftables` 纵深拦截 |
| **Edge 本地磁盘路径规划** | 不可变层 + L2 Cache + Firecracker 制品 + Jailer 同卷：`/var/lib/stratabox/store`；<br/>沙箱可写区 + 快照 (`--work-dir`)：`/var/lib/stratabox/runtime`（XFS `pquota` + `ftype=1`）；<br/>共享层目录：`--shared-3fs-dir /mnt/3fs/stratabox-layers`（3FS 或 JuiceFS/CephFS/EFS·NAS RWX PVC）；<br/>独立 NVMe Swap 分区 + `zswap` | ① 不可变层、`vmlinux` 与 `--firecracker-chroot-base=/var/lib/stratabox/store/jl` 同文件系统保障零拷贝硬链接（`MAP_SHARED` 页缓存 100% 复用）且 `<base>/firecracker/<jail_id>/root/vsock.sock < 108` B（`SUN_LEN`）；<br/>② 生产必须显式传 `--work-dir`（省略会触发退出时 `clean_work_dir_on_drop=true` 删盘，显式指定后自动启用 `.edge.lock` 自愈与 XFS `pquota` 原生硬配额） |
| **原生可观测性与日志契约** | Control (`:18080/metrics`) 与 Edge (`:19001/metrics` / Sidecar `:19080/metrics`) 原生暴露 Prometheus 0.0.4 指标；统一开启 `--log-format json` / `STRATABOX_LOG_FORMAT=json` | 所有 HTTP 指标严格使用 Axum `MatchedPath` 低基数模板（杜绝 `sandbox_id` 基数爆炸），配合 `tower_http::trace::TraceLayer` 结构化输出至 journald / Loki / Vector |
| **热更新网络策略路由** | `PATCH /v1/sandboxes/{id}/network_rules` | 请求体字段为 `{"network_rules": {...}, "custom_network_allowlist": [...]}`（`crates/stratabox-proto/src/routes.rs`, `crates/stratabox-proto/src/models/`） |
| **在线孤儿资源清理红线** | 生产运行期**严禁执行 `make clean-orphans`**，统一使用 [03](03-storage-image-lifecycle.md) / [`deploy/k8s/node-prep/stratabox-orphan-gc.sh`](../../deploy/k8s/node-prep/stratabox-orphan-gc.sh)（裸金属经 `systemd` Timer，K8s 经同 Pod `orphan-gc` Sidecar 每 15m 巡检） | `stratabox-daemon edge` 运行在私有 `CLONE_NEWNS` 命名空间，`Makefile` 仅查 `/proc/self/mountinfo` 会漏看活跃挂载导致误删；仅停服维护窗可使用 `make clean-orphans` |

---

## 2. 生产架构全景图与部署形态选型决策树

### 2.1 生产级端到端架构全景图

```mermaid
flowchart TB
    subgraph ClientZone["Zone 1: Trusted Clients & Training / Eval Workloads"]
        SDK["4-Language SDKs (Python/Rust/Go/JS) / Harbor / verl / stratabox CLI & ssh"]
    end

    subgraph IngressZone["Zone 2A: Multi-AZ Edge Ingress & TLS Termination"]
        L4["L4 VIP (BGP ECMP / Keepalived + LVS :443 / K8s LoadBalancer)"]
        L7["L7 Gateway (Nginx / Envoy / K8s Nginx Ingress TLS 1.3)<br/>Block internal routes + /metrics | GET/DELETE fan-out limit<br/>Stream 660s timeout for /v1/layers/* & /files/{raw,tar_stream} + WS /pty & *.preview"]
        AdminGW["Internal Admin Port (:18443 mTLS / Cluster-Internal Service)<br/>Bastion / CI / Ops VLAN / Edge Mgmt VLAN only"]
        L4 --> L7
    end

    subgraph ControlZone["Zone 2B: Control Plane DMZ (systemd or K8s Deployment PSA restricted)"]
        CP["Control Plane (:18080, --log-format json, /metrics)<br/>ApiServer (0 per-sandbox state, O(1) SandboxId route, Zero-Copy Stream & Preview Proxy)<br/>+ PlacementEngine (Power-of-k, 503 retry <=4) + Watcher + IAM (SQLite WAL)"]
        IAMDB["[Target P1 Multi-Master] PostgreSQL HA + Redis<br/>(Multi-Replica Shared IAM / Token Revocation)"]
        ETCD["[Target P1 / GAP-P1-02] etcd / Consul Lease<br/>(Dynamic Edge Service Discovery)"]
        CP -.-> IAMDB
        CP -.-> ETCD
    end

    subgraph MgmtTunnel["Encrypted / Isolated Mgmt Plane (Stage 1: WireGuard or K8s Mgmt VLAN :19080 / Stage 2: Native mTLS :19443)"]
        Sidecar["Per-Edge Local Sidecar (edge-gateway) + table inet stratabox_mgmt_guard<br/>(503 Cordon/Drain Switch -> 127.0.0.1:19001)"]
    end

    subgraph OnPremEdge["Zone 3A: Pooled Bare-Metal Edge Fleet (x86_64 & aarch64: systemd | K8s Dedicated Tainted DaemonSet OnDelete)"]
        PoolFn["FnCall Pool (CPU / GPU / MIG)<br/>6x NS + RO Landlock + Warm Python + CompilerCachePool (sccache)"]
        PoolCtr["Container Pool (BE / LS QoS + Stateful GPU/MIG)<br/>EROFS + OverlayFS + Frozen openat2 I/O + XFS pquota + AppArmor<br/>+ Landlock v8 + Multi-Arch Seccomp + Global Cgroup eBPF + L7 Time-Machine"]
        PoolUvm["MicroVM Pool (Multi-Tenant Untrusted)<br/>Firecracker v1.18 + Jailer (required, UID 65534)<br/>+ virtio-pmem DAX + Cross-Node UFFD->File Clone & Fork"]
        PoolVm["FullVM Pool (Whitelisted OS Images Only)<br/>QEMU/KVM (x86_64 & aarch64 virt) + Forced CoW qcow2 + ALLOWLIST + vhost-vsock"]
        HostFW["Host Kernel Guard: table inet stratabox_host_guard (priority -30)<br/>Blocks 169.254.0.0/16 IMDS, RFC1918, 10.233.0.0/16 lateral, IPv6"]
        NVMe["3-Volume Local NVMe:<br/>Vol-A: /var/lib/stratabox/store (EROFS+85%->70% L2 Evictor+vmlinux+Jailer /jl)<br/>Vol-B: /var/lib/stratabox/runtime (XFS pquota upperdir+snapshots+state.json)<br/>Vol-C: Dedicated NVMe Swap + zswap (K8s NodeSwap LimitedSwap)"]
    end

    subgraph StoragePlane["Shared Immutable Layer & Cloud Storage Plane"]
        CI["CI Image Builder (import-oci <=3GiB compact + Auto OCI Cache + pack_diff 3-stage scrub)"]
        FS3["Shared Layer Store (--shared-3fs-dir /mnt/3fs/stratabox-layers)<br/>On-Prem 3FS or K8s JuiceFS CSI (S3/OSS) / CephFS / EFS·NAS RWX PVC"]
        CAS["Native AWS SigV4 S3 HTTP Range (206 Partial Content, 256 KiB chunks)<br/>(Layers & Cross-Node Sparse VM Snapshots)"]
        CI --> FS3
        CI --> CAS
        FS3 -.->|"Hot Layer Syncer (Top 30 TB)"| CAS
    end

    subgraph CloudBurst["Zone 3B: Cloud-Burst Pool (Active when on_prem_utilization > 80%)"]
        CloudEdge["Cloud VM Edges (--is-cloud)<br/>WireGuard / Direct Connect + Synced Hot EROFS Subset"]
    end

    subgraph ObsStack["Zone 4: Observability, Hygiene & SRE Stack"]
        Obs["Prometheus / ServiceMonitor + PrometheusRule (P0/P1/P2)<br/>+ Loki / SIEM (Native JSON + auditd) + Tempo (OTLP)<br/>+ stratabox-orphan-gc (systemd Timer / K8s Sidecar) + Grafana"]
    end

    SDK -->|"HTTPS 443 + Bearer Token"| L4
    L7 -->|"HTTP/1.1 Keep-Alive"| CP
    AdminGW --> CP
    CP -->|"Mgmt Plane"| Sidecar
    Sidecar --> PoolFn
    Sidecar --> PoolCtr
    Sidecar --> PoolUvm
    Sidecar --> PoolVm
    CP -.->|"Cloud-Burst (>80% & synced layers)"| CloudEdge

    PoolCtr --- HostFW
    PoolUvm --- HostFW
    PoolVm --- HostFW
    PoolCtr --- NVMe
    PoolUvm --- NVMe
    PoolCtr --- FS3
    PoolUvm --- FS3
    CloudEdge --- CAS

    CP -.->|"Native /metrics + JSON Logs"| Obs
    OnPremEdge -.->|"Native /metrics + node_exporter + auditd + GC"| Obs
```

### 2.2 部署形态选型决策树（双一等生产路线）

```mermaid
flowchart TD
    Start["确定 StrataBox 部署目标与基础设施栈"] --> Q1{"是否为单机开发、CI 回归<br/>或 PRR 压测验收?"}
    Q1 -->|"是（本地单进程）"| TopoA["拓扑 A1：单机验证拓扑<br/>stratabox cluster (单进程, 127.0.0.1:18080)<br/>严禁用于生产多租户"]
    Q1 -->|"是（单机 K8s 验证）"| TopoAK8s["拓扑 A2：单节点 K8s 验证 Overlay<br/>kubectl apply -k deploy/k8s/overlays/dev-single-node<br/>(NodePort 30080, 仅开发调试)"]
    Q1 -->|"否（生产集群）"| Q2{"是否存在不可信多租户代码<br/>或 AI/LLM 自主生成代码?"}

    Q2 -->|"是"| SecGate["强制安全红线：<br/>必须部署裸金属 MicroVM 专属池<br/>(--firecracker-jailer-mode required)<br/>禁止与不可信租户混用 Container/FnCall"]
    Q2 -->|"否（单一可信/半可信租户）"| SecCtr["允许 Container / FnCall 高密池<br/>(可选裸金属大规格 Host VM 隔离内核 Panic)"]

    SecGate --> QOrch{"基础设施编排体系选型？"}
    SecCtr --> QOrch

    QOrch -->|"偏好极简裸金属 / Ansible / systemd"| RouteBM["生产路线 1：裸金属 systemd 集群<br/>Doc 01–03：systemd (Delegate=yes) + Keepalived/Nginx<br/>+ WireGuard/Sidecar + 3FS + orphan-gc.timer"]
    QOrch -->|"统一 Kubernetes / GitOps / Prometheus Operator"| RouteK8s["生产路线 2：K8s 专属裸金属节点池 DaemonSet<br/>Doc 05 + deploy/k8s/overlays/prod-baremetal-k8s：<br/>双命名空间 PSA + 独占 Taint + Kubelet NodeSwap<br/>+ OnDelete/Sidecar 503 排空 + 3FS/JuiceFS CSI"]

    RouteBM --> Q3{"峰值算力是否呈脉冲突发<br/>且本地集群利用率 > 80%?"}
    RouteK8s --> Q3

    Q3 -->|"否（稳态可预测负载）"| TopoB["拓扑 B：多可用区生产集群<br/>按后端独立池化 + 本地 3 卷 NVMe + 共享层存储"]
    Q3 -->|"是（32K 级训练/评测脉冲）"| TopoC["拓扑 C：混合云弹性突发拓扑 (>80% Cloud-Burst)<br/>拓扑 B + 公有云 --is-cloud Edge 池<br/>+ 30 TB 热点层同步 + 65% 黄色预扩容 / 80% 红色溢出"]
```

### 2.3 部署形态与四层后端速查矩阵

#### A. 生产部署形态对比

| 维度 | 拓扑 A：单机验证（CLI / Dev K8s） | 拓扑 B1：多 AZ 裸金属 `systemd` 生产集群 | 拓扑 B2：K8s 专属裸金属节点池生产集群（一等路线） | 拓扑 C：混合云弹性突发（`>80%`） |
| :--- | :--- | :--- | :--- | :--- |
| **启动形态** | `stratabox cluster` 或 `deploy/k8s/overlays/dev-single-node` | 3-AZ `stratabox control`（systemd/K8s）+ 裸金属 `systemd` `stratabox edge` 独立池 | `deploy/k8s/overlays/prod-baremetal-k8s`（双命名空间 PSA + 独占污点 Container/MicroVM `OnDelete` DaemonSet） | 拓扑 B1/B2 + 公有云 `stratabox edge --is-cloud` 弹性池 |
| **典型规模** | 1 机 / ≤ 32–256 沙箱 | 单规模单元 ~160 节点 / ~30K 核 / >380K 并发 | 共享 K8s GitOps / Harbor / Prometheus Operator 管控的百节点专属裸金属池 | 本地满载（`>80%`）后由云端节点池吸收 ~30% 峰值溢出 |
| **共享层存储** | 本地 `work_dir` | On-Prem 3FS（`--shared-3fs-dir`）+ 3 卷独立 NVMe | On-Prem 3FS `hostPath` 或 **JuiceFS CSI (S3/OSS) / CephFS / EFS·NAS RWX PVC** + 3 卷独立 NVMe | On-Prem 3FS + 云端热点子集（~30 TB 同步） |
| **核心前提（详见 §3）** | 开箱即用 | 单活控制面内置 **SQLite WAL 持久化 IAM**（`STRATABOX_IAM_DB_PATH`）+ L7 网关隔离 + WireGuard/Sidecar；跨实例多活部署前须升级共享 PostgreSQL HA（`GAP-P0-01/02`） | 同 B1 + 宿主机 `prep-edge-node.sh` & K8s `>= 1.28` `NodeSwap` (`LimitedSwap`) | 已内置原生 AWS SigV4 **S3 HTTP `Range`** 256 KiB 拉取器与跨节点 VM 快照分发；大规模自动同步可叠加热点层同步器（`GAP-P1-06`） |

#### B. 四层后端隔离分级与生产准入红线

| 后端 | 隔离边界（支持 `x86_64` 与 `aarch64` 双架构） | 实测冷启 / 恢复基线 | 生产准入与安全红线（详见 [02](02-host-provisioning-security.md) §3.1） |
| :--- | :--- | :--- | :--- |
| **`FnCall`** | 共享宿主内核（6x NS、RO Landlock、AppArmor、双架构 Seccomp、`lo`-only eBPF、`pids.max` 硬钳制、租户 env 清洗与共享编译缓存 `CompilerCachePool`） | 10 节点峰值 **`56,104 QPS`**（服务端均值 `0.47 ms`，`c=512` E2E `p50 = 6.18 ms`） | **仅限单一租户内部**可信/半可信短函数；严禁跨租户混用暖 Python 槽位（`GAP-P2-07`） |
| **`Container`** | 共享宿主内核（6x NS、`pivot_root`、23 `/proc`+6 `/sys` 掩蔽、15 Caps Drop、AppArmor、Landlock v8、双架构 Seccomp、纯 Rust `AF_NETLINK` + 全局单对 Cgroup v2 eBPF `connect4`/`connect6`+`udp4`/`udp6`、L7 Time-Machine 防污染网关、有状态 GPU/`ExclusiveMig` 租约、冻结态 `openat2` 零唤醒文件 I/O、XFS `pquota`、`PR_SCHED_CORE`） | 10 节点突发 **`1,068.7 /s`** · `40,000` 并发 **`~13 MiB`/容器** · 批量 Auto-Resume `p50 = 2.0 ms` · 冻结态文件读写 `~0.1 ms` | 适用于单租户 CI/CD、SWE/CUDA RL 受控评测；**禁止承载不可信多租户恶意代码**（尚缺 `CLONE_NEWUSER`）；必须配合宿主机 `stratabox_host_guard` + XFS `pquota` 卷 |
| **`MicroVm`** | **KVM 硬件虚拟化 + 独立 `15.75 MiB` 精简 Guest 内核 + Firecracker `jailer` (`UID 65534`, `CapEff=0`, Seccomp2)** + 跨节点稀疏快照（冷节点 `UFFD` $\rightarrow$ 热节点 `file` `MAP_PRIVATE`）+ `sandbox.fork(n)` | 10 节点快照克隆 **`189.5 /s`**（4k `p50 = 567 ms`，**`~19 MiB`/VM**，峰值 `4,535` 台；精简冷启 `131.7 /s`，`~63 MiB`/VM）· 批量 Auto-Resume `p50 = 218.5 ms`（Pause 释放 100% VMM RAM） | **多租户不可信代码、LLM 自主 Agent、公开 SaaS 执行的强制首选后端**；必须跑在裸金属（`systemd` 或 K8s `stratabox-edge-microvm` 专属池）并锁定 `--firecracker-jailer-mode required` |
| **`FullVm`** | **KVM 硬件虚拟化 + QEMU `8.2+`（`x86_64` & `aarch64` `virt,gic-version=max`）** + **强制 CoW `qcow2` & 白名单目录校验** + `vhost-vsock` + 宿主 TAP `nftables` | 10 节点突发 **`39.8 /s`** · `1,600` 并发 **`~265 MiB`/VM** · 批量 Auto-Resume `p50 = 241.5 ms` | 默认拒绝未授权宿主镜像路径并强制 CoW `qcow2` 叠加层；在完成 QEMU 进程非特权沙箱化（**`GAP-P0-06`**）前，**严禁向普通多租户开放**，仅限平台白名单预检镜像的专有隔离池 |

---

## 3. 生产就绪度差距总表（Production Readiness Gap Matrix）

下表汇总 5 份专项文档中的核心安全、高可用与规模化架构边界，按优先级统一编码并映射至对应 Rust Crate 模块、当前内置能力/运维缓解措施与三阶段演进路线图。

### 3.1 P0：核心安全与高可用基线对照表

| 统一编号 | 当前实现状态 | 主题与风险边界 | 关联专项 Gap ID | Crate / 源码模块 | 当前内置机制 / Day-1 运维规范 | 目标演进方案 | 里程碑 |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| **GAP-P0-01** | `单实例 SQLite WAL 已内置 / 多活 PG 演进` | **IAM 跨副本共享存储、默认弱口令、`--root-token` 明文传参、`in_flight` 预留崩溃泄漏及缺 Token 吊销 API** | Doc 01 `GAP-CP-01`, `GAP-CP-04`;<br/>Doc 02 `P0-2`;<br/>Doc 04 `OBS-GAP-04` | `stratabox-control/src/iam/`<br/>`stratabox-proto/src/models/`<br/>`stratabox-daemon/src/ops_cli/` | **已内置嵌入式零配置 SQLite WAL 持久化**（`STRATABOX_IAM_DB_PATH` / `{state_dir}/iam.sqlite3`，单节点重启不丢项目树、配额与 SHA-256 Token）；配合单活主备、256-bit 随机 Root Token（Vault/ESO）与 `/proc` `hidepid=2` | 面向多副本多活扩展共享 PostgreSQL HA + Redis 缓存；新增 `DELETE /v1/iam/tokens/{id}` 与密钥文件读取；Reservation 引入 150s TTL 租约 | **Phase 1 SQLite WAL** →<br/>**Phase 2 多活 PG** |
| **GAP-P0-02** | `Transfer Ticket 已内置 / mTLS 演进` | **控制面内部路由未强制鉴权、数据面跨租户 IDOR 与 Edge `/v1/edge/*` 内网传输加密** | Doc 01 `GAP-CP-02`;<br/>Doc 02 `P0-1` | `stratabox-control/src/{apiserver/,util.rs}`<br/>`stratabox-edge/src/{router/,ticket.rs}` | 数据面大文件直连已内置短时效 **HMAC-SHA256 Transfer Ticket**（`x-stratabox-transfer-ticket`）；管理面由 L7 网关 `403` 封堵内部路由 + Edge 仅监听 `127.0.0.1:19001` + WireGuard/Sidecar `:19080` + `stratabox_mgmt_guard` | 拆分内外网 Router；`ApiServer` 透传可信租户头由 Edge 本地 $O(1)$ 校验防 IDOR；`reqwest` + `axum` 接入原生 `tokio-rustls` 双向 mTLS (`:19443`) | Phase 1 缓解 →<br/>**Phase 2** |
| **GAP-P0-03** | `当前已内置` | **`FullVm` 宿主磁盘镜像白名单与强制 CoW `qcow2` 隔离** | Doc 02 `P0-3` | `stratabox-sandbox/src/{vm/,lib.rs}` | 强制 CoW `qcow2` 叠加层（无宿主盘直写旁路）；通过 `STRATABOX_VM_IMAGE_ALLOWLIST_DIRS`（默认空全拒绝）+ 双端 `canonicalize()` 软链校验 + `S_IFREG`/魔数与 UTF-8 安全解析约束镜像源 | 配合 `GAP-P0-06` QEMU 进程沙箱化后开放受控多租户 `FullVm` | **Phase 1 基线** |
| **GAP-P0-04** | `当前已内置` | **全局单对 Cgroup v2 eBPF (`connect4`/`connect6`+`udp4`/`udp6`) 阻断 IMDS/RFC1918/兄弟沙箱与 L7 Time-Machine 防污染** | Doc 02 `P0-4` | `stratabox-sandbox/src/network/`<br/>`stratabox-edge/src/time_machine/` | 纯 Rust `AF_NETLINK` 零子进程配网 + 单节点全局一对 eBPF 程序（`BPF_MAP_TYPE_HASH_OF_MAPS` + `LPM_TRIE` + `::ffff:a.b.c.d` 防绕过，零每沙箱 `BPF_PROG_LOAD`）默认拦截 IMDS/兄弟网段/RFC1918；叠加 L7 Time-Machine（`knowledge_cutoff` & `blocked_repos`）与 `stratabox_host_guard` | 持续维护 eBPF 丢包审计计数 | **Phase 1 基线** |
| **GAP-P0-05** | `内置钳制 / Phase 2 UserNS` | **租户 `STRATABOX_PIDS_MAX` 硬钳制、越权环境变量清洗与 Container/FnCall `CLONE_NEWUSER` 演进** | Doc 02 `P0-5` | `stratabox-sandbox/src/{container/,fncall/,cgroup/}` | `clamp_sandbox_pids_max`/`clamp_fncall_pids_max` 硬钳制 `<= node_cap`；`sanitize_{container,fncall}_tenant_env` 剥离越权 `STRATABOX_*`/`LD_PRELOAD`/`LD_AUDIT`/GPU 租约变量；不可信多租户负载强制路由至 `MicroVm` 池 | 为 Container/FnCall 引入 `CLONE_NEWUSER` + ID-mapped mounts | **Phase 1 钳制** →<br/>**Phase 2 UserNS** |
| **GAP-P0-06** | `规划演进` | **QEMU `FullVm` 以宿主机 `root` 无沙箱运行（无 `-runas`/`-chroot`/`-sandbox on`，QMP 未显式 `0600`）** | Doc 02 `P0-6` | `stratabox-sandbox/src/vm/` | 仅在独立隔离专有池面向内部受信任白名单镜像开放，配合 `auditd` 审计 `qemu-system-{x86_64,aarch64}` | 启用 `-runas <per-vm-uid>`、`-chroot`、`-sandbox on,...`、独立 AppArmor profile 与 QMP `0600` | Phase 1 隔离 →<br/>**Phase 2** |
| **GAP-P0-07** | `规划演进` | **Firecracker 默认 `JailerMode::Auto` 降级风险与多 MicroVM 共享单一 `65534:65534` UID/GID** | Doc 02 `P0-7` | `stratabox-sandbox/src/jailer/` | 生产 `edge.env` 与 K8s `daemonset-microvm.yaml` 强制 `--firecracker-jailer-mode=required` + `preflight` 强检 + `ptrace_scope=1` + `hidepid=2` | 生产默认切换为 `Required`；实现每 MicroVM 动态独立 UID/GID 池（如 `100000..165535`） | Phase 1 强制参数 →<br/>**Phase 2 UID 池** |
| **GAP-P0-08** | `当前已内置` | **Container `LocalExt4` `upperdir` 磁盘容量与 inode 硬配额** | Doc 02 `P0-8`;<br/>Doc 03 `STG-01`;<br/>Doc 04 `OBS-GAP-09a` | `stratabox-storage/src/{quota/,provider/}` | 统一 `scratch/{upper,work}` 父目录防跨 project `EXDEV`；Mode A 经 `ProjectIdPool (10000..=65000)` + `FS_XFLAG_PROJINHERIT` + `quotactl` (`Q_XSETQLIM`/`Q_SETQUOTA`) 施加 `bhard`/`ihard` 硬配额；无 `pquota` 宿主自动回退 Mode B（`-N <inodes>` + `LO_FLAGS_AUTOCLEAR` loopback ext4） | 生产挂载独立 XFS `pquota,ftype=1` NVMe 卷以运行零开销 Mode A | **Phase 1 基线** |
| **GAP-P0-09** | `当前已内置` | **Edge `Stopped`/`Failed` 终态回收、崩溃自愈与 `containerd-shim` 零停机热升级接管** | Doc 03 `EDGE-01` | `stratabox-edge/src/{config.rs,state/,service/}`<br/>`stratabox-sandbox/src/runtime/reattach/` | Reaper 集成 `evict_terminal_records_once()`（默认 900s / 2048 条）；有状态沙箱不设 `PR_SET_PDEATHSIG`，通过原子 `state.json` + 启动 `recover_sandboxes()` 实时 `Ping` 无损重接存活沙箱并自动回收死孤儿 | 持续保持启动期接管/自愈与外围定时 GC 双重保护 | **Phase 1 基线** |
| **GAP-P0-10** | `当前已内置` | **Edge 宿主机真实五维水位采样与 `AdmissionController` 熔断** | Doc 01 `GAP-CP-09`;<br/>Doc 03 `EDGE-02`;<br/>Doc 04 `OBS-GAP-03` | `stratabox-edge/src/{host_probe.rs,admission.rs,config.rs,service/}`<br/>`stratabox-daemon/src/node/` | `LinuxHostResourceProbe` 周期采集 `/proc/stat`、`/proc/meminfo` 与 `statvfs(2)` 真实 CPU/Mem/Swap/Disk/Inode 写入心跳与 `/metrics`；`AdmissionController` 五维超限直接返回 `503 RESOURCE_EXHAUSTED`（触发控制面透明重试）并按 `reason` 计数 | 可按集群机型调整五维熔断水位阈值 | **Phase 1 基线** |
| **GAP-P0-11** | `S3 & hf:// Range 已内置 / 验签演进` | **`ChunkedBackingStore` 原生 S3 / `hf://` HTTP `Range` 按需拉取、`layer publish-dir` 连续导出、自动 OCI 转 EROFS 缓存与非对称验签** | Doc 03 `STG-02`, `STG-03` | `stratabox-storage/src/{backing/,oci.rs}`<br/>`stratabox-daemon/src/layer_cli/` | **已内置原生 AWS SigV4 `s3://`、免凭证 `hf://`（`HF_ENDPOINT`）与 `http(s)://` HTTP `Range: bytes=offset-end` (`206 Partial Content`)** 256 KiB 分块拉取器（`STRATABOX_REMOTE_URI` / `STRATABOX_S3_*`）、`stratabox layer publish-dir` 5 文件连续 `data.blob` 导出及 singleflight **Auto OCI-to-EROFS 远程缓存转换**，兼容 On-Prem 3FS 与 JuiceFS/RWX PVC | 为 Manifest 与制品入库增加 Ed25519 / Cosign 非对称数字签名强校验 | **Phase 1 S3/HF Range** →<br/>**Phase 3 验签** |
| **GAP-P0-12** | `当前已内置` | **原生 Prometheus `/metrics` 端点、JSON 结构化日志与 Control/Edge 访问日志** | Doc 04 `OBS-GAP-01`, `OBS-GAP-02` | `stratabox-proto/src/{metrics.rs,routes.rs}`<br/>`stratabox-control/src/{metrics.rs,apiserver/}`<br/>`stratabox-edge/src/{metrics/,router/,service/}`<br/>`stratabox-daemon/src/ops_cli/` | 零外部依赖原生 Prometheus 0.0.4 `GET /metrics`（Control + Edge，严格 Axum `MatchedPath` 低基数模板，覆盖五维水位、L2 缓存、`ublk`/OverlayBD 块存储与 UFFD 按需缺页指标）；全局 `--log-format json` / `STRATABOX_LOG_FORMAT=json` 与 `tower_http::trace::TraceLayer`；配套 K8s `ServiceMonitor` & `PrometheusRule` | OTel `traceparent` 与编译缓存/GPU 细分指标归入 `GAP-P1-15` | **Phase 1 基线** |

### 3.2 P1：规模化必需级（百节点多租户高可用与日常自动化运维必需）

| 统一编号 | 缺口主题 | 关联专项 Gap ID | Crate / 源码模块 | 核心工程落地方案 | 里程碑 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **GAP-P1-01** | **Edge 原生优雅排空（Cordon/Drain API）与 Control/Edge `/readyz` 就绪探针** | Doc 01 `GAP-CP-03`;<br/>Doc 03 `EDGE-05`;<br/>Doc 04 `OBS-GAP-05` | `stratabox-edge`, `stratabox-control`, `stratabox-proto` | 新增 `POST /v1/edge/cordon` 与心跳 `schedulable` 字段（与 `healthy` 解耦），解除 Sidecar 503 排空 `<=3` 台并发限制；新增校验健康 Edge/磁盘/非排空的 `/readyz` | Phase 2 |
| **GAP-P1-02** | **`Watcher` 动态 Edge 注册表持久化与成员发现（替代静态 `--seed-edge` / 周期重注册）** | Doc 01 `GAP-CP-05` | `stratabox-control/src/watcher/` | 接入 etcd/Consul（Edge 15s Lease TTL 自动注册/摘除）+ `DELETE /v1/watcher/edges/{id}` + `RemoteHttp` 路由缓存 TTL 失效 | Phase 2 |
| **GAP-P1-03** | **Edge `CommandLog` 内存环形上限（运行态 `state.json` 热升级接管已内置）** | Doc 01 `GAP-CP-06`;<br/>Doc 03 `EDGE-03` | `stratabox-edge/src/state/` | `PersistedSandboxState` 原子落盘与 `recover_sandboxes()` 无损热重启接管**已内置**；后续为 `CommandLog` 增加每沙箱条数（256）/字节（32 MiB）环形上限 | Phase 2 |
| **GAP-P1-04** | **独立微服务启动 CLI、统一配置文件（`--config`）与关键内部参数暴露** | Doc 01 `GAP-CP-07`;<br/>Doc 03 `CFG-01` | `stratabox-daemon/src/{ops_cli/,node/}`, `stratabox-storage`, `stratabox-sandbox` | 拆分 `iam`/`watcher`/`placement`/`apiserver` 启动命令；支持 TOML 配置暴露 `--backends`、`--cloud-synced-layers`、多盘分离路径、`Tmpfs` (`nr_inodes=`)、巡检周期、`vm_writable_disk_mb`/`docker_disk_mb`、`jailer fsize` | Phase 2 |
| **GAP-P1-05** | **EROFS 只读挂载 `umount` 空闲卸载与活跃层删除保护（L2 `85%->70%` 引用计数 LRU 驱逐已内置）** | Doc 03 `STG-04`;<br/>Doc 04 `OBS-GAP-09b` | `stratabox-storage/src/{backing/,provider/}` | **L2 Cache 引用计数钉住 + `85% -> 70%` 高低水位 LRU 驱逐器（`L2ChunkEvictor`）已内置**；后续补齐冷层挂载 30m 空闲自动 `umount` 与 `delete_layer` 活跃引用 `409` 拦截 | Phase 2 |
| **GAP-P1-06** | **共享存储分布式 Mark-Tombstone-Sweep GC 与 `cloud_synced_layers` 自动同步闭环** | Doc 03 `STG-05` | `stratabox-control/src/placement.rs`, `stratabox-daemon/src/storage_sync/` | 建设 Storage GC Coordinator（全局 Mark → 72h 隔离软删 → 限速清扫）；构建 Top-K 热点同步器与 `PUT /v1/placement/cloud_synced_layers` 热更新接口 | Phase 3 |
| **GAP-P1-07** | **`check_health_once` 并发化（防队头阻塞）与 `Paused` 沙箱内存折算超卖准入** | Doc 03 `EDGE-04` | `stratabox-edge/src/{service/,admission.rs}` | 健康巡检改为有界并发（`Semaphore(16)`）；准入器区分 `running_reserved_mb` 与 `paused_reserved_mb` 按折算系数结合 Swap 预算放量 | Phase 2 |
| **GAP-P1-08** | **`FuseServer` 固定 4 Worker 线程与后台队列深度可配置** | Doc 03 `STG-06` | `stratabox-storage/src/fuse_dev/` | 将 `DEFAULT_FUSE_WORKERS`、`max_background` 与拥塞阈值改为可配（建议默认 `workers = min(16, cpus/2)`、`max_background = 256`） | Phase 2 |
| **GAP-P1-09** | **Edge Daemon 特权拆分（缩小 `root` 地址空间暴露面）** | Doc 02 `P1-1` | `stratabox-daemon`, `stratabox-edge` | 拆分无特权 HTTP/JSON/Tar 解析进程与受限特权执行 Helper（短期用最小化 `CapabilityBoundingSet` 缓解） | Phase 2 |
| **GAP-P1-10** | **cgroup v2 `io.max` 块设备限流、eBPF/nftables 安全拦截计数与失败现场日志转存** | Doc 02 `P1-2`;<br/>Doc 04 `OBS-GAP-08` | `stratabox-sandbox/src/{cgroup/,network/}`, `stratabox-edge/src/service/` | `cgroup/` 写入工作盘 `io.max`；eBPF 增加 Per-CPU drop map 计数；`mark_failed_locked` 删目录前转存 16 KiB `aether.log`/`fc-serial.log` 尾行 | Phase 2 |
| **GAP-P1-11** | **Container Seccomp/AppArmor/Caps 进一步收敛（封堵 `io_uring`/`userfaultfd`/`keyctl`/`ptrace`）** | Doc 02 `P1-3` | `stratabox-sandbox/src/seccomp/` | Denylist 增封 `io_uring_*`、`userfaultfd`、`keyctl`/`add_key`、`ptrace`；剥离 `CAP_NET_RAW`/`CAP_SYS_RESOURCE`；AppArmor 移除 `allow io_uring,` 与 `allow ptrace,` | Phase 2 |
| **GAP-P1-12** | **Guest 内核默认开启 KASLR（移除生产 `nokaslr`）与内核/Hypervisor CVE 补丁流水线** | Doc 02 `P1-4` | `stratabox-sandbox/src/{firecracker/,vm/}` | `nokaslr` 仅限 bench 可选，生产默认启用 KASLR；建立带版本号、vermagic 与签名的 Guest 制品自动同步与 24h/72h CVE 滚动更新机制 | Phase 2 |
| **GAP-P1-13** | **启动期全量孤儿自愈（自定义 jailer / `dv*`/`dt*` / `stratabox_vm_*`）与 `doctor` 路径感知** | Doc 02 `P1-5`;<br/>Doc 03 `OPS-01` | `stratabox-storage/src/orphan_gc/`, `stratabox-daemon/src/doctor/`, `Makefile` | 扩展 `orphan_gc/` 覆盖自定义 jailer 与残留网络接口/nftables；`doctor/` 读取 `STRATABOX_FIRECRACKER_CHROOT_BASE`；生产禁用在线 `make clean-orphans` | Phase 2 |
| **GAP-P1-14** | **内置过滤 DNS 透明代理（防 DNS 隧道外泄）与域名动态 IP 后台刷新** | Doc 02 `P1-6` | `stratabox-sandbox/src/network/` | 仅解析白名单域名（防开启出网后滥用 `:53` 隧道外泄）并定时将 CDN 变化 IP 同步至 `CgroupEbpfFirewall`/`nftables` | Phase 2 |
| **GAP-P1-15** | **结构化安全审计流、OTel `traceparent` 追踪与 `DetailedStorageStats`/FnCall 细分延迟导出（UFFD 与 `ublk`/OverlayBD 指标已内置）** | Doc 02 `P1-7`;<br/>Doc 04 `OBS-GAP-06`, `OBS-GAP-07` | `stratabox-proto`, `stratabox-control`, `stratabox-edge`, `stratabox-storage`, `stratabox-sandbox` | **Edge `/metrics` 已原生导出全量 `UffdTelemetry`（9 组）与 `BlockIoTelemetry`（7 组）**；后续新增 JSON 安全审计流、`RpcRequestFrame` 透传 `traceparent` 接入 OTLP，并补齐 `DetailedStorageStats` 与 FnCall 延迟/GPU 租约细分指标 | Phase 2 |

### 3.3 P2：高阶优化级（大规模弹性集群、极致性能与前沿安全演进）

| 统一编号 | 缺口主题 | 关联专项 Gap ID | Crate / 源码模块 | 演进方向 | 里程碑 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **GAP-P2-01** | **Cloud-Burst `>80%` 双水位滞回（80%/70%）与多副本并发 `DELETE` 幂等配额释放** | Doc 01 `GAP-CP-08` | `stratabox-control`, `stratabox-edge` | 防止 80% 边缘震荡；Edge `DELETE` 返回 `was_active: bool` 消除跨副本重复扣减 | Phase 3 |
| **GAP-P2-02** | **`[当前已内置]` VM 快照跨节点 256 KiB 稀疏分发、冷节点 `UFFD` $\rightarrow$ 热节点 `file` 克隆与 `sandbox.fork(n)`** | Doc 01 `GAP-CP-08`;<br/>Doc 03 `STG-08` | `stratabox-sandbox/src/{runtime/snapshots,uffd/remote}`, `stratabox-edge/src/service/snapshots` | **已内置**：`SEEK_DATA`/`SEEK_HOLE` 256 KiB 稀疏快照发布至 SharedDir / Peer-Edge HTTP `Range` / S3 `Range`，冷节点首克隆 `UFFD` 毫秒级启动 + 后台稀疏物化 $\rightarrow$ 第 2..N 克隆自动切换 `file` (`MAP_PRIVATE`) 共享页缓存，并支持 `POST /v1/sandboxes/{id}/fork` (`1..128`) 与 `max_concurrent_snapshots` 信号量限流 | **已内置** |
| **GAP-P2-03** | **网络/对象存储 256 KiB Chunk 独立 zstd 压缩（解耦传输压缩与本地未压缩 DAX 直读）** | Doc 03 `STG-07` | `stratabox-storage` | 远端按 256 KiB chunk 独立 zstd 压缩（省 2–3× 带宽/存储），拉取解压后以未压缩格式落盘 L2 保 DAX 零拷贝 | Phase 3 |
| **GAP-P2-04** | **基于 `FUSE_READ` 热度画像的自动预热与后台异步 Compaction 编排** | Doc 03 `STG-09` | `stratabox-storage`, `stratabox-control` | 上报首次访问 chunk bitmap 生成热点清单，空闲窗口自动触发预热与层合并 | Phase 3 |
| **GAP-P2-05** | **`[当前已内置]` `ublk_drv` + `io_uring` 零拷贝块后端（含 `LoopFuse` 回退、OverlayBD 与 `BlockIoTelemetry` `/metrics`）及双栈 eBPF 钩子** | Doc 02 `P2-3`;<br/>Doc 03 `STG-10` | `stratabox-storage`, `stratabox-sandbox` | **已内置**：全局单对 Cgroup v2 eBPF `connect4`/`connect6` + `udp4`/`udp6`（含 `::ffff:a.b.c.d` 防绕过），以及基于 `/dev/ublk-control` `IORING_OP_URING_CMD` + `UBLK_F_USER_RECOVERY` 的原生 OverlayBD `/dev/ublkbN` 驱动与 Prometheus 块 I/O 遥测 | **已内置** |
| **GAP-P2-06** | **Firecracker `jailer` 默认启用 `--new-pid-ns`、`--resource-limit fsize` 与 `--parent-cgroup`** | Doc 02 `P2-1` | `stratabox-sandbox/src/jailer/` | 基于 jailer PID 文件跟踪实现原生 PID NS 隔离、文件大小硬上限与无竞态 cgroup 挂载 | Phase 3 |
| **GAP-P2-07** | **`FnCall` 暖 Python 槽位按 `project_id` 强隔离或调用级 CoW `fork` 状态清零** | Doc 02 `P2-2` | `stratabox-sandbox/src/fncall/` | 杜绝跨调用 `sys.modules`/C 扩展内存残留，支持安全的多租户无状态函数复用 | Phase 3 |
| **GAP-P2-08** | **黑盒合成探针（Synthetic Canary）与 `stratabox doctor --prom` Textfile 导出** | Doc 04 `OBS-GAP-10` | `stratabox-daemon/src/doctor/` | 每分钟端到端拨测 4 种后端黄金路径，并将 `doctor` 结果原生输出给 `node_exporter` | Phase 3 |
| **GAP-P2-09** | **机密计算（AMD SEV-SNP / Intel TDX）与全链路供应链签名 + `dm-verity` 度量** | Doc 02 `P2-4` | `stratabox-sandbox`, `stratabox-storage` | 面向金融/政务等超高安全等级场景提供硬件级内存加密与镜像运行时完整性度量 | Phase 3 |

### 3.4 三阶段生产演进里程碑路线图

```mermaid
flowchart LR
    P1["Phase 1: 单群生产基线<br/>(≤ 20 裸金属 Edge, systemd 或 K8s 专属节点池)<br/>• 内置运行时基线:<br/>  GAP-P0-03/04/05(钳制)/08/09/10/12<br/>  + K8s 专属节点池 deploy/<br/>• 运维隔离规范: IAM 单活主备 + L7/Ingress 403 封堵 +<br/>  WireGuard/VLAN Sidecar + Jailer Required +<br/>  stratabox_host_guard + 3FS/JuiceFS 共享层<br/>• 验收: PRR 6 阶段通过 + CHAOS-01/02"]

    P2["Phase 2: 多租户高可用集群<br/>(20 ~ 160 Edge, 3-AZ 多活 + K8s HPA)<br/>• 根治剩余核心 P0:<br/>  GAP-P0-01 PostgreSQL IAM +<br/>  GAP-P0-02 原生 Rustls mTLS/IDOR +<br/>  GAP-P0-05 UserNS + GAP-P0-06 QEMU 沙箱 +<br/>  GAP-P0-07 Jailer 独立 UID 池<br/>• 补齐核心 P1:<br/>  etcd 发现 / 原生 Cordon+readyz /<br/>  L2 LRU+EROFS refcount / 并发探活 /<br/>  io.max + Seccomp 收紧 + OTel 追踪"]

    P3["Phase 3: 大规模弹性混合云集群<br/>(160+ Edge Scale Unit + >80% Cloud-Burst)<br/>• 补齐跨云存储闭环:<br/>  GAP-P0-11 原生 S3/OSS CAS 验签拉取 +<br/>  分布式 GC Coordinator + 30 TB 热点同步 +<br/>  双水位滞回<br/>• 高阶性能与安全演进:<br/>  跨节点 VM 快照克隆 / chunk zstd /<br/>  ublk 零拷贝 / FnCall CoW 隔离 /<br/>  合成拨测与机密计算"]

    P1 --> P2 --> P3
```

---

## 4. 生产上线前总检清单

任何生产环境首次上线或重大版本发布（无论采用裸金属 `systemd` 还是 Kubernetes 专属节点池路线），必须逐项完成以下 5 大门禁签收（任一 `[BLOCKER]` 未通过禁止放流）：

### Gate 1：制品构建与供应链完整性
- [ ] **[BLOCKER]** CI 执行 `make clippy`（0 告警）与 `make test`（全 Workspace 绿灯），使用 `make build`（或 `deploy/docker/Dockerfile.{control,edge}`）编译锁定 `Cargo.lock` 的 Release 产物（`stratabox`、`stratabox-daemon`、`stratabox-agent`）。
- [ ] **[BLOCKER]** 强校验 `stratabox-agent` 为 100% 静态 musl ELF（`readelf -l` 无 `INTERP`、`readelf -d` 无 `NEEDED`），并在生产 `edge.env` 或 K8s DaemonSet 中显式锁定 `STRATABOX_AGENT_BIN`（杜绝宿主机触发按需 `cargo build`）。
- [ ] **[BLOCKER]** 核对 Firecracker 与 `jailer` 主次版本完全一致（如 `v1.18.0`），核对 `vmlinux` 与 `modules/*.ko`（`vsock`/`erofs`/`overlay`/`pmem`）的 `vermagic` 匹配并通过 `SHA256SUMS` 校验。

### Gate 2：宿主机内核、存储与虚拟化基线
- [ ] **[BLOCKER]** 所有 Edge 裸金属满足 Linux `>= 6.12`、cgroup v2 Unified Hierarchy（含 `cpu`/`memory`/`pids`/`io`）、LSM 含 `landlock,apparmor,bpf` 且预加载 `/etc/apparmor.d/stratabox-sandbox (enforce)`。
- [ ] **[BLOCKER]** 已应用 `/etc/sysctl.d/99-stratabox-edge.conf`（含 `ip_forward=1`、`nf_conntrack_max=1048576`、`apparmor_restrict_unprivileged_userns=1`、`unprivileged_userfaultfd=0`、`unprivileged_bpf_disabled=1`、`kptr_restrict=2`）并启用 `zswap` + 独立 NVMe Swap 分区；K8s 节点额外应用 `deploy/k8s/node-prep/kubelet-swap-cgroup.yaml`（`cgroupDriver: systemd`、`failSwapOn: false`、`LimitedSwap`）及独占污点 `stratabox.io/edge=true:NoSchedule`。
- [ ] **[BLOCKER]** Edge 节点完成 3 卷 NVMe 物理隔离：`store` 卷承载不可变 EROFS + L2 + `vmlinux` + `jailer`（`/var/lib/stratabox/store/jl` 同卷硬链接，路径总长 `< 108` B）；`runtime` 卷启用 XFS `pquota` + `ftype=1`（`xfs_info` 实证）且 `--work-dir` 已显式指定（严禁落入 `tmpfs` 或省略 `--work-dir`）。
- [ ] **[BLOCKER]** 每台节点通过 `stratabox-edge-preflight.sh`（或 K8s `preflight` InitContainer：解析 `stratabox doctor --json`，`failed == 0`、`static_musl_agent == PASS`，MicroVM 池额外强制 `kvm == PASS` 与 `firecracker_microvm == PASS`）；裸金属 `systemd` 已配置 `Delegate=yes`、`OOMScoreAdjust=-900`、`LimitNOFILE=1048576` 与最小化 `CapabilityBoundingSet`。

### Gate 3：网络零信任、入口加固与安全红线
- [ ] **[BLOCKER]** Control Plane 已替换默认 `--root-token` 为 KMS/Vault 注入的 `>= 256-bit` 随机密钥（K8s Secret `stratabox-control-secrets` / Key `STRATABOX_ROOT_TOKEN`），宿主机 `/proc` 已挂载 `hidepid=2`，K8s `stratabox-control` 命名空间启用 PSA `restricted`，对外强制经过 L7 TLS 1.3 网关/Ingress。
- [ ] **[BLOCKER]** L7 网关 / K8s Nginx Ingress 已验证：① `/v1/watcher/*`、`/v1/placement/*`、`/v1/iam/authorize`、`/v1/iam/internal/*` 与 `/metrics` 外网均返回 `403`；② `/v1/layers/{upload,import_oci}` 零缓冲且超时 `660s`；③ 扇出限流仅限制 `GET`/`DELETE`（`POST /v1/sandboxes` 无误限流）；④ 裸金属 Keepalived 探活或 K8s `NetworkPolicy`（`stratabox-control-netpol` 精确放行 Edge 管理 VLAN CIDR）验证通过。
- [ ] **[BLOCKER]** Edge 仅监听 `127.0.0.1:19001`，外部经 WireGuard `wg0` 或 K8s 专属管理 VLAN + Nginx Sidecar `:19080`（或阶段二原生 mTLS `:19443`）接入；宿主机同时生效且独立分表：`table inet stratabox_mgmt_guard`（管理口入站）与 `table inet stratabox_host_guard`（`priority -30`，阻断 `169.254.0.0/16` IMDS、RFC1918、`10.233.0.0/16` 兄弟沙箱互访、未受控 IPv6 与宿主机/K8s 控制端口）。
- [ ] **[BLOCKER]** 沙箱 DNS 指向内部受控过滤 DNS（禁直连公网 `1.1.1.1`/`8.8.8.8`）；MicroVM 节点锁定 `--firecracker-jailer-mode required`；多租户环境保持 `STRATABOX_VM_IMAGE_ALLOWLIST_DIRS` 未设置（默认拒绝 `FullVm` 宿主路径，仅隔离专有池按需白名单放行）。
- [ ] **[BLOCKER]** `/etc/audit/rules.d/60-stratabox.rules` 已加载对接 SIEM，且 `/usr/local/libexec/stratabox-sec-audit.sh` 返回 `AUDIT PASS`。

### Gate 4：功能回归、红队安全与性能基准验收（PRR）
- [ ] **[BLOCKER]** 在预发隔离节点全量通过 `pytest -v tests/e2e/`（14/14 PASS，含 `test_07_red_team_security_checks` 6 项红队攻防、`test_03` Firecracker Jailer 与 `test_rl_production_regressions` `SIGKILL` 零泄漏）。
- [ ] **[BLOCKER]** 在目标硬件机型运行 `stratabox-daemon bench --output /tmp/prr_bench.md --json-out /tmp/prr_bench.json`，核验 Warm L2 加速比 `>= 10x`、共享 EROFS 挂载 `== 3`、$N=8$ PSS 节省 `>= 60%`、Auto-Resume `<= 100 ms`、50% BE 下 LS P99 膨胀 `<= 25%` 且 `PR_SCHED_CORE` cookie 非 0。
- [ ] **[BLOCKER]** 若为 Kubernetes 生产集群，额外完成 [05-kubernetes-deployment.md](05-kubernetes-deployment.md) §4.5 全套 5 项端到端验证（`doctor --json`、Ingress `403`、原生 `/metrics` & JSON 日志、Container/MicroVM Pause + Auto-Resume）。

### Gate 5：可观测性、孤儿治理、混沌演练与变更就绪
- [ ] **[BLOCKER]** Prometheus 告警规则（`deploy/k8s/base/monitoring/prometheusrule.yaml` 或 `stratabox-alerts.yaml`）、4 套 Grafana Dashboard、原生 Control/Edge `/metrics` + `node_exporter` 及 `--log-format json` 集中日志采集已上线，且 P0 电话/值班告警通道完成端到端模拟触发验证。
- [ ] **[BLOCKER]** 所有 Edge 节点已部署零误杀孤儿清理（裸金属为 `/usr/local/sbin/stratabox-orphan-gc.sh` + `systemd` Timer，K8s 为同 Pod `orphan-gc` Sidecar；先以 `--dry-run` 观察 24h 确认零误判再切 `--apply`），运维团队已明确禁止对在线节点执行 `make clean-orphans`。
- [ ] **[BLOCKER]** 已完成至少 1 轮 **CHAOS-01**（Edge `SIGKILL` 零残留挂载验证）、**CHAOS-02**（Control Plane 杀进程恢复 + 存量沙箱零中断验证）以及单节点 Sidecar `503` 优雅排空与回滚演练（裸金属 `upgrade_edge.sh` / K8s [Doc 05 §5.2](05-kubernetes-deployment.md#52-edge-节点零中断优雅排空与逐台升级-sop)）。
- [ ] **[BLOCKER]** 值班团队已熟悉 6 大故障应急 Runbook（[04](04-observability-sre-runbooks.md) §2）、K8s 专属排障速查表（[05](05-kubernetes-deployment.md) §5.4）、热断网指令（`PATCH /v1/sandboxes/{id}/network_rules`）以及高危安全漏洞私密上报渠道（[`SECURITY.md`](../../SECURITY.md) / `openstrata@gmail.com`）。
