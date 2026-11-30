# StrataBox 生产级控制面高可用、部署拓扑与发布架构方案

> **适用范围**：StrataBox 生产级平台架构师、基础设施工程师与 SRE 团队  
> **文档定位**：本文档是《StrataBox 生产级运维部署总方案》的第 1 篇专项文档，聚焦 **生产部署拓扑选型、控制面高可用与网络入口安全、配置与启动参数参考、状态持久化与高可用差距分析、容量规划模型、构建发布与零停机变更**。  
> **参考范围**：涵盖 `crates/stratabox-{control,daemon,edge,proto}/`、`Makefile`、`docs/{architecture,env_report}.md` 及 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md)。处于规模化演进路线图中的生产能力显式标注为 `[Gap - P0/P1/P2]` 并提供工程落地方案。

---

## 1. 生产部署拓扑选型

### 1.1 三种部署形态对比

结合 StrataBox 的无状态控制面设计与内核级 Edge 沙箱运行时（`arXiv:2609.22978` §2.4、§3.2–§3.4），生产体系按演进阶段划分为三种拓扑形态：

| 维度 | 拓扑 A：单机验证拓扑 | 拓扑 B：多可用区裸金属生产拓扑 | 拓扑 C：混合云弹性突发拓扑（`>80%` Cloud-Burst） |
| :--- | :--- | :--- | :--- |
| **典型启动方式** | `stratabox cluster`（单进程） | 跨 3 AZ `stratabox control` 集群 + 裸金属 `stratabox edge` 独立池 | 拓扑 B + 公有云弹性 Edge 节点池（`stratabox edge --is-cloud`） |
| **控制面形态** | 进程内统一 `ControlPlane`（`IAM`+`Watcher`+`Placement`+`ApiServer`） | L4 VIP + L7 TLS 网关 → 单活主备控制面（已内置嵌入式 SQLite WAL 持久化 `IAM`；多副本双活演进共享 PG HA） | 同拓扑 B，经专线/VPN 纳管云端 Edge，开启 `>80%` 突发调度 |
| **共享层存储** | 本地 `work_dir/shared_3fs` 目录 | 分布式 3FS（`--shared-3fs-dir`）或原生 AWS SigV4 **S3 HTTP `Range`** 256 KiB 按需拉取 + 节点本地 NVMe（`85%->70%` L2 LRU 淘汰） | 本地 3FS + 云端 S3/热点层子集同步（论文 §3.4：30 TB EROFS 覆盖 ~70% 容器任务） |
| **承载规模参考** | 1 机 / ≤ 64~256 沙箱 | 单规模单元：~160 节点 / ~30,000 核 / ~250 TB DRAM / >380K 并发沙箱 | 本地满载（>80%）后由云端 200 台 VM/单元吸收 ~30% 峰值溢出 |
| **网络隔离** | `127.0.0.1` 本机回环 | Trusted Client / Control DMZ / Untrusted Edge 三域物理或 VLAN 隔离 + 内网 mTLS | 本地三域隔离 + 跨云加密隧道（IPsec/WireGuard）+ 严格出向白名单 |
| **适用场景** | 本地开发、CI 回归、PRR 验收、`stratabox bench` | 生产 RL Rollout、SWE/OJ 评测、安全红队沙箱、GUI/Android VM | 大规模训练突发（单作业 32K 沙箱脉冲）、周期性集中评测峰值 |

> **架构实现说明**：
> - `stratabox cluster`（`crates/stratabox-daemon/src/ops_cli/`）在单进程内组装 1 个 `ControlPlane` 与 $N$ 个 `RunningEdgeNode`（默认 `--edges 2`，监听 `127.0.0.1:18080`），适合开发/验收，**严禁用于生产多租户环境**。
> - `PlacementEngine`（`crates/stratabox-control/src/placement.rs`）已内置混合云突发逻辑：仅当本地健康节点综合利用率 `on_prem_utilization > 0.80`（`CLOUD_BURST_UTIL_THRESHOLD`，`crates/stratabox-proto/src/constants.rs`）或无健康本地节点时，才允许向 `is_cloud == true` 的云端节点调度，且严格要求请求的全部层（`base` + `workspace` + `toolkit`）存在于 `cloud_synced_layers` 或目标云节点的 `cached_layers` 中。

### 1.2 多可用区裸金属 + 混合云突发生产全景拓扑

```mermaid
flowchart TB
    subgraph ClientZone["Zone 1: Trusted Training & Eval Network"]
        SDK["Training / Eval Clients (4 SDKs: Python/Rust/Go/JS, Harbor, verl, CLI & ssh)"]
    end

    subgraph IngressZone["Zone 2A: Edge Ingress & TLS Termination (Multi-AZ)"]
        L4["L4 VIP (BGP ECMP / Keepalived + LVS)"]
        L7A["L7 Gateway AZ-A (Nginx / Envoy TLS 1.3)"]
        L7B["L7 Gateway AZ-B (Nginx / Envoy TLS 1.3)"]
        L4 --> L7A
        L4 --> L7B
    end

    subgraph ControlZone["Zone 2B: Control Plane DMZ (Stateless ApiServer + SQLite WAL / Shared DB)"]
        APIA["Control Plane Replica AZ-A (ApiServer + Preview Proxy + Placement + SQLite WAL IAM)"]
        APIB["Control Plane Replica AZ-B (Standby / Active with Shared PG)"]
        APIC["Control Plane Replica AZ-C (Standby / Active with Shared PG)"]
        IAMStore["[Target Multi-Master] Shared IAM Store (PostgreSQL HA + Redis Cache)"]
        RegStore["[Target P1] Edge Registry (etcd / Consul Lease)"]
        APIA -.-> IAMStore
        APIB -.-> IAMStore
        APIC -.-> IAMStore
        APIA -.-> RegStore
        APIB -.-> RegStore
        APIC -.-> RegStore
    end

    subgraph OnPremEdge["Zone 3A: On-Premise Bare-Metal Edge Fleet (Isolated Mgmt + Sandbox VLANs)"]
        PoolFn["FnCall Pool (CPU + GPU/MIG, tags: cpu,gpu,mig)"]
        PoolCtr["Container Pool (EROFS + OverlayFS + cgroup v2 + eBPF)"]
        PoolUvm["MicroVM Pool (Bare-Metal Firecracker + Jailer + UFFD)"]
        PoolVm["FullVM Pool (Bare-Metal QEMU/KVM + vhost-vsock)"]
    end

    subgraph SharedStorage["Shared Backing Storage"]
        FS3["3FS Cluster Mount (--shared-3fs-dir, Read-Only EROFS & Blobs)"]
        NVMe["Node-Local NVMe (upperdir / workdir / 256KiB L2 Cache / Swap)"]
    end

    subgraph CloudBurst["Zone 3B: Cloud-Burst Pool (Active when on_prem_utilization > 0.80)"]
        Tunnel["Direct Connect / WireGuard / IPsec VPN"]
        CloudEdge["Cloud VM Edges (--is-cloud, 30TB Synced Hot EROFS Subset)"]
        CloudObj["Cloud Object/Block Cache (Synced EROFS Layers)"]
    end

    SDK -->|"HTTPS 443 + Bearer Token"| L4
    L7A -->|"HTTP/2 Internal"| APIA
    L7A -->|"HTTP/2 Internal"| APIB
    L7B -->|"HTTP/2 Internal"| APIB
    L7B -->|"HTTP/2 Internal"| APIC

    APIA -->|"Internal mTLS (/v1/edge/*)"| PoolFn
    APIA -->|"Internal mTLS (/v1/edge/*)"| PoolCtr
    APIB -->|"Internal mTLS (/v1/edge/*)"| PoolUvm
    APIC -->|"Internal mTLS (/v1/edge/*)"| PoolVm

    APIC -->|"mTLS over VPN (only > 80%)"| Tunnel
    Tunnel --> CloudEdge
    CloudEdge --- CloudObj

    PoolFn --- FS3
    PoolCtr --- FS3
    PoolUvm --- FS3
    PoolVm --- FS3
    PoolCtr --- NVMe
    PoolUvm --- NVMe
```

### 1.3 裸金属 `systemd` vs Kubernetes `DaemonSet` 深度取舍分析

StrataBox 的 **Control Plane** 与 **Edge Runtime** 具有截然不同的系统边界，必须分面决策，不能一概而论：

| 评估维度 | 裸金属 + `systemd`（Edge 节点） | Kubernetes `DaemonSet`（Edge 节点） | 运行时机制与工程影响 |
| :--- | :--- | :--- | :--- |
| **KVM 与嵌套虚拟化** | 原生直接访问 `/dev/kvm`、`/dev/vhost-vsock`、Firecracker `jailer` `chroot` | 需 `privileged: true` + Device Plugin；若 K8s 节点本身是云 VM 则触发嵌套虚拟化性能塌陷 | `stratabox-sandbox` 直接调用 Firecracker `jailer`（`jailer/`）与 QEMU KVM（`vm/`）；论文 §3.3 明确指出 MicroVM 必须运行于裸金属。 |
| **Mount Namespace 与 EROFS/FUSE** | 进程启动前调用 `unshare(CLONE_NEWNS)` + `mount("/", MS_SLAVE \| MS_REC)`，无额外容器层干扰 | 必须开启 `hostPID: true` + `mountPropagation: Bidirectional`，易与 `kubelet` 挂载 GC、containerd 卸载链路产生竞态 | `ops_cli/` 在 Tokio 启动前强制进入私有 mount ns；Linux 7.0 直挂文件型 EROFS（无 `/dev/loop`）及 FUSE `/dev/fuse`（多设备 `--blobdev` / `CowBlockDevice`）均要求直接操作内核挂载表。 |
| **cgroup v2 控制权** | `systemd` 配置 `Delegate=yes`，由 `Edge` 独占 `/sys/fs/cgroup/stratabox-*`，原生操控 `cgroup.freeze`/`cgroup.kill`/`memory.reclaim`/`cpu.idle` | 绕过 `kubepods.slice` 直接在根 `/sys/fs/cgroup` 建子树，破坏 kubelet 内存/PID 记账，易触发 kubelet `EvictionManager` 误驱逐，且 K8s 默认关闭 Swap 或限制 `memory.reclaim` | `node/` 硬编码创建 `/sys/fs/cgroup/stratabox-<edge_id>-<uuid8>`；`reclaim/` 依赖启用 Swap + `memory.reclaim` 实现容器 `pause`/`resume` 内存回收。 |
| **网络命名空间与防火墙** | 纯 Rust `AF_NETLINK (NETLINK_ROUTE)` 零子进程配网 + 单节点一次 NAT 引导 + 全局单对 cgroup v2 eBPF (`connect4`/`connect6` + `udp4`/`udp6`) | 必须 `hostNetwork: true`，极易与通用 CNI 的 eBPF/nftables/iptables 规则链发生钩子抢占或规则覆盖 | `network/` 通过 `BPF_MAP_TYPE_HASH_OF_MAPS` (`LPM_TRIE` + `::ffff:a.b.c.d` 防绕过) 实现零每沙箱 `BPF_PROG_LOAD`。 |
| **安全边界与 LSM/QoS** | 原生加载 AppArmor `stratabox-sandbox` profile、Landlock ABI v8、双架构 Seccomp（`x86_64` & `aarch64`）、`PR_SCHED_CORE` SMT 隔离 | `privileged: true` + `hostNetwork` + `hostPID` 等同于放弃 K8s 普通 Pod 隔离模型，需专属污点节点池（见 Doc 05） | `env_report.md` 实测 `apparmor_restrict_unprivileged_userns=1`、`PR_SCHED_CORE` 需宿主机调度域直接控制。 |
| **运维编排复杂度** | 配合 Ansible/Salt + `containerd-shim` 风格热升级（`state.json` + `recover_sandboxes()`）+ `stratabox doctor` 验收，故障排查链路极短 | 引入 kubelet/containerd/CNI 多层故障面；必须使用 `updateStrategy: OnDelete` + Sidecar 排空避免默认滚动杀光活沙箱 | `EdgeConfig` 支持 `preserve_sandboxes_on_shutdown` + `recover_on_startup` 实现守护进程热升级重接。 |

**架构裁决（推荐方案）**：
1. **Edge 计算节点**：**强烈推荐裸金属 + `systemd`**（配合配置管理工具 Ansible/Salt 或不可变镜像 Packer/Ignition）。对于 `Container` 高危多租户隔离场景，可参考论文 §3.3 在裸金属上起一层大规格 **Host QEMU/libvirt VM（如 192 vCPU / 512 GiB RAM）** 再在其中以 `systemd` 运行 `stratabox edge`，隔离容器引发的宿主机内核 Panic；而 `MicroVm`/`FullVm` 池必须直接跑在裸金属 `systemd` 上。
2. **Control Plane（`ApiServer` / `PlacementEngine` / `Watcher` / `IAM`）**：纯用户态无特权 Rust HTTP 服务，**既可用裸金属 `systemd` 部署，也非常适合运行在独立运维 Kubernetes 集群（`Deployment` + `HPA` + `PodDisruptionBudget`）** 中，以获得声明式多 AZ 调度与自动扩缩容优势。

---

## 2. 控制面高可用与网络入口架构

### 2.1 控制面核心路由与调度机制

设计高可用入口与流控策略之前，必须严格对齐 `crates/stratabox-control/src/` 中的真实运行时行为：

1. **`ApiServer` 零每沙箱状态与 O(1) 路由（`crates/stratabox-control/src/apiserver/`）**
   - **无状态路由**：每个沙箱 ID 遵循 `stratabox-<edge_id>-<backend_code>-<uid>`（`crates/stratabox-proto/src/id.rs`，`<backend_code>` 为 `fn`/`ctr`/`uvm`/`vm`）。所有 `/v1/sandboxes/{id}/*` 请求调用 `SandboxId::extract_edge_id()` 在 $O(1)$ 零堆分配下解析出 `<edge_id>`，查 `Watcher` 内存表 `endpoints_by_edge_id` 后经 `routes::to_edge_url()` 直接转发至 `{edge_endpoint}/v1/edge/sandboxes/{id}/*`。
   - **静息态零每沙箱状态**：`ApiServer::resting_sandbox_state_len()` 恒为 `0`（`apiserver/`）。仅保留两个非持久内存结构：
     - `inflight_deletes: DashMap<String, Arc<tokio::sync::Mutex<()>>>`（`apiserver/`）：通过 `EphemeralDeleteSlot` 的 `Drop` 守卫在请求结束即清理，防止同一副本并发 `DELETE` 重复扣减 IAM 配额。
     - `snapshot_edges: DashMap<String, String>`（`apiserver/`）：VM 快照所在 Edge 的软提示缓存，缓存失效或冷重启时通过并发健康 Edge 扇出 `locate_snapshot_owner()` 自动重建（`apiserver/`）。
   - **超时、零拷贝字节流与包体约束**：
     - 标准 JSON 控制路由：`DefaultBodyLimit::max(64 MiB)`（`MAX_RPC_FRAME_BYTES`，`apiserver/`），默认上游客户端超时 `upstream_timeout = 130s`（`apiserver/`）。
     - **零拷贝二进制流式数据面与直连票据**：`GET/PUT /v1/sandboxes/{id}/files/raw`、`GET /v1/sandboxes/{id}/files/tar_stream` 与 `POST /v1/layers/upload` 禁用单包 64 MiB 限制（`DefaultBodyLimit::disable()`），在 `ApiServer` 内以 `O(1)` 内存按 64 KiB 块流式透传（底层 `edge <-> aether` 采用 **8 字节双长度帧头 `[json_len: u32][bin_len: u32]`** + `BIN_LEN_CHUNKED = u32::MAX` 流式分块，彻底消除 Base64 33% 膨胀与 64 MiB 单帧上限）；超大文件还可通过 `POST /v1/sandboxes/{id}/transfer_ticket` 签发短时效 HMAC-SHA256 票据（`x-stratabox-transfer-ticket`）直接旁路 `ApiServer` 流式读写 Edge。
     - **全双工 WebSocket PTY 与无状态通配符子域名预览代理（Preview Proxy）**：`GET /v1/sandboxes/{id}/pty` 提供原生 RFC 6455 WebSocket 终端流（支撑 `stratabox ssh <id>` 及 4 语言 SDK `connect_pty`）；发往 `https://{port}-{sandbox_id}.{preview_domain}`（`STRATABOX_PREVIEW_BASE_DOMAIN`）的 HTTP 与 WebSocket 升级流量（HMR / CDP / VNC）由 `apiserver/preview` 直接从 `Host` 头 $O(1)$ 提取 `{port}` 与 `{sandbox_id}` 经 `Aether TcpTunnel` 转发，保持 `resting_sandbox_state_len() == 0`。
     - 动态单请求超时：`create_sandbox` / `fork` 为 `create_timeout_ms (默认 120s) + 5s`（`apiserver/`）；`exec` / `http_proxy` / `fncall` 为 `timeout_ms + 10s`；`stream_poll` 为 `wait_ms + 5s`；`stream_kill` 为 `35s`；层上传为 `LAYER_IMPORT_TIMEOUT = 600s`。
   - **反代理劫持**：`build_http_client()`（`crates/stratabox-control/src/util.rs`）强制开启 `.no_proxy()`，避免宿主机环境变量 `HTTP_PROXY` 劫持控制面到 Edge 的内网 HTTP 请求。

2. **PlacementEngine 两阶段调度与 `503 RESOURCE_EXHAUSTED` 透明重试**
   - **Stage 1（能力、容量与突发过滤，`placement.rs`）**：过滤 `healthy == true`、不在 `exclude_edges`、满足 `supported_backends` 与 `hardware_tags` 超集、且满足 `active_sandboxes < max_sandboxes`、`memory_used_mb + req.memory_limit_mb <= memory_total_mb`、`req.cpu_cores_limit <= cpu_cores_total` 的节点；若 `edge.is_cloud == true`，额外校验 `on_prem_utilization > 0.80`（或无健康本地节点）且所有 `required_layers` 在 `cloud_synced_layers ∪ edge.cached_layers` 中。
   - **Stage 2（Power-of-$k$-Choices + `LocalInFlightDelta`，`placement.rs`）**：用 Fisher-Yates `partial_shuffle` 随机抽取 $\min(k, |\text{candidates}|)$ 个候选节点（默认 `k = 2`），取最小有效负载：
     $$\text{EffectiveLoad}(n) = \text{load\_ratio}(n) + \frac{\text{LocalInFlightDelta}(n)}{\max(1, \text{max\_sandboxes}(n))}$$
     其中 `load_ratio(n) = slot_ratio.max(mem_ratio * 0.5).max(cpu_utilization * 0.5)`（`models/`）。每次选中后递增本副本 `LocalInFlightDelta(winner)`，并在 `Watcher` 的 `FleetSnapshot.version`（`snapshot_seq`）递增时自动清零，防止亚秒级突发流量扎堆同一节点。
   - **放置重试闭环（`apiserver/`）**：`POST /v1/sandboxes` 与 `POST /v1/fncall/invoke` 在收到 Edge 返回 `503 RESOURCE_EXHAUSTED` 或 TCP 建连失败（`treat_connect_as_exhausted = true`，`util.rs`）时，将该 `edge_id` 加入 `exclude_edges` 并自动重试，最多重试 `DEFAULT_MAX_PLACEMENT_RETRIES = 4` 次（共 5 次尝试），响应头返回 `x-stratabox-placement-retries`。若收到 `429 QUOTA_EXCEEDED` 则绝不重试其他 Edge，先触发一次 `poll_fleet_now()` + `IAM::reconcile_fleet` 防止 TTL 延迟释放造成的误拒（`apiserver/`），仍超额则直接返回 `429`。

3. **微服务拆分能力现状**
   - `crates/stratabox-control` 代码库本身已实现 `IamService`、`WatcherService`、`PlacementEngine`、`ApiServer` 四个独立 Axum Router 及 `InProcess`/`RemoteHttp` 客户端抽象（见 `iam/`、`watcher/`、`placement.rs`、`apiserver/`），包含内部 RPC 路由 `/v1/iam/internal/{commit,release,reconcile,check_access,subtree}` 与 `/v1/watcher/internal/poll`。
   - **当前 CLI 差距 `[Gap - P1]`**：`stratabox control`（`ops_cli/`）目前仅以单进程统一模式启动 `ControlPlane::new(...)`，尚未提供分别启动独立微服务的 CLI 子命令。

### 2.2 四层 / 七层负载均衡与外部 TLS 终止设计

```mermaid
sequenceDiagram
    autonumber
    participant Client as Training/Eval SDK
    participant L4 as L4 VIP (Keepalived+LVS / ECMP)
    participant L7 as L7 Gateway (Nginx/Envoy TLS 1.3)
    participant API as ApiServer Replica
    participant Edge1 as Edge-01 (mTLS Sidecar)
    participant Edge2 as Edge-02 (mTLS Sidecar)

    Client->>L4: HTTPS POST /v1/sandboxes (Bearer Token)
    L4->>L7: TCP 443 Forward (Direct Routing)
    Note over L7: TLS 1.3 Termination + Block internal routes + Rate limit fan-out
    L7->>API: HTTP/1.1 Keep-Alive POST /v1/sandboxes
    API->>API: IAM authorize + reserve_resources + Placement select(k=2)
    API->>Edge1: Encrypted Mgmt Tunnel POST /v1/edge/sandboxes
    Edge1-->>API: 503 RESOURCE_EXHAUSTED (edge-01 at capacity)
    Note over API: Add edge-01 to exclude_edges, retry (<= 4)
    API->>Edge2: Encrypted Mgmt Tunnel POST /v1/edge/sandboxes
    Edge2-->>API: 200 SandboxInfo (stratabox-edge-02-ctr-<uid>)
    API->>API: IAM commit_reservation
    API-->>L7: 200 OK (x-stratabox-placement-retries: 1)
    L7-->>Client: HTTPS 200 OK
```

#### L7 网关必须强制实施的 4 项安全与稳定性策略

1. **封堵源码当前暴露的未鉴权/内部路由（立即可落地，缓解 `[Gap - P0]`）**：
   - 在 `crates/stratabox-control/src/apiserver/`：
     - `POST /v1/iam/authorize` 可被任意持有合法 Token 的外部调用者直接调用，反复传入 `reserve_resources` 却永不创建沙箱，造成 **IAM 配额耗尽 DoS**。
     - `GET /v1/watcher/fleet`、`POST /v1/watcher/edges/register`、`POST /v1/placement/select` 使用 `maybe_extract_bearer_token()`——**若请求不携带 `Authorization` 头，则直接跳过鉴权！** 攻击者可向公网/租户入口伪造 `POST /v1/watcher/edges/register` 注入恶意 SSRF 端点或劫持已有 `edge_id` 路由。
   - **强制措施**：L7 外部网关必须对 `/v1/iam/authorize`、`/v1/iam/internal/*`、`/v1/watcher/*`、`/v1/placement/*` 一律返回 `403`；运维侧仅允许通过带双向 mTLS 或独立管理网段的内网 Admin Listener 访问 `/v1/watcher/fleet` 与 `/v1/watcher/edges/register`。
2. **区分标准 API 与流式层上传的缓冲/超时规则**：
   - 常规 `/v1/sandboxes/*`：`client_max_body_size 64m`、`proxy_read_timeout 180s`（若业务运行超长 `exec` 命令，需对齐上调至 `max_exec_timeout + 30s`）。
   - `/v1/layers/upload` 与 `/v1/layers/import_oci`：`client_max_body_size 0`、`proxy_request_buffering off`、`proxy_read_timeout 660s`（覆盖 `LAYER_IMPORT_TIMEOUT = 600s`）。
3. **对全集群扇出接口施加限流**：
   - `GET /v1/sandboxes`、`DELETE /v1/sandboxes`、`GET /v1/layers`、`GET /v1/snapshots` 在 `ApiServer` 内对所有健康 Edge 发起并发 `join_all` 扇出（`apiserver/`）。百节点规模下应对此类读接口设置租户级限流（如每租户 ≤ 5 RPS）。
4. **健康检查与长连接复用**：
   - 上游探活 `GET /healthz`（期望 `200 {"status":"ok"}`），开启 `keepalive 256` 复用连接，降低控制面 TLS/TCP 建连开销。

#### 可直接落地的生产配置模板

##### (A) Nginx L7 Ingress 网关配置模板 (`/etc/nginx/conf.d/stratabox-ingress.conf`)

```nginx
# 仅对集群扇出方法 (GET / DELETE) 生成限流键；POST (沙箱创建 / 层上传) 映射为空字符串，完全不触发限流
map $request_method $fanout_limit_key {
    GET     $http_authorization;
    DELETE  $http_authorization;
    default "";
}

# Rate-limit zone for cluster-wide fan-out GET/DELETE endpoints (bypassed when key is "")
limit_req_zone $fanout_limit_key zone=stratabox_fanout:20m rate=5r/s;

upstream stratabox_control_pool {
    least_conn;
    # 注意：单实例已内置嵌入式 SQLite WAL 持久化（STRATABOX_IAM_DB_PATH）；在跨节点共享 PG/etcd [Gap - P1] 落地前，多副本推荐单主热备(backup)模式。
    # 接入共享 PostgreSQL/etcd 后，移除 backup 关键字开启多活：
    server 10.20.1.11:18080 max_fails=3 fail_timeout=10s;
    server 10.20.2.11:18080 max_fails=3 fail_timeout=10s backup;
    server 10.20.3.11:18080 max_fails=3 fail_timeout=10s backup;
    keepalive 256;
    keepalive_requests 10000;
    keepalive_timeout 60s;
}

server {
    listen 443 ssl http2;
    server_name stratabox.prod.internal;

    ssl_certificate     /etc/stratabox/tls/ingress.fullchain.pem;
    ssl_certificate_key /etc/stratabox/tls/ingress.key;
    ssl_protocols       TLSv1.3 TLSv1.2;
    ssl_ciphers         ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers on;
    ssl_session_cache   shared:SSL:20m;
    ssl_session_timeout 10m;

    # Match MAX_RPC_FRAME_BYTES (64 MiB) by default
    client_max_body_size 64m;

    # [SECURITY CRITICAL] 封堵源码当前未鉴权/仅限内部调用的控制面接口 (缓解 Gap-P0-2)
    location ~ ^/v1/(watcher|placement)/ {
        default_type application/json;
        return 403 '{"code":"FORBIDDEN","message":"internal control-plane route blocked at ingress"}';
    }
    location = /v1/iam/authorize {
        default_type application/json;
        return 403 '{"code":"FORBIDDEN","message":"internal IAM authorize route blocked at ingress"}';
    }
    location ^~ /v1/iam/internal/ {
        default_type application/json;
        return 403 '{"code":"FORBIDDEN","message":"internal IAM route blocked at ingress"}';
    }

    # 流式层上传、OCI 导入及零拷贝原始文件/Tar 流：零缓冲透传，覆盖大文件与 LAYER_IMPORT_TIMEOUT (600s)
    location ~ ^/v1/(layers/(upload|import_oci)|sandboxes/[^/]+/files/(raw|tar_stream))$ {
        client_max_body_size    0;
        proxy_request_buffering off;
        proxy_buffering         off;
        proxy_http_version      1.1;
        proxy_set_header        Connection "";
        proxy_set_header        Host $host;
        proxy_set_header        X-Real-IP $remote_addr;
        proxy_connect_timeout   5s;
        proxy_send_timeout      660s;
        proxy_read_timeout      660s;
        proxy_pass              http://stratabox_control_pool;
    }

    # 全双工 WebSocket PTY (/v1/sandboxes/{id}/pty) 升级透传（支撑 stratabox ssh 与 4 语言 SDK）
    location ~ ^/v1/sandboxes/[^/]+/pty$ {
        proxy_buffering         off;
        proxy_http_version      1.1;
        proxy_set_header        Upgrade $http_upgrade;
        proxy_set_header        Connection "upgrade";
        proxy_set_header        Host $host;
        proxy_read_timeout      3600s;
        proxy_send_timeout      3600s;
        proxy_pass              http://stratabox_control_pool;
    }

    # 集群扇出接口限流保护（借助 $fanout_limit_key 仅限制 GET/DELETE，彻底放行 POST /v1/sandboxes 创建峰值）
    location ~ ^/v1/(sandboxes|layers|snapshots)$ {
        limit_req               zone=stratabox_fanout burst=15 nodelay;
        proxy_http_version      1.1;
        proxy_set_header        Connection "";
        proxy_set_header        Host $host;
        proxy_connect_timeout   5s;
        proxy_send_timeout      180s;
        proxy_read_timeout      180s;
        proxy_pass              http://stratabox_control_pool;
    }

    # 标准沙箱数据面与 IAM 管理路由
    location / {
        proxy_http_version      1.1;
        proxy_set_header        Connection "";
        proxy_set_header        Host $host;
        proxy_set_header        X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout   5s;
        proxy_send_timeout      180s;
        proxy_read_timeout      180s;
        # 默认不含 non_idempotent，Nginx 不会对已发出的非幂等 POST 重试；仅对建连 error 切后端，超时由客户端显式处理
        proxy_next_upstream     error;
        proxy_pass              http://stratabox_control_pool;
    }
}

# 独立内网运维管理端口（仅限 Bastion / CI / Ops VLAN + 双向 mTLS）
server {
    listen 10.20.0.10:18443 ssl http2;
    ssl_certificate        /etc/stratabox/tls/admin.crt;
    ssl_certificate_key    /etc/stratabox/tls/admin.key;
    ssl_client_certificate /etc/stratabox/tls/ops-ca.crt;
    ssl_verify_client      on;

    location / {
        proxy_http_version 1.1;
        proxy_set_header   Connection "";
        proxy_pass         http://stratabox_control_pool;
    }
}

# 供 Keepalived chk_nginx 本机探测 Nginx 进程存活
server {
    listen 127.0.0.1:8081;
    location = /nginx_health {
        access_log off;
        return 200 "ok\n";
    }
}
```

##### (B) Keepalived L4 VIP 配置模板（无 BGP ECMP 环境，`/etc/keepalived/keepalived.conf`）

```conf
vrrp_script chk_nginx {
    script "/usr/bin/curl -sf --max-time 2 http://127.0.0.1:8081/nginx_health"
    interval 2
    fall 2
    rise 2
}

vrrp_instance VI_STRATABOX_INGRESS {
    state MASTER                # 备机改为 BACKUP
    interface eth0
    virtual_router_id 51
    priority 150                # 备机改为 100
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass StrB0xVrrp!
    }
    virtual_ipaddress {
        10.20.0.100/24 dev eth0
    }
    track_script {
        chk_nginx
    }
}
```

### 2.3 控制面到 Edge (`/v1/edge/*`) 内网 mTLS 与网络隔离策略

**现状审计（重大风险）**：
- `stratabox-edge`（`crates/stratabox-edge/src/router/`）以明文 HTTP 暴露管理面 `/v1/edge/*` 接口（大文件直连 `/files/{raw,tar_stream}` 校验 `x-stratabox-transfer-ticket` HMAC 票据）。
- `stratabox-control`（`util.rs`）虽依赖 `reqwest`（已开启 `rustls-tls` 特性，`Cargo.toml`），但未加载私有 CA 或 mTLS 客户端证书（`[Gap - P0]`）。

**分层防御与两阶段落地策略（立即可用 + 演进原生 mTLS）**：

1. **网络平面物理/VLAN 硬隔离**：
   - 每台 Edge 裸金属划分两张逻辑平面：
     - **Management NIC (`mgmt0`, 如 `10.30.0.0/16`)**：承载控制面 `/v1/edge/*` 与监控拉取；TOR 交换机 ACL + 宿主机 `nftables` 仅允许 Control Plane DMZ CIDR（`10.20.0.0/24`）访问管理端口。
     - **Sandbox Egress NIC (`sbx0`, 独立 VRF/VLAN)**：承载容器 `veth` 与 VM `tap` 的出向流量，硬件 ACL 严格禁止访问 `10.20.0.0/24`（控制面）、`10.30.0.0/16`（Edge 管理面）、3FS 元数据网段以及云元数据 `169.254.169.254/32`。
2. **阶段一（立即可落地，零 Rust 代码改动）：内核 WireGuard/IPsec 加密隧道 + Edge 本地 Sidecar 排空网关**
   - **关键源码约束**：`stratabox-control` 的 `build_http_client()`（`util.rs`）强制开启 `.no_proxy()` 且尚未加载自定义客户端证书，因此无法通过环境变量 `HTTP_PROXY` 走正向代理，也暂不能直连开启 `ssl_verify_client on` 的 HTTPS 端口。
   - **最佳实践**：在 Control Plane DMZ 与所有 Edge 节点（含云端突发节点）之间建立 **WireGuard（`wg0`，如 `10.99.0.0/16`）或 StrongSwan IPsec 双向证书加密隧道**；每台 Edge 仅监听回环 `--listen 127.0.0.1:19001`，本机 Nginx Sidecar 仅绑定隧道网卡 `wg0:19080`（提供优雅排空开关与大包流控，反代至 `127.0.0.1:19001`），Edge 对外通告 `--public-endpoint http://10.99.1.21:19080`。全链路天然享有内核级双向加密与节点公钥身份校验，无需改动任何 Rust 代码即可 100% 可用。
3. **阶段二（代码补齐 `[Gap - P0]`）：应用层原生 Rustls 双向 mTLS**
   - 改造 `stratabox-control/src/util.rs::build_http_client()` 注入私有 CA 根证书与客户端 Identity 证书（`reqwest::Identity::from_pem`），此时 Edge Sidecar 切换为下方注释中的 `19443 ssl` + `ssl_verify_client on`（或由 `stratabox-edge` 原生 `tokio-rustls` 监听），实现应用层零信任双向认证与 SPIFFE/SPIRE 证书轮转。

##### Edge 本机 Sidecar（支持现阶段 WireGuard 隧道 & 目标 mTLS 终结，含优雅排空开关）配置模板 (`/etc/nginx/conf.d/stratabox-edge-sidecar.conf`)

```nginx
# 控制优雅排空（Cordon）的开关变量文件：
# 正常态：/etc/stratabox/drain.conf 内容为 `set $edge_draining 0;`
# 排空态：改为 `set $edge_draining 1;` 后执行 `nginx -s reload`（零连接中断！）

server {
    # [阶段一立即可用] 仅绑定 WireGuard/IPsec 加密隧道接口 wg0（双向密钥认证由内核隧道完成）
    listen 10.99.1.21:19080;

    # [阶段二：待 Gap-CP-02 控制面 Rustls 客户端证书代码落地后切换为此段并关闭 19080]
    # listen 10.30.1.21:19443 ssl http2;
    # ssl_certificate        /etc/stratabox/tls/edge-01.crt;
    # ssl_certificate_key    /etc/stratabox/tls/edge-01.key;
    # ssl_client_certificate /etc/stratabox/tls/control-plane-ca.crt;
    # ssl_verify_client      on;
    # ssl_protocols          TLSv1.3;

    server_name edge-01.mgmt.internal;

    # 仅允许 Control Plane DMZ / 隧道网段接入
    allow 10.99.0.0/24;
    allow 10.20.0.0/24;
    deny  all;

    include /etc/stratabox/drain.conf;

    # [优雅排空拦截] 当 $edge_draining=1 时，对新建沙箱与 FnCall 返回标准 503 RESOURCE_EXHAUSTED
    # 触发 ApiServer 自动加入 exclude_edges 并透明重试到其他健康节点！
    location ~ ^/v1/edge/(sandboxes|fncall/invoke)$ {
        set $block_new "0";
        if ($request_method = POST) {
            set $block_new "${edge_draining}";
        }
        if ($block_new = "1") {
            default_type application/json;
            return 503 '{"code":"RESOURCE_EXHAUSTED","message":"edge node is cordoned for maintenance drain","edge_id":"edge-az1-01"}';
        }
        client_max_body_size 64m;
        proxy_http_version   1.1;
        proxy_set_header     Connection "";
        proxy_read_timeout   180s;
        proxy_pass           http://127.0.0.1:19001;
    }

    # 流式层上传与 OCI 导入均使用 LAYER_IMPORT_TIMEOUT (600s)，必须统一零缓冲并放宽至 660s
    location ~ ^/v1/edge/layers/(upload|import_oci)$ {
        client_max_body_size    0;
        proxy_request_buffering off;
        proxy_buffering         off;
        proxy_http_version      1.1;
        proxy_set_header        Connection "";
        proxy_send_timeout      660s;
        proxy_read_timeout      660s;
        proxy_pass              http://127.0.0.1:19001;
    }

    # 存量沙箱数据面操作 (/v1/edge/sandboxes/{id}/*) 与心跳 (/v1/edge/heartbeat) 在排空期保持畅通
    location / {
        client_max_body_size 64m;
        proxy_http_version   1.1;
        proxy_set_header     Connection "";
        proxy_read_timeout   180s;
        proxy_pass           http://127.0.0.1:19001;
    }
}
```

##### Edge 宿主机管理面 `nftables` 防护规则片段 (`/etc/nftables.d/stratabox-mgmt.nft`)

> **跨表隔离说明**：本表独立命名为 `stratabox_mgmt_guard`（与 Doc 02 宿主机出向 SSRF 防护表 `stratabox_host_guard` 彻底解耦），并在顶部先创建后 `flush` 保证重复加载幂等，不会互相清空规则。

```nft
table inet stratabox_mgmt_guard
flush table inet stratabox_mgmt_guard

table inet stratabox_mgmt_guard {
    chain input {
        type filter hook input priority 0; policy accept;
        # 保护本机明文 Edge 端口：仅允许回环访问
        iifname != "lo" tcp dport 19001 drop
        # 保护阶段一隧道 Sidecar 端口：仅允许 wg0 隧道内控制面网段访问
        iifname != "wg0" tcp dport 19080 drop
        iifname "wg0" tcp dport 19080 ip saddr != { 10.99.0.0/24 } drop
        # 保护阶段二原生 mTLS 端口：仅允许 Control Plane DMZ 接入
        tcp dport 19443 ip saddr != { 10.20.0.0/24 } drop
    }
}
```

---

## 3. 配置与启动参数参考

> **双入口说明**：`target/release/stratabox`（`crates/stratabox-daemon/src/cli_main.rs`）与 `target/release/stratabox-daemon`（`crates/stratabox-daemon/src/main.rs`）共享完全相同的命令解析器 `ops_cli::run_cli_with_name()`，仅 `--help` 中的二进制名与简介不同。

### 3.1 CLI 子命令与参数全表

#### (1) `stratabox control` — 独立无状态控制面 (`ops_cli/`)

| 参数 | 类型 | 默认值 | 环境变量 | 行为与源码备注 |
| :--- | :--- | :--- | :--- | :--- |
| `--listen` | `SocketAddr` | `127.0.0.1:18080` | — | TCP 监听地址（启用 `SO_REUSEADDR`，backlog=1024，`node/`）；支持 `:0` 随机端口 |
| `--seed-edge` | `Vec<String>` | `[]` | — | 可重复传入的初始 Edge 基础 URL（如 `--seed-edge http://10.30.1.21:19001`），首次 poll 自动发现 `edge_id` |
| `--root-token` | `String` | `stratabox-root-token` | — | IAM 引导根项目（`project_id="root"`）初始 Bearer Token（`iam/`）；**生产严禁使用默认值** |
| `--poll-interval-ms` | `u64` | `500` | — | Watcher 心跳轮询周期（下限钳制 `>= 20ms`）；单次心跳超时自动计算为 `max(3s, 3 * poll_interval)`（`ops_cli/`） |
| `--placement-k` | `usize` | `2` | — | Power-of-$k$-Choices 采样数 $k$（下限 `>= 1`） |
| `--ready-file` | `Option<PathBuf>` | `None` | — | 服务就绪后原子写入 JSON：`{"endpoint":"...","listen_addr":"..."}` |

#### (2) `stratabox edge` — 节点本地 Edge 守护进程 (`ops_cli/`)

| 参数 | 类型 | 默认值 | 环境变量 | 行为与源码备注 |
| :--- | :--- | :--- | :--- | :--- |
| `--edge-id` | `String` | `edge-01` | — | 全局唯一节点 ID（嵌入 `SandboxId`，合法字符 `[A-Za-z0-9_.-]+`） |
| `--listen` | `SocketAddr` | `127.0.0.1:19001` | — | `/v1/edge/*` HTTP 监听地址 |
| `--public-endpoint` | `Option<String>` | `http://<bound_addr>` | — | 在心跳中向 Watcher/ApiServer 通告的外部可达 URL（配合 Sidecar mTLS 填 `https://...`） |
| `--work-dir` | `Option<PathBuf>` | `/var/tmp/stratabox-node-<slug>-<uuid12>` | — | **极重要**：省略时 `clean_work_dir_on_drop = true`（退出即删除全部工作目录！）；**生产必须显式指定持久路径**（如 `/var/lib/stratabox/edge`） |
| `--shared-3fs-dir` | `Option<PathBuf>` | `None` | — | 集群共享 3FS 层目录，`Shared3fsStorageProvider` 自动双向同步 `pack_diff`/OCI 层 |
| `--base-erofs` | `Option<PathBuf>` | `<work_dir>/base-default.erofs` | — | 预构建的 `base:default` EROFS 镜像路径 |
| `--is-cloud` | `bool` | `false` | — | 标记为云端突发节点（仅 `on_prem_utilization > 0.80` 时参与调度） |
| `--max-sandboxes` | `u32` | `64` | — | 节点本地硬准入并发上限（覆盖活跃沙箱 + 正在执行的 `FnCall`） |
| `--memory-mb` | `u64` | `65536` | — | 节点本地硬内存准入预算（MiB），按请求 `memory_limit_mb` 累加扣减 |
| `--cpu-cores` | `u32` | `16` | — | 心跳上报的 CPU 核心容量 |
| `--pids-max` | `u32` | `256` | — | 容器沙箱默认 `pids.max`（注意库默认 `DEFAULT_PIDS_MAX=512`，CLI 默认 `256`） |
| `--hardware-tag` | `Vec<String>` | 自动探测 | — | 显式硬件能力标签（可多次传入）；为空时由 `LinuxSandboxRuntime::hardware_tags()` 自动填充 `cpu`、`kvm`、`gpu`、`mig`（`crates/stratabox-sandbox/src/runtime/`） |
| `--service-rule` | `Vec<String>` | `[]` | — | 命名防火墙服务白名单映射，格式 `<service>=<ip_or_cidr>:<port>`（如 `pypi=10.233.0.0/16:19991`） |
| `--agent-bin` | `Option<PathBuf>` | 自动探测静态 musl | `STRATABOX_AGENT_BIN` | 显式指定 `stratabox-agent` 路径；建议生产显式锁定 100% 静态 musl 二进制 |
| `--firecracker-jailer-mode` | `String` | `auto` | `STRATABOX_FIRECRACKER_JAILER_MODE` | Firecracker `jailer` 隔离模式：`auto` / `required` / `disabled`（生产推荐 `required`） |
| `--firecracker-jailer-bin` | `Option<PathBuf>` | `var/firecracker/jailer` | `STRATABOX_FIRECRACKER_JAILER` | `jailer` 二进制路径 |
| `--firecracker-jailer-uid` | `u32` | `65534` | `STRATABOX_FIRECRACKER_JAILER_UID` | `jailer` 降权 UID（默认 `nobody`） |
| `--firecracker-jailer-gid` | `u32` | `65534` | `STRATABOX_FIRECRACKER_JAILER_GID` | `jailer` 降权 GID（默认 `nogroup`） |
| `--firecracker-chroot-base` | `PathBuf` | `/var/tmp/stratabox-jailer` | `STRATABOX_FIRECRACKER_CHROOT_BASE` | `jailer` chroot 根目录（建议生产置于 `/var/lib/stratabox/jailer` 独立 ext4 分区） |
| `--firecracker-diff-snapshots` | `bool` | `true` | `STRATABOX_FIRECRACKER_DIFF_SNAPSHOTS` | 启用脏页跟踪与增量 `Diff` 快照 |
| `--firecracker-snapshot-uffd` | `bool` | `true` | `STRATABOX_FIRECRACKER_SNAPSHOT_UFFD` | 启用 UFFD 按需缺页懒加载快照恢复 |
| `--ready-file` | `Option<PathBuf>` | `None` | — | 就绪后原子写入 `{"edge_id":"...","endpoint":"...","listen_addr":"..."}` |

#### (3) 其他 CLI 运维、诊断与镜像子命令 (`ops_cli/` & `layer_cli/`)

| 子命令 | 源码位置 | 关键参数与默认行为 |
| :--- | :--- | :--- |
| `cluster` | `ops_cli/` | `--listen` (`127.0.0.1:18080`), `--edges` (`2`), `--include-tight-edge`, `--root-token`, `--poll-interval-ms` (`500`), `--work-dir`, `--service-rule`, `--agent-bin`, `FirecrackerCliArgs`, `--ready-file` |
| `doctor` | `ops_cli/`, `doctor/` | `--json`；< 1s 非破坏性执行 9 项宿主机核查：`kernel_cgroup_v2`、`kvm`、`net_tun_nft`、`mkfs_erofs`、`static_musl_agent`、`firecracker_microvm`、`qemu_fullvm`、`docker_daemon`、`orphan_resources`。0 `FAIL` 退出码为 `0`，否则 `1`。 |
| `fleet` (alias `status`) | `ops_cli/` | `--endpoint` (`STRATABOX_ENDPOINT`), `--token` (`STRATABOX_TOKEN`), `--json`；请求 `GET /v1/watcher/fleet` |
| `ps` (alias `list`) | `ops_cli/` | `--endpoint`, `--token`, `--project-id`, `--state`, `--backend`, `-a/--all`, `--json`；请求 `GET /v1/sandboxes` |
| `create` / `run` | `ops_cli/` | `--backend` (`container`/`microvm`/`fullvm`/`fncall`), `--image`/`--base-layer`, `--workspace-layer`, `--toolkit-layer`, `--from-snapshot`, `--restore-mode` (`auto`/`file`/`uffd`), `--rm`, `-d`, `-i`, `--local` |
| `inspect` / `pause` / `resume` / `fork` | `ops_cli/lifecycle_cmd.rs` | `inspect [--json] <IDS...>`；`pause [--json] <IDS...>`；`resume [--json] <IDS...>`；`fork [-n COUNT] [--restore-mode] [--ttl] [--idle-auto-pause-secs] [--label K=V] [--json] <ID>` |
| `snapshot` | `ops_cli/snapshot_cmd.rs` | `snapshot create\|ls\|inspect\|rm\|clone`（支持 `--snapshot-id`, `--kind full\|diff`, `--restore-mode auto\|file\|uffd`, `-f/--force`, `--json`） |
| `ssh` (alias `sandbox ssh`) | `ops_cli/ssh_cmd/` | `stratabox ssh [OPTIONS] <SANDBOX_ID> [CMD...]`（`-t`/`-T`, `-u/--user`, `--cwd`, `-e/--env K=V`, `--cols`, `--rows`；基于 `GET /v1/sandboxes/{id}/pty` 全双工 WebSocket PTY + `TIOCGWINSZ`/`SIGWINCH` 自适应窗口缩放） |
| `exec` | `ops_cli/` | `<sandbox_id> [--cwd] [--user] [--timeout-secs 60] [--session-id default] [--env K=V] [--endpoint] [--token] [--json] -- <cmd...>`；返回远端命令真实退出码 |
| `rm` (alias `stop`) | `ops_cli/` | `[-f/--force] [--project-id] [--endpoint] [--token] [--json] [SANDBOX_IDS...]` |
| `layer build` | `layer_cli/` | `--source`, `--output`, `--blobdev`, `--chunk-size` (`262144` = 256 KiB) |
| `layer import` | `layer_cli/` | `--storage-root`, `--shared-3fs-dir`, `--layer-id`, `--kind` (`workspace`), `--source` |
| `layer import-oci` | `layer_cli/` | `--source`, `--output-dir`, `--layer-id`, `--image-ref`, `--multi-device` (alias `--blobdev`), `--chunk-size` (`262144`), `--threshold-bytes` (`3221225472` = 3 GiB), `--manifest-out`, `--storage-root`, `--shared-3fs-dir`, `--pull-if-missing` |
| `layer publish-dir` | `layer_cli/publish_dir.rs` | `--source` (目录 / `.tar*` / OCI / `docker:<ref>`), `--layer-id`, `--kind` (`base`/`toolkit`/`workspace`), `--out-remote-dir`, `--chunk-size` (`262144`), `--image-ref`, `--pull-if-missing`；输出单层连续 `data.blob` 5 文件目录结构（零 `chunk_*.bin` 碎片），直接适配 `hf upload-large-folder` 与静态 HTTP `Range` 对象分发 |
| `layer compact` | `layer_cli/` | `--output-dir`, `--threshold-bytes` (`3 GiB`), `--layer <id>=<path>` |
| `layer bootstrap-base` | `layer_cli/` | `--output`, `--agent-bin` |
| `layer ls` / `layer rm` | `layer_cli/` | `--endpoint` (`STRATABOX_ENDPOINT`), `--token` (`STRATABOX_TOKEN`), `--kind`, `--prefix`, `-f/--force`, `--json` |
| `bench` / `completion` (alias `completions`) | `ops_cli/` | `bench --output <path> --json-out`；`completion <bash\|zsh\|fish\|powershell>` |

### 3.2 环境变量全集与硬编码关键默认值

| 环境变量 | 读取位置 | 默认值 / 作用说明 |
| :--- | :--- | :--- |
| `STRATABOX_ENDPOINT` | `ops_cli/`, `layer_cli/` | CLI 默认控制面地址：`http://127.0.0.1:18080` |
| `STRATABOX_TOKEN` | `ops_cli/`, `layer_cli/` | CLI 默认 Bearer Token：`stratabox-root-token` |
| `STRATABOX_LOG_FORMAT` | `ops_cli/` | 全局日志格式：`text`（默认）或 `json`（生产推荐 `json`） |
| `STRATABOX_IAM_DB_PATH` | `stratabox-control/src/iam/` | 嵌入式 **SQLite WAL** IAM 数据库路径（集群/守护进程默认 `{state_dir}/iam.sqlite3`，单测未设时用 `:memory:`） |
| `STRATABOX_PREVIEW_BASE_DOMAIN` | `stratabox-control/src/apiserver/` | 无状态通配符预览域名根后缀（默认 `sandbox.localhost`；生产配 `sandbox.yourdomain.com`，匹配 `https://{port}-{sandbox_id}.{domain}`） |
| `STRATABOX_TRANSFER_HMAC_SECRET` | `stratabox-control`, `stratabox-edge` | Control 与 Edge 共享的 Direct-Edge Transfer Ticket HMAC-SHA256 签名密钥（生产必须配置高熵随机串） |
| `STRATABOX_REMOTE_URI` / `STRATABOX_S3_URI` / `HF_ENDPOINT` / `STRATABOX_S3_*` | `stratabox-storage/src/backing/s3/` | 256 KiB HTTP `Range` (`206 Partial Content`) 按需拉取配置：支持 AWS SigV4 `s3://`、免凭证 Hugging Face 数据集 `hf://datasets/<org>/<repo>[@<rev>][/<prefix>]`（配合 `HF_ENDPOINT` 镜像源切换，默认 `https://huggingface.co`）及通用 `http(s)://` 静态网关 |
| `STRATABOX_OCI_REGISTRY_DIR` | `stratabox-storage/src/provider/` | 本地 OCI Image Layout / tarball 目录，配合 singleflight **Auto OCI-to-EROFS 远程缓存转换** |
| `STRATABOX_SNAPSHOT_SHARED_DIR` / `STRATABOX_SNAPSHOT_S3_*` | `stratabox-edge`, `stratabox-sandbox/src/uffd/` | 跨节点 256 KiB 稀疏 VM 快照（SharedDir 或 S3 `Range`）推拉配置 |
| `STRATABOX_AGENT_BIN` | `bootstrap/`, `crates/stratabox-sandbox/src/agent_bin.rs` | 覆盖 `stratabox-agent` 自动探测路径（支持 `x86_64` 与 `aarch64` 静态 musl ELF） |
| `STRATABOX_FIRECRACKER_KERNEL` | `crates/stratabox-sandbox/src/lib.rs` | 覆盖 Firecracker `vmlinux`（`x86_64`）/ `Image`（`aarch64`）内核路径 |
| `STRATABOX_FIRECRACKER_JAILER*` / `*_CHROOT_BASE` / `*_DIFF_SNAPSHOTS` / `*_SNAPSHOT_UFFD` | `ops_cli/`, `jailer/` | 对应上表 `FirecrackerCliArgs` 全部 7 项参数 |
| `RUST_LOG` | `ops_cli/` | Tracing 日志级别过滤；未设置时 `cluster`/`control`/`edge`/`bench` 默认 `info`，`fleet`/`ps`/`exec`/`rm` 默认 `warn` |
| `STRATABOX_INIT_USER` / `STRATABOX_OCI_WORKDIR` | `stratabox-agent/src/main.rs`, `models/` | 沙箱内 `stratabox-agent` 使用的默认执行用户与工作目录（由 Edge 自动注入） |
| `CARGO_TARGET_DIR` / `CC_{x86_64,aarch64}_unknown_linux_musl` | `bootstrap/` | 开发态按需编译静态 Agent 时使用；**生产环境应显式配置 `STRATABOX_AGENT_BIN` 规避触发按需编译** |

**当前仅存于代码常量/结构体、尚未通过 CLI 暴露的关键参数**（对应 `[Gap - P1]`）：
- Control Plane：`ApiServerConfig::max_placement_retries` (`4`, `constants.rs`)、`upstream_timeout` (`130s`, `apiserver/`)、`PlacementConfig::cloud_burst_threshold` (`0.80`, `constants.rs`)、`PlacementConfig::cloud_synced_layers` (空集合, `placement.rs`)。
- Edge：`EdgeConfig::max_concurrent_snapshots` (`4`, 重型快照/Pause/Fork I/O 并发信号量)、`preserve_sandboxes_on_shutdown` / `recover_on_startup` (`containerd-shim` 热升级开关)、`l7_gateway_bind_addr` (L7 Time-Machine 防污染网关)、`fncall_pool_size` (`4`)、`warm_python_workers` (`2`)、`ttl_check_interval` (`250ms`)、`health_check_interval` (`1000ms`)、`shm_size_mb` (`64`)、`vm_boot_timeout_ms` (`30000ms`)、`firecracker_binary_path` (`/usr/local/bin/firecracker`)、`qemu_binary_path` (`/usr/bin/qemu-system-{x86_64,aarch64}`)。

### 3.3 端口与健康检查接口清单

| 组件 | 默认端口 | 健康检查 / 状态端点 | 响应与语义 | 源码位置 |
| :--- | :---: | :--- | :--- | :--- |
| **Control Plane (`ApiServer`)** | `18080/TCP` | `GET /healthz` | `200 {"status":"ok"}`（纯存活，**不检查** Edge 连通性 `[Gap - P1]`） | `util.rs`, `apiserver/` |
| **Control Plane (`Watcher`)** | 同上 | `GET /v1/watcher/fleet` | `200 FleetSnapshot`（含 `version`, `on_prem_utilization`, `edges[]`） | `apiserver/` |
| **Edge Daemon** | `19001/TCP` | `GET /healthz` | `200 {"status":"ok","edge_id":"<id>"}` | `stratabox-edge/src/router/` |
| **Edge Daemon** | 同上 | `GET /v1/edge/heartbeat` | `200 EdgeHeartbeatSnapshot`（含 `healthy`, 内存/槽位/暂停回收统计、`counts_by_group`） | `stratabox-edge/src/router/`, `stratabox-edge/src/service/` |

### 3.4 生产 `systemd` Unit 参考模板

##### (A) 控制面 Unit (`/etc/systemd/system/stratabox-control.service`)

```ini
[Unit]
Description=StrataBox Control Plane (IAM + Watcher + Placement + ApiServer)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=stratabox
Group=stratabox
EnvironmentFile=/etc/stratabox/control.env
# control.env 示例:
# RUST_LOG=info,stratabox_control=info
# STRATABOX_ROOT_TOKEN=<从 KMS/Vault 注入的高熵随机密钥>
ExecStart=/opt/stratabox/current/stratabox-daemon control \
    --listen 10.20.1.11:18080 \
    --root-token ${STRATABOX_ROOT_TOKEN} \
    --poll-interval-ms 1000 \
    --placement-k 2 \
    --seed-edge http://10.99.1.21:19080 \
    --seed-edge http://10.99.1.22:19080 \
    --ready-file /run/stratabox/control-ready.json
RuntimeDirectory=stratabox
RuntimeDirectoryMode=0750
Restart=always
RestartSec=2s
LimitNOFILE=1048576
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

##### (B) 裸金属 Edge Unit (`/etc/systemd/system/stratabox-edge.service`)

```ini
[Unit]
Description=StrataBox Edge Node Runtime Daemon
After=network-online.target local-fs.target remote-fs.target
RequiresMountsFor=/mnt/3fs/stratabox /var/lib/stratabox

[Service]
Type=simple
# 必须以 root 启动以创建 mount/pid/net ns、cgroup v2、nftables 及 Firecracker jailer 降权
User=root
Group=root
EnvironmentFile=/etc/stratabox/edge.env
# edge.env 示例:
# RUST_LOG=info
# STRATABOX_AGENT_BIN=/opt/stratabox/current/stratabox-agent
# STRATABOX_FIRECRACKER_KERNEL=/var/lib/stratabox/firecracker/vmlinux
# STRATABOX_FIRECRACKER_JAILER=/var/lib/stratabox/firecracker/jailer
# STRATABOX_FIRECRACKER_JAILER_MODE=required
# STRATABOX_FIRECRACKER_CHROOT_BASE=/var/lib/stratabox/jailer

# 启动前非破坏性环境门禁：任何 FAIL 直接阻止不健康节点接入集群
# 注：stratabox doctor 对 kvm / firecracker_microvm 缺失仅报 WARN 仍返回退出码 0（doctor/）；
#     MicroVM/FullVM 专用池须替换为 Doc 02 的 stratabox-edge-preflight.sh（基于 --json 强校验 PASS）
ExecStartPre=/opt/stratabox/current/stratabox doctor
# 仅监听回环 127.0.0.1:19001，外部访问统一经本机加密隧道 Sidecar (wg0:19080；原生 mTLS 落地后改为 https://...:19443)
# 生产必须显式指定 --work-dir 避免退场时误删数据目录！
ExecStart=/opt/stratabox/current/stratabox-daemon edge \
    --edge-id edge-az1-01 \
    --listen 127.0.0.1:19001 \
    --public-endpoint http://10.99.1.21:19080 \
    --work-dir /var/lib/stratabox/edge \
    --shared-3fs-dir /mnt/3fs/stratabox/layers \
    --max-sandboxes 512 \
    --memory-mb 524288 \
    --cpu-cores 192 \
    --pids-max 512 \
    --hardware-tag cpu \
    --hardware-tag kvm \
    --hardware-tag pool-container \
    --ready-file /run/stratabox/edge-ready.json

RuntimeDirectory=stratabox
Delegate=yes
TasksMax=infinity
LimitNOFILE=1048576
LimitMEMLOCK=infinity
OOMScoreAdjust=-900
# 给予 Edge 充分时间同步清理所有活跃容器/VM/cgroup/mount，避免 systemd 提前 SIGKILL 造成孤儿泄漏
KillMode=process
TimeoutStopSec=90s
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

---

## 4. 状态持久化与高可用差距分析

### 4.1 全组件状态存储与高可用矩阵

| 组件 / 状态域 | 当前源码实现（精确位置） | 进程重启影响 | 多副本一致性 | 生产目标持久化方案 | 优先级 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **`IAM` 项目树、Token 哈希与配额** | 内存 `DashMap`/`RwLock` 热路径 + **嵌入式 SQLite WAL 直写持久化** (`iam/sqlite_store`, `STRATABOX_IAM_DB_PATH`) | **单实例重启零丢失**（自动恢复全部子项目、配额与 SHA-256 Token） | 本地 SQLite 单主；跨机多活需共享数据库 | 单活主备直接用内置 SQLite WAL；多副本多活升级 **PostgreSQL HA** + **Redis** + 吊销 API | `[单机已内置 / 多活 P1]` |
| **`IAM` `in_flight_creations` 预留记账** | 进程内 `HashMap<String, u32>` + `CausalStamp` (`iam/`) | 单实例重启由首轮 `Watcher` 心跳对账恢复；远端微服务模式下 `ApiServer` 崩溃可能残留预留 | 跨副本无法感知彼此预留 | **PostgreSQL / Redis 带 TTL 租约的 Reservation 表**（默认 150s 自动过期释放） | `[Gap - P1]` |
| **控制面入口鉴权 & Edge 内网传输安全** | 数据面直连已内置短时效 **HMAC-SHA256 Transfer Ticket** (`ticket.rs`)；内部管理路由需网关隔离；Edge `/v1/edge/*` 管理口明文 HTTP | 需网关与内网隧道隔离管理面 | — | L7 网关封堵 + WireGuard/Sidecar（短期）→ 原生 Rustls mTLS + 数据面租户校验（长期） | `[Gap - P0]` |
| **Edge 心跳与准入真实宿主机资源水位** | **已内置** `LinuxHostResourceProbe` (`host_probe.rs`) 周期采集真实 CPU/`MemAvailable`/Swap/`statvfs` 磁盘与 inode 并接入 `AdmissionController` 五维熔断 | 五维水位超限立即返回 `503 RESOURCE_EXHAUSTED` 触发控制面透明重试 | — | 已内置五维硬熔断与 Prometheus `/metrics` 导出 | `[当前已内置]` |
| **Edge 优雅排空（Cordon/Drain）** | 支持 `preserve_sandboxes_on_shutdown` 热升级；常规停机可配合 Sidecar `503` 排空 | 未开启保活或未经 Sidecar 摘流直接停机将回收本机沙箱 | — | 短期以 Sidecar `503 RESOURCE_EXHAUSTED` 排空缓解；原生新增 `schedulable` 心跳字段 + `POST /v1/edge/cordon` | `[Gap - P1]` |
| **`Watcher` Edge 节点注册表** | 内存 `RwLock<WatcherState>` (`watcher/`)，冷启靠 `--seed-edge` 或 Edge Sidecar 周期注册重建 | 无外部 etcd 时动态扩容节点需重注册；缺反注册 API | 动态注册仅写入命中的单副本 | **etcd / Consul**（Edge 带 Lease TTL 自动注册与摘除） | `[Gap - P1]` |
| **`Edge` 活跃沙箱热重启接管与 `CommandLog`** | **已内置 `containerd-shim` 风格原子 `state.json` + 启动 `recover_sandboxes()` 实时 `Ping` 重接** (`state/`, `runtime/reattach`)；`CommandLog` 当前存内存 | 开启 `preserve_sandboxes_on_shutdown` + `recover_on_startup` 时 Edge 热升级零中断；`CommandLog` 需防长会话膨胀 | 单机归属 | 热重启沙箱接管已内置；后续为 `CommandLog` 增加每沙箱条数（256）/字节（32 MiB）环形上限 | `[热接管已内置 / P1]` |
| **控制面微服务 CLI 与配置项覆盖** | `ops_cli/` 默认统一进程启动，部分内部高级参数通过结构体配置 | 云突发依赖节点上报 `cached_layers` 或 S3 `Range` 按需拉取 | 依赖外部配置中心同步 | 补充微服务子命令、统一 TOML 配置文件加载及校验健康 Edge > 0 的 `/readyz` | `[Gap - P1]` |
| **跨节点 VM 快照、`sandbox.fork(n)` 与 Cloud-Burst 滞回** | **已内置** 256 KiB 稀疏跨节点快照（SharedDir / Peer-Edge HTTP `Range` / S3 `Range`）、冷节点 `UFFD` $\rightarrow$ 热节点 `file` 克隆及 `POST /v1/sandboxes/{id}/fork` (`1..128`)；`placement.rs` Cloud-Burst 为单阈值 `>0.80` | 跨物理机毫秒级 VM 克隆与并行分叉已完备；80% 临界区可能轻微震荡 | 跨节点快照强一致 SHA-256 块校验 | 突发改 80%/70% 双水位滞回；Edge `DELETE` 返回 `was_active` | `[跨节点快照已内置 / P2]` |

### 4.2 核心架构演进项深度剖析与工程落地方案

#### 1. `[单机已内置 / 多活 P1]` IAM 嵌入式 SQLite WAL 持久化与多活演进
- **当前内置能力与多活边界**：
  - `IamService`（`crates/stratabox-control/src/iam/`）已内置**零配置嵌入式 SQLite WAL 直写持久化**（`src/iam/sqlite_store`，通过 `STRATABOX_IAM_DB_PATH` 配置，集群/守护进程默认落盘 `{state_dir}/iam.sqlite3`），热路径保持 `DashMap` SHA-256 常量时间比对 $O(1)$ 延迟，单实例重启自动完整恢复项目树、动态配额与全部签发 Token。
  - 面向多副本双活（Active-Active）控制面时，单机 SQLite 文件无法跨节点并发共享写入；同时 `IamService` 仍需补齐 **Token 主动吊销**（`DELETE /v1/iam/tokens/{token_id}`）与跨副本带 TTL 租约的 `in_flight` Reservation。
- **多活演进方案**：
  - 扩展后端支持 **PostgreSQL HA**（行级锁串行化祖先链配额校验）+ **Redis** 短 TTL 缓存 + 150s 自动过期 `iam_reservations` 租约表，并扩展 `SandboxGroupCount` 携带真实 CPU/RAM 聚合值。

#### 2. `[Gap - P0]` 控制面鉴权缺口、数据面跨租户 IDOR 与 Edge 无 mTLS
- **当前实现边界**：
  1. `apiserver/`：`POST /v1/iam/authorize` 无调用方内部鉴权；`GET /v1/watcher/fleet`、`POST /v1/watcher/edges/register`、`POST /v1/placement/select` 在省略 `Authorization` 头时直接放行。
  2. `apiserver/`：与 `get_sandbox`（979 行）和 `delete_sandbox_by_id`（653 行）不同，数据面代理 `proxy_sandbox_post_json` / `proxy_sandbox_post_empty_or_json` / `update_network_rules` 调用 `authenticate_and_check(&token, required_permission, None)` 时传入 `target_project_id = None`，**仅验证 Token 合法性，未校验该沙箱是否属于调用方项目子树**。一旦 `sandbox_id` 在日志中泄露，其他租户可用自己的合法 Token 对其执行 `exec`/`files/read`。
  3. `crates/stratabox-edge/src/router/`：Edge 节点管理面 HTTP 服务默认无原生 mTLS（数据面直连流已内置 `x-stratabox-transfer-ticket` HMAC 鉴权）。
- **工程落地方案**：
  - **立即止血（无需改代码）**：按第 2.2 与 2.3 节在 L7 网关封堵 `/v1/watcher/*`、`/v1/placement/*`、`/v1/iam/authorize`，并为 Edge 配置回环监听 + mTLS Sidecar + `nftables` 隔离。
  - **代码根治**：
    1. 将 `/v1/iam/authorize` 与 `/v1/watcher/edges/register` 移出公共外网 Router，或强制校验内部服务 Token / `Permission::ManageSubproject`（根管理权限）。
    2. 解决数据面租户归属校验且保持 `ApiServer` 零状态：在 `ApiServer` 转发至 Edge 时透传内部受信任 Header `X-StrataBox-Caller-Project` 与 `X-StrataBox-Allowed-Projects`（由已验证的 IAM `AuthContext` 注入），由持有 `SandboxRecord.project_id` 的 **Edge 本地**在 $O(1)$ 内完成归属校验，拒绝对非本子树沙箱的操作返回 `403 FORBIDDEN`（零额外 RTT！）。
    3. 为 `stratabox-control` `build_http_client()` 及 `stratabox-edge` `axum::serve` 引入基于 `tokio-rustls` 的原生双向 mTLS，支持 `SIGHUP` 证书热轮转。

#### 3. `[当前已内置]` Edge 心跳与准入宿主机真实五维资源水位感知（对齐 Doc 03 `EDGE-02` / Doc 04 `OBS-GAP-03`）
- **当前内置实现**：
  - `LinuxHostResourceProbe`（`crates/stratabox-edge/src/host_probe.rs`）周期采集 `/proc/stat` 真实 CPU 利用率、`/proc/meminfo`（`MemAvailable` / `SwapFree`）与 `statvfs(<work_dir>)`（磁盘剩余空间与空闲 inode 百分比）上报至 `EdgeHeartbeatSnapshot` 及 Prometheus `/metrics`，并纳入 `AdmissionController`（`HostWatermarkThresholds`）五维硬熔断，超水位时直接返回 `503 RESOURCE_EXHAUSTED` 触发控制面透明改派。

#### 4. `[Gap - P1]` Edge 节点缺乏原生优雅排空（Cordon/Drain）API
- **当前实现边界**：`EdgeDaemon` 已支持 `preserve_sandboxes_on_shutdown = true` + `recover_on_startup = true` 的 `containerd-shim` 风格零中断热升级重接（`state/` + `runtime/reattach`）；对于操作系统内核重启维护或跨版本排空下线，可通过本文第 2.3 节与第 6.3 节的 Sidecar `503 RESOURCE_EXHAUSTED` 拦截法无痛排空。
- **工程落地方案**：
  - **短期方案**：使用第 2.3 节 Sidecar `503 RESOURCE_EXHAUSTED` 拦截法（详见第 6.3 节实操流程）。
  - **原生改造**：在 `EdgeDaemon` 增加 `draining: AtomicBool` 与管理接口 `POST /v1/edge/cordon` / `POST /v1/edge/uncordon`；在 `EdgeHeartbeatSnapshot` 新增 `#[serde(default = "default_true")] pub schedulable: bool`（与 `healthy: bool` 解耦！因为若将 `healthy` 置为 `false`，`Watcher`/`IAM` 会忽略该节点的 `counts_by_group` 导致配额提前归零，且 `stratabox ps` 无法查看排空中的存量沙箱）。`PlacementEngine` Stage 1 过滤 `!edge.schedulable`，`AdmissionController` 在 `draining == true` 时拒绝新建返回 `503 RESOURCE_EXHAUSTED`。

#### 5. `[Gap - P1]` Watcher 动态节点注册表持久化与多副本发现
- **当前实现边界**：`WatcherState`（`watcher/`）内存维护 `targets_by_endpoint`；无外部注册中心时，多副本控制面或重启后依赖 `--seed-edge` 或 Edge 侧周期调用 `POST /v1/watcher/edges/register` 重建成员表，且缺反注册接口。
- **工程落地方案**：
  - 引入 **etcd v3** 作为服务发现注册中心：每台 Edge 启动后写入 Key `/stratabox/edges/<edge_id>`（含 `endpoint`, `is_cloud`, `pool`）并绑定 15s Lease 周期续约；各控制面副本的 `Watcher` 通过 etcd Watch Stream 实时同步全量 Edge 成员列表，彻底取代静态 `--seed-edge`。
  - 对 `WatcherClient::RemoteHttp::route_cache`（`watcher/`）增加 30s TTL 或在收到连接拒绝时触发主动刷新，防止 Edge 更换 IP 后路由缓存陈旧。

#### 6. `[热接管已内置 / P1]` Edge `containerd-shim` 热升级接管与 `CommandLog` 内存边界
- **当前内置能力与边界**：
  - **热升级沙箱接管已内置**：有状态沙箱（`Container`/`MicroVm`/`FullVm`）已移除 `PR_SET_PDEATHSIG`，`EdgeDaemon` 将 `PersistedSandboxState` 原子写入 `{runtime_base_dir}/sandboxes/{id}/state.json`，重启开启 `recover_on_startup` 时通过 `recover_sandboxes()` 实时 `Ping` `aether` 无损重接存活沙箱并清理死孤儿。
  - `CommandLogStore`（`crates/stratabox-edge/src/state/`）当前缓存带 `(rollout_id, step_seq, idempotency_key)` 的 `ExecResponse` 尚无单沙箱总字节环形淘汰上限，超长会话高频大输出时需关注内存占用。
- **工程演进方案**：
  - 为 `CommandLog` 增设每沙箱硬上限（如 `max_entries = 256`、`max_bytes = 32 MiB`）的环形淘汰或磁盘 WAL 溢出。

---

## 5. 容量规划与规格测算模型

### 5.1 Control Plane QPS、连接数与副本测算

依据论文 `arXiv:2609.22978` §2.4 单规模单元指标（160 节点、380K 并发沙箱、>5,000 创建/秒、3M 沙箱/天）与源码调用链路放大系数建立测算模型：

1. **内部请求放大系数（基于 `apiserver/` 源码）**：
   - `POST /v1/sandboxes`：$1 \text{ 外部请求} \to 1 \text{ IAM 鉴权预留} + (1+r)\text{ Placement} + (1+r)\text{ Edge 创建} + 1 \text{ IAM 提交}$（实测正常水位重试率 $r \le 0.05$，高水位脉冲 $r \approx 0.15\text{–}0.30$）。
   - `POST /v1/sandboxes/{id}/exec` 等数据面操作：$1:1$ O(1) 直达转发（无 DB 查询、无扇出）。
   - `GET /v1/sandboxes` / `GET /v1/layers` / `GET /v1/snapshots`：$1 \to N_{\text{edge}}$ **全集群并发扇出**（160 节点下每次查询放大 160 倍内网 HTTP 请求）。
   - `Watcher` 心跳后台流量：$Q_{\text{hb}} = N_{\text{edge}} / T_{\text{poll}}$。当 $N_{\text{edge}} = 160, T_{\text{poll}} = 1\text{ s}$ 时为 `160 RPS`（若保持 CLI 默认 `500ms` 则为 `320 RPS`；建议 ≥ 100 节点集群将 `--poll-interval-ms` 设为 `1000`–`2000`）。

2. **连接数与文件描述符测算公式**：
   $$C_{\text{in}} = Q_{\text{create}} \cdot \bar{L}_{\text{create}} + Q_{\text{exec}} \cdot \bar{L}_{\text{exec}} + C_{\text{idle\_keepalive}}$$
   $$FD_{\text{per\_replica}} \ge 2 \cdot \left(\frac{C_{\text{in}}}{R_{\text{api}}} + N_{\text{edge}} \cdot P_{\text{edge\_pool}}\right) + 4096$$
   *（示例：峰值 $Q_{\text{create}}=5000/\text{s}$、平均创建耗时 $\bar{L}=0.25\text{ s}$，$Q_{\text{exec}}=20000/\text{s}$、平均耗时 $\bar{L}=0.5\text{ s}$，总活跃并发请求 $\approx 11,250$；部署 6 副本 `ApiServer` 时，单副本活跃连接 ~1,875，叠加对 160 台 Edge 的连接池（每 Edge 32 条 = 5,120），单副本约需 `~18,000 FD`，配置 `LimitNOFILE=1048576` 游刃有余。）*

3. **分级规模 Control Plane 推荐规格**（单活使用内置 SQLite WAL；多活副本接入共享 PG HA）：

| 集群规模档位 | 纳管 Edge 数 | 并发活跃沙箱 | 峰值创建速率 | 控制面节点配置（跨 3 AZ） | `Watcher --poll-interval-ms` | L7 网关配置 |
| :--- | :---: | :---: | :---: | :--- | :---: | :--- |
| **小型（试点/团队级）** | ≤ 20 台 | ≤ 5,000 | ≤ 200 / s | 2 节点（1 主 1 备或 2 活），8 vCPU / 16 GiB RAM | `500 ms` | 2 × (4C / 8G) |
| **中型（部门级）** | 20 ~ 80 台 | 5,000 ~ 80,000 | 200 ~ 1,500 / s | 3 副本，16 vCPU / 32 GiB RAM + 独立 PG HA (8C/32G) | `1000 ms` | 2 × (8C / 16G) |
| **大型（单 Scale Unit）** | 80 ~ 200 台 | 80,000 ~ 380,000 | 1,500 ~ 5,000+ / s | 6 副本 `ApiServer+Placement` (32C/64G) + 2 副本 `IAM` + 2 副本 `Watcher` + PG HA (16C/64G) + Redis 哨兵 | `1000–2000 ms` | 4 × (16C / 32G) + BGP ECMP |

### 5.2 Edge 节点按 4 种后端的池化与密度测算模型

结合 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md) 10 节点集群（160 Edge vCPUs / 640 GiB Edge RAM）实测数据与论文 §4.3–§4.4 稀疏负载特征（~90% 容器与 MicroVM 平均 CPU 利用率 $\le 5\%$，运行时镜像块实际读取占比仅 `4.2%–13.3%`）：
- **实测共享页缓存与高密驻留红利**：10 节点集群同时承载 **`40,000` 个活跃容器**（单节点 `4,000` 个，突发创建峰值 **`1,068.7 /s`**，10 节点倾斜度 `1.00x`），依托无 `/dev/loop` 文件后端只读 EROFS 共享页缓存，单容器平均宿主机物理内存占用仅 **`~13 MiB`**；采用 `15.75 MiB` `7.0.0-stratabox-microvm` 精简内核后，Firecracker `MicroVm` 冷启动物理内存仅 **`~63 MiB`/VM**（1k 突发 **`131.7 /s`**），10 节点文件后端快照克隆更压低至 **`~19 MiB`/VM**（1k 突发 **`189.5 /s`**，4k 创建 `p50 = 567 ms`，同时承载 **`4,535` 台活体 MicroVM** 仍剩余 `49.7–54.1 GiB`/节点空闲内存）。
- **实测暂停回收与透明唤醒红利**：300 并发批次 Container `pause`（`p50 = 357.3 ms`）换出冷页，透明 `auto-resume` `p50` 仅 **`2.0 ms`**（`p99 = 16.0 ms`）；50 并发批次 Firecracker `MicroVm` `pause`（`p50 = 631.4 ms`）通过快照落盘并终止 VMM 释放 **100% VMM 宿主机内存**（单批回收 **`6.26 GiB`**），透明批量 `auto-resume` `p50` 为 **`218.5 ms`**（`p99 = 353.0 ms`）；`FullVm`（QEMU `8.2+`）在 `1,600` 并发下平均占 **`~265 MiB`/VM**，30 并发批次 `pause`（`p50 = 973.5 ms`）回收 `8.56 GiB` 内存，透明 `auto-resume` `p50` 为 **`241.5 ms`**。

#### 强烈建议：按 4 种后端独立池化（Pool Isolation）

避免 `FullVm`/高密 `Container`/安全红队 `MicroVm` 混部引发内核稳定性与资源碎片冲突，通过 `--hardware-tag` 路由与宿主机二进制部署进行池化隔离（待 `[Gap - P1]` 补齐 `--backends` CLI 参数后可进一步做显式声明）：

| 资源池类型 | 推荐裸金属基线配置 | 典型单沙箱配额 | CPU 超分比 | 内存超分策略 | 单机稳态 / 峰值密度 | 关键启动参数建议 |
| :--- | :--- | :--- | :---: | :--- | :---: | :--- |
| **`FnCall` CPU 池** | 128C / 256 GiB RAM / 1 TB NVMe | 短时无状态（ms~s） | `1.5:1 ~ 2:1` | 无超分（`tmpfs` 隔离） | 64 ~ 128 并发槽位 | `--max-sandboxes 128 --hardware-tag pool-fncall` |
| **`FnCall` GPU/MIG 池** | 64C / 512 GiB RAM / 8×GPU（支持 MIG） | `GpuMode::Shared` 或 `ExclusiveMig` | `1:1` | 无超分 | 按物理卡或 MIG 实例数（如 8 ~ 56 槽） | 自动探测 `gpu`/`mig` tag，隔离独立计算队列 |
| **`Container` 高密 BE 池** | 192C / 512 GiB RAM / 2×3.84 TB NVMe（含 256 GiB NVMe Swap） | 默认 4C / 4 GiB（实占常驻 ~200–400 MiB） | **`10:1 ~ 16:1`** | 开启 `idle_auto_pause_ms` + Swap，软超分 `2:1 ~ 4:1` | **500 ~ 1,000 稳态**（论文极限 3,200/node） | `--max-sandboxes 1024 --memory-mb 2097152 --cpu-cores 192`（见下方注记） |
| **`Container` 延迟敏感 LS 池** | 192C / 512 GiB RAM / 2×3.84 TB NVMe | 4C / 4 GiB，`qos_class=LS` | `2:1 ~ 4:1` | 严格 `1:1`（禁 Swap 抖动） | 100 ~ 128 | 独立标签 `--hardware-tag pool-ls`，或与 BE 混部时依赖 `SCHED_IDLE + PR_SCHED_CORE`（预留 ≥ 30% 物理核） |
| **`MicroVm` 裸金属池** | 192C / 1 TiB RAM / 2×3.84 TB NVMe | 2–4 vCPU / 512 MiB–2 GiB | `4:1 ~ 8:1` | `virtio-pmem` DAX (-40.2%) + DAMON/FPR (-21.2%) + Pause 释放 100% | **300 ~ 600 稳态**（论文极限 800/node） | `--firecracker-jailer-mode required --max-sandboxes 600 --memory-mb 921600` |
| **`FullVm` 重型池** | 192C / 1 TiB RAM / 4×3.84 TB NVMe（可选 virtio-gpu） | 4–8 vCPU / 4–16 GiB | `2:1 ~ 3:1` | `1:1` 无超分 | **60 ~ 120** | `--max-sandboxes 100 --memory-mb 901120 --hardware-tag pool-fullvm` |

> **源码准入预算配置注记**：
> `AdmissionController::try_admit_sandbox()`（`crates/stratabox-edge/src/admission.rs`）采用**静态声明上限累加制**（`reserved_memory_mb + req.memory_limit_mb <= memory_capacity_mb`），并不会因为沙箱进入 `Paused` 状态而退还 `reserved_memory_mb`。因此：
> - 若一台 512 GiB 物理内存的 `Container` 高密节点期望承载 512 个声明 `4096 MiB` 的容器（实测常驻 RSS 远低于 4 GiB 且配合 `idle_auto_pause_ms` + NVMe Swap 回收），`--memory-mb` 必须设置为目标超分额度（如 `2097152`，即 2 TiB 声明额度），同时通过宿主机 `memory.reclaim`、NVMe Swap（≥ 50% 物理内存）及告警水位（物理可用内存 < 15% 告警）进行物理安全兜底。
> - 若需严格无超分（如 `FullVm` / `LS` 池），将 `--memory-mb` 设为 `物理总内存 × 0.85`（预留 15% 给 Linux 内核、Page Cache、EROFS 元数据与宿主机服务）。

### 5.3 Cloud-Burst 触发水位与弹性缓冲规划

结合 `compute_on_prem_utilization()`（`watcher/`）公式：
$$U_{\text{on-prem}} = \max\left(\frac{\sum \text{active\_sandboxes}}{\sum \text{max\_sandboxes}},\; \frac{\sum \text{memory\_used\_mb}}{\sum \text{memory\_total\_mb}},\; \frac{\sum \text{cpu\_util}_i \cdot \text{cores}_i}{\sum \text{cores}_i}\right)$$

建议建立**三级水位治理策略**：

| 阶段 | `on_prem_utilization` 区间 | 调度引擎行为 | 平台自动弹性动作 |
| :--- | :---: | :--- | :--- |
| **绿色稳态区** | `< 65%` | 100% 调度至本地 `!is_cloud` 节点 | 云端仅维持 `MinReplicas`（2~4 台温备节点，预热 30 TB 热点层索引），成本最低 |
| **黄色预扩容区** | `65% ~ 80%` | 仍 100% 调度至本地节点 | 监控系统提前触发云端 ASG/ECS 扩容，拉起云 Edge、通过 `POST /v1/watcher/edges/register` 注册并预热热点 EROFS，消除突发时的 3–5 分钟云主机冷启动延迟 |
| **红色突发区** | **`> 80%`** | `PlacementEngine` 自动将满足层同步条件的云端 Edge 纳入 Stage 2 候选池 | 吸收约 30% 峰值溢出；若云端池利用率同步超过 75%，继续按步长横向扩容云 Edge |
| **回落缩容期** | 回落至 `< 65%` 持续 15 分钟 | 停止向云端分发新沙箱 | 对多余云 Edge 实施优雅排空，等待其上存量沙箱因任务结束或 `ttl_running_stop` 自然清零（`active_sandboxes == 0`）后再销毁云 VM |

> **工程提醒**：
> 1. 源码 `placement.rs` 目前使用单一硬阈值 `> 0.80`（无迟滞回差），在 79.5%–80.5% 边缘可能频繁切换，长期建议升级为双水位滞回（80% 开启 / 70% 关闭，`[Gap - P2]`）。
> 2. 由于 `stratabox control` 尚未提供 `--cloud-synced-layers` CLI 参数（`[Gap - P1]`），现阶段云端 Edge 必须将已同步的 EROFS 层挂载/注册到云端共享目录（`--shared-3fs-dir`），使云端 Edge 的 `EdgeHeartbeatSnapshot.cached_layers` 自动包含全部同步层，从而无缝通过 `placement.rs` 的层存在性校验。

---

## 6. 生产构建、发布与零停机变更

### 6.1 基于 `Makefile` 与 CI/CD 的制品构建与强校验

当前仓库在 `Makefile` 中定义了核心构建链路，生产发布需封装为不可变制品流水线：

#### (1) 标准构建命令与产物清单

```bash
# 1. 严格静态检查与全工作区测试（CI 门禁）
make clippy   # cargo clippy --locked --workspace --all-targets -- -D warnings
make test     # cargo test --locked --workspace

# 2. 生产 Release 编译（自动锁定 Cargo.lock 并执行静态 ELF 校验）
make build    # 等价于 make build-daemon + make build-agent
```

生成的 3 个核心二进制产物：
1. `target/release/stratabox` — 运维短命令 CLI（`cli_main.rs`）
2. `target/release/stratabox-daemon` — Control Plane / Edge 守护进程（`main.rs`）
3. `target/{x86_64,aarch64}-unknown-linux-musl/release/stratabox-agent` — **100% 静态链接 musl 沙箱内代理**（零 `PT_INTERP`、零 `DT_NEEDED`，原生支持 `x86_64` 与 `aarch64` 双架构，兼容 Alpine/musl 与 `FROM scratch` 极简容器镜像）

> **发布产物完整性说明**：生产发布归档包应统一将 `stratabox`、`stratabox-daemon` 与静态 musl `stratabox-agent` 一并打包并生成 `SHA256SUMS.txt`；企业内部自定义构建流水线须保持同等三二进制打包与哈希校验标准。

#### (2) CI/CD 制品强制门禁校验脚本

```bash
#!/usr/bin/env bash
set -euo pipefail

TAG="${1:?usage: package_release.sh <vX.Y.Z>}"
STAGE="stratabox-${TAG}-linux-x86_64"
OUT_DIR="dist/${STAGE}"

make clippy
make build

# 1. 强校验 stratabox-agent 为 100% 静态 musl ELF（防动态 glibc 导致 Alpine/scratch 报 ENOENT）
AGENT="target/x86_64-unknown-linux-musl/release/stratabox-agent"
if LC_ALL=C readelf -l "$AGENT" | grep -q "INTERP"; then
    echo "FATAL: $AGENT contains PT_INTERP!" >&2; exit 1
fi
if LC_ALL=C readelf -d "$AGENT" 2>/dev/null | grep -q "(NEEDED)"; then
    echo "FATAL: $AGENT contains DT_NEEDED shared libs!" >&2; exit 1
fi

# 2. 校验 CLI 与守护进程版本及基础帮助输出
./target/release/stratabox --version
./target/release/stratabox-daemon --version

# 3. 打包并生成 SHA-256 校验和与构建清单
rm -rf "$OUT_DIR" && mkdir -p "$OUT_DIR"
install -m 0755 target/release/stratabox        "$OUT_DIR/stratabox"
install -m 0755 target/release/stratabox-daemon "$OUT_DIR/stratabox-daemon"
install -m 0755 "$AGENT"                        "$OUT_DIR/stratabox-agent"
git rev-parse HEAD > "$OUT_DIR/GIT_COMMIT"
tar -C dist -czf "dist/${STAGE}.tar.gz" "${STAGE}"
(cd dist && sha256sum "${STAGE}.tar.gz" > "${STAGE}.sha256")
```

> **Agent 版本锁定铁律**：`bootstrap/` 的 `locate_agent_binary()` 在找不到预编译静态二进制时会尝试在宿主机现场调用 `cargo build` 或回退到动态链接版本。生产 Edge 节点**严禁**依赖自动发现，必须在 `edge.env` 中显式固定 `STRATABOX_AGENT_BIN=/opt/stratabox/current/stratabox-agent` 并通过 `ExecStartPre=/opt/stratabox/current/stratabox doctor` 门禁验证 `static_musl_agent` 为 `PASS`。

### 6.2 控制面零停机滚动升级

得益于 `ApiServer` 的无每沙箱状态设计（`cluster.rs` 已验证控制面中途杀停重启不影响存量沙箱）以及内置 SQLite WAL IAM 持久化（多活场景配合共享 PG HA），控制面可实现完全零停机滚动发布：

1. **前置门禁**：确认新旧版本的 `stratabox-proto` 线协议（REST DTO 与错误码）保持向后兼容（新增字段均带 `#[serde(default)]`）；若 IAM 仍处内存态，先将业务切至维护窗口或只读冻结 IAM 写入。
2. **版本原子发布目录结构**：所有节点采用不可变版本目录 `/opt/stratabox/releases/<vX.Y.Z>/`，通过符号链接 `/opt/stratabox/current` 切换版本。
3. **单副本摘流与滚动步骤**（按 AZ 分批，每次仅升级 1 副本）：
   ```bash
   # Step 1: 在 L7 网关将待升级控制面节点设为 drain / down，等待在途请求完成（>= 135s，覆盖 create_timeout 120s+5s）
   # Step 2: 校验制品 SHA-256，原子切换符号链接并重启服务
   sha256sum -c "stratabox-${NEW_VER}-linux-x86_64.sha256"
   tar -xzf "stratabox-${NEW_VER}-linux-x86_64.tar.gz" -C /opt/stratabox/releases/
   ln -sfn "/opt/stratabox/releases/stratabox-${NEW_VER}-linux-x86_64" /opt/stratabox/current
   systemctl restart stratabox-control

   # Step 3: 就绪门禁（不仅查 /healthz，必须确认 Watcher 已完成首轮心跳且发现全部健康 Edge！）
   curl -sf http://10.20.1.11:18080/healthz
   curl -sf -H "Authorization: Bearer ${OPS_TOKEN}" http://10.20.1.11:18080/v1/watcher/fleet \
     | jq -e '.version >= 1 and (.edges | map(select(.healthy)) | length) > 0'

   # Step 4: 在 L7 网关恢复权重，金丝雀观察 5 分钟（核对 5xx、x-stratabox-placement-retries、延迟）后再滚下一 AZ
   ```

### 6.3 Edge 节点优雅排空（Cordon/Drain + TTL + 退场）与 `containerd-shim` 热升级

对于守护进程小版本热修复，Edge 已内置 `containerd-shim` 风格零停机重接模式（`preserve_sandboxes_on_shutdown = true` + `recover_on_startup = true`，基于 `{runtime_base_dir}/sandboxes/{id}/state.json` 原子状态机与实时 `Ping` 重接）；而对于宿主机内核重启维护或跨大版本排空变更，则遵循“**先停新单、保活存量、自然退场（或跨节点快照/pack_diff 迁移）、验证清理、上线复核**”的五步法：

```mermaid
stateDiagram-v2
    [*] --> Active: 正常接单 (Sidecar drain=0)
    Active --> Cordoned: 1. 开启 Sidecar drain=1 (新建返回 503 并自动重试其他节点)
    Cordoned --> Draining: 2. 存量沙箱继续服务 (等待任务完成与 ttl_running_stop 回收)
    Draining --> ForceEvict: 到达排空窗口上限 (pack_diff 存档或重放 + stratabox rm)
    Draining --> Empty: active_sandboxes == 0
    ForceEvict --> Empty: 主动清理完毕并释放 IAM 配额
    Empty --> Upgrading: 3. 停 Edge + 安全清理孤儿 + 切版本 + stratabox doctor
    Upgrading --> Active: 4. 启动新 Edge + drain=0 + stratabox fleet 核验
```

#### 现阶段立即可落地的 Edge 优雅排空与升级 SOP（无需修改 Rust 代码）

> **并发波次限制（关键！）**：使用 Sidecar 返回 `503 RESOURCE_EXHAUSTED` 进行排空时，由于 `ApiServer` 最大重试次数 `DEFAULT_MAX_PLACEMENT_RETRIES = 4`（`constants.rs`），同一池内**同时处于排空态的 Edge 数量必须严格小于 `4` 台（且不超过该池健康节点数的 10%）**，否则随机采样可能连续命中排空节点导致创建失败。待原生 `schedulable: false` 心跳字段（`[Gap - P1]`）落地后可解除此限制。

```bash
#!/usr/bin/env bash
# Edge 节点零中断滚动升级脚本（在目标 Edge 节点执行，示例 edge-az1-01）
set -euo pipefail

EDGE_ID="edge-az1-01"
NEW_VER="${1:?usage: upgrade_edge.sh <vX.Y.Z>}"
DRAIN_TIMEOUT_SECS="${DRAIN_TIMEOUT_SECS:-1800}"   # 默认等待 30 分钟（覆盖容器 p50=17.4m 与 ttl_running_stop=5m）
CTRL_ENDPOINT="${STRATABOX_ENDPOINT:?must set STRATABOX_ENDPOINT}"
TOKEN="${STRATABOX_TOKEN:?must set STRATABOX_TOKEN}"

# 1. Cordon：通过本机 mTLS Sidecar 拦截新建 POST /v1/edge/{sandboxes,fncall/invoke} 返回 503 RESOURCE_EXHAUSTED
#    注意：保持 GET /v1/edge/heartbeat 返回 healthy=true，确保 IAM 配额对账和存量沙箱路由完全不受影响！
echo 'set $edge_draining 1;' > /etc/stratabox/drain.conf
nginx -t && nginx -s reload
echo "[$(date -Is)] Cordoned ${EDGE_ID}; waiting for active sandboxes to drain..."

# 2. Drain：轮询本机 Edge 心跳，等待存量沙箱自然完成或触发 ttl_running_stop (300s) 自动停机
START_TS=$(date +%s)
while true; do
    ACTIVE=$(curl -sf http://127.0.0.1:19001/v1/edge/heartbeat | jq -r '.active_sandboxes')
    if [ "${ACTIVE}" = "0" ]; then
        echo "[$(date -Is)] ${EDGE_ID} drained cleanly (active_sandboxes=0)."
        break
    fi
    NOW_TS=$(date +%s)
    if (( NOW_TS - START_TS >= DRAIN_TIMEOUT_SECS )); then
        echo "[$(date -Is)] WARN: Drain timeout reached with ${ACTIVE} remaining sandbox(es)."
        # 通知业务或列出长尾沙箱：优先由业务侧对长周期沙箱执行 pack_diff 保存增量至 3FS 后再清理
        /opt/stratabox/current/stratabox ps --endpoint "${CTRL_ENDPOINT}" --token "${TOKEN}" --json \
            | jq -r --arg eid "${EDGE_ID}" '.sandboxes[] | select(.edge_id==$eid) | .sandbox_id'
        echo "Aborted automatic stop to prevent killing active sandboxes; run explicit eviction or retry." >&2
        exit 2
    fi
    echo "[$(date -Is)] Draining ${EDGE_ID}: active_sandboxes=${ACTIVE}..."
    sleep 15
done

# 3. 停机与孤儿安全巡检（仅在 active_sandboxes==0 后执行）
systemctl stop stratabox-edge
# 推荐生产直接调用 Doc 03 的 `/usr/local/sbin/stratabox-orphan-gc.sh --apply`（覆盖全进程 mountinfo、flock、veth/tap 及 nftables）；
# 若现场独立执行清理，必须检查全部 `/proc/[0-9]*/mountinfo` 与 `.owner.lock` 非阻塞 flock 防误杀：
for d in /var/tmp/stratabox-storage-ext4-* /var/lib/stratabox/jailer/firecracker/*; do
    [ -e "$d" ] || continue
    if grep -Fqs "$d" /proc/[0-9]*/mountinfo 2>/dev/null; then
        echo "  skip mounted: $d"
        continue
    fi
    if [ -f "$d/.owner.lock" ] && ! flock -n -x "$d/.owner.lock" true 2>/dev/null; then
        echo "  skip locked: $d"
        continue
    fi
    rm -rf "$d"
done
for cg in /sys/fs/cgroup/stratabox-*; do
    [ -d "$cg" ] || continue
    if [ -f "$cg/cgroup.events" ] && ! grep -q "populated 0" "$cg/cgroup.events" 2>/dev/null; then
        continue
    fi
    if [ -f "$cg/cgroup.procs" ] && [ -s "$cg/cgroup.procs" ]; then
        continue
    fi
    find "$cg" -depth -type d -exec rmdir {} + 2>/dev/null || true
done

# 4. 原子切换二进制版本并执行宿主机健康门禁（VM 池可替换为 Doc 02 的 stratabox-edge-preflight.sh）
ln -sfn "/opt/stratabox/releases/stratabox-${NEW_VER}-linux-x86_64" /opt/stratabox/current
/opt/stratabox/current/stratabox doctor

# 5. 启动新版本 Edge，确认本机 /healthz 就绪后方可解除 Cordon；超时必须失败退出严禁放流！
systemctl start stratabox-edge
READY=0
for i in $(seq 1 30); do
    if curl -sf http://127.0.0.1:19001/healthz | grep -q '"ok"'; then
        READY=1
        break
    fi
    sleep 1
done
if [ "${READY}" -ne 1 ]; then
    echo "[$(date -Is)] ERROR: ${EDGE_ID} failed /healthz within 30s; keeping node CORDONED!" >&2
    exit 1
fi

echo 'set $edge_draining 0;' > /etc/stratabox/drain.conf
nginx -t && nginx -s reload
echo "[$(date -Is)] ${EDGE_ID} upgraded to ${NEW_VER} and uncordoned."
```

#### 存量长尾沙箱退场策略（面向超过维护窗口的沙箱）
- **SWE / 环境构建类沙箱**：由上层编排器调用 `POST /v1/sandboxes/{id}/pack_diff` 将 `upperdir` 打包并发布至共享 3FS，随后在其他健康节点基于新生成的 `workspace_layer` 拉起替身沙箱，再调用 `DELETE /v1/sandboxes/{id}` 回收旧沙箱。
- **RL Rollout 类沙箱**：由解耦的 Rollout Worker 捕获 `502`/`404` 退场事件，在新节点重建沙箱并基于 V3.2 幂等命令轨迹 `(rollout_id, step_seq, idempotency_key)` 确定性重放（论文 §6.2）。
- **切忌绕过 Control Plane 直接杀进程**：强制退场时必须通过 Control Plane 执行 `stratabox rm <sandbox_id...>`（触发 `DELETE /v1/sandboxes/{id}`），确保 IAM 配额立即释放而非等待下轮心跳调和。

### 6.4 变更熔断与回滚机制

1. **自动熔断触发条件（金丝雀阶段任一命中即暂停发布并告警）**：
   - 入口 `5xx` 比例 > `0.5%` 或 `502 SANDBOX_FAILED` 较基线上升 > `3×`；
   - `POST /v1/sandboxes` 响应头 `x-stratabox-placement-retries >= 4`（重试耗尽率）> `0.5%`；
   - 新上线 Edge 执行 `stratabox doctor --json` 出现任意 `failed > 0`；
   - 容器冷启动或自动恢复（`x-stratabox-auto-resume-ms`）p99 延迟较基线劣化 > `50%`。
2. **秒级回滚操作**：
   - **Control Plane 回滚**：将 `/opt/stratabox/current` 符号链接指回上一已知健康版本 `/opt/stratabox/releases/<vPREV>`，执行 `systemctl restart stratabox-control` 并复核 `/v1/watcher/fleet` 恢复，全程 < 15 秒。
   - **Edge 与 `stratabox-agent` 回滚**：遵循第 6.3 节同一排空流程切换 `/opt/stratabox/current` 回上一版本。对于仅需回滚 `stratabox-agent` 的场景，由于正在运行的沙箱已将启动时的 Agent 静态副本拷贝至其私有 rootfs（`/.stratabox/bin/stratabox-agent`）或 initramfs 中，切换宿主机 `STRATABOX_AGENT_BIN` 仅影响后续新建沙箱，**天然具备零波及存量沙箱的爆炸半径隔离**。
   - **协议版本约束**：升级涉及 `stratabox-proto` 变更时，必须遵守 **N-1 兼容原则**（先升级 Edge 再升级 Control Plane，或新字段全带 `#[serde(default)]` 且不删除旧字段），确保任意时刻回滚单侧组件都不会触发反序列化失败（`400 INVALID_ARGUMENT` / `500 INTERNAL`）。

---

## 7. 控制面与拓扑维度生产就绪 Gap 汇总

| 编号 | 级别 | 所属模块与源码定位 | 差距描述 | 短期缓解手段 | 长期工程落地 |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **GAP-CP-01** | `[单机已内置 / 多活 P1]` | `stratabox-control/src/iam/` | **已内置嵌入式 SQLite WAL 直写持久化**（`STRATABOX_IAM_DB_PATH`，单机重启零丢失）；跨副本多活共享与 Token 吊销 API 待扩展 | 单活主备 + SQLite WAL 自动持久化 | 扩展共享 PostgreSQL HA + Redis 缓存 + `DELETE /v1/iam/tokens/{id}` |
| **GAP-CP-02** | `[Ticket 已内置 / P0]` | `stratabox-control/src/apiserver/`；`stratabox-edge/src/{router/,ticket.rs}` | 数据面大文件直连已内置 **HMAC-SHA256 Transfer Ticket**；内部管理路由需网关封堵，Edge 管理口需内网加密 | L7 网关封堵内部路由 + Edge 回环监听 + WireGuard/Sidecar + `nftables` | 拆分内外网 Router；透传租户头由 Edge 校验防 IDOR；原生 `tokio-rustls` 双向 mTLS |
| **GAP-CP-04** | `[Gap - P1]` | `stratabox-control/src/iam/` | 远端多副本模式下 `in_flight_creations` 缺乏跨进程 TTL 租约；冷启动按默认规格估算未完成同步前的配额 | 单活部署（首轮 `Watcher` 心跳自动对账） | 数据库/Redis 带 TTL 租约的 Reservation + `SandboxGroupCount` 携带真实 CPU/RAM 聚合值 |
| **GAP-CP-09** | `[当前已内置]` | `stratabox-edge/src/{host_probe.rs,admission.rs}` | **已内置**：周期采集宿主机真实 CPU/`MemAvailable`/Swap/`statvfs` 磁盘与 inode 水位并执行五维 `503` 硬熔断 | —（已内置并暴露于 `/metrics`） | 可按机型微调五维阈值 |
| **GAP-CP-03** | `[Gap - P1]` | `stratabox-daemon/src/node/`；`stratabox-edge/src/service/` | Edge 缺少独立 HTTP Cordon/Drain API（守护进程级热升级重接已内置；整机维护靠 Sidecar `503` 排空） | Sidecar 拦截新建返回 `503 RESOURCE_EXHAUSTED` + 分批小波次排空（`< 4` 台并发） | 增加 `POST /v1/edge/cordon` 与心跳 `schedulable` 字段（与 `healthy` 解耦） |
| **GAP-CP-05** | `[Gap - P1]` | `stratabox-control/src/watcher/` | Watcher 动态注册表无外部 etcd 共享、缺反注册接口 | 变更配置管理工具统一下发 `--seed-edge` 或 Edge 周期注册 | 接入 etcd/Consul 服务发现与 TTL Lease + `DELETE /v1/watcher/edges/{id}` |
| **GAP-CP-06** | `[热接管已内置 / P1]` | `stratabox-edge/src/state/` | **已内置 `state.json` + `recover_sandboxes()` 零停机热升级接管**；`CommandLog` 尚需增加单沙箱总字节环形上限 | 限制单沙箱 `ttl_max_lifetime` 与输出上限 | `CommandLog` 加条数（256）/字节（32 MiB）环形淘汰或 WAL 落盘 |
| **GAP-CP-07** | `[Gap - P1]` | `stratabox-daemon/src/ops_cli/`；`util.rs` | 缺少独立微服务启动 CLI、`--cloud-synced-layers`/`--backends`/TOML 配置文件与 `/readyz` | 云端靠 `--shared-3fs-dir` 或 S3 `Range` 按需拉取；脚本核验 `/v1/watcher/fleet` | 补充微服务子命令、统一配置文件加载及校验健康 Edge > 0 的 `/readyz` |
| **GAP-CP-08** | `[跨节点快照已内置 / P2]` | `stratabox-control/src/placement.rs`；`stratabox-sandbox/src/uffd/remote` | **跨节点 256 KiB 稀疏 VM 快照（SharedDir / Peer-Edge HTTP `Range` / S3 `Range`）+ 冷 `UFFD` $\rightarrow$ 热 `file` 克隆 + `sandbox.fork(n)` 已内置**；Cloud-Burst 80%/70% 双水位滞回待演进 | 合理设置云扩缩容观察期 | Cloud-Burst 升级为 80%/70% 双水位滞回；Edge `DELETE` 返回 `was_active` |
