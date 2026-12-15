# StrataBox 生产级可观测性、SRE 保障与故障应急 Runbook 方案

> **文档角色**：StrataBox 生产运维部署方案 Part 4 — 可观测性三支柱（Metrics / Logs / Traces）、SLI/SLO、告警规则、标准化故障应急 SOP、容灾混沌演练与上线验收（PRR）。  
> **参考范围**：`crates/stratabox-{proto,control,edge,daemon,storage,sandbox,agent}/`、`docs/{architecture,env_report}.md`、[`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md)、`tests/e2e/`、`Makefile`。  
> **标注约定**：处于规模化演进路线图中的可观测与 SRE 能力显式标注为 **`[Gap - P0]`**、**`[Gap - P1]`** 或 **`[Gap - P2]`**，并配套当前生产环境的监控、告警与应急 SOP。

---

## 1. 可观测性三支柱蓝图（Metrics / Logs / Traces）

### 1.1 可观测性组件基线盘点

下表对仓库内置的遥测、健康检查、诊断与日志能力进行分类盘点，明确开箱即用的生产监控接口与后续演进方向：

| 维度 | 当前内置能力 | 源码模块 | 规模化演进边界 |
| :--- | :--- | :--- | :--- |
| **结构化日志框架** | Workspace `Cargo.toml` 集成 `tracing` 与 `tracing-subscriber`（含 `env-filter`/`fmt`/`json`）；`ops_cli/` 支持 `--log-format <text\|json>` / `STRATABOX_LOG_FORMAT` 与 `RUST_LOG` 级别控制，Control Plane 与 Edge 均挂载 `tower_http::trace::TraceLayer`。 | `Cargo.toml`<br>`crates/stratabox-daemon/src/ops_cli/`<br>`crates/stratabox-agent/src/main.rs` | **`[Gap - P1]`**：针对 IAM 变更、网络策略热更新等敏感管理动作，可进一步拆分独立安全审计事件流（对接 SIEM）。 |
| **沙箱宿主机隔离日志** | `Container` 进程 stdout/stderr 重定向至 `<host_runtime_dir>/aether.log`（`pivot_root` 后不可见）；Firecracker 串口输出至 `fc-serial.log`；QEMU 串口输出至 `serial.log`（含 `qemu.log` 错误抓取）。 | `crates/stratabox-sandbox/src/container/`<br>`crates/stratabox-sandbox/src/firecracker/`<br>`crates/stratabox-sandbox/src/vm/` | **`[Gap - P1]`**：需补充宿主机侧日志轮转或大小上限，并在 `mark_failed_locked` 清理目录前自动转存尾行摘要至结构化日志。 |
| **健康检查接口** | Control Plane（`ApiServer`/`IAM`/`Watcher`/`PlacementEngine`）均暴露 `GET /healthz` $\rightarrow$ `{"status":"ok"}`；Edge 暴露 `GET /healthz` $\rightarrow$ `{"status":"ok","edge_id":"<id>"}`。 | `crates/stratabox-control/src/util.rs`<br>`crates/stratabox-edge/src/router/` | **`[Gap - P1]`**：仅做进程存活（Liveness）响应，**缺少 `/readyz`（Readiness）接口**（区分首次 Watcher 同步未完成、0 健康 Edge、磁盘异常或 Cordon 排空态）。 |
| **心跳与集群聚合指标** | Edge 暴露 `GET /v1/edge/heartbeat`（返回 `EdgeHeartbeatSnapshot`，配合 `host_probe.rs` 采样真实宿主机 CPU/Mem/Swap/Disk/Inode 水位）；`Watcher` 周期轮询（CLI `--poll-interval-ms` 默认 500ms）并通过 `GET /v1/watcher/fleet`（`stratabox fleet` / `status`）输出 `FleetSnapshot`。 | `crates/stratabox-proto/src/models/`<br>`crates/stratabox-edge/src/host_probe.rs`<br>`crates/stratabox-edge/src/service/`<br>`crates/stratabox-control/src/watcher/`<br>`crates/stratabox-daemon/src/ops_cli/` | **`[Gap - P1]`**：节点级 `UffdTelemetry` 与 `BlockIoTelemetry` 已由 Edge `/metrics` 原生暴露；`EdgeHeartbeatSnapshot` 可进一步按需扩展 `DetailedStorageStats` 与 FnCall 分语言延迟/GPU 租约细分指标。 |
| **存储与运行时内部计数** | `StorageMetrics` 无锁原子计数（`StorageStats`：`bytes_fetched_remote`, `chunks_fetched`, `cache_hits`, `bytes_written_local`；`DetailedStorageStats` 另含 `metadata_prefetches`, `layers_mounted`, `compactions_run`, `pack_diffs_run`）；`BlockIoTelemetry`（`ublk`/`loop_fuse` 活跃块设备、`OverlayBdVolume` 活跃卷与脏字节、读写/flush/discard 计数、字节量、I/O 错误与读写延迟直方图）；节点级单调聚合 `UffdTelemetry`（跨存活与退役 Firecracker `UffdServer`）；`PauseMetrics` / `ResumeMetrics`。 | `crates/stratabox-proto/src/traits/`<br>`crates/stratabox-storage/src/{stats.rs,block_metrics.rs}`<br>`crates/stratabox-sandbox/src/uffd/` | 核心 L2 缓存计数、`ublk`/OverlayBD `BlockIoTelemetry` 与全量 `UffdTelemetry` 均已由 Edge `/metrics` 原生导出；**`[Gap - P1]`**：`DetailedStorageStats`（`metadata_prefetches`/`compactions_run`/`pack_diffs_run`）与 GPU/编译缓存细分维度可继续扩展导出。 |
| **HTTP 响应透传头** | Edge/ApiServer 在响应头透传 `x-stratabox-auto-resumed` (`true`/`false`)、`x-stratabox-auto-resume-ms` 与 `x-stratabox-placement-retries`（Placement `503` 重试次数）。 | `crates/stratabox-proto/src/constants.rs`<br>`crates/stratabox-control/src/apiserver/`<br>`crates/stratabox-edge/src/router/` | 可被上游 L7 网关（Envoy/Nginx）直接提取为访问日志字段与网关侧对齐指标。 |
| **Prometheus `/metrics` 与 OTel Tracing** | Control Plane 与 Edge 均原生暴露 Prometheus 0.0.4 文本端点 `GET /metrics`（基于 `Axum` `MatchedPath` 低基数路由模板，覆盖五维宿主机水位、L2 缓存、`ublk`/OverlayBD 块存储与 Firecracker UFFD 按需缺页指标）。 | `crates/stratabox-proto/src/metrics.rs`<br>`crates/stratabox-control/src/metrics.rs`<br>`crates/stratabox-edge/src/metrics/` | **`[Gap - P1]`**：跨 `SDK -> Control -> Edge -> Aether -> Chronus` 的 OpenTelemetry W3C `traceparent` 分布式追踪。 |
| **宿主机一键诊断 CLI** | `stratabox doctor [--json]`（`make doctor`）1 秒内无损检查 9 项宿主机前提条件并返回 `PASS`/`WARN`/`FAIL` 及单行修复命令；`make clean-orphans` 供停机维护窗清理孤儿目录/空 cgroup。 | `crates/stratabox-daemon/src/doctor/`<br>`Makefile` | 可直接接入部署后门禁校验与定期巡检；可扩展 `--prometheus-textfile` 输出模式对接 `node_exporter` textfile collector（`[Gap - P2]`）。 |

### 1.2 全链路可观测架构拓扑

```mermaid
flowchart LR
    subgraph Clients["Client / RL Trainer / SDK"]
        SDK["StrataBoxClient<br/>(Python SDK / CLI)"]
    end

    subgraph Ingress["L7 Gateway (Envoy / Nginx)"]
        GW["TLS Termination + Access Log<br/>提取 x-stratabox-* 响应头"]
    end

    subgraph ControlPlane["Control Plane (stratabox-daemon control)"]
        API["ApiServer + SQLite WAL IAM + Placement + Watcher<br/>内置: /healthz, /metrics, JSON Log, TraceLayer, /v1/watcher/fleet<br/>[Gap-P1]: /readyz, OTel traceparent"]
    end

    subgraph EdgeNode["Bare-Metal Edge Node (stratabox-daemon edge)"]
        EDGE["EdgeDaemon + StorageProvider + SandboxRuntime<br/>内置: /healthz, /metrics (含 UFFD & ublk/OverlayBD), JSON Log, 五维真实 Host 水位, state.json 热接管<br/>[Gap-P1]: /readyz, OTel traceparent, GPU/编译缓存细分导出"]
        SBX["In-Sandbox: aether / chronus<br/>host_runtime_dir/{aether,fc-serial,serial}.log"]
        HOST["Host Kernel & Exporters<br/>node_exporter + cgroup v2 + mountinfo<br/>+ global eBPF/nftables + smartctl/NVMe"]
    end

    subgraph ObsStack["Production Observability Stack"]
        PROM["Prometheus / VictoriaMetrics<br/>(Pull Control & Edge /metrics + node_exporter)"]
        ALERT["Alertmanager<br/>(P0 Page / P1 Urgent / P2 Ticket)"]
        LOKI["Loki / ClickHouse / ES<br/>(Vector / Fluent Bit 采集 JSON + journald + auditd)"]
        TEMPO["Tempo / Jaeger (OTLP)<br/>[Gap-P1] 全链路 Span"]
        GRAF["Grafana Dashboards<br/>(4 大核心视图 + Runbook 下钻)"]
    end

    SDK -->|"HTTP + traceparent [Gap-P1]"| GW --> API
    API -->|"POST/GET /v1/edge/*"| EDGE
    EDGE -->|"UDS / AF_VSOCK (8B Dual-Len Frame)"| SBX

    API -.->|"Pull /metrics + /v1/watcher/fleet"| PROM
    EDGE -.->|"Pull /metrics + /v1/edge/heartbeat"| PROM
    HOST -->|"Pull :9100/metrics + textfile"| PROM
    API -.->|"journald JSON (--log-format json)"| LOKI
    EDGE -.->|"journald JSON + runtime/*.log"| LOKI
    HOST -->|"dmesg / auditd / AppArmor"| LOKI
    API -.->|"OTLP [Gap-P1]"| TEMPO
    EDGE -.->|"OTLP [Gap-P1]"| TEMPO

    PROM --> ALERT
    PROM --> GRAF
    LOKI --> GRAF
    TEMPO --> GRAF
```

> **Day-1 开箱即用可观测闭环**：Control Plane（`:18080/metrics`）与 Edge（`:19001/metrics` / Sidecar `:19080/metrics`）已原生暴露零依赖 Prometheus 指标并支持 `--log-format json`，配合 L7 Gateway（提取 `x-stratabox-*` 响应头）与宿主机 `node_exporter`（定期采集 `stratabox doctor --json` 与 cgroup/mount/veth 计数）即可直接上线完整监控告警。

---

### 1.3 生产核心指标体系（Metrics Catalog）

所有新增指标统一前缀 `stratabox_`，遵循 Prometheus 命名与低基数原则（**禁止将 `sandbox_id`、`session_id`、`token_id` 放入 Prometheus Label**，高基数维度一律走结构化日志与 Trace）。

#### (1) Control Plane 指标（`stratabox-control`）

| 指标名 | 类型 | Labels | 含义与采集说明 | 实现状态 |
| :--- | :--- | :--- | :--- | :--- |
| `stratabox_control_http_requests_total` | Counter | `route`, `method`, `status_code`, `error_code` | API 请求总量；`error_code` 严格对齐 `stratabox_proto::ErrorCode`（`INVALID_ARGUMENT`、`UNAUTHORIZED`、`FORBIDDEN`、`NOT_FOUND`、`ALREADY_EXISTS`、`QUOTA_EXCEEDED`、`INTERNAL`、`SANDBOX_FAILED`、`RESOURCE_EXHAUSTED`、`TIMEOUT`）。 | `[Gap - P0 / 建议新增]`（短期可由 L7 网关按 status_code 近似替代） |
| `stratabox_control_http_request_duration_seconds` | Histogram | `route`, `method`, `backend` | 控制面端到端请求延迟分桶（`[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 15, 60, 130]`）。 | `[Gap - P0 / 建议新增]` |
| `stratabox_placement_attempts_total` | Counter | `backend`, `outcome`, `is_cloud` | 调度尝试计数（`outcome`: `selected`/`no_candidate`/`retry_503`/`exhausted`）。 | `[Gap - P0 / 建议新增]` |
| `stratabox_placement_retries_total` | Counter | `backend`, `rejected_edge_id` | `ApiServer` 收到 `503 RESOURCE_EXHAUSTED` 后触发重试的总次数（单请求上限 `DEFAULT_MAX_PLACEMENT_RETRIES=4`），用于识别热点或过载 Edge。 | `[Gap - P0 / 建议新增]`（响应头 `x-stratabox-placement-retries` 已有单次值） |
| `stratabox_placement_inflight_delta` | Gauge | `edge_id` | `PlacementEngine::in_flight_count(edge_id)` 当前周期叠加的本地在途调度数。 | `[Gap - P1 / 建议新增]`（源码已有 getter `placement.rs`） |
| `stratabox_watcher_fleet_version` | Gauge | `control_instance` | `FleetSnapshot.version` 单调递增序号，用于监测 Watcher 轮询卡死。 | 现状可由 `GET /v1/watcher/fleet` 采集；建议内置 `[Gap - P0]` |
| `stratabox_watcher_on_prem_utilization` | Gauge | — | `FleetSnapshot.on_prem_utilization`（`>0.80` 即触发 `CLOUD_BURST_UTIL_THRESHOLD` 云上突发）。 | 现状可由 `/v1/watcher/fleet` 采集；建议内置 `[Gap - P0]` |
| `stratabox_edge_healthy` | Gauge | `edge_id`, `is_cloud` | 单台 Edge 健康态（`1`=healthy，`0`=unhealthy），源自 `EdgeHeartbeatSnapshot.healthy`。 | 现状可由 `/v1/watcher/fleet` 采集；建议内置 `[Gap - P0]` |
| `stratabox_watcher_edges_total` | Gauge | `healthy`, `is_cloud` | 集群中健康/不健康、本地/云端 Edge 节点聚合总数。 | 现状可由 `/v1/watcher/fleet` 采集；建议内置 `[Gap - P0]` |
| `stratabox_watcher_poll_duration_seconds` | Histogram | — | `WatcherService::poll_once_stamped` 全集群心跳并发拉取耗时。 | `[Gap - P1 / 建议新增]` |
| `stratabox_iam_quota_utilization_ratio` | Gauge | `project_id`, `resource` | 租户配额使用率（`resource`: `sandboxes`/`cpu`/`memory`），提前预警 `429 QUOTA_EXCEEDED`。 | `[Gap - P1 / 建议新增]` |

#### (2) Edge 节点准入、生命周期与 Aether 控制通道（`stratabox-edge`）

| 指标名 | 类型 | Labels | 含义与采集说明 | 实现状态 |
| :--- | :--- | :--- | :--- | :--- |
| `stratabox_edge_active_sandboxes` | Gauge | `edge_id` | 节点当前活跃沙箱与在途 FnCall 占槽总数，源自 `EdgeHeartbeatSnapshot.active_sandboxes`（用于与宿主机 cgroup 计数对齐检测泄漏）。 | 现状可由 `/v1/edge/heartbeat` 或 `/v1/watcher/fleet` 采集；建议 `/metrics` 直出 `[Gap - P0]` |
| `stratabox_edge_sandboxes_state` | Gauge | `edge_id`, `backend`, `state` | 当前各状态沙箱数（`state`: `creating`/`running`/`paused`/`stopping`/`failed`）。注意当前心跳仅暴露 `active_sandboxes` 与 `paused_sandboxes`，**缺失 `failed` 计数**。 | 部分现状（`active`/`paused` 可从心跳读取）；`failed` 需 `[Gap - P0 / 建议新增]` |
| `stratabox_edge_admission_rejections_total` | Counter | `edge_id`, `backend`, `reason` | 节点本地 `AdmissionController` 拒绝次数（`reason`: `max_sandboxes`/`memory_capacity`/`unsupported_backend`/`missing_hardware_tag`/`gpu_tag_missing`）。 | `[Gap - P0 / 建议新增]`（对应 `admission.rs`） |
| `stratabox_edge_sandbox_create_duration_seconds` | Histogram | `edge_id`, `backend`, `phase` | 沙箱创建分段耗时（`phase`: `prepare_rootfs`/`runtime_spawn`/`initial_aether_ping`/`total`）。 | `[Gap - P0 / 建议新增]` |
| `stratabox_edge_aether_rpc_total` | Counter | `edge_id`, `backend`, `op`, `result` | `edge <-> aether` 控制通道 RPC 计数（`op`: `ping`/`exec`/`file_op`/`stream`/`http_proxy`；`result`: `ok`/`timeout`/`eof`/`transport_err`/`api_err`）。 | `[Gap - P0 / 建议新增]` |
| `stratabox_edge_sandbox_failed_transitions_total` | Counter | `edge_id`, `backend`, `trigger` | 沙箱异常转入 `FAILED` (`502 SANDBOX_FAILED`) 累计次数（`trigger`: `health_check_not_alive`/`health_check_ping_eof`/`rpc_eof`/`rpc_transport_err`/`rpc_timeout_dead`/`pause_resume_err`）。 | `[Gap - P0 / 建议新增]`（对应 `service/`） |
| `stratabox_edge_ttl_reaped_total` | Counter | `edge_id`, `backend`, `reason` | TTL Reaper 清理计数（`reason`: `ttl_running_stop`/`ttl_max_lifetime`）。 | `[Gap - P1 / 建议新增]` |
| `stratabox_edge_command_log_replays_total` | Counter | `edge_id` | V3.2 幂等命令日志命中重放次数（`replayed_from_log = true`）。 | `[Gap - P2 / 建议新增]` |
| `stratabox_edge_reserved_memory_bytes` / `stratabox_edge_memory_capacity_bytes` | Gauge | `edge_id` | 逻辑预留内存与准入上限（对应心跳 `memory_used_mb` / `memory_total_mb`）。 | 现状心跳已有；建议 `/metrics` 直出 `[Gap - P0]` |

#### (3) Stateless `FnCall` 预热池与 GPU/MIG 水位（`stratabox-sandbox::fncall`）

| 指标名 | 类型 | Labels | 含义与采集说明 | 实现状态 |
| :--- | :--- | :--- | :--- | :--- |
| `stratabox_fncall_pool_slots` | Gauge | `edge_id`, `state` | 预热容器槽位数量（`state`: `total`/`idle`/`in_use`/`warm_python_ready`）。注：总预热槽位数 `fncall_warm_pool` **已由心跳回填**（`service/`），按 `idle`/`in_use`/`warm_python_ready` 细分待补齐。 | 汇总值现状心跳已有；分状态细化 `[Gap - P1 / 建议新增]` |
| `stratabox_fncall_invocations_total` | Counter | `edge_id`, `language`, `gpu_mode`, `warm_hit`, `result` | `FnCall` 调用总量与热命中率（`warm_hit=true` / total）。注：节点级汇总 `fncall_warm_hits` 与 `fncall_invocations` **已由心跳回填**（`service/`），可由 `fleet-exporter` 直接导出；按 `language`/`gpu_mode`/`result` 分维待原生 `/metrics` 补齐。 | 汇总值现状心跳已有；分维指标 `[Gap - P1 / 建议新增]` |
| `stratabox_fncall_duration_seconds` | Histogram | `edge_id`, `phase`, `warm_hit` | `compile_duration_ms` / `run_duration_ms` / 槽位排队等待时长（`acquire_slot` wait）。 | `[Gap - P1 / 建议新增]` |
| `stratabox_fncall_gpu_exclusive_leases` | Gauge | `edge_id`, `mode` | 独占 MIG / GPU 信号量已租出与剩余槽位（对应 `GpuDeviceAllocator`）。 | `[Gap - P1 / 建议新增]` |

#### (4) Storage On-Demand 256 KiB EROFS / L2 Cache / OverlayBD & `ublk` Block I/O（`stratabox-storage`）

| 指标名 | 类型 | Labels | 含义与采集说明 | 实现状态 |
| :--- | :--- | :--- | :--- | :--- |
| `stratabox_storage_l2_cache_hits_total` | Counter | `edge_id` | 源自 `StorageMetrics.l2_cache_hits`（`StorageStats.cache_hits`），256 KiB L2 块缓存累计命中次数。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_chunks_fetched_remote_total` | Counter | `edge_id` | 源自 `StorageMetrics.chunks_fetched`（256 KiB 远端缺页拉取块数）。L2 命中率公式：`hits / (hits + chunks_fetched)`。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_bytes_fetched_remote_total` | Counter | `edge_id` | 源自 `StorageMetrics.remote_bytes_read`，从远端共享存储拉取的累计字节数。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_bytes_written_local_total` | Counter | `edge_id` | 源自 `StorageMetrics.local_bytes_written`，写入本地 Edge 存储的累计字节数。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_block_devices_active` | Gauge | `edge_id`, `backend` | 节点当前活跃挂载的 `ManagedBlockDevice` 数量（`backend="ublk"` 或 `backend="loop_fuse"`），源自 `StorageProvider::block_io_telemetry`（随沙箱销毁或卸载精确归零）。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_overlaybd_volumes_active` | Gauge | `edge_id` | 节点当前活跃挂载的 `OverlayBdVolume` 可写 VM 块卷数量。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_overlaybd_dirty_bytes` | Gauge | `edge_id` | 节点当前所有活跃 `OverlayBdVolume`（`ActiveRwLayer`）累计持有的脏区间总字节数。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_block_ops_total` | Counter | `edge_id`, `op` | 块存储设备单调递增累计 I/O 操作次数（`op="read"\|"write"\|"flush"\|"discard"`）。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_block_bytes_total` | Counter | `edge_id`, `op` | 块存储设备单调递增累计读写字节数（`op="read"\|"write"`）。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_block_errors_total` | Counter | `edge_id` | 块存储设备（`read_at`/`write_at`/`flush`/`discard`）单调递增累计 I/O 错误次数（如配额 `ENOSPC`、越界或底层存储异常）。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_block_io_duration_seconds` | Histogram | `edge_id`, `op` | 块存储读写延迟分布（`op="read"\|"write"`，标准 12 档分桶 `[0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0]`）。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_storage_chunk_fault_duration_seconds` | Histogram | `edge_id`, `source` | FUSE 256 KiB chunk 缺页响应延迟（`source`: `l2_hit`/`remote_3fs_fetch`），定位 3FS 抖动与单飞锁排队。 | `[Gap - P1 / 建议新增]` |
| `stratabox_storage_layers_mounted` | Gauge | `edge_id` | 节点共享只读 EROFS 挂载数（`active_layer_mounts.len()`）与累计挂载 `layers_mounted`。 | 内存部分已埋点，需导出 `[Gap - P1 / 建议新增]` |
| `stratabox_storage_pack_diff_duration_seconds` | Histogram | `edge_id`, `result` | `pack_diff` 脱敏 + `mkfs.erofs` 耗时与失败率。 | `[Gap - P1 / 建议新增]` |

#### (5) Pause / Resume、内存回收与 VM Snapshot/UFFD（`stratabox-edge` & `stratabox-sandbox`）

| 指标名 | 类型 | Labels | 含义与采集说明 | 实现状态 |
| :--- | :--- | :--- | :--- | :--- |
| `stratabox_sandbox_pause_duration_seconds` | Histogram | `edge_id`, `backend`, `trigger` | `pause()` 耗时（`trigger`: `manual`/`idle_auto_pause`）。 | `[Gap - P0 / 建议新增]` |
| `stratabox_sandbox_resume_duration_seconds` | Histogram | `edge_id`, `backend`, `trigger`, `restore_mode` | `resume()` / 透明 `auto_resume` 耗时（`restore_mode`: `cgroup`/`file`/`uffd`）。 | `[Gap - P0 / 建议新增]`（响应头 `x-stratabox-auto-resume-ms` 已有单次值） |
| `stratabox_edge_reclaimed_bytes_total` | Counter | `edge_id` | 沙箱 `pause()` 累计回收的真实物理内存字节数（cgroup `memory.current` 差值或 VMM 释放内存）。 | 已内置（Edge `GET /metrics` 与心跳同步导出） |
| `stratabox_edge_paused_gib_hours_saved` | Counter | `edge_id` | 沙箱处于 `PAUSED` 态累计节省的内存 GiB-hours，用于成本与内存收益核算。 | 已内置（Edge `GET /metrics` 与心跳同步导出） |
| `stratabox_uffd_active_sessions` | Gauge | `edge_id` | 节点当前活跃运行中的 Firecracker `UffdServer` 按需缺页会话数，源自 `SandboxRuntime::uffd_telemetry`（沙箱暂停或停止后归零）。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_uffd_faults_served_total` | Counter | `edge_id` | 节点级单调递增累计处理的 UFFD 缺页中断总次数（聚合存活与已退役 `UffdServer`，沙箱 `pause()`/`stop()` 后保持单调不回退）。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_uffd_bytes_copied_total` | Counter | `edge_id` | 经 `UFFDIO_COPY` 注入 Guest 物理页的单调递增累计拷贝字节数。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_uffd_zero_pages_served_total` | Counter | `edge_id` | 经 `UFFDIO_ZEROPAGE` 映射零页的单调递增累计页数。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_uffd_layer_hits_total` | Counter | `edge_id`, `layer` | UFFD 缺页命中快照层计数（`layer="diff"` 增量层与 `layer="base"` 基础层两条时间序列，单调递增）。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_uffd_concurrent_eexist_total` | Counter | `edge_id` | 并发缺页填充遇内核 `-EEXIST`（同页已被并发线程填充）的单调递增累计次数。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_uffd_remove_events_total` | Counter | `edge_id` | 收到 `UFFD_EVENT_REMOVE`（Guest Balloon 内存页回收解除映射）的单调递增累计事件数。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_uffd_eagain_retries_total` | Counter | `edge_id` | `UFFDIO_COPY` / `UFFDIO_ZEROPAGE` 遇内核瞬态 `-EAGAIN` 重试的单调递增累计次数。 | 已内置（Edge `GET /metrics` 原生导出） |
| `stratabox_uffd_errors_total` | Counter | `edge_id` | UFFD 缺页服务线程单调递增累计错误次数（非零增长反映远端快照分块读取或 `userfaultfd` `ioctl` 异常）。 | 已内置（Edge `GET /metrics` 原生导出） |

#### (6) 宿主机内核与基础设施指标（`node_exporter` + 轻量自定义采集器）

| 指标来源 | 关键指标 / 采集项 | 监控目的 |
| :--- | :--- | :--- |
| `node_exporter` (标准) | `node_memory_MemAvailable_bytes`, `node_memory_SwapFree_bytes`, `node_vmstat_pswpin`, `node_vmstat_pswpout`, `node_vmstat_oom_kill`, `node_vmstat_pgmajfault` | 宿主机物理内存水位、Container `pause()` Swap 换入换出抖动与 OOM Killer 监控。 |
| `node_exporter` (标准) | `node_filesystem_avail_bytes{mountpoint=~"/|/var/tmp|/var/lib/stratabox.*"}`, `node_filesystem_files_free` | 监控 `/var/lib/stratabox/*`（store/scratch/snapshots/layers 等工作卷，与 Doc 01–03 路径规范对齐）、`/` 及 `/var/tmp`（`ext4` fallback、layer upload 暂存、Firecracker jailer chroot）空间与 **inode 耗尽**（大量小文件 `upperdir` 极易先耗尽 inode）。 |
| `node_exporter` (标准) | `node_disk_io_time_seconds_total`, `node_disk_read_time_seconds_total`, `node_disk_write_time_seconds_total`, `node_nvme_*` | NVMe 本地盘 IOPS / 队列延迟（影响 `upperdir` 写入、L2 缓存与 NVMe Swap 换页延迟）。 |
| `node_exporter` (标准) | `node_filefd_allocated`, `node_filefd_maximum`, `node_nf_conntrack_entries`, `node_nf_conntrack_entries_limit`, `node_processes_pids_current` | 全局 FD 耗尽、conntrack 表满导致 `veth`/`tap` 丢包、PID 耗尽。 |
| Textfile Collector（`[Gap - P1 / 建议新增]` 巡检脚本，统一打 `edge_id` 标签） | `stratabox_host_cgroups_count{edge_id,prefix="stratabox"}`<br>`stratabox_host_mounts_count{edge_id,fstype="overlay\|erofs\|fuse"}`<br>`stratabox_host_netdevs_count{edge_id,prefix="dv\|dt"}`<br>`stratabox_host_loop_devices_count{edge_id}`<br>`stratabox_host_doctor_failed_checks{edge_id}` | 精准监测 Edge 私有 mount namespace（`/proc/<edge_pid>/mountinfo`）挂载点泄漏、`/sys/fs/cgroup/stratabox-*` 泄漏、`dv*` veth / `dt*` tap 网卡泄漏、`/dev/loop*` 泄漏及 `stratabox doctor` 周期性健康态；通过 `edge_id` 标签与 `stratabox_edge_active_sandboxes` 对齐做泄漏比对。 |
| Audit / Log-to-Metric（`[Gap - P1 / 建议新增]` Vector / auditd 衍生） | `stratabox_security_audit_denied_total{instance,edge_id,subsystem="apparmor\|seccomp"}` | 从内核 `dmesg`/`auditd` 中实时提取 `apparmor="DENIED"`（profile=`stratabox-sandbox`）与 Seccomp `type=1326` 拒绝事件计数，用于检测逃逸与越权探测。 |

---

### 1.4 日志规范与分布式追踪蓝图（Logs & Traces）

#### (1) 结构化日志改造规范（`[Gap - P0]`）
1. **启用 JSON 输出**：在 `crates/stratabox-daemon/src/ops_cli/` 的 `init_tracing` 中新增 `--log-format <text|json>`（环境变量 `STRATABOX_LOG_FORMAT`，生产 systemd 默认 `json`），启用已编译进 `Cargo.toml` 的 `tracing_subscriber::fmt().json().with_current_span(true).with_span_list(false)`，输出字段包含 `timestamp`、`level`、`target`、`fields`、`span`。
2. **补齐 Control Plane 与 Edge HTTP 访问日志**：在 `ApiServer::router()` 与 `build_edge_router()` 挂载 `tower_http::trace::TraceLayer::new_for_http()`，记录 `request_id`、`trace_id`、`method`、`matched_path`（避免含真实 `sandbox_id` 的原始路径爆炸，改为独立字段 `sandbox_id`）、`edge_id`、`project_id`、`status`、`error_code`、`latency_ms`、`placement_retries`、`auto_resumed`、`auto_resume_ms`。
3. **强制脱敏红线**：日志中**严禁**输出 `Authorization: Bearer ...` 原文（仅记录 `AuthContext.token_id` 与 `principal`）、`ExecRequest.cmd` / `env` 敏感值（默认仅记录 `cmd_len` 与 `session_id`，Debug 排障时按需开启）、`FileWriteRequest.content_b64`。
4. **宿主机三路日志采集**：
   - **Daemon 日志**：`systemd` `StandardOutput=journal` / `StandardError=journal`，Vector/Fluent Bit 从 `journald` 读取 `_SYSTEMD_UNIT=stratabox-control.service` 与 `stratabox-edge.service`。
   - **沙箱宿主机隔离日志**：按需采集 `<work_dir>/runtime/<sandbox_id>/{aether.log,fc-serial.log,serial.log}`（仅在沙箱进入 `FAILED` 或创建失败时打包上传至集中日志/对象存储，避免海量短命沙箱引发采集器 FD 风暴）。
   - **安全与内核日志**：采集 `kernel` / `auditd` 日志中的 `apparmor="DENIED"`（profile=`stratabox-sandbox`）、`audit: type=1326`（Seccomp 拦截事件）、`Out of memory: Killed process`（OOM Killer 事件）及 `blk_update_request`（NVMe I/O 错误）。

#### (2) OpenTelemetry 分布式追踪设计（`[Gap - P1]`）
- **跨层上下文透传**：
  1. `Python SDK` / 上游调用方生成 W3C `traceparent`（及可选 `x-request-id`）请求头。
  2. `ApiServer` 提取 `traceparent` 创建根 Span `apiserver.http`，在 `IAM::authorize`、`PlacementEngine::select`（每次 `503` 重试记录子 Span `placement.attempt` 并标记 `edge_id` / `retry_idx`）和向上游 Edge 转发时注入 `traceparent`。
  3. `EdgeDaemon` 接收后建立 `edge.create_sandbox`（子 Span：`storage.prepare_rootfs`、`runtime.spawn`、`aether.initial_ping`）或 `edge.exec`（子 Span：`edge.auto_resume`、`aether.rpc`）。
  4. **RPC 帧级透传扩展（`[Gap - P1]`）**：在 `crates/stratabox-proto/src/rpc/` 的 `RpcRequestFrame` 中新增 `#[serde(default, skip_serializing_if = "Option::is_none")] pub traceparent: Option<String>`，将 Trace 延伸至沙箱内 `aether` 与 `chronus` 执行耗时，实现“控制面调度 $\rightarrow$ Edge 挂载/恢复 $\rightarrow$ 沙箱内进程执行”的一键根因定位。
- **采样策略**：生产高并发 RL 场景（如 10,000+ QPS）采用**尾部采样（Tail-based Sampling）**：100% 保留错误请求（HTTP `>= 500`、`503` 重试、触发 `auto_resume`、慢请求 `> p99`），正常请求按 `1%` 头部采样。

---

### 1.5 核心 SLI / SLO 与错误预算定义

下表 SLO 阈值严格锚定 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md) 在 10 节点 GCP Spot 集群（`10 × n2-standard-16`，160 Edge vCPUs / 640 GiB Edge RAM，Ubuntu 24.04 LTS `Linux 7.0+`）下的规模化实测基线，并预留多租户并发余量：

| 服务域 | 核心 SLI 定义 | 实测基线（[`gcp_loadtest_report.md`](../gcp_loadtest_report.md) 10 节点集群） | 生产 SLO 目标（30 天滚动） | 30 天错误预算 | 指标依赖 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Control Plane 可用性** | 非客户端错误率：$1 - \frac{\text{HTTP } 500/502/503(\text{耗尽重试})/504}{\text{有效总请求(剔除 4xx)}}$ | `105,000` 次 FnCall、`40,000` 并发容器、`4,200` 并发 MicroVM、`1,600` 并发 FullVM 0 错误；`1,380 -> 1,200` 槽超卖精确返回 `180` 个 `503` 且 0 泄漏 | **$\ge 99.95\%$** | 21.6 分钟等效全故障 | `[Gap - P0]` `/metrics` 或 L7 网关 |
| **Container 创建吞吐与热缓存延迟** | `POST /v1/sandboxes{backend="container"}` 端到端 P50 / P99（Warm L2） | 10 节点 4k 突发 **`1,068.7 /s`**（`p50 = 523.5 ms`, `p99 = 1,476 ms`）；40k 满载 **`477.9 /s`**（`~13 MiB`/容器，倾斜 `1.00x`） | **稳态 P95 $\le 600\text{ ms}$**<br>**高并发 P99 $\le 2.0\text{ s}$** | 5% / 1% 慢请求占比 | `[Gap - P0]` `/metrics` |
| **Container 冷启动延迟（冷 L2）** | `POST /v1/sandboxes{backend="container"}` 首次按需拉取新 Layer（Cold L2）P95 | `meta.erofs` 本地预取 `stat()` 0 远端读，仅按需拉取 `4.2%–13.3%` 稀疏工作集（论文 §4.4） | **P95 $\le 1.5\text{ s}$**<br>**P99 $\le 3.5\text{ s}$** | 5% / 1% 慢请求占比 | `[Gap - P0]` `/metrics` |
| **MicroVM (Firecracker) 启动与克隆延迟** | `POST /v1/sandboxes{backend="microvm"}` 快照克隆与精简内核冷启动延迟 | 10 节点快照克隆 **`189.5 /s`**（1k）、4k **`p50 = 567 ms`**（`~19 MiB`/VM，峰值 `4,535` 台）；`15.75 MiB` 精简内核冷启 **`131.7 /s`**（1k）、4.1k `p50 = 1,494 ms`（`~63 MiB`/VM） | **快照克隆 P50 $\le 800\text{ ms}$**<br>**精简冷启动 P50 $\le 2.0\text{ s}$** | 5% 慢请求占比 | `[Gap - P0]` `/metrics` |
| **FnCall 热路径吞吐与延迟** | `POST /v1/fncall/invoke{use_warm_python=true}` 调度+执行开销（不含用户代码耗时） | 10 节点峰值 **`56,104 QPS`**（100% 热命中，`c=512` E2E `p50 = 6.18 ms` / `p99 = 28.84 ms`；服务端均值 `0.47 ms`，`>99.9% <= 5 ms`） | **热命中率 $\ge 95\%$**<br>**框架开销 P99 $\le 30\text{ ms}$** | 5% 降级冷启动 | `[Gap - P1]` FnCall 指标 |
| **透明 Auto-Resume 延迟** | 处于 `PAUSED` 态沙箱接收 `exec`/文件操作时 `x-stratabox-auto-resume-ms` P50 / P99 | Container 300 并发批量 **`p50 = 2.0 ms`** / `p99 = 16.0 ms`；MicroVM 50 并发批量 **`p50 = 218.5 ms`** / `p99 = 353.0 ms`；FullVM 30 并发批量 `p50 = 241.5 ms` | **Container P99 $\le 50\text{ ms}$**<br>**MicroVM / FullVM 批量 P99 $\le 450\text{ ms}$** | 1% 慢恢复 | 响应头已有 / `[Gap - P0]` Histogram |
| **LS 任务 CPU QoS 尾延迟保护** | 混部 BE 负载 $\le 50\%$ 时，LS 沙箱同口径基准 P99 膨胀率（`SCHED_IDLE + PR_SCHED_CORE`） | `SCHED_IDLE + prctl(PR_SCHED_CORE)` 核级 Cookie 隔离阻断同物理核 SMT 超线程干扰（论文 §8.5） | **P99 膨胀率 $\le 25\%$** | 周度巡检抽测 | `stratabox bench` + 宿主机监控 |
| **运行中沙箱稳定性** | 正常生命周期内意外进入 `FAILED`（非用户 `DELETE`/TTL 淘汰）的比例 | `40,000` 容器（`exec p99 = 490.5 ms`）、`4,535` MicroVM、`1,600` FullVM（`exec p99 = 167.6 ms`）全量 `exec` 100% 通过且 0 泄漏 | **意外失败率 $< 0.1\%$** | 0.1% 沙箱数 | `[Gap - P0]` `failed_transitions_total` |
| **Storage L2 缓存命中率** | 稳态运行期 `l2_cache_hits / (l2_cache_hits + chunks_fetched)` | 首波 Singleflight 拉取 `4.2%–13.3%` 稀疏工作集后，同节点后续沙箱 Warm L2 `100%` 命中 | **稳态 1h 均值 $\ge 90\%$** | — | Edge 原生 `/metrics` 已内置 |

> **错误预算燃烧率告警策略（Multi-Window Multi-Burn-Rate）**：针对 99.95% 可用性 SLO，设定快窗口（5m & 1h 燃烧率 $> 14.4\times$，即错误率 $> 0.72\%$）触发 **P0 Page**；慢窗口（30m & 6h 燃烧率 $> 6\times$，即错误率 $> 0.30\%$）触发 **P1 Urgent**，有效兼顾告警灵敏度与防误报。

---

### 1.6 Prometheus Alerting Rules（按 P0 / P1 / P2 分级）

以下规则文件可直接作为 `stratabox-alerts.yaml` 部署至 Prometheus / VictoriaMetrics。每组规则头部均标明了依赖的数据源状态（**现状过渡可落地** vs **依赖 `[Gap - P0/P1]` 原生指标**）：

```yaml
groups:
  # Group 1: P0 (Critical / 立即电话呼醒 On-Call)
  - name: stratabox_p0_critical
    interval: 15s
    rules:
      # [现状可落地: blackbox_exporter 探测 Control Plane /healthz]
      - alert: StrataBoxControlPlaneDown
        expr: probe_success{job="stratabox-control-healthz"} == 0
        for: 30s
        labels:
          severity: P0
          component: control-plane
        annotations:
          summary: "Control Plane 实例 {{ $labels.instance }} /healthz 不可达"
          description: "连续 30s 探测 /healthz 失败，请立即检查 systemd/容器进程状态与 L7 摘流情况。"
          runbook_section: "Runbook-5"

      # [现状可落地: fleet-exporter 拉取 /v1/watcher/fleet]
      - alert: StrataBoxFleetHealthyEdgesCriticallyLow
        expr: |
          (
            count(stratabox_edge_healthy == 1)
            / clamp_min(count(stratabox_edge_healthy), 1)
          ) < 0.70
          or count(stratabox_edge_healthy == 1) == 0
        for: 1m
        labels:
          severity: P0
          component: edge-fleet
        annotations:
          summary: "StrataBox 健康 Edge 节点比例跌破 70%（或归零）"
          description: "当前健康 Edge 占比 {{ $value | humanizePercentage }}，将导致大面积 503 调度失败。"
          runbook_section: "Runbook-5"

      # [依赖 Gap-P0: 原生 /metrics 或 L7 网关状态码指标]
      - alert: StrataBoxCreate503ExhaustedSpike
        expr: |
          (
            sum(rate(stratabox_control_http_requests_total{route="/v1/sandboxes",method="POST",error_code="RESOURCE_EXHAUSTED"}[5m]))
            / clamp_min(sum(rate(stratabox_control_http_requests_total{route="/v1/sandboxes",method="POST"}[5m])), 0.1)
          ) > 0.05
        for: 2m
        labels:
          severity: P0
          component: placement
        annotations:
          summary: "POST /v1/sandboxes 503 RESOURCE_EXHAUSTED 占比超 5%"
          description: "控制面经过 4 次 Placement 重试后仍大面积返回 503，集群容量耗尽或节点标签/健康态异常。"
          runbook_section: "Runbook-1"

      # [依赖 Gap-P0: 原生 /metrics 指标 - 按单台 Edge 统计异常 FAILED 速率]
      - alert: StrataBoxEdgeSandboxFailedBurst
        expr: sum by (edge_id) (rate(stratabox_edge_sandbox_failed_transitions_total[5m])) * 60 > 5
        for: 2m
        labels:
          severity: P0
          component: edge-runtime
        annotations:
          summary: "Edge {{ $labels.edge_id }} 沙箱异常转入 FAILED 速率飙升 (>5/min)"
          description: "Edge {{ $labels.edge_id }} 在 5 分钟内高频触发 mark_failed_locked（{{ $value | printf \"%.1f\" }}/min），疑似宿主机 OOM、pids 耗尽、vsock/UDS 异常或镜像兼容性故障。"
          runbook_section: "Runbook-2"

      # [依赖 Gap-P0: 原生 /metrics 指标 - 控制面全局 502 SANDBOX_FAILED 占比]
      - alert: StrataBoxControl502RatioHigh
        expr: |
          (
            sum(rate(stratabox_control_http_requests_total{error_code="SANDBOX_FAILED"}[5m]))
            / clamp_min(sum(rate(stratabox_control_http_requests_total{route=~"/v1/sandboxes/\\{id\\}/.*"}[5m])), 1)
          ) > 0.02
        for: 2m
        labels:
          severity: P0
          component: edge-runtime
        annotations:
          summary: "控制面数据面路由 502 SANDBOX_FAILED 占比超 2%"
          description: "全局沙箱数据面 502 失败占比达 {{ $value | humanizePercentage }}，可能存在 Edge 失联或大面积 Aether 控制通道断开。"
          runbook_section: "Runbook-2"

      # [现状可落地: node_exporter]
      - alert: StrataBoxEdgeDiskOrInodeCritical
        expr: |
          (
            node_filesystem_avail_bytes{job="stratabox-edge-node",mountpoint=~"/|/var/tmp|/var/lib/stratabox.*"}
            / node_filesystem_size_bytes{job="stratabox-edge-node",mountpoint=~"/|/var/tmp|/var/lib/stratabox.*"}
          ) < 0.08
          or
          (
            node_filesystem_files_free{job="stratabox-edge-node",mountpoint=~"/|/var/tmp|/var/lib/stratabox.*"}
            / node_filesystem_files{job="stratabox-edge-node",mountpoint=~"/|/var/tmp|/var/lib/stratabox.*"}
          ) < 0.10
        for: 2m
        labels:
          severity: P0
          component: storage-host
        annotations:
          summary: "Edge 节点 {{ $labels.instance }} 挂载点 {{ $labels.mountpoint }} 磁盘空间(<8%)或 Inode(<10%) 告急"
          description: "OverlayFS upperdir 写入、/var/tmp 临时层或 Firecracker 快照即将失败。"
          runbook_section: "Runbook-3"

      # [现状可落地: node_exporter]
      - alert: StrataBoxEdgeOOMKillerActive
        expr: increase(node_vmstat_oom_kill{job="stratabox-edge-node"}[5m]) > 0
        for: 0m
        labels:
          severity: P0
          component: host-memory
        annotations:
          summary: "Edge 节点 {{ $labels.instance }} 触发 Linux 内核 OOM Killer"
          description: "5 分钟内发生 {{ $value }} 次内核 OOM Kill，可能已杀掉 stratabox-daemon 或活跃沙箱/VMM。"
          runbook_section: "Runbook-6"

      # [依赖 Gap-P1: auditd/Vector 日志衍生指标]
      - alert: StrataBoxSecurityBoundaryViolationBurst
        expr: sum by (instance) (increase(stratabox_security_audit_denied_total{subsystem=~"apparmor|seccomp"}[5m])) > 20
        for: 1m
        labels:
          severity: P0
          component: security
        annotations:
          summary: "Edge 节点 {{ $labels.instance }} 出现高频 AppArmor/Seccomp 安全边界拒绝事件"
          description: "5 分钟内检测到 {{ $value }} 次安全拦截，疑似存在恶意提权/容器逃逸探测行为。"
          runbook_section: "Runbook-4"

  # Group 2: P1 (Warning / 工作时间立即响应，非工作时间推送值班群)
  - name: stratabox_p1_warning
    interval: 30s
    rules:
      # [现状可落地: fleet-exporter 拉取 /v1/watcher/fleet]
      - alert: StrataBoxOnPremCloudBurstTriggered
        expr: stratabox_watcher_on_prem_utilization > 0.80
        for: 3m
        labels:
          severity: P1
          component: placement
        annotations:
          summary: "本地集群水位超 80%，已触发 Cloud-Burst 阈值 ({{ $value | humanizePercentage }})"
          description: "请检查云上弹性 Edge 池容量与 cloud_synced_layers 同步状态，防止继续上涨导致 503。"
          runbook_section: "Runbook-1"

      # [依赖 Gap-P0: 原生 /metrics]
      - alert: StrataBoxPlacementRetryRateHigh
        expr: |
          (
            sum(rate(stratabox_placement_retries_total[5m]))
            / clamp_min(sum(rate(stratabox_control_http_requests_total{route="/v1/sandboxes",method="POST"}[5m])), 0.1)
          ) > 0.15
        for: 5m
        labels:
          severity: P1
          component: placement
        annotations:
          summary: "Placement 503 内部重试率超过 15%"
          description: "Watcher 轮询周期偏慢、多副本 ApiServer 热点冲突或部分 Edge 实际槽位/内存已满。"
          runbook_section: "Runbook-1"

      # [依赖 Gap-P0: 原生 /metrics]
      - alert: StrataBoxAutoResumeLatencyHigh
        expr: |
          histogram_quantile(0.99, sum by (le, edge_id, backend) (rate(stratabox_sandbox_resume_duration_seconds_bucket[5m]))) > 0.5
        for: 5m
        labels:
          severity: P1
          component: pause-resume
        annotations:
          summary: "Edge {{ $labels.edge_id }} ({{ $labels.backend }}) Resume/Auto-Resume P99 延迟超 500ms"
          description: "远超 10 节点批量恢复基线（Container p50 2.0ms / p99 16.0ms，MicroVM p50 218.5ms / p99 353.0ms），请排查宿主机 Swap 抖动、NVMe IO 阻塞或快照读盘堆积。"
          runbook_section: "Runbook-6"

      # [现状可落地: node_exporter]
      - alert: StrataBoxEdgeSwapThrashing
        expr: |
          (rate(node_vmstat_pswpin{job="stratabox-edge-node"}[2m]) + rate(node_vmstat_pswpout{job="stratabox-edge-node"}[2m])) > 50000
          and
          (node_memory_SwapFree_bytes{job="stratabox-edge-node"} / clamp_min(node_memory_SwapTotal_bytes{job="stratabox-edge-node"}, 1)) < 0.25
        for: 3m
        labels:
          severity: P1
          component: host-memory
        annotations:
          summary: "Edge 节点 {{ $labels.instance }} 发生严重 Swap 抖动且剩余 Swap 不足 25%"
          description: "高频 pause/resume 换页叠加物理内存紧张正在拖慢所有容器响应。"
          runbook_section: "Runbook-6"

      # [现状可落地: Edge 原生 /metrics 导出 StorageStats]
      - alert: StrataBoxStorageL2HitRatioLow
        expr: |
          (
            sum by (edge_id) (rate(stratabox_storage_l2_cache_hits_total[15m]))
            / clamp_min(
                sum by (edge_id) (rate(stratabox_storage_l2_cache_hits_total[15m]))
                + sum by (edge_id) (rate(stratabox_storage_chunks_fetched_remote_total[15m])),
                1
              )
          ) < 0.80
        for: 15m
        labels:
          severity: P1
          component: storage
        annotations:
          summary: "Edge {{ $labels.edge_id }} 256 KiB L2 缓存命中率低于 80%"
          description: "大量请求穿透至远端共享存储（3FS），可能由 L2 盘被清空、镜像碎片化或频繁拉取全新镜像导致。"
          runbook_section: "Runbook-3"

      # [现状可落地: Edge 原生 /metrics 导出 UffdTelemetry]
      - alert: StrataBoxUffdFaultErrorsDetected
        expr: sum by (edge_id) (increase(stratabox_uffd_errors_total[5m])) > 0
        for: 0m
        labels:
          severity: P1
          component: uffd
        annotations:
          summary: "Edge {{ $labels.edge_id }} 检测到 Firecracker UFFD 按需缺页错误"
          description: "5 分钟内新增 {{ $value }} 次 UFFD 缺页服务错误，请检查远端快照分块拉取连通性与宿主机 userfaultfd 状态。"
          runbook_section: "Runbook-6"

      # [现状可落地: Edge 原生 /metrics 导出 BlockIoTelemetry]
      - alert: StrataBoxBlockIoErrorsOrLatencyHigh
        expr: |
          sum by (edge_id) (increase(stratabox_storage_block_errors_total[5m])) > 0
          or
          max by (edge_id) (
            histogram_quantile(0.99, sum by (le, edge_id, op) (rate(stratabox_storage_block_io_duration_seconds_bucket[5m])))
          ) > 0.25
        for: 3m
        labels:
          severity: P1
          component: storage-block
        annotations:
          summary: "Edge {{ $labels.edge_id }} 块存储 (ublk/OverlayBD) 出现 I/O 错误或读写 P99 延迟超 250ms"
          description: "VM 块设备出现读写错误（如 ActiveRwLayer 配额 ENOSPC 或远端 ZFile 拉取失败）或尾延迟异常升高。"
          runbook_section: "Runbook-3"

      # [现状可落地: node_exporter + textfile collector]
      - alert: StrataBoxHostConntrackOrFDHigh
        expr: |
          (node_nf_conntrack_entries{job="stratabox-edge-node"} / node_nf_conntrack_entries_limit{job="stratabox-edge-node"}) > 0.80
          or
          (node_filefd_allocated{job="stratabox-edge-node"} / node_filefd_maximum{job="stratabox-edge-node"}) > 0.80
        for: 5m
        labels:
          severity: P1
          component: host-kernel
        annotations:
          summary: "Edge 节点 {{ $labels.instance }} conntrack 或系统 FD 使用率超过 80%"
          description: "高并发沙箱连接即将触达内核上限，可能导致新建 veth/tap 丢包或 EMFILE 错误。"
          runbook_section: "Runbook-2"

      # [依赖 Gap-P1: textfile collector(含 edge_id 标签) 采集宿主机 cgroup/doctor 与心跳 active_sandboxes 按 edge_id 对齐比对]
      - alert: StrataBoxResourceLeakDetected
        expr: |
          (
            sum by (edge_id) (stratabox_host_cgroups_count{prefix="stratabox"})
            - on(edge_id)
            sum by (edge_id) (stratabox_edge_active_sandboxes)
          ) > 30
          or
          max by (edge_id) (stratabox_host_doctor_failed_checks) > 0
        for: 10m
        labels:
          severity: P1
          component: edge-hygiene
        annotations:
          summary: "Edge 节点 {{ $labels.edge_id }} 疑似存在 cgroup 泄漏或 stratabox doctor 异常"
          description: "宿主机残留 stratabox-* cgroup 显著高于活跃沙箱数，或定时 doctor 巡检出现 FAIL。"
          runbook_section: "Runbook-3"

  # Group 3: P2 (Ticket / 趋势预警与容量规划提醒)
  - name: stratabox_p2_advisory
    interval: 60s
    rules:
      # [现状可落地: node_exporter]
      - alert: StrataBoxEdgeDiskUsageWarn
        expr: |
          (
            node_filesystem_avail_bytes{job="stratabox-edge-node",mountpoint=~"/|/var/tmp|/var/lib/stratabox.*"}
            / node_filesystem_size_bytes{job="stratabox-edge-node",mountpoint=~"/|/var/tmp|/var/lib/stratabox.*"}
          ) < 0.20
        for: 15m
        labels:
          severity: P2
          component: storage-host
        annotations:
          summary: "Edge 节点 {{ $labels.instance }} 挂载点 {{ $labels.mountpoint }} 剩余磁盘低于 20%"
          description: "建议安排清理过期 L2 chunk、旧快照模板或触发孤儿目录 GC。"
          runbook_section: "Runbook-3"

      # [依赖 Gap-P1: FnCall 预热池指标]
      - alert: StrataBoxFnCallWarmHitRatioLow
        expr: |
          (
            sum by (edge_id) (rate(stratabox_fncall_invocations_total{warm_hit="true"}[15m]))
            / clamp_min(sum by (edge_id) (rate(stratabox_fncall_invocations_total[15m])), 1)
          ) < 0.90
        for: 15m
        labels:
          severity: P2
          component: fncall
        annotations:
          summary: "Edge {{ $labels.edge_id }} FnCall 热 Python 命中率低于 90%"
          description: "预热池槽位不足（默认 fncall_pool_size=4, warm_python_workers=2）或高并发触发冷子进程回退，建议调大预热池配置。"
          runbook_section: "Runbook-1"

      # [现状可落地: fleet-exporter 拉取 /v1/watcher/fleet]
      - alert: StrataBoxWatcherSnapshotStale
        expr: increase(stratabox_watcher_fleet_version[1m]) == 0
        for: 2m
        labels:
          severity: P2
          component: control-plane
        annotations:
          summary: "Control Plane Watcher FleetSnapshot.version 连续 2 分钟未递增"
          description: "Watcher 后台轮询协程可能阻塞或所有 Edge 心跳均超时。"
          runbook_section: "Runbook-5"
```

---

### 1.7 核心 Grafana Dashboard 面板设计

建议沉淀 4 套标准化 Grafana Dashboard，并支持通过 `$edge_id`、`$backend`、`$project_id` 模板变量联动下钻：

1. **Dashboard 1 — Cluster Executive & SLO Overview（集群全景与 SLO 燃烧率）**
   - Row 1（顶栏 KPI）：集群 SLO 30d 可用性 & 剩余错误预算、健康 Edge 数 / 总 Edge 数、`on_prem_utilization`（标注 `80%` Cloud-Burst 红线）、全集群 Running / Paused / Max 沙箱水位、累计 `paused_gib_hours_saved` 与 `reclaimed_bytes_total`。
   - Row 2（流量与错误分布）：QPS by Route、Error Code 堆叠速率图（重点高亮 `503 RESOURCE_EXHAUSTED`、`502 SANDBOX_FAILED`、`429 QUOTA_EXCEEDED`、`504 TIMEOUT`）。
   - Row 3（延迟基线对比）：`Container` / `MicroVm` / `FullVm` 创建 P50/P95/P99、透明 `Auto-Resume` P50/P99、`FnCall` 框架耗时与热命中率。
2. **Dashboard 2 — Control Plane, Placement & IAM（控制面调度与多租户配额）**
   - `PlacementEngine` Power-of-k 调度分布热力图（检查是否均匀或向某台 Edge 倾斜）、`503` 重试率与被拒 Edge Top-10、`LocalInFlightDelta` 峰值、`Watcher` 轮询耗时与 `FleetSnapshot.version` 增速、Top-20 Project 配额使用率与 `429 QUOTA_EXCEEDED` 分布。
3. **Dashboard 3 — Edge Runtime, Lifecycle & QoS（节点运行时、暂停恢复与安全审计）**
   - 单节点 Running / Paused / Creating / Failed 沙箱曲线、逻辑预留内存 vs 宿主机真实 `MemUsed` 对比（评估超售效率）、`pause`/`resume` 延迟与单次回收字节分布、Firecracker UFFD 按需缺页活跃会话与吞吐（`stratabox_uffd_active_sessions`、`rate(stratabox_uffd_faults_served_total[1m])`、`rate(stratabox_uffd_bytes_copied_total[1m])`、`stratabox_uffd_layer_hits_total{layer="diff"|"base"}`、`stratabox_uffd_zero_pages_served_total`、`stratabox_uffd_remove_events_total`、`stratabox_uffd_errors_total`）、Aether RPC 耗时与错误类型、AppArmor/Seccomp 拒绝事件计数。
4. **Dashboard 4 — Storage L2, OverlayBD/`ublk` Block I/O & Host Kernel Deep Dive（存储 L2 缓存、块设备 I/O 与宿主机内核健康）**
   - 256 KiB L2 缓存命中率、远端 3FS/S3 拉取吞吐 vs 本地写入吞吐、活跃 VM 块设备与可写卷水位（`stratabox_storage_block_devices_active{backend="ublk"|"loop_fuse"}`、`stratabox_storage_overlaybd_volumes_active`、`stratabox_storage_overlaybd_dirty_bytes`）、块设备 IOPS/吞吐/错误率与读写延迟分位数（`rate(stratabox_storage_block_ops_total{op="read"|"write"|"flush"|"discard"}[1m])`、`rate(stratabox_storage_block_bytes_total{op="read"|"write"}[1m])`、`stratabox_storage_block_errors_total`、`histogram_quantile(0.99, sum by (le, edge_id, op) (rate(stratabox_storage_block_io_duration_seconds_bucket[5m])))`）、NVMe IOPS & `await` 延迟、Swap `pswpin/pswpout` 与剩余 Swap、`/var/tmp` 与 `work_dir` 容量及 Inode 使用率、宿主机 `stratabox-*` cgroup 数 / Edge 私有 mount 数 / `dv*` veth & `dt*` tap 数 / conntrack / FD 使用率曲线。

---

## 2. 生产故障应急 Runbooks（标准化排障 SOP）

> **应急铁律**：
> 1. **先只读取证，再止血处置**（保留 `fleet` 快照、journald 报错与关键 `/proc` 状态，避免直接重启丢失内存态现场）。
> 2. **严禁对运行中的 Edge 宿主机盲目执行 `rm -rf /var/tmp/stratabox-*` 或强拆非空 cgroup / 活跃挂载点**；注意 `stratabox-daemon edge` 在启动前调用了 `unshare(CLONE_NEWNS)` + `mount("/", MS_SLAVE | MS_REC)`（`ops_cli/`），其 EROFS/OverlayFS/FUSE 挂载位于 Edge 进程的私有 mount namespace（须查 `/proc/<edge_pid>/mountinfo` 而非宿主机 `/proc/mounts`）。

---

### 场景 1：`POST /v1/sandboxes` 大面积返回 `503 RESOURCE_EXHAUSTED` 或 Placement 调度失败

#### 1. 告警现象与特征区分
- **触发告警**：`StrataBoxCreate503ExhaustedSpike`（P0）、`StrataBoxPlacementRetryRateHigh`（P1）、`StrataBoxOnPremCloudBurstTriggered`（P1）。
- **典型响应体**：
  ```json
  { "code": "RESOURCE_EXHAUSTED", "message": "edge 'edge-01' active sandboxes (64/64) at capacity", "edge_id": "edge-01" }
  ```
  或调度器无候选节点：
  ```json
  { "code": "RESOURCE_EXHAUSTED", "message": "no eligible healthy edge node available for backend 'microvm' (excluded=[...])" }
  ```
- **先排除 `429 QUOTA_EXCEEDED`**：若错误码是 `429 QUOTA_EXCEEDED`，属于租户 IAM 树配额打满（`iam/`，控制面**不会**跨节点重试），应走配额核查与清理僵尸沙箱流程，而非扩容 Edge。

#### 2. 快速定位命令（只读）
```bash
# Step 1: 查看全局 Fleet 状态（健康节点数、槽位 R/P/M、内存预留水位、后端与 hardware_tags、on-prem util）
stratabox fleet --endpoint "$STRATABOX_ENDPOINT" --token "$STRATABOX_TOKEN"
stratabox fleet --endpoint "$STRATABOX_ENDPOINT" --token "$STRATABOX_TOKEN" --json | jq '{
  version, on_prem_utilization,
  edges: [.edges[] | {
    edge_id, healthy, is_cloud,
    slots: "\(.active_sandboxes)/\(.max_sandboxes)",
    paused: .paused_sandboxes,
    mem_mb: "\(.memory_used_mb)/\(.memory_total_mb)",
    backends: .supported_backends,
    tags: .hardware_tags,
    cached_layers_cnt: (.cached_layers | length)
  }]
}'

# Step 2: 排查是否由大量泄漏/未释放沙箱或某单一 project/task 占满槽位
stratabox ps --endpoint "$STRATABOX_ENDPOINT" --token "$STRATABOX_TOKEN" --json \
  | jq '[.sandboxes[] | {project_id, backend, state, edge_id}] | group_by(.project_id, .edge_id, .state) | map({key: .[0], count: length}) | sort_by(-.count)'

# Step 3: 定位过滤条件不匹配原因（优先用 Step 1 的 fleet JSON 静态核对；仅在必要时走内网管理口探测 Placement）
# 注意：`POST /v1/placement/select` 并非严格只读——`placement.rs` 会在选中节点后递增 `LocalInFlightDelta`
#          （直至下轮 Watcher 心跳更新 `FleetSnapshot.version` 后自动清零），且该内部接口在生产 L7 外网网关已被封堵，
#          须通过控制面内网管理地址（如 `http://127.0.0.1:18080`）低频单次调用验证：
# 检查：1) healthy=false？ 2) 请求的 hardware_tags（如 kvm/gpu/mig）是否无节点匹配？
#       3) on_prem_utilization > 0.80 触发云上突发时，required_layers 是否未在 cloud_synced_layers 或云 Edge cached_layers 中？
curl -sS -H "Authorization: Bearer $STRATABOX_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"backend":"container","memory_limit_mb":4096,"cpu_cores_limit":4,"hardware_tags":["cpu"]}' \
  "http://127.0.0.1:18080/v1/placement/select" | jq .

# Step 4: 在报错 Edge 上检查心跳直连与日志（确认是否存在 Watcher 心跳超时导致误判 unhealthy）
curl -sS -w "\ntime_total=%{time_total}s http=%{http_code}\n" "http://<edge_ip>:19001/v1/edge/heartbeat" | jq '{edge_id,healthy,active_sandboxes,max_sandboxes,memory_used_mb,memory_total_mb}'
journalctl -u stratabox-edge --since "15 minutes ago" --no-pager | tail -n 100
```

#### 3. 止血处置
1. **释放僵尸/失控租户沙箱**：若定位到某个 RL Rollout 作业泄漏了大量未 `DELETE` 的沙箱（且 `ttl_running_stop` 被设得过大），与业务确认后按项目批量清理：
   ```bash
   # 先 dry-run 确认清单，再执行批量清理（自动释放 Edge 槽位与 IAM 配额）
   stratabox ps --endpoint "$STRATABOX_ENDPOINT" --token "$STRATABOX_TOKEN" --project-id "<leaking_project_id>"
   stratabox rm --endpoint "$STRATABOX_ENDPOINT" --token "$STRATABOX_TOKEN" --project-id "<leaking_project_id>"
   ```
2. **动态扩容新 Edge 节点（秒级生效）**：启动备用/云上 Edge 实例并向控制面注册（`Watcher::register_edge` 会立刻触发一次 `poll_once`，无需重启控制面）：
   ```bash
   curl -sS -X POST "$STRATABOX_ENDPOINT/v1/watcher/edges/register" \
     -H "Authorization: Bearer $STRATABOX_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"edge_id":"edge-burst-01","endpoint":"http://<new_edge_ip>:19001","is_cloud":true}'
   ```
3. **云上突发卡在镜像层缺失时**：若 `on_prem_utilization > 0.80` 但云端 Edge 未缓存 `required_layers`，立即同步所需基础/工作区层至云端共享目录或通过 `POST /v1/layers/upload` 预热；若单台 Edge 因本地内存预留（`memory_used_mb`）虚高但物理内存富余，可开启或调短业务侧 `idle_auto_pause_ms`（注意：源码 `admission.rs` 按创建时的 `memory_limit_mb` 预留，Pause 回收的是宿主机物理 RAM，不会扣减 `reserved_memory_mb`；如需提高超售密度，需结合实测 PSS 调大 Edge 启动参数 `--memory-mb` 与 `--max-sandboxes`）。
4. **业务侧退避兜底**：确认调用方 SDK（`StrataBoxClient`）已启用 `503` 指数退避+抖动重试（`max_retries >= 5`），避免客户端同步重试风暴打垮控制面。

#### 4. 根因恢复与复盘
- 核对 Edge 启动参数 `--max-sandboxes`、`--memory-mb`、`--hardware-tag` 与业务真实规格分布（例如默认 `CreateSandboxRequest` 内存 `4096 MiB` 是否被小任务过度申请）。
- 核对控制面 `--poll-interval-ms`（默认 `500 ms`）与 `--placement-k`（默认 `2`）：若多台无状态 `ApiServer` 并发创建导致 `LocalInFlightDelta` 视角分散引发高 `503` 重试率，适当缩短 `--poll-interval-ms`（如 `250-500 ms`）或增大 `k` 至 `3`~`4`。
- 对所有新建任务强制要求合理 `ttl_running_stop`（默认 300s）与 `ttl_max_lifetime`（默认 14400s），避免“永生沙箱”。

---

### 场景 2：沙箱频繁出现 `502 SANDBOX_FAILED` / `aether` 控制通道异常断开

#### 1. 告警现象与机制背景
- **触发告警**：`StrataBoxEdgeSandboxFailedBurst`（P0）、`StrataBoxControl502RatioHigh`（P0）、`StrataBoxHostConntrackOrFDHigh`（P1）。
- **源码触发路径**（`crates/stratabox-edge/src/service/`）：
  1. 后台 `check_health_once`（默认每 `1000 ms` 扫一遍 `Running` 且无在途 RPC 的沙箱）：`runtime.is_alive()` 返回 `false`，或 `AetherRpcRequest::Ping`（超时 `5s`）读到 EOF / 传输错误；
  2. 数据面 RPC（`exec`/`files/*`/`stream/*`/`http`）：连接 `aether` 失败、读写遇 `unexpected EOF on aether control channel`、或 RPC 超时后复核 `is_alive() == false`；
  3. 触发 `mark_failed_locked`：打印 `tracing::warn!("transitioning sandbox to FAILED")`，置状态为 `FAILED`，停止运行时并清理 rootfs，后续所有针对该 ID 的调用均返回 **`502 SANDBOX_FAILED`**。
  4. **特例**：若控制面连接 owning Edge TCP 失败（`err.is_connect()`），`map_edge_transport_error` 也会对存量沙箱请求返回 `502 SANDBOX_FAILED`（`"owning edge '<id>' unreachable"`，`util.rs`）。

#### 2. 快速定位命令（只读）
```bash
# Step 1: 区分是“控制面连不上 Edge”还是“Edge 内沙箱/Aether 崩溃”
# 在 Control Plane / 运维机测试 Edge 连通性
curl -sS -m 3 "http://<edge_ip>:19001/healthz"

# Step 2: 在目标 Edge 上检索 FAILED 转换日志与具体 reason
journalctl -u stratabox-edge --since "30 minutes ago" --no-pager \
  | grep -E "transitioning sandbox to FAILED|aether|ping|runtime\.stop|vsock|jailer|ENOMEM|EAGAIN" | tail -n 80

# Step 3: 检查宿主机 OOM / cgroup memory.events / pids.events / FD 限制
dmesg -T | grep -iE "oom|killed process|out of memory|segfault|vsock|kvm" | tail -n 50
cat /proc/sys/fs/file-nr
EDGE_PID=$(systemctl show -p MainPID --value stratabox-edge 2>/dev/null | grep -v '^0$' || pgrep -f "stratabox(-daemon)? edge" | head -n1)
cat "/proc/$EDGE_PID/limits" | grep -E "open files|processes"

# Step 4: 检查活跃或刚失败沙箱的宿主机隔离日志（注意：mark_failed_locked 会删除 host_runtime_dir，
#         因此对正在频繁失败的复现沙箱，可在失败前/创建期实时抓取）
# Container: <work_dir>/runtime/<sandbox_id>/aether.log
# Firecracker: <work_dir>/runtime/<sandbox_id>/fc-serial.log
# QEMU: <work_dir>/runtime/<sandbox_id>/serial.log
ls -lt <work_dir>/runtime/ | head -n 20

# Step 5: 校验宿主机静态 stratabox-agent 与 KVM/vsock 依赖是否受损
stratabox doctor
# 若为 MicroVM / FullVM，额外检查 vhost_vsock 模块与设备权限、jailer sun_path 长度（须 < 108 字节）
ls -la /dev/kvm /dev/vhost-vsock /dev/vsock
lsmod | grep -E "vhost_vsock|kvm"
```

#### 3. 止血处置
1. **若为单一 Edge 节点异常**（例如内核 `vhost_vsock` 异常、FD 耗尽、某块盘坏导致 `aether` 崩溃）：
   - 立即摘除/停止问题 Edge 接收新流量（在 `[Gap - P1]` Cordon API 落地前，先将问题 Edge 优雅停机或通过防火墙/路由从控制面摘除，待故障分析完再拉起；注意 `Watcher` 在心跳超时 `heartbeat_timeout` 后会自动将其标记 `healthy=false` 并停止新调度）。
2. **若为 `stratabox-agent` 动态链接不兼容（Alpine / scratch 镜像）**：
   - `stratabox doctor` 的 `static_musl_agent` 项会报 `WARN`/`FAIL`。立刻按 `make build-agent` 重新编译 100% 静态 `x86_64-unknown-linux-musl` 的 `stratabox-agent`，校验 `readelf -l` 无 `INTERP` 且 `readelf -d` 无 `NEEDED`，滚动替换 Edge 使用的 `--agent-bin`。
3. **若为 `pids.max` 或容器内存 OOM 导致 `aether` 被杀**：
   - 检查是否误将 `--pids-max` 设过低（`stratabox-agent aether` 需 2 个 Tokio worker 线程 + 每会话 1 个 `chronus` 线程/进程；若用户命令 fork 触顶可能触发 `EAGAIN`），或业务容器 `memory_limit_mb` 过小导致 cgroup OOM 直接杀掉 PID 1 (`aether`)。通知业务提高 `memory_limit_mb` / `STRATABOX_PIDS_MAX`，并设置合理 `max_output_bytes`（防 stdout 撑爆内存）。
4. **若为 Edge 进程自身 FD 耗尽（`EMFILE`）**：
   - 临时通过 `prlimit --pid <edge_pid> --nofile=1048576:1048576` 调高热运行进程句柄上限，并在 systemd unit 中固化 `LimitNOFILE=1048576`。

#### 4. 根因恢复与复盘
- 区分根因归属：**用户负载 OOM/Fork 炸弹**（属于预期隔离行为，业务需修正规格） vs **平台侧异常**（如宿主机 FD 上限不足、非静态 agent、Firecracker jailer `chroot_base_dir` 路径过长接近 108 字节 `sun_path` 截断、Guest `.ko` `vermagic` 与 `vmlinux` 不匹配）。
- 推动落实 `[Gap - P1]`：在 `mark_failed_locked` 删除 `host_runtime_dir` 前，保留最近 16 KiB `aether.log`/`fc-serial.log`/`serial.log` 尾行写入结构化 `tracing::error!` 日志，避免事后无证可查。

---

### 场景 3：Edge 宿主机磁盘爆满（OverlayFS `upperdir` / `ext4` / `/var/tmp`）或挂载点/cgroup 泄漏

#### 1. 告警现象与磁盘分布全景
- **触发告警**：`StrataBoxEdgeDiskOrInodeCritical`（P0）、`StrataBoxResourceLeakDetected`（P1）、`StrataBoxEdgeDiskUsageWarn`（P2）、`StrataBoxStorageL2HitRatioLow`（P1）。
- **StrataBox 在 Edge 宿主机的全部磁盘/内核占坑位置（源码核实）**：
  1. `<work_dir>/storage/mounts/sandboxes/<slug>/scratch/{upper,work}`：活跃容器 OverlayFS 可写层（支持 `scratch_quota_mb` XFS `pquota`/ext4 `prjquota` 或 loopback ext4 硬配额）；
  2. `<work_dir>/storage/images/` 与 `<work_dir>/storage/` 下的本地 L2 chunk 缓存（`chunks/<blob_slug>/chunk_XXXXXX.bin`）；
  3. `<work_dir>/snapshots/`：Firecracker/QEMU 快照模板与增量 diff 内存文件；
  4. `/var/tmp/stratabox-storage-ext4-*`：当 `work_dir` 位于 `tmpfs` 时自动创建的 `ext4` fallback 目录（正常由 `.owner.lock` `flock(2)` 保护，进程异常 `SIGKILL` 后可能遗留）；
  5. `/var/tmp/stratabox-layer-upload-*.tar`：流式上传大镜像层时的暂存文件（`service/`）；
  6. `/var/tmp/stratabox-bootstrap-base-cache-*.erofs*`：基础层引导缓存；
  7. `/var/tmp/stratabox-jailer/firecracker/<jail_id>/root`：Firecracker jailer chroot 目录；
  8. `/sys/fs/cgroup/stratabox-*` 及 `/var/tmp/stratabox-cgroup-locks/*.lock`：Edge 节点 cgroup v2 父切片与锁文件。

#### 2. 快速定位命令（只读）
```bash
# Step 1: 同时检查磁盘容量与 Inode 使用率（OverlayFS 极易先耗尽 inode！）
df -hT / /var/tmp <work_dir>
df -ih / /var/tmp <work_dir>

# Step 2: 定位具体大目录（Top 15）与孤儿目录
du -xh --max-depth=2 /var/tmp <work_dir> 2>/dev/null | sort -hr | head -n 20
# 检查已被删除但仍被进程打开占用空间的文件（deleted open FDs）
lsof +L1 2>/dev/null | grep -E "stratabox|firecracker|qemu|erofs|upper" | head -n 30

# Step 3: 一键运行无损孤儿检测
stratabox doctor --json | jq '.checks[] | select(.name == "orphan_resources")'

# Step 4: 准确审计挂载点（关键：同时查宿主机 mountinfo 与 Edge 私有 mount namespace！）
EDGE_PID=$(systemctl show -p MainPID --value stratabox-edge 2>/dev/null | grep -v '^0$' || pgrep -f "stratabox(-daemon)? edge" | head -n1)
echo "=== Host mountinfo (should have 0 stratabox mounts) ==="
grep -E "stratabox|fuse\.stratabox" /proc/self/mountinfo | wc -l
echo "=== Edge private mountinfo (PID=$EDGE_PID) ==="
if [ -n "$EDGE_PID" ]; then
  # 按 " - " 切分（与 erofs.rs 一致），避免 MS_PRIVATE 挂载缺省 optional fields 导致列号漂移
  awk -F ' - ' '{split($2, rhs, " "); if (rhs[1] ~ /overlay|erofs|fuse/) c[rhs[1]]++} END {for (k in c) print k, c[k]}' "/proc/$EDGE_PID/mountinfo"
fi
echo "=== Loop devices ==="
losetup -a | grep -i stratabox | wc -l

# Step 5: 审计 cgroup v2 数量与活跃度（区分 populated=1 活跃 vs populated=0 空泄漏）
for cg in /sys/fs/cgroup/stratabox-*; do
  [ -d "$cg" ] || continue
  pop=$(awk '/^populated/{print $2}' "$cg/cgroup.events" 2>/dev/null || echo "?")
  leaves=$(find "$cg" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)
  echo "$cg  populated=$pop  leaves=$leaves"
done
```

#### 3. 止血处置（严禁误伤活跃沙箱！）
1. **快速定位并终止爆盘沙箱（`upperdir` 暴涨）**：
   ```bash
   # 找出占用空间最大的沙箱 upperdir（从目录名映射到 sandbox_id）
   du -sh <work_dir>/storage/mounts/sandboxes/* 2>/dev/null | sort -hr | head -n 10
   # 通过控制面优雅停止失控沙箱（触发正常 unmount + upperdir 删除 + IAM 配额释放）
   stratabox rm --endpoint "$STRATABOX_ENDPOINT" --token "$STRATABOX_TOKEN" <runaway_sandbox_id>
   ```
2. **安全清理孤儿目录与空 cgroup**：
   - **重要安全红线（`make clean-orphans` 适用边界）**：`Makefile` 中的 `make clean-orphans` 仅扫描宿主机 `/proc/self/mountinfo` 且未校验运行中的 `firecracker` PID；由于运行中的 `stratabox-daemon edge` 处于私有 mount namespace（`CLONE_NEWNS`），其挂载仅出现在 `/proc/<edge_pid>/mountinfo`。**因此 `make clean-orphans` 仅可在该宿主机所有 `stratabox-daemon` 均已停止的维护窗口执行**；在线运行期必须使用下方经过 `flock` + 全进程 `/proc/[0-9]*/mountinfo` + 活跃 PID 校验的安全脚本：
     ```bash
     # 1) 在线安全巡检/清理孤儿 /var/tmp/stratabox-storage-ext4-*（同时校验 flock 与全命名空间 mountinfo）
     for d in /var/tmp/stratabox-storage-ext4-*; do
       [ -d "$d" ] || continue
       if [ -f "$d/.owner.lock" ] && ! flock -n "$d/.owner.lock" true 2>/dev/null; then
         echo "SKIP (live flock): $d"; continue
       fi
       if grep -Fq "$d" /proc/[0-9]*/mountinfo 2>/dev/null; then
         echo "SKIP (mounted in some ns): $d"; continue
       fi
       echo "SAFE ORPHAN EXT4 CANDIDATE: $d"  # 人工复核确认后再改为 rm -rf "$d"
     done

     # 2) 在线安全巡检孤儿 Firecracker jailer 目录（校验无进程 cwd/root/fd/mountinfo 引用）
     for d in /var/tmp/stratabox-jailer/firecracker/*; do
       [ -d "$d" ] || continue
       if grep -Fq "$d" /proc/[0-9]*/mountinfo 2>/dev/null || lsof +D "$d" >/dev/null 2>&1; then
         echo "SKIP (active jailer): $d"; continue
       fi
       echo "SAFE ORPHAN JAILER CANDIDATE: $d"  # 人工复核确认后再改为 rm -rf "$d"
     done

     # 3) 在线安全清理空且未持锁的 /sys/fs/cgroup/stratabox-*（与 orphan_gc/ 语义一致）
     for cg in /sys/fs/cgroup/stratabox-*; do
       [ -d "$cg" ] || continue
       name=$(basename "$cg")
       if [ -f "/var/tmp/stratabox-cgroup-locks/${name}.lock" ] && ! flock -n "/var/tmp/stratabox-cgroup-locks/${name}.lock" true 2>/dev/null; then
         echo "SKIP (live cgroup flock): $cg"; continue
       fi
       if [ -f "$cg/cgroup.events" ] && ! grep -q "^populated 0$" "$cg/cgroup.events" 2>/dev/null; then
         echo "SKIP (populated cgroup): $cg"; continue
       fi
       echo "SAFE EMPTY CGROUP CANDIDATE: $cg"  # 人工复核确认后可用 find "$cg" -depth -type d -exec rmdir {} +
     done
     ```
   - 仅当本机无运行中的 `stratabox` / `stratabox-daemon` 守护进程（如宕机重启后尚未启动 `stratabox-edge.service`）时，方可直接执行：
     ```bash
     # 离线维护窗口一键清理（确保 pgrep -f "stratabox(-daemon)? (edge|cluster)" 为空）
     pgrep -f "stratabox(-daemon)? (edge|cluster)" >/dev/null || make clean-orphans
     ```
3. **清理无用 Layer 与过期 VM 快照模板**：
   ```bash
   stratabox layer ls --endpoint "$STRATABOX_ENDPOINT" --token "$STRATABOX_TOKEN"
   # 删除确认已无业务引用的临时 packed workspace 层
   stratabox layer rm --endpoint "$STRATABOX_ENDPOINT" --token "$STRATABOX_TOKEN" <unused_layer_id>
   # 列出并删除过期 VM 快照模板
   curl -sS -H "Authorization: Bearer $STRATABOX_TOKEN" "$STRATABOX_ENDPOINT/v1/snapshots" | jq .
   curl -sS -X DELETE -H "Authorization: Bearer $STRATABOX_TOKEN" "$STRATABOX_ENDPOINT/v1/snapshots/<old_snapshot_id>"
   ```
4. **若确认存在已退出进程的残留 FUSE 僵死挂载**（如极端内核异常导致宿主机 `/proc/self/mountinfo` 出现僵死 `fuse` 挂载）：先确认对应 Edge PID 已不存在，再通过 `/sys/fs/fuse/connections/<dev_minor>/abort` 写入 `1` 解除阻塞，最后 `umount -l <mountpoint>`（与 `crates/stratabox-storage/src/erofs.rs` 的自愈逻辑一致）。

#### 4. 根因恢复与预防
- **禁止将生产 `--work-dir` 放在 `tmpfs`（如 `/tmp`）**：始终挂载独立大容量 NVMe XFS（开启 `pquota,ftype=1`）或 `ext4` 分区（如 `/var/lib/stratabox/runtime`，与 Doc 01–03 统一规划路径一致），使内置 `ProjectIdPool` 原生硬配额与 `L2ChunkEvictor`（`85% -> 70%` 水位自动 LRU 驱逐）处于最优零回环状态。
- 格式化 ext4 数据盘时提高 inode 密度（如 `mkfs.ext4 -i 8192`），或优先采用动态 inode 的 XFS `pquota` 卷。

---

### 场景 4：疑似沙箱逃逸、越权外联（防火墙异常）或噪音邻居导致 CPU/IO 抖动

#### 1. 告警现象与安全边界背景
- **触发告警**：`StrataBoxSecurityBoundaryViolationBurst`（P0）、外部 IDS/EDR 发现来自 Edge IP 或 `10.233.0.0/16` 的异常外联扫描、或 LS 业务 P99 延迟陡增（突破基线 `+25%`）。
- **纵深防线基线**（`seccomp/`、`network/`、`qos.rs`、`SECURITY.md`）：
  - **Container / FnCall**：Linux Namespaces + `pivot_root` + 屏蔽危险 `/proc`/`/sys` + 剥离 15 项高危 Capabilities + AppArmor (`stratabox-sandbox`) + Landlock ABI v8 + 双架构 Seccomp-BPF（`AUDIT_ARCH_X86_64` & `AUDIT_ARCH_AARCH64`，拦截 `XFS_IOC_SWAPEXT=0x586d`、`mount`、`umount2`、`pivot_root`、`unshare`、`bpf`、`pidfd_getfd`）+ **全局单对 Cgroup v2 eBPF（`connect4`/`connect6` + `udp4`/`udp6` over `BPF_MAP_TYPE_HASH_OF_MAPS`）+ L7 Time-Machine 防污染网关**。
  - **MicroVM / FullVM**：KVM 硬件虚拟化 + Firecracker `jailer`（`uid=65534:65534`, `CapEff=0`, Seccomp Level 2）+ 宿主机 per-TAP `nftables`（`table inet stratabox_vm_<dt...>`）。
  - **CPU QoS**：`BE` 走 `SCHED_IDLE` + `cpu.idle=1`；`LS` 走 `SCHED_OTHER` + `PR_SCHED_CORE`（SMT 超线程隔离）。

#### 2. 快速定位命令（只读）
```bash
# --- Part A: 安全逃逸与越权外联排查 ---
# 1. 检查内核 AppArmor & Seccomp 审计日志
dmesg -T | grep -iE "apparmor=\"DENIED\"|seccomp|stratabox-sandbox" | tail -n 50
ausearch -m SECCOMP,AVC -ts recent 2>/dev/null | tail -n 50

# 2. 确认 AppArmor profile `stratabox-sandbox` 是否正常处于 enforce 模式
grep "stratabox-sandbox" /sys/kernel/security/apparmor/profiles

# 3. 核查宿主机 NAT 表与各 VM TAP 防火墙表（table ip stratabox_nat / table inet stratabox_vm_*）
nft list table ip stratabox_nat
nft list tables | grep "stratabox_vm_"
# 抽检指定 VM TAP 规则
nft list table inet stratabox_vm_<tap_ifname>

# 4. 核查指定 Container 沙箱的双层防火墙（cgroup eBPF + netns nftables）
# 4a) 找到沙箱 leaf cgroup 与主 PID
LEAF_CG=$(find /sys/fs/cgroup/stratabox-* -maxdepth 1 -type d -name "*<sandbox_uid>*" | head -n1)
SBX_PID=$(head -n1 "$LEAF_CG/cgroup.procs")
# 4b) 核验全局单对 cgroup v2 eBPF socket-addr 过滤程序是否已挂载（应看到 connect4/connect6 & sendmsg4/sendmsg6）
bpftool cgroup show "$LEAF_CG"
# 4c) 核验沙箱 netns 内部 nftables 规则（策略应为 policy drop，仅放行 lo + allowlist）
nsenter --net="/proc/$SBX_PID/ns/net" -- nft list table inet stratabox_fw
# 4d) 核验当前活跃外联流（宿主机 conntrack）
conntrack -L -s 10.233.0.0/16 2>/dev/null | head -n 50

# --- Part B: 噪音邻居（CPU / SMT / IO 抖动）排查 ---
# 5. 检查 BE 与 LS 沙箱的 cgroup cpu.idle、cpu.max、cpu.stat (nr_throttled) 及 PR_SCHED_CORE cookie
for cg in /sys/fs/cgroup/stratabox-*/*; do
  [ -f "$cg/cpu.idle" ] || continue
  idle=$(cat "$cg/cpu.idle")
  cmax=$(cat "$cg/cpu.max")
  thr=$(awk '/throttled_usec/{print $2}' "$cg/cpu.stat")
  io_s=$(cat "$cg/io.stat" 2>/dev/null | tr '\n' ';')
  echo "$(basename "$cg")  cpu.idle=$idle  cpu.max=($cmax)  throttled_usec=$thr  io=($io_s)"
done
# 6. 验证宿主机内核开启了 CONFIG_SCHED_CORE（否则 LS 无法获得 SMT 核隔离）
zgrep -E "CONFIG_SCHED_CORE" /proc/config.gz 2>/dev/null || grep CONFIG_SCHED_CORE "/boot/config-$(uname -r)"
# 7. 检查宿主机磁盘 IO 抢占进程（高 iowait 噪音邻居）
iostat -xz 1 3
pidstat -d 1 3 | head -n 30
```

#### 3. 止血处置
1. **疑似越权外联（单沙箱级热断网，毫秒生效）**：
   - 立即通过控制面热清空该沙箱网络白名单（同时原子更新 cgroup eBPF generation 与 `nftables`，立即 `TCP RST` 切断已建立的连接，且支持对 `PAUSED` 态 VM 生效）：
     ```bash
     curl -sS -X PATCH "$STRATABOX_ENDPOINT/v1/sandboxes/<sandbox_id>/network_rules" \
       -H "Authorization: Bearer $STRATABOX_TOKEN" \
       -H "Content-Type: application/json" \
       -d '{"network_rules":{},"custom_network_allowlist":[]}'
     ```
2. **疑似沙箱逃逸（最高优先级取证隔离）**：
   - **先冻结保现场，后断网取证**：若怀疑是恶意逃逸载荷，先对可疑沙箱执行 `POST /v1/sandboxes/<id>/pause`（冻结 `cgroup.freeze=1` 阻止继续破坏）并在宿主机阻断该 Edge 外网出口；若确认宿主机已受损（出现非 `stratabox-sandbox` 约束的未知 root 进程或内核 taint），立即将该 Edge 从集群隔离下线并转入安全事件响应（重装系统，不复用被入侵宿主）。
   - 对于明确属于高对抗/不可信内核漏洞利用风险的业务（红队评估、恶意样本分析），强制策略切换至 **`BackendKind::MicroVm`**（Firecracker + `jailer --firecracker-jailer-mode required`）或 **`BackendKind::FullVm`**。
3. **噪音邻居止血**：
   - 若发现某批 `BE` 沙箱误标为 `QoSClass::LS` 抢占 SMT 核，或某沙箱触发极端磁盘写放大拖垮 NVMe（注意当前 `cgroup/` 配置了 `cpu.max`/`cpu.idle`/`memory.max`/`pids.max`，但**尚未配置 `io.max` 磁盘带宽/IOPS 限速 `[Gap - P1]`**）：立即定位高 IO 沙箱 ID 并限流/停止该沙箱，或临时对其 cgroup 写入 `io.max` 止血：
     ```bash
     # 示例：查出 NVMe 主次设备号（lsblk -d -o NAME,MAJ:MIN）并对噪音沙箱 cgroup 限速 50 MiB/s
     echo "259:0 rbps=52428800 wbps=52428800" > "$LEAF_CG/io.max"
     ```

#### 4. 根因恢复与加固
- 检查 `ServiceEndpointRegistry` 默认放行网段与 `--service-rule` 自定义规则是否过宽（例如误配 `0.0.0.0/0` 或内部元数据地址 `169.254.169.254`）；确认宿主侧防火墙显式封禁云厂商 IMDS（`169.254.169.254/32`）与控制面管理网段。
- 若因 DNS 动态解析缓存（`DNS_CACHE_TTL = 60s`）或 CDN IP 漂移导致白名单异常，复核 `network/` 的域解析规则。
- 在生产 Edge 节点强制配置 `--firecracker-jailer-mode required` 并定期用 `tests/e2e/test_03_security_and_regressions.py::test_07_red_team_security_checks` 回归验证 6 项防线。

---

### 场景 5：Edge 节点宕机 / 内核 Panic 恢复与 Control Plane 故障切换

#### 1. 告警现象与架构语义
- **触发告警**：`StrataBoxControlPlaneDown`（P0）、`StrataBoxFleetHealthyEdgesCriticallyLow`（P0）、`StrataBoxWatcherSnapshotStale`（P2）。
- **核心架构行为**：
  - **Control Plane 无状态路由（`apiserver/`、`watcher/`）**：`ApiServer` 持 **0 条存量沙箱表**，直接从 `SandboxId`（`stratabox-<edge_id>-<backend_code>-<uid>`）$O(1)$ 提取 `edge_id` 路由；`Watcher` 启动后仅凭 `--seed-edge http://<edge_ip>:19001` 首轮心跳即可重建 `{edge_id -> endpoint}` 路由表与 `counts_by_group`（已在 `test_05` 中验证控制面进程被杀重启后活沙箱 `run_shell` 与 session 环境变量零中断）。
  - **IAM 嵌入式 SQLite WAL 持久化与多活边界**：`IamService`（`crates/stratabox-control/src/iam/`）已内置**零配置嵌入式 SQLite WAL 直写持久化**（`src/iam/sqlite_store`，通过 `STRATABOX_IAM_DB_PATH` 配置，集群/守护进程模式默认落盘 `{state_dir}/iam.sqlite3`），Control Plane 单实例重启后自动完整恢复全部子项目树、配额定义与已签发 Bearer Token SHA-256 哈希；跨节点双活（Active-Active）部署则需接入共享数据库（`[Gap - P1]`）或采用单主热备 + 共享卷模式。
  - **Edge 节点宕机**：由于所有沙箱的进程状态、OverlayFS `upperdir` 与 `CommandLog` 均驻留在 Edge 本地，单台 Edge 物理机断电/Kernel Panic 时，该节点上正在运行的沙箱**无法无损热迁移**，将在 `Watcher` 探测失败（`heartbeat_timeout`，默认 2-3s）后被标记 `healthy=false`，不再接新流量；调用方访问旧沙箱返回 `502 SANDBOX_FAILED`，需由上层 RL Trainer/作业编排器重新发起 `POST /v1/sandboxes` 调度到健康 Edge。

#### 2. 快速定位命令（只读）
```bash
# --- Case A: Control Plane 故障定位 ---
systemctl status stratabox-control --no-pager
journalctl -u stratabox-control -n 100 --no-pager
curl -sS -m 2 "http://127.0.0.1:18080/healthz"
# 检查是否端口被占用或 seed_edges 不可达
ss -ltnp | grep 18080

# --- Case B: Edge 节点宕机 / Panic 恢复后定位 ---
# 登录带外 BMC/IPMI 或重启后的节点查看上次崩溃日志与 kdump/pstore
last reboot | head -n 5
ls -la /var/crash/ /sys/fs/pstore/
journalctl -b -1 -p err --no-pager | tail -n 100
stratabox doctor
```

#### 3. 止血处置与切换步骤
- **场景 5A：Control Plane 故障切换 / 重启**
  1. **多活副本场景**：前端 L7 负载均衡（Envoy/HAProxy）基于 `GET /healthz` 在 5~10s 内自动将流量摘离故障副本切至健康副本；单主热备实例指向同一共享卷 `STRATABOX_IAM_DB_PATH`（或在跨机双活 `[Gap - P1]` 改造前通过引导脚本同步项目与 Token）。
  2. **冷重启恢复**：
     ```bash
     # 使用完整的 --seed-edge 列表重启 Control Plane（保留相同的 --root-token 与 STRATABOX_IAM_DB_PATH）
     systemctl restart stratabox-control
     # 等待首轮 Watcher 轮询完成并核验全部健康 Edge 重新上线
     stratabox fleet --endpoint "$STRATABOX_ENDPOINT" --token "$STRATABOX_TOKEN"
     ```
  3. **校验存量沙箱与 IAM 无感续传**：抽取一条已知活沙箱 ID 执行只读探针 `stratabox exec <live_sandbox_id> -- true` 验证 `O(1)` 路由恢复正常，并校验子项目 Token 自动从 SQLite WAL 恢复。
- **场景 5B：Edge 节点宕机与重启恢复**
  1. **确认摘流**：在 Control Plane 查看 `stratabox fleet`，确认宕机节点已显示 `UNHEALTHY`（0 活跃沙箱），且 `Watcher` 已自动通过 `IAM::reconcile_from_fleet_stamped` 回收该节点先前占用的租户配额（`iam/`）。
  2. **故障机重启后自检与自愈**：
     - 节点重启恢复后，**先勿急于重新接入流量**；执行 `stratabox doctor` 确认 0 `FAIL`（重点核查内核模块 `erofs`/`kvm`/`vhost_vsock`、cgroup v2、`nft`、磁盘文件系统完整性）。
     - 执行 `make clean-orphans` 清理宕机残留的 `/var/tmp/stratabox-storage-ext4-*`、`/var/tmp/stratabox-jailer/firecracker/*` 与空 cgroup（注：`LinuxStorageProvider::with_config` 启动时也会自动调用 `gc_orphan_fallback_ext4_dirs()`、`gc_orphan_stratabox_cgroups()` 和 `gc_stale_mounts_and_loops()` 自愈）。
  3. **重新拉起并验证入群**：
     ```bash
     systemctl start stratabox-edge
     curl -sS "http://127.0.0.1:19001/healthz"
     # 若 Control Plane 未将其写入 --seed-edge，执行注册入群
     curl -sS -X POST "$STRATABOX_ENDPOINT/v1/watcher/edges/register" \
       -H "Authorization: Bearer $STRATABOX_TOKEN" \
       -H "Content-Type: application/json" \
       -d '{"edge_id":"<edge_id>","endpoint":"http://<edge_ip>:19001","is_cloud":false}'
     ```

#### 4. 根因恢复与复盘
- 若 Edge 发生 Kernel Panic，分析 `/var/crash` vmcore 或 `dmesg`（重点排查 Linux 7.0 + `erofs`/`overlayfs`/`kvm`/`vhost_vsock`/`uffd` 或硬件 ECC 内存故障），在未定位前将该节点标记隔离（不重新注册入群）。
- 面向跨可用区双活场景，持续推进 **多副本共享 IAM 存储（PostgreSQL HA，`[Gap - P1]`）**与**动态 Edge 服务发现（etcd/Consul/K8s Endpoints，`[Gap - P1]`）**。

---

### 场景 6：`pause`/`resume` 延迟飙升或宿主机 Swap 抖动（OOM Killer 介入）

#### 1. 告警现象与底层机制
- **触发告警**：`StrataBoxEdgeOOMKillerActive`（P0）、`StrataBoxAutoResumeLatencyHigh`（P1）、`StrataBoxEdgeSwapThrashing`（P1）。
- **源码机制（`reclaim/`、`cgroup/`、`firecracker/`）**：
  - **Container `pause()`**：`cgroup.freeze = 1` $\rightarrow$ `memory.swap.max = "max"`（允许换出） $\rightarrow$ `process_madvise(MADV_PAGEOUT)` $\rightarrow$ 写 `memory.reclaim`。
  - **Container `resume()`**：`process_madvise(MADV_WILLNEED)` 预读换出页 $\rightarrow$ `cgroup.freeze = 0` $\rightarrow$ 恢复 `memory.swap.max = "0"`（活跃期禁止换出）。
  - **Firecracker `MicroVm` `pause()` / `resume()`**：暂停 vCPU $\rightarrow$ 生成 `Full` 或增量 `Diff` 快照（超过 `max_diff_chain_depth = 8` 自动回卷 `Full`） $\rightarrow$ 杀掉 Firecracker 进程释放 100% VMM 宿主机内存；恢复时通过 `UffdServer` 懒加载缺页（或 `File` 模式）。
  - **核心脆弱点**：若宿主机未配置高速 NVMe Swap/zswap、Swap 容量过小、并发百个容器同时 `pause/resume` 争抢 Swap I/O 带宽，或者大量沙箱内存实际 RSS 叠加宿主机页缓存超过物理 RAM，就会引发严重 Swap 抖动甚至触发宿主机内核 OOM Killer（若杀掉 `stratabox-daemon` 会导致整机沙箱全灭！）。

#### 2. 快速定位命令（只读）
```bash
# Step 1: 实时观测宿主机物理内存、Swap 使用量、换页速率（si/so）与 PSI 内存压力
free -h
swapon --show
vmstat 1 5
cat /proc/pressure/memory
grep -E "pswpin|pswpout|pgmajfault|oom_kill" /proc/vmstat

# Step 2: 检查 OOM Killer 历史记录与 stratabox / stratabox-daemon 自身 OOM 保护分（oom_score_adj）
dmesg -T | grep -iE "Out of memory|Killed process|oom-kill|invoked oom-killer" | tail -n 30
for p in $(pgrep -f "stratabox(-daemon)? (edge|control|cluster)"); do
  echo "PID=$p cmd=$(tr '\0' ' ' < /proc/$p/cmdline | cut -c1-60) oom_score=$(cat /proc/$p/oom_score) oom_score_adj=$(cat /proc/$p/oom_score_adj)"
done

# Step 3: 审计各沙箱 cgroup 的冻结态、内存与 Swap 占用（纯数值固定列按 SWAP_MIB 降序排列，兼容 GNU/uutils sort）
printf "%-48s %10s %10s %-8s %-6s %s\n" "CGROUP" "CUR_MIB" "SWAP_MIB" "SWAP_MAX" "FROZEN" "CGROUP_OOM"
for cg in /sys/fs/cgroup/stratabox-*/*; do
  [ -f "$cg/memory.current" ] || continue
  cur=$(cat "$cg/memory.current")
  swp=$(cat "$cg/memory.swap.current" 2>/dev/null || echo 0)
  smax=$(cat "$cg/memory.swap.max" 2>/dev/null || echo "?")
  frz=$(cat "$cg/cgroup.freeze" 2>/dev/null || echo "?")
  oom=$(awk '/oom_kill/{print $2}' "$cg/memory.events" 2>/dev/null || echo 0)
  printf "%-48s %10d %10d %-8s %-6s %s\n" \
    "$(basename "$cg")" $((cur/1048576)) $((swp/1048576)) "$smax" "$frz" "$oom"
done | sort -k3,3nr | head -n 25

# Step 4: 若为 Firecracker MicroVM 恢复慢，检查 Edge /metrics 中的 UFFD 与块存储指标、UFFD 日志与快照目录大小/diff 链深度
curl -sS "http://127.0.0.1:19001/metrics" | grep -E "^stratabox_(uffd|storage_block|storage_overlaybd)_"
journalctl -u stratabox-edge --since "15 minutes ago" --no-pager | grep -iE "UFFD|snapshot|pause|resume" | tail -n 50
du -sh <work_dir>/snapshots/* 2>/dev/null | sort -hr | head -n 15
```

#### 3. 止血处置
1. **立即保护 `stratabox-daemon` / `stratabox` 不被 OOM Killer 误杀**：
   - 若发现 daemon 的 `oom_score_adj` 为 `0`，立即临时调整为 `-900`（并在 systemd unit 中固化 `OOMScoreAdjust=-900`）：
     ```bash
     for p in $(pgrep -f "stratabox(-daemon)? (edge|control|cluster)"); do echo -900 > "/proc/$p/oom_score_adj"; done
     ```
2. **缓解 Swap 抖动与高内存压力**：
   - 清理长时间处于 `PAUSED` 且占用巨额 Swap 的低优先级/已过期任务沙箱（通过 `stratabox ps --state PAUSED --json` 按 `last_active_at_ms` 排序挑选并执行 `stratabox rm`）。
   - 若因激进的 `idle_auto_pause_ms`（如设为 `< 2000 ms`）导致沙箱在“刚 Pause 换出 $\rightarrow$ 立刻来请求 Auto-Resume 换入”间高频乒乓震荡（表现为 `auto_pause_count` 与 `auto_resume_count` 同速飙升），立刻通知调用方调大 `idle_auto_pause_ms`（建议生产 $\ge 30\text{ s}$）或临时关闭自动暂停。
3. **Firecracker UFFD 异常时降级**：
   - 若定位到 Linux 内核 UFFD 缺页线程报错（`UFFD handshake/fault failed`），在节点滚动重启切换为文件模式恢复：`--firecracker-snapshot-uffd false`（环境变量 `STRATABOX_FIRECRACKER_SNAPSHOT_UFFD=false`）。

#### 4. 根因恢复与调优
- **宿主机 Swap 架构加固**：生产支持容器 `pause()` 的 Edge 节点必须配置**本地专用高速 NVMe Swap 分区/文件**（禁止放在慢速 SATA/网络盘），容量建议为物理内存的 `0.5x~1.0x`，同时调优 `vm.swappiness=10`（活跃容器本身有 `memory.swap.max=0`，宿主机低 `swappiness` 防止系统进程被误换出）、启用 `zswap`（LZ4/ZSTD 内存压缩缓存）显著降低换入换出延迟。
- 结合实测 PSS 与业务工作集重新核算 Edge `--memory-mb` 准入上限，保留至少 `15%~20%` 物理内存给 Linux Page Cache（共享 EROFS 镜像与内核 slab）及宿主机守护进程。
- 合理调优内置五维水位熔断阈值（`HostWatermarkThresholds`）：`LinuxHostResourceProbe`（`host_probe.rs`）已在心跳与 `/metrics` 上报真实 `MemAvailable` / `SwapFree` / 磁盘 / inode 水位，物理可用内存低于阈值时 `AdmissionController` 自动返回 `503 RESOURCE_EXHAUSTED` 触发调度器转移流量。

---

## 3. 容灾演练、上线前压测验收与日常巡检清单

### 3.1 RPO / RTO 目标矩阵

| 故障域 | 恢复点目标（RPO） | 恢复时间目标（RTO） | 当前源码保障能力与生产前提 |
| :--- | :--- | :--- | :--- |
| **Control Plane（无状态路由 / Placement / Watcher）** | **0**（无持久化沙箱状态） | **$\le 15\text{ s}$**（多活 L7 摘流）；**$\le 30\text{ s}$**（单实例冷重启+首轮心跳重建） | 已在 `test_05` 实证：重拉进程后凭 `--seed-edge` 自动重建路由表，存量沙箱 `run_shell` 零中断。 |
| **Control Plane IAM（子项目 / Token / 配额定义）** | **单实例嵌入式 SQLite WAL RPO = 0**（`STRATABOX_IAM_DB_PATH`）；跨节点双活升级 PG HA 后 **RPO = 0** | 单实例重启恢复 **$\le 5\text{ s}$**；多活切换 **$\le 15\text{ s}$** | **已内置嵌入式零配置 SQLite WAL 直写持久化**（`iam/sqlite_store`）；跨可用区双活可进一步接入共享 PostgreSQL HA。 |
| **单台 Edge 节点故障（节点宕机/进程崩溃）** | **存量沙箱运行态数据不保留**（未 `pack_diff` 的 `upperdir` 丢失）；已发布的 `pack_diff` 层在共享 3FS/对象存储 **RPO = 0** | **新沙箱调度切换 $\le 5\text{ s}$**（`Watcher` 心跳超时判定 + `ApiServer` `503` 重试跳过）；节点冷恢复 **$\le 5\text{ min}$** | Edge 定位为可替换算力节点（Cattle），要求业务关键产出物通过 `pack_diff` 或 `download_tar`/对象存储持久化，且利用 `(rollout_id, step_seq, idempotency_key)` 与上层重试重建沙箱。 |
| **共享不可变层存储（3FS / EROFS 镜像库）** | **0**（多副本共享存储 + SHA-256 内容寻址） | **$\le 1\text{ min}$**（存储网关切换；已缓存 L2 的热沙箱在故障期间不受影响） | 生产环境必须将 `--shared-3fs-dir` 挂载在 HA 共享分布式文件系统或对象存储网关之上（单机目录仅限测试）。 |

---

### 3.2 故障注入与混沌演练用例库（Chaos Engineering）

建议每月在预发（Staging）或金丝雀节点池执行以下 5 项自动化混沌演练，验证系统自愈与 Runbook 有效性：

| 演练编号 | 演练场景 | 故障注入方式 | 预期行为与验收指标 |
| :--- | :--- | :--- | :--- |
| **CHAOS-01** | **Edge 进程被 `SIGKILL` (`kill -9`)** | 在运行 10+ 混合沙箱（Container + MicroVM）的 Edge 上执行 `kill -9 <edge_pid>` | ① 宿主机 `/proc/mounts` **0 条** `work_dir` 残留挂载（依托 `CLONE_NEWNS` + `MS_SLAVE\|MS_REC`，同 `test_rl_production_regressions`）；② Control Plane 在 `<= 3s` 内将该 Edge 标为 `UNHEALTHY` 且新创建请求 100% 路由至健康 Edge；③ 重启该 Edge 后，启动自愈自动清理孤儿 `/var/tmp/stratabox-storage-ext4-*`、空 cgroup 与 stale loop 设备，`stratabox doctor` 0 `FAIL`。 |
| **CHAOS-02** | **Control Plane 进程热重启/杀进程** | 运行活跃 Container（含 stateful `chronus` session 环境变量与后台任务）期间 `kill -9 <control_pid>` 并重拉 | ① 重启后 `< 5s` 内 `/healthz` 与 `/v1/watcher/fleet` 恢复；② 既有沙箱通过 `SandboxId` $O(1)$ 路由继续执行 `exec`，`session` 状态与环境变量 100% 保持（同 `test_05`）；③ `IAM` 经 `Watcher` 首轮心跳自动同步 live 沙箱计数。 |
| **CHAOS-03** | **Control $\leftrightarrow$ Edge 网络分区 / 延迟注入** | 在单台 Edge 入站网卡通过 `tc qdisc add dev <nic> root netem loss 100%`（或 `delay 4000ms`）制造断网/高延迟 | ① `Watcher` 超时后将该 Edge 置 `healthy=false`，不阻塞其他健康 Edge 心跳（`join_all` 并发隔离）；② 正在发往该 Edge 的新建请求触发连接超时/失败并自动排重切换其他 Edge；③ 撤销 `tc qdisc del` 后 `<= 2 * poll_interval` 自动恢复 `healthy=true`。 |
| **CHAOS-04** | **Edge 磁盘空间打满注入** | 在隔离测试 Edge 的 `work_dir` 挂载独立小容量 loopback ext4（如 2 GiB），运行脚本写入撑满 `>95%` | ① `StrataBoxEdgeDiskOrInodeCritical` P0 告警在 2 分钟内触发；② 演练人员按 **Runbook 场景 3** 精准定位爆盘沙箱并清理，**未误删任何同机健康沙箱挂载与 cgroup**；③ 清理后新沙箱创建立即恢复。 |
| **CHAOS-05** | **高并发冷启动风暴 + `503` 重试 + Cloud-Burst `>80%`** | 配置 2 台本地标准 Edge + 1 台 `edge-tight (max=1)` + 1 台 `--is-cloud` Edge，并发发起 2x 本地容量的 `run_container_group` 请求 | ① 命中满载 `edge-tight` 的请求透明返回 `x-stratabox-placement-retries >= 1` 并成功落到其余健康节点（同 `test_04`/`test_rl_production_regressions`）；② 当 `on_prem_utilization > 0.80` 时，满足层条件的请求自动溢出至 `is_cloud=true` 节点；③ 全程 0 内存/槽位泄漏（压测结束后 `active_sandboxes == 0` 且 `reserved_memory_mb == 0`）。 |

---

### 3.3 上线前生产就绪评审（PRR）与自动化验收矩阵

任何生产集群首次上线或大版本升级前，必须全量通过下表 6 阶段自动化门禁与压测基线核验：

| 阶段 | 验收项 | 标准执行命令 | 强制通过标准（Exit Gate） |
| :--- | :--- | :--- | :--- |
| **1. 制品与静态链接验证** | Release 构建 + 100% 静态 musl `stratabox-agent` ELF 审计 | `make build` | 退出码 `0`；输出 `PASS: target/x86_64-unknown-linux-musl/release/stratabox-agent is 100% statically linked (0 PT_INTERP, 0 DT_NEEDED)`；记录 3 个二进制 SHA-256。 |
| **2. 宿主机内核与依赖体检** | 每台目标 Edge 节点运行 9 项无损诊断 | `stratabox doctor --json`（或 `make doctor`） | `failed == 0`（退出码 `0`）；生产启用 MicroVM 的节点要求 `kvm`、`firecracker_microvm`（含 `jailer`、`vmlinux` 与 `vsock/erofs/overlay/pmem` `.ko` `vermagic` 匹配）均为 `PASS`；`static_musl_agent` 必须为 `PASS`。 |
| **3. 静态代码与单元/内核测试** | Rust 全 Workspace 编译检查与单元/内核集成测试 | `make clippy && make test` | `clippy -D warnings` 0 告警；`cargo test --locked --workspace` 全绿通过。 |
| **4. 全栈多 Edge E2E 与红队安全回归** | 4 后端生命周期 + 3 级 IAM + 503 重试 + Control 重启 + `pack_diff` 脱敏 + 6 项红队攻防 + `SIGKILL` 零泄漏 | `pytest -v tests/e2e/` | 全部 14 个用例（`test_01` ~ `test_13` + `test_rl_production_regressions`）**100% PASS**；退出后宿主机 `/proc/mounts` 零残留。 |
| **5. 硬件性能压测基线验收** | 单机定量基准 + 集群压测门禁核验（留档 `/tmp/prr_bench.{md,json}`） | `stratabox-daemon bench --output /tmp/prr_bench.md --json-out /tmp/prr_bench.json` | 对照 [`docs/gcp_loadtest_report.md`](../gcp_loadtest_report.md) 集群基线与目标机型单机门禁无显著退化：<br>- §8.2 On-Demand Warm L2 加速比 $\ge 10\times$，stat 远端块拉取 `== 0`；<br>- §8.3 Composable EROFS 写放大降低 $\ge 10\times$，共享 EROFS 挂载数 `== 3`；<br>- §8.4 $N=8$ 共享 PSS 节省 $\ge 60\%$，Container Auto-Resume $\le 50\text{ ms}$；<br>- §8.5 `PR_SCHED_CORE` cookie 非 0，50% BE 下 LS P99 膨胀率 $\le 25\%$。 |
| **6. 运维与安全上线签收** | 监控、告警、权限、灾备人工 Checklist | 核查清单（见下） | ① 非默认 `--root-token`（禁止生产使用 `stratabox-root-token`）；② 控制面外部 TLS + Edge 内网访问控制已生效；③ Firecracker `--firecracker-jailer-mode required` 已开启；④ `OOMScoreAdjust=-900` 与 `LimitNOFILE=1048576` 已配置；⑤ P0 告警端到端演练验证过通知通道；⑥ 至少完成 1 轮 CHAOS-01 与 CHAOS-02 演练。 |

---

### 3.4 日常 / 周度 / 月度 SRE 巡检清单

| 频次 | 巡检项目 | 执行命令 / 检查手段 | 正常基准与异常处理 |
| :--- | :--- | :--- | :--- |
| **每日（自动脚本）** | 集群健康度与水位趋势 | `stratabox fleet --json` | 所有在服 Edge `healthy == true`；高峰 `on_prem_utilization < 0.75`；无持续 0 活跃但内存/槽位未归零的节点。 |
| **每日（自动脚本）** | Edge 节点 9 项体检与孤儿巡检 | 各 Edge 执行 `stratabox doctor --json` | `failed == 0`；若 `orphan_resources` 报 `WARN` 且数量持续增长，按 **Runbook 场景 3** 在线 `flock`/全命名空间 `mountinfo` 安全脚本清理（离线维护窗口方可直接执行 `make clean-orphans`）。 |
| **每日（自动脚本）** | 磁盘空间、Inode 与 NVMe SMART 健康 | `df -h / /var/tmp <work_dir>`、`df -ih`、`nvme smart-log /dev/nvme*` | 空间使用率 `< 75%`，Inode `< 70%`，NVMe `critical_warning == 0`、`percentage_used < 85%`。 |
| **每日（自动脚本）** | 异常退出与安全拦截复核 | `journalctl` / 集中日志检索 `transitioning sandbox to FAILED`、`apparmor="DENIED"`、`oom-kill` | 意外 `FAILED` 率 `< 0.1%`；OOM Kill 计数为 `0`；异常安全拦截需转安全团队研判。 |
| **每周** | SLO 错误预算与延迟回归评审 | 查看 Grafana Dashboard 1~4 周报 + 过期镜像层/快照清理 | 剩余错误预算 `> 50%`；清理无引用旧 `pack_diff` 层与快照释放 L2/3FS 容量。 |
| **每月** | 容灾混沌演练 + 红队安全复测 | 在预发/金丝雀池执行 CHAOS-01~05 与 `test_07` 红队安全检查 | 演练全部达标；更新 Runbook 中的新故障特征与阈值。 |

---

## 4. 可观测与 SRE 运维 Gap 清单（工程落地路线图）

以下汇总可观测性与 SRE 运维维度的演进路线图，按优先级分级给出对应 Crate 模块与工程实现方案：

| Gap ID | 优先级 | 缺口名称 | 源码现状证据 | 生产运维风险 | 建议落点 Crate 与工程实现方案 |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **OBS-GAP-01** | **`[当前已内置]`** | **原生 Prometheus `/metrics` 端点** | `stratabox-control` 与 `stratabox-edge` 均已原生暴露零依赖 Prometheus 0.0.4 `/metrics`（基于 `MatchedPath` 低基数模板）。 | — | 已闭环。 |
| **OBS-GAP-02** | **`[当前已内置]`** | **结构化 JSON 日志与 Control/Edge 访问日志** | `ops_cli/` 已支持 `--log-format json` / `STRATABOX_LOG_FORMAT=json` 并挂载 `tower_http::trace::TraceLayer` 及 Edge `5xx` 结构化错误日志。 | — | 已闭环。 |
| **OBS-GAP-03** | **`[当前已内置]`** | **宿主机真实五维水位采样与准入熔断** | `host_probe.rs` 周期采样真实 CPU/`MemAvailable`/Swap/`statvfs` 磁盘与空闲 inode 率，接入 `AdmissionController` 五维 `503` 熔断与 `/metrics`。 | — | 已闭环。 |
| **OBS-GAP-04** | **`[单机已内置 / 多活 P1]`** | **Control Plane IAM 持久化与跨副本多活共享** | `stratabox-control/src/iam/sqlite_store` **已内置嵌入式 SQLite WAL 直写持久化**（`STRATABOX_IAM_DB_PATH`），单实例重启不丢状态；多副本双活需共享数据库。 | 跨机双活控制面需共享 IAM 存储。 | 面向多副本双活扩展 PostgreSQL HA + Redis 缓存后端。 |
| **OBS-GAP-05** | **`[Gap - P1]`** | **缺少 `/readyz` 就绪探针与独立 HTTP Cordon/Drain 接口** | `util.rs` 与 `router/` 提供 `/healthz`；守护进程热升级重接已内置（`state.json`），整机排空当前通过 Sidecar `503` 实现。 | 需配合 Sidecar 完成整机优雅排空。 | 新增 `POST /v1/edge/cordon`（心跳 `schedulable` 字段）与 Control/Edge `/readyz` 探针。 |
| **OBS-GAP-06** | **`[Gap - P1]`** | **分布式追踪（OpenTelemetry `traceparent`）缺失** | 无 OTel 集成，`RpcRequestFrame` 无追踪头字段。 | 高并发下难以自动串联跨组件 Span。 | `stratabox-proto::RpcRequestFrame` 新增可选 `traceparent`；接入 OTLP exporter。 |
| **OBS-GAP-07** | **`[UFFD & Block 已内置 / P1]`** | **存储扩展统计与 GPU/编译缓存细分指标导出** | Edge `/metrics` **已原生导出全量 9 组 `stratabox_uffd_*`（`UffdTelemetry`）与 7 组 `stratabox_storage_block_*` / `stratabox_storage_overlaybd_*`（`BlockIoTelemetry`）指标**；`DetailedStorageStats`（`metadata_prefetches`/`compactions_run`/`pack_diffs_run`）与 `compile_cache_hits`/`misses` 内存计数已维护，待继续同步至 `/metrics`。 | 深度编译缓存与 GPU 租约画像需结合心跳与日志。 | 扩展 `/metrics` 导出 `DetailedStorageStats`、FnCall 分语言延迟直方图与 GPU/MIG 租约水位。 |
| **OBS-GAP-08** | **`[Gap - P1]`** | **安全事件与噪音邻居 I/O 隔离可观测/限流缺失** | `cgroup/` 尚未写 `io.max`；`mark_failed_locked` 清理目录前可自动转存尾行摘要。 | 高磁盘写沙箱可引发同机 IO 抖动。 | 增加 eBPF Per-CPU drop 计数、`CgroupLimits` `io.max` 与失败日志尾行转存。 |
| **OBS-GAP-09a** | **`[当前已内置]`** | **Container `LocalExt4` `upperdir` 磁盘与 inode 硬配额** | `stratabox-storage/src/quota/` 已内置 XFS `pquota` / ext4 `prjquota`（及无项目配额时 loopback ext4 回退）。 | — | 已闭环。 |
| **OBS-GAP-09b** | **`[当前已内置]`** | **本地 256 KiB L2 Chunk 缓存水位 LRU 淘汰** | `stratabox-storage/src/backing/evictor.rs` **已内置引用计数钉住 + `85% -> 70%` 高低水位 `L2ChunkEvictor`**。 | — | 已闭环。 |
| **OBS-GAP-10** | **`[Gap - P2]`** | **黑盒合成探针（Synthetic Canary）与 `doctor` Prometheus Textfile 导出** | 现有 `stratabox doctor` 支持表格与 `--json`。 | 需外部部署端到端合成拨测。 | 新增 `stratabox doctor --prom` 输出 textfile 指标并部署 4 后端定时合成拨测。 |
