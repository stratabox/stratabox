# StrataBox GCP Spot Full-Stack Burst Load Test Kit

一键在 GCP Spot 集群上部署多节点 StrataBox 集群（`FnCall` + `Container` + `Firecracker MicroVm`），并发起大规模 RL Rollout 突发创建风暴压测。

## 1. 集群拓扑与选型说明

默认中等规模配置（可在 `config.env` 自由调整）：

| 角色 | 实例名 | 默认机型 (Spot) | 数量 | 核心职责与关键配置 |
| :--- | :--- | :--- | :---: | :--- |
| **Control Plane** | `sbx-lt-ctrl` | `n2-standard-16` (16c/64G) | 1 | 无状态 `stratabox-control` (`:18080`, Power-of-k `k=2`, `--poll-interval-ms 500`, `/metrics`) |
| **LoadGen + Prom** | `sbx-lt-loadgen` | `n2-standard-16` (16c/64G) | 1 | 独立高并发 `loadtest.py` 压测发包机 + Prometheus (`:9090`, 2s 粒度抓取全集群指标)，避免与控制面争抢 CPU/端口 |
| **Edge 算力节点** | `sbx-lt-edge-01..05` | `n2-standard-32` (32c/128G) + **1×375G Local NVMe** | 5 | 启用 GCP 嵌套虚拟化（`/dev/kvm`），Ubuntu 24.04 HWE 6.14+ 内核（无 loop 文件直挂 EROFS），32 GiB NVMe Swap + `zswap`，单机 `max_sandboxes=256`（全集群 **1,280** 槽位） |

### 为什么选 `n2-standard-32`（或 `n2d-standard-32`）？
1. **Firecracker `/dev/kvm` 嵌套虚拟化硬约束**：GCP 上只有 `n2`（Intel Cascade/Ice Lake）、`n2d`（AMD Milan）、`c2`/`c2d` 支持开启 `enable-nested-virtualization` 许可证；`e2`、`t2d`、`c3` 系列不支持或受限。
2. **Local NVMe SSD**：375 GiB 本地 NVMe 同时承载 `/var/lib/stratabox/store`（EROFS + Firecracker `vmlinux`/Jailer 同盘硬链接）、`/var/lib/stratabox/runtime`（高频小文件 `upperdir`）和 32 GiB NVMe Swap（支撑 Container `pause()` 内存回收）。
3. **预估小时费用（Spot 价，以 `us-central1` 为参考）**：
   - 2 × `n2-standard-16` Spot + 5 × `n2-standard-32` Spot + 5 × 375G Local SSD ≈ **\$2.2–\$3.5 / 小时**。
   - 压测完立即执行 `./99-teardown-gcp.sh -y` 释放全部计算与防火墙资源，单次完整压测总成本通常不到 **\$3**。

## 2. 使用步骤

### 第 0 步：完成 `gcloud` 登录并准备配置

```bash
# 1. 登录你的 GCP 账号并选择项目（若在无浏览器终端，可加 --no-launch-browser）
gcloud auth login
gcloud config set project <你的-GCP-PROJECT-ID>

# 2. 拷贝并编辑配置（至少填好 GCP_PROJECT，可按需调整 GCP_ZONE / EDGE_COUNT）
cd deploy/gcp-loadtest
cp config.env.example config.env
```

### 第 1 步：一键开通 GCP Spot 集群（含嵌套虚拟化镜像与内网防火墙）

```bash
./01-provision-gcp.sh
```

> **Spot 库存不足排障**：若 `us-central1-a` 恰好缺少 Intel Ice Lake Spot 库存，可在 `config.env` 中改为：
> - `EDGE_MIN_CPU_PLATFORM="Intel Cascade Lake"`，或
> - `EDGE_MACHINE_TYPE="n2d-standard-32"` + `EDGE_MIN_CPU_PLATFORM="AMD Milan"`，或
> - 切换至 `us-central1-b` / `us-east1-b` / `asia-east1-b`。

### 第 2 步：打包分发制品、初始化宿主机并拉起集群

```bash
./02-build-and-deploy.sh
```

脚本会自动完成：
1. 将本机已编好的 `stratabox-daemon`（已验证最大依赖 `GLIBC_2.39`，与 Ubuntu 24.04 原生匹配）、100% 静态 `musl` `stratabox-agent`、Firecracker `v1.18.0` + `jailer` + `vmlinux` + `.ko` 模块、生产 `sysctl`/`AppArmor` 打成一个压缩包。
2. **仅向 `ctrl` 上传一次**，随后通过 GCP VPC 内部万兆网并发分发到所有 Edge 与 LoadGen 节点。
3. 自动给 Edge 升级 Ubuntu 24.04 HWE 内核（Linux 6.14+，一次重启），挂载 Local NVMe SSD + 32 GiB Swap + `zswap`，验证 `/dev/kvm` 与 `stratabox doctor`，并启动 `stratabox-edge`、`stratabox-control`、`node_exporter` 和 `prometheus`。

### 第 3 步：运行全栈突发风暴压测

```bash
# 1. 先跑一轮 1~2 分钟的 smoke 验证全链路（FnCall + Container + MicroVm + 503 过载重试）
./03-run-loadtest.sh --profile smoke

# 2. 正式跑中等规模全栈压测（FnCall 512 并发 + Container 100->300->600->1000 突发 + MicroVm 20->50->100->180 突发 + 115% 过载 503 重试）
./03-run-loadtest.sh --profile medium

# 也可以单独指定阶段：
./03-run-loadtest.sh --profile medium --phases container,microvm
```

压测结束后会自动把报告拉回本地 `deploy/gcp-loadtest/results/<run_id>/report.md` 与 `summary.json`。

### 实时查看 Prometheus 监控（可选）

```bash
gcloud compute ssh sbx-lt-loadgen --zone=us-central1-a -- -L 9090:127.0.0.1:9090
# 本地浏览器打开 http://127.0.0.1:9090
```

### 第 4 步：压测结束一键销毁（防止持续扣费！）

```bash
# 删除所有压测 VM 与防火墙规则（保留自定义嵌套虚拟化镜像方便下次秒开）
./99-teardown-gcp.sh -y

# 连同自定义嵌套虚拟化镜像一起删除
./99-teardown-gcp.sh --delete-image -y
```
