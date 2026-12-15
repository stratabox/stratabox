<div align="center">

<img src="docs/assets/stratabox-icon.svg" alt="StrataBox" width="84" />

# StrataBox

**面向大规模智能体强化学习（Agentic RL）与评测的高密度可组合弹性沙箱基础设施**  
受 *DeepSeek Elastic Compute (DSec, [arXiv:2609.22978](https://arxiv.org/abs/2609.22978))* 启发的独立开源 Rust 实现 · 官方 Rust / Python / Go / TypeScript SDK

[![CI](https://github.com/stratabox/stratabox/actions/workflows/ci.yml/badge.svg)](https://github.com/stratabox/stratabox/actions/workflows/ci.yml)
[![Website](https://img.shields.io/badge/Website-stratabox.github.io-0EA5E9.svg)](https://stratabox.github.io/)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust Edition](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](Cargo.toml)
[![Official SDKs](https://img.shields.io/badge/SDKs-Rust%20%7C%20Python%20%7C%20Go%20%7C%20TypeScript-3776AB.svg)](#官方-sdk)
[![Linux Kernel](https://img.shields.io/badge/Linux-6.12%2B%20%2F%207.0%20%C2%B7%20EROFS%20%C2%B7%20KVM%20%C2%B7%20eBPF-FCC624.svg)](docs/architecture.md)
[![arXiv](https://img.shields.io/badge/arXiv-2609.22978-b31b1b.svg)](https://arxiv.org/abs/2609.22978)

[English](README.md) | [简体中文](README_CN.md) | [官方网站](https://stratabox.github.io/)

[零配置 `hf://` 演示](#零配置-hugging-face-http-range-直连启动五大智能体评测基准) · [实测基准](#实测性能基准) · [20 行上手](#20-行代码体验核心能力) · [方案对比](#与其他方案对比) · [生态集成与 SDK](#生态集成与官方-sdk) · [系统架构](#系统架构与核心能力) · [快速开始](#快速开始) · [实战示例](#实战示例)

</div>

---

## 零配置 Hugging Face HTTP `Range` 直连启动五大智能体评测基准

<div align="center">
  <img src="docs/assets/swebench-50-boot.gif" alt="基于零配置 hf:// HTTP Range 冷启动 50 个 SWE-bench Verified 沙箱" width="100%" />
</div>

仅需一行环境变量即可将 StrataBox 直接挂载至公开 Hugging Face Hub EROFS 数据集——**无需本地 Docker 守护进程、无需配置 S3 密钥、无需预拉取上百 GiB 镜像**。官方在 Hugging Face 发布了 **5 套连续 256 KiB EROFS 公开数据集**，完整覆盖 **`2,675` 个真实评测任务**（`5.20 TiB` 逻辑镜像总集 -> `2.66 TiB` 连续 EROFS，经 HTTP `Range` `206 Partial Content` 冷启动实测节省 **`98.1%–99.9%`** 网络带宽）：

| Hugging Face EROFS 数据集 | 上游公开基准 | 任务数 | 分层结构（`base`+`tk`+`ws`） | 逻辑体积 -> EROFS（去重比） | 实测 `hf://` 冷启动带宽节省 |
| :--- | :--- | ---: | ---: | :---: | :--- |
| [`stratabox/swebench-verified-erofs`](https://huggingface.co/datasets/stratabox/swebench-verified-erofs) | `princeton-nlp/SWE-bench_Verified`（12 仓库） | **500** | `1 + 80 + 500` | `1,278.6 -> 105.5 GiB`（**12.12x**） | **50** 沙箱：`558.5 MiB` / `151.5 GiB`（**省 99.64%**） |
| [`stratabox/swebench-multilingual-erofs`](https://huggingface.co/datasets/stratabox/swebench-multilingual-erofs) | `SWE-bench/SWE-bench_Multilingual`（41 仓库 / 9 语言） | **300** | `300 + 0 + 300` | `481.7 -> 457.2 GiB`（`1.05x`） | **32** 沙箱：`1,149.3 MiB` / `59.1 GiB`（**省 98.10%**） |
| [`stratabox/swebench-pro-erofs`](https://huggingface.co/datasets/stratabox/swebench-pro-erofs) | `ScaleAI/SWE-bench_Pro`（`v1`，11 仓库 / 4 语言） | **731** | `731 + 0 + 731` | `2,078.4 -> 2,072.2 GiB`（`1.003x`） | **30** 沙箱：`1,024.7 MiB` / `87.6 GiB`（**省 98.86%**） |
| [`stratabox/livecodebench-erofs`](https://huggingface.co/datasets/stratabox/livecodebench-erofs) | `livecodebench/code_generation_lite`（`v1`–`v6`） | **1,055** | `1 + 1 + 1,055` | `1,409.5 -> 9.72 GiB`（**144.95x**） | **50** 沙箱：`70.9 MiB` / `66.6 GiB`（**省 99.90%**） |
| [`stratabox/terminal-bench-erofs`](https://huggingface.co/datasets/stratabox/terminal-bench-erofs) | `harborframework/terminal-bench-2.0`（16 类别） | **89** | `89 + 0 + 89` | `81.6 -> 80.0 GiB`（`1.02x`） | **25** 沙箱：`164.0 MiB` / `17.5 GiB`（**省 99.08%**） |

*（原仓库名 `stratabox/swebench-erofs` 已在 Hub 自动重定向至 `stratabox/swebench-verified-erofs`；在局域网 / 本地 HTTP Range 镜像源下，50 个 Verified 沙箱冷启动仅需 `9.7s`，宿主机总内存增量 `~1.7 GiB`。）*

```bash
# 安装 Linux x86_64 / aarch64 预编译二进制与 Python SDK（亦可参考「快速开始」从源码编译）
curl -fsSL https://stratabox.github.io/install.sh | sh
pip install stratabox httpx

# 终端 1：启动直连 Hugging Face HTTP Range 的本地 StrataBox 集群
export STRATABOX_REMOTE_URI="hf://datasets/stratabox/swebench-verified-erofs"
stratabox cluster --edges 1

# 终端 2：并发拉起 50 个三层 SWE-bench Verified 沙箱并校验 pytest 与 /testbed 目标文件
export STRATABOX_REMOTE_URI="hf://datasets/stratabox/swebench-verified-erofs"
python3 examples/swebench_50_boot_demo.py
# 其余 4 套基准演示：examples/{swebench_multilingual,swebench_pro,livecodebench,terminal_bench}_boot_demo.py
```

使用打包脚本与 `stratabox layer publish-dir` 可将任意目录、归档或 OCI/Docker 镜像打包为每层仅 5 个文件的连续单文件布局（`blobs/<slug>/{data.blob,blob_manifest.json}` + `layers/<slug>/{meta.erofs,layer_id.txt,layer_manifest.json}`，零 `chunk_*.bin` 小文件碎片，天然规避 Hugging Face 单目录 10,000 文件限制）：

```bash
python3 examples/swebench_pack_3layer.py --out-remote-dir ./hf_export --max-instances 500
# 或直接导出单个目录 / 归档 / Docker 镜像：
stratabox layer publish-dir \
  --source docker:ubuntu:22.04 --layer-id swebench/base:ubuntu22 --kind base --out-remote-dir ./hf_export

hf upload-large-folder stratabox/swebench-verified-erofs ./hf_export --repo-type=dataset
# （huggingface_hub >= 1.0 新版 CLI 亦可直接执行：hf upload stratabox/swebench-verified-erofs ./hf_export . --repo-type=dataset）
```

---

## 为什么选择 StrataBox？

在大语言模型智能体强化学习（Agentic RL Rollout）、奖励验证与大规模能力评测（SWE-bench 仓库修复、算法判题、GPU 算子微基准、内核安全攻防与 GUI 桌面交互）中，传统面向微服务设计的容器编排系统面临四项根本性负载失配：

- **亚秒级突发创建洪峰**：单个训练步常瞬间并发申请数千至数万个隔离沙箱，中心化状态控制面与全量镜像拉取极易触发调度排队与磁盘 I/O 雪崩 → StrataBox 采用**零沙箱状态 `ApiServer`（O(1) ID 路由）+ Power-of-k-Choices 调度（含跨节点 `cached_snapshots` 亲和与在途负载叠加）**，单台 16 核控制面以 `21.2%` CPU 轻松承载 **`40,000` 个并发活跃容器**（`1.00x` 偏斜）与 **`56,104 QPS`** 热 `FnCall`。
- **百 TB 低扇出语料与极稀疏读取工作集**：跨数万代码仓与工具链的活跃镜像总量可达百 TB 级（任务复用扇出中位数仅 1–3），但单次 Rollout 实际读取仅占镜像逻辑体积的 **4.2%–13.3%**，全量解压 `tar.gz` 造成 **87%–96%** 无效传输与 **>5.5 倍**磁盘写放大 → StrataBox 通过**可组合只读 `EROFS`（`Base + Workspace + Toolkit`）与纯 Rust `/dev/fuse` 256 KiB 按需分页**，元数据预取实现 **0 远端数据块读取**。
- **长驻留有状态内存与极低平均 CPU 利用率**：多轮工具调用要求沙箱在数十分钟至数小时内保持进程与文件现场，但约 **90%** 的沙箱绝大部分时间在等待远端推理生成（平均 CPU 利用率 ≤ 5%），混部下的超线程（SMT）争用还会拉爆评测尾延迟 → StrataBox 结合**跨沙箱共享页缓存（单容器仅 `~13 MiB` 物理内存、配合定制 `15.75 MiB` `7.0.0-stratabox-microvm` 精简内核的单克隆微虚拟机仅 `~19 MiB`）、`idle_auto_pause_ms` 自动冻结与 Firecracker 快照零内存驻留**，配合 **`SCHED_IDLE + PR_SCHED_CORE`** 锁住物理核确定性延迟。
- **不可信 `root` 执行、基准数据污染与奖励黑客（Reward Hacking）对抗**：拥有沙箱内 `root` 权限的模型会探测内部套接字伪造 RPC、翻找构建残留、发起破坏性 `ioctl`（如 `XFS_IOC_SWAPEXT`）或通过包仓库/GitHub 窃取截止日期之后的测试集答案 → StrataBox 内建**单节点全局一对 cgroup v2 eBPF 程序（`connect4`/`connect6` + `udp4`/`udp6` over `BPF_MAP_TYPE_HASH_OF_MAPS`，零每沙箱 `BPF_PROG_LOAD`）、纯 Rust `AF_NETLINK` 零子进程配网、L7 Time-Machine 防污染代理网关（`knowledge_cutoff` + `blocked_repos`）、AppArmor + Landlock v8 + 双架构 Seccomp-BPF、宿主机隐藏控制套接字**与脱敏固化 `pack_diff`。

---

## 实测性能基准

### 10 节点多机集群横向扩展与突发洪峰压测

在 10 计算节点 GCP Spot 集群（`10 × n2-standard-16` = `160` Edge vCPU / `640 GiB` Edge 内存，开启嵌套 KVM + `1 × 16 核` 无状态 `stratabox-control` + `1 × 16 核` 独立压测机，Ubuntu 24.04 `Linux 7.0.0-1018-gcp`，定制 `15.75 MiB` [`7.0.0-stratabox-microvm`](deploy/firecracker-kernel/microvm.config) 客机精简内核，Firecracker `v1.18.0`，QEMU `8.2.2`，2 秒粒度 Prometheus + `node_exporter` 采集——完整报告见 [`docs/gcp_loadtest_report.md`](docs/gcp_loadtest_report.md)）实测验证：

| 执行后端 | 并发存活峰值 / 规模 | 突发创建速率 / QPS | 创建与全量执行延迟 | 单沙箱物理内存与暂停唤醒 | 控制面 CPU · 节点偏斜 · 泄漏 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`FnCall`**（常驻 Python 暖池） | **`105,000` 次调用**（最高 `2,048` 并发，`100%` 暖池命中） | **`56,104 QPS`**（`c=512`；`c=1,024` 为 `54,649 QPS`） | 服务侧 **`< 5 ms`**（均值 `0.47 ms`）· **`6.18 / 28.84 ms`** 端到端 p50 / p99（`c=512`） | 常驻恒定大小进程池 | — · **`1.00x` 偏斜** · **`0` 泄漏** |
| **`Container`**（`EROFS` + `eBPF`） | **`40,000 / 40,000` 在线**（`4,000`/节点，`3,998–4,002` 分布） | **`1,068.7 /s`**（4k）<br/>`916.2 /s`（10k）· `477.9 /s`（40k） | `523.5 ms` 4k / `1,318 ms` 40k 创建 p50 · **`490.5 ms`** 40k 执行 p99 | **`~13 MiB`**（单节点最低剩余 `10.5 GiB`）· 暂停 `357 ms` → 自动唤醒 **`2.0 ms`** p50 | **`21.2%` CPU** · **`1.00x` 偏斜**（±2/40k）· **`0` 泄漏** |
| **`MicroVm`**（`Firecracker v1.18.0` + `15.75 MiB` 精简内核 + 10 节点 `file` 克隆） | **`4,535` 在线克隆**（`256 MiB` 规格；精简冷启 `4,155`；3 节点子集亲和 `599/599`） | **`189.5 /s`** 克隆（1k）<br/>**`131.7 /s`** 精简冷启（1k） | **`567 / 3,460 ms`** 4k 克隆 p50/p99（精简冷启 p50 `1,494 ms`）· `379.9 ms` 4k 执行 p99 | **`~19 MiB`** 克隆（单节点剩余 `49.7–54.1 GiB`；精简冷启 `~63 MiB`）· 暂停 `631 ms` → 自动唤醒 **`218.5 ms`** p50（释放 `6.26 GiB`） | **`7.43%` CPU** · `1.18x` 偏斜 · **`0` 泄漏** |
| **`FullVm`**（`QEMU/KVM 8.2.2`，`512 MiB` 规格，16,384-CID `GuestCidLease`） | **`1,600 / 1,600` 在线**（`160`/节点；`2,000` 达物理拐点） | **`39.8 /s`**（900）<br/>`22.1 /s`（1.6k） | `3,382 / 17,877 ms` 1.6k 创建 p50/p99 · **`167.6 ms`** 1.6k 执行 p99 | **`~265 MiB`**（`512 MiB` 规格）· 暂停 `973 ms` → QMP 自动唤醒 **`241.5 ms`** p50（释放 `8.56 GiB`） | **`1.31%` CPU** · `1.15x`（2k 时 `1.09x`）· **`0` 泄漏** |

### MicroVM 精简内核与 10 节点跨机快照克隆演进

在完全相同的 `10 × n2-standard-16` Spot 集群（`256 MiB` 客机内存规格）上，对比 `67.72 MiB` Ubuntu 通用客机内核、定制 `15.75 MiB` [`7.0.0-stratabox-microvm`](deploy/firecracker-kernel/microvm.config) 精简内核（`46` 个内建驱动、`0` 个 `.ko` 模块）与 Power-of-k `cached_snapshots` 跨节点快照克隆的端到端收益：

| 运行模式（`10 × n2-standard-16`） | 1,000-VM 突发创建速率 | 2,000-VM 速率与单节点最低余量 | ~4,000–4,200-VM 创建 p50 / p99 | 在线峰值与单节点最低空闲内存 | 单实例宿主机物理内存 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **R1：通用内核冷启动**（`67.72 MiB` Ubuntu `vmlinux`） | `75.4 /s`（`13.27 s`） | `64.8 /s` · `18.37 GiB` | `3,064 / 8,720 ms`（`4,200`） | `4,200 / 4,200` · `4.30 GiB` | `~138 MiB`（`1.0x`） |
| **R2：精简内核冷启动**（`15.75 MiB` `7.0.0-stratabox-microvm`） | **`131.7 /s`**（`7.59 s`，**+74.7%**） | **`120.4 /s`**（**+85.8%**）· **`46.05 GiB`** | **`1,494 / 5,651 ms`**（`4,127`，**p50 降 `-51.2%`**） | **`4,155 / 4,155`** · **`31.57 GiB`** | **`~63 MiB`**（**降低 `2.2x`**） |
| **R2：10 节点 `file` 快照克隆**（`15.75 MiB` 精简内核 + `cached_snapshots`） | **`189.5 /s`**（`5.28 s`，**`2.51x`**） | **`139.1 /s`**（**`2.15x`**）· **`52.35 GiB`** | **`567 / 3,460 ms`**（`3,996`，**p50 快 `5.4x`**） | **`4,535 / 4,535`** · **`49.69 GiB`** | **`~19 MiB`**（**降低 `7.3x`**） |

![StrataBox 基准测试总览](docs/assets/benchmark-overview.svg)

> 通过 [`deploy/gcp-loadtest/`](deploy/gcp-loadtest/README.md) 复现多节点 GCP Spot 突发风暴基准（详见 [`docs/gcp_loadtest_report.md`](docs/gcp_loadtest_report.md)），并通过 [`deploy/gcp-hf-replay/`](deploy/gcp-hf-replay/README.md) 复现覆盖 9 大 Hugging Face 公开数据集与 24 个真实 Docker Hub 镜像的 RL 轨迹回放基准（详见 [`docs/gcp_hf_rl_replay_report.md`](docs/gcp_hf_rl_replay_report.md)）。

---

## 20 行代码体验核心能力

同一套异步 Python API（[`stratabox`](https://github.com/stratabox/stratabox-sdk-python)）贯通四大后端切换、`idle_auto_pause_ms` 推理间隙自动冻结、反奖励黑客实时断网锁死与脱敏 `EROFS` 环境固化：

```python
import asyncio
from stratabox import QoSClass, StrataBoxSandboxRunArgs, local_cluster

async def main() -> None:
    # 一键拉起零配置临时本地多节点集群（连接常驻集群时可直接无参使用 `StrataBoxClient()`）
    async with local_cluster(edges=2) as cluster, cluster.client() as client:
        args = StrataBoxSandboxRunArgs(
            backend="container",                    # 一键切换 "container" / "microvm" / "fullvm"
            base_layer="base:default",              # 原生只读 EROFS 基础层，多沙箱共享页缓存
            workspace_layers=["ws/my-repo:v1"],     # 256 KiB 按需分页代码仓层
            qos_class=QoSClass.LS,                  # PR_SCHED_CORE 核调度保障低尾延迟
            idle_auto_pause_ms=30_000,              # 闲置 30 秒自动冻结回收内存，下次请求透明唤醒
            network_rules={"pypi": True, "npm": False},
        )
        async with client.run_sandbox(args) as sbx:
            await sbx.run_shell("pip install -e /workspace && pytest -q")
            await sbx.update_network_rules({"pypi": False, "npm": False})  # 原子 eBPF/nftables 断网锁死
            res = await sbx.run_shell("python3 -I /opt/verifier/grade.py")
            packed = await sbx.pack_diff("ws/my-repo:v2", scrub_paths=["/tmp/build_secret.txt"])
            print(f"exit={res.exit_code} layer={packed.layer_id} scrubbed={packed.scrubbed_entries}")

asyncio.run(main())
```

---

## 与其他方案对比

下表从 Agentic RL 与大规模代码评测的工程视角，客观对比 StrataBox 与主流容器、微虚拟机及托管沙箱方案的架构侧重与前置权衡：

| 评估维度 | **StrataBox** | **Docker / containerd** | **裸 Firecracker** | **托管云沙箱（E2B / Modal / Daytona）** | **Kata Containers / gVisor** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **执行后端与隔离层级** | 统一 API 覆盖 4 后端（**`x86_64` & `aarch64` 双架构**）：`FnCall`（暖池 + GPU/MIG + 共享编译缓存 `CompilerCachePool`）+ `Container`（**有状态 GPU/MIG** + **冻结态 `openat2` 零唤醒 I/O** + 全局 eBPF）+ Firecracker `MicroVm`（`15.75 MiB` 精简内核 + **跨节点 `UFFD`$\rightarrow$`file` 克隆 & `fork(n)`**）+ QEMU `FullVm`（`q35`/`virt,gic-version=max` + 16k-CID `AF_VSOCK`） | Linux Namespaces + cgroups + Seccomp/AppArmor（单容器后端） | 仅 KVM 微虚拟机 VMM（无内置容器或无状态暖池） | 云厂商封装的 MicroVM 或容器（通常单一或双运行时） | Kata：KVM 微虚拟机；gVisor：用户态内核拦截（均面向 CRI 容器接口） |
| **启动延迟与集群突发吞吐** | 热 `FnCall` `< 5 ms` & **`56,104 QPS`**；`Container` **`1,068.7 /s`** 突发、**`2.0 ms`** 自动唤醒 & **`~0.1 ms`** 冻结态 `openat2` 文件 I/O；`MicroVm` **`189.5 /s`** 克隆（4k p50 `567 ms`）/ **`131.7 /s`** 精简冷启 & **`218.5 ms`** 批量唤醒；`FullVm` **`39.8 /s`** 突发 | 容器冷启通常 `~100–500 ms`（含 daemon/shim 链路与镜像解包开销） | VMM 冷启 `~125–350 ms`，快照恢复 `~10–30 ms`（需自建控制面与客机代理） | 典型 API 创建 `~150 ms–2 s`（含公网 RTT 与云侧调度开销） | gVisor `~50–150 ms`（高 I/O 系统调用有折损）；Kata `~200–600 ms` |
| **256 KiB 按需 EROFS、OverlayBD 与云对象存储分页** | **原生内建**：容器零 Loop `Base+WS+TK` `EROFS` + `OverlayFS`、虚拟机原生 **OverlayBD (`ZFile` + `LSM-Tree`) + `ublk` (`io_uring`)** CoW 块盘、**Auto OCI-to-EROFS 自动缓存** + 纯 Rust `/dev/fuse` & **零配置 `hf://`（`HF_ENDPOINT`）/ `https://` / AWS SigV4 S3 HTTP `Range` (`206`)** 256 KiB 按需分页 + 引用计数 **`85% -> 70%` L2 LRU 驱逐器** | 默认全量拉取/解压镜像层（需外挂 stargz / Nydus 等扩展且无 RL 语义三层解耦） | 无镜像分页管理（需自行构建 ext4 / squashfs / OverlayBD 块存储栈） | 由云厂商黑盒托管（难以在本地集群直接按层复用百 TB 私有语料） | 依赖上游 containerd 快照器插件，默认不提供 256 KiB 按需分页 |
| **单机密度、并行 Fork 与闲置回收** | **内建高密度托管**：单容器 **`~13 MiB`**（`40,000` 在线）、单克隆 `MicroVm` **`~19 MiB`**（`4,535` 在线）、`sandbox.fork(1..128)`、`idle_auto_pause_ms` 自动冻结（Firecracker 释放 **100%** RAM）+ 透明唤醒 | 无内置推理间隙自动冻结；`docker pause` 不主动回收物理页且无透明唤醒 | 支持手动快照/恢复 API（通用客机内核冷启约 `~138 MiB`/VM，闲置回收与无感唤醒需自研） | 部分厂商提供休眠/恢复功能，按云端时长或存储计费且不可控底层策略 | 默认常驻内存（Kata 依赖 guest ballooning，缺少面向多轮 RL 的自动暂停唤醒） |
| **反奖励黑客与 L7 时间机器防污染** | **纵深防御开箱内置**：全局单对 cgroup v2 eBPF（`connect4`/`connect6` + `udp4`/`udp6` `HASH_OF_MAPS`）、**L7 Time-Machine**（`knowledge_cutoff` & `blocked_repos`）、Landlock v8、AppArmor、双架构 Seccomp、隐藏 UDS、`pack_diff` 脱敏 | 需自行编排网络策略与安全配置；默认缺少运行时毫秒级白名单切换与包源时间回滚 | 硬件虚拟化边界强，但无内建时间截止包过滤、判题通道隐藏或 upperdir 审计 | 侧重多租户隔离，缺少评测阶段时间截止包回滚、仓库拦截与 upperdir 变更审计 | 强内核边界隔离，但缺少面向 RL 评测的外网热锁死、时间机器过滤与差异层审计 |
| **零状态控制面、流式通道与热升级** | **完全自托管**：`SandboxId` O(1) 路由、**O(1) 无状态通配符预览代理**（`https://{port}-{id}.{domain}`）、**全双工 WebSocket PTY & `stratabox ssh`**、**8 字节二进制尾帧 RPC + Direct-Edge HMAC 票据**、**SQLite WAL `IAM`** 及 **`containerd-shim` `EdgeDaemon` 热升级** | 单机 `dockerd` 有状态；集群化需叠加 Kubernetes（依赖 etcd 强状态控制面） | 仅提供单实例 VMM 二进制，控制面、调度器、多租户 IAM 需完全从零自建 | **全托管 SaaS 零运维优势明显**，但数据驻留、定制内核与大规模训练集群成本受限 | 深度集成 Kubernetes / CRI 生态，适合通用云原生编排而非无 etcd 轻控制面 |
| **前置依赖与工程权衡** | **原生支持 Linux `x86_64` 与 `aarch64`**（Intel/AMD、Grace、Graviton4、Apple Silicon Linux VM）；需 `root` / `CAP_SYS_ADMIN`、现代内核（推荐 `6.12+` / `7.0+`）及可选 `/dev/kvm`；不支持 macOS/Windows 原生内核直跑 | 跨平台生态最成熟，macOS/Windows/旧版 Linux 均可开箱运行 | 依赖 Linux `/dev/kvm` 与自研镜像/网络/编排工程，研发维护门槛高 | 上手最快、零硬件运维，适合中小规模快速验证或不愿维护裸金属基础设施的团队 | 适合已有 K8s 集群需要直接替换 RuntimeClass 的通用多租户场景 |

---

## 生态集成与官方 SDK

### Harbor Framework 零侵入评测集成（[`integrations/harbor`](integrations/harbor/README.md)）

[`stratabox-harbor`](integrations/harbor/README.md) 通过 Harbor Framework（`harbor-framework/harbor`）原生的 `--env module.path:ClassName` 机制实现**零 Fork** 接入，开箱驱动 StrataBox 全部四大后端（`container`、`microvm`、`fullvm`、`fncall`），完整支持自定义 OCI/Dockerfile 转 EROFS、动态网络策略、小数核 CPU 与 `FnCall` GPU/MIG 模式：

```bash
# 从同级本地仓库以可编辑模式联合安装 Python SDK 与 Harbor 插件（亦可执行 `make install-harbor`）
uv pip install -e ../stratabox-sdk-python -e ./integrations/harbor
# 或直接从 GitHub 子目录安装：
# uv pip install "git+https://github.com/stratabox/stratabox.git#subdirectory=integrations/harbor"

export STRATABOX_ENDPOINT=http://127.0.0.1:18080
export STRATABOX_TOKEN=stratabox-root-token

# 1. 默认 Container 后端运行本地 Harbor 评测任务（本地目录须使用 -p/--path；-t/--task 仅用于 Harbor Registry 的 org/name 任务）
harbor run -p path/to/task -a oracle -e stratabox_harbor:StrataBoxEnvironment

# 2. 一行参数切换至 Firecracker MicroVM（亦支持 backend=fullvm / backend=fncall）
harbor run -p path/to/task -a oracle -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=microvm --ek endpoint=http://127.0.0.1:18080

# 3. 查看完整 JSON 配置 Schema
harbor environment schema stratabox_harbor:StrataBoxEnvironment
```

完整后端能力矩阵、QEMU `vm_image`、有状态 `Container` 与 `FnCall` `gpu_mode` 示例详见 [`integrations/harbor/README.md`](integrations/harbor/README.md)。

### ByteDance `verl` / Ray / OpenRLHF / slime 分布式 RL 集成（[`integrations/verl`](integrations/verl/README.md)）

[`stratabox-verl`](integrations/verl/README.md) 是面向 **ByteDance `verl`** 的官方分布式多轮 RL 沙箱适配器（安装 `verl` 时 `StrataBoxVerlTool` 自动继承 `verl.tools.base_tool.BaseTool` 并返回原生 `ToolResponse`；未安装 `verl` 时零硬依赖无缝运行于 OpenRLHF、slime 与自定义 GRPO 循环）：

- **Step-GRPO / 思维树（ToT）毫秒级轨迹分叉（`branch_trajectory`）**：直接调用 `await sandbox.fork(count=8)`（`POST /v1/sandboxes/{id}/fork`），毫秒级克隆 8 个带完整内存与文件系统现场的并行沙箱。
- **冻结态容器零唤醒奖励提取**：`calc_reward()` 读取 `/workspace/patch.diff` 自动命中宿主机 `openat2(..., RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` 零唤醒快速路径（`~0.1 ms`，`x-stratabox-auto-resumed: false`），零 cgroup 解冻、零 Swap 页换入。
- **零数据污染 SWE 与 CUDA 算子 RL**：原生支持 `knowledge_cutoff`（PyPI/npm 时间机器回滚）+ `blocked_repos`（Git/HTTP/SNI 拦截）以及有状态容器 `gpu_mode`（`"shared" | "exclusive_mig"`）。

```bash
pip install -e ../stratabox-sdk-python -e ./integrations/verl
```

### Agentic RL 与 HuggingFace TRL（[`examples/02_multiturn_swe_rl`](examples/02_multiturn_swe_rl/README_CN.md)）

仓库内置完整可运行的多轮 SWE Agentic RL 端到端示例（Action-Masked GRPO + PEFT LoRA + 两级防作弊验证漏斗 + `TrajectoryWAL`），并配套 [`trl_sync_reward.py`](examples/02_multiturn_swe_rl/trl_sync_reward.py)——基于事件循环安全的 `SyncStrataBoxClient`，开箱对接 HuggingFace TRL `GRPOTrainer`、OpenRLHF 与 Jupyter Notebook 的同步 `reward_func(prompts, completions)` 回调。

已在真实 GPU 上完成 **160 步**端到端训练实测（`Qwen/Qwen2.5-7B-Instruct` LoRA `r=16`，BF16 占 `14.4 GiB` 显存，`NVIDIA A100-SXM4-40GB`，4 节点 StrataBox 集群，`group_size = 4`，`668` 条 WAL 轨迹，总耗时 `45.29 分钟`）：

| 评测与遥测维度 | 实测结果 | 详细说明 |
| :--- | :--- | :--- |
| **10 训练仓库完整修复率** | **`10.0% → 60.0%`**（`1/10 → 6/10`，**+50.0 个百分点**） | 隐藏单测平均通过率由 **`57.5% → 77.5%`**（+20.0 个百分点）；4 个未见留出仓 `25.0% → 25.0%` |
| **推理间隙自动内存回收** | **`1,280 / 1,280`** 次自动冻结（`100%`） | Turn-1/2 GPU 推理等待期间由 `idle_auto_pause_ms` 自动触发；透明唤醒平均 **`11.95 ms`** |
| **两级防作弊验证漏斗与集群均衡** | **`4.10 ms`** `FnCall` AST 预筛（`640/640` 暖池命中） | 容器平均创建 **`23.03 ms`**；15 个 EROFS 题库层直传 **`0.23 s`**；终局 **0 残留活跃沙箱** |

```bash
# 纯 CPU < 15 秒跑通完整多节点 RL 闭环（无需 GPU 与 PyTorch）
python3 examples/02_multiturn_swe_rl/train_grpo.py --mode dry-run --steps 3 --group-size 2

# 验证面向 HuggingFace TRL 的同步奖励回调（内置自测，无需预装 trl）
python3 examples/02_multiturn_swe_rl/trl_sync_reward.py
```

### 官方 SDK

四大语言官方 StrataBox 客户端 SDK 保持**全量线缆协议一致**，统一驱动 `FnCall`、`Container`、`MicroVm` 与 `FullVm`——涵盖并发轨迹分叉 **`fork(1..128)`**、交互式全双工 **WebSocket PTY（`connect_pty`）**、无状态预览地址 **`preview_url(port)`**、有状态容器与 `FnCall` **`gpu_mode` / `gpu_count` / `allocated_gpus`**、L7 时间机器 **`knowledge_cutoff` & `blocked_repos`**、零拷贝原始二进制/Tar 流（**`/files/raw`**、**`/files/tar_stream`**）配合 **Direct-Edge HMAC-SHA256 直连票据（`direct_edge`）**、`429`/`503` 指数退避重试、`SandboxGroup`、分层管理、`pause`/`resume`、热更新网络策略、`pack_diff`、IAM 与 Fleet 接口：

| 语言 | 独立仓库 | 包 / 安装命令 | 核心特性 |
| :--- | :--- | :--- | :--- |
| **Rust** | [`stratabox/stratabox-sdk-rust`](https://github.com/stratabox/stratabox-sdk-rust) | `cargo add stratabox-sdk` | `tokio` + `reqwest`（`rustls`）异步客户端、原生 RFC 6455 WebSocket `PtySession`、`fork`、`preview_url`、Direct-Edge 零拷贝流、`SandboxGroup` |
| **Python** | [`stratabox/stratabox-sdk-python`](https://github.com/stratabox/stratabox-sdk-python) | `pip install stratabox` | 异步 `StrataBoxClient` + 兼容运行中事件循环的 `SyncStrataBoxClient`（适配 Jupyter / TRL / `verl` / OpenRLHF）、`connect_pty`、`fork`、`preview_url`、Direct-Edge 流、PEP 561 类型 |
| **Go** | [`stratabox/stratabox-sdk-go`](https://github.com/stratabox/stratabox-sdk-go) | `go get github.com/stratabox/stratabox-sdk-go` | 零第三方依赖（Go 1.22+ 纯标准库）、全链路 `context.Context`、通过 `-race` 验证的 `PtySession` 与 `SandboxGroup`、`Fork`、`PreviewURL`、`DirectEdge` `io.Reader` 流 |
| **TypeScript / JS** | [`stratabox/stratabox-sdk-js`](https://github.com/stratabox/stratabox-sdk-js) | `npm install @stratabox/sdk` | 零运行时依赖（Node.js 20+）、ESM/CJS 双模块与 `.d.ts`、`connectPty`（`AsyncIterable`）、`fork`、`previewUrl`、`ReadableStream` `directEdge` 直传、`await using` |

---

## 系统架构与核心能力

### 端到端架构拓扑

```mermaid
flowchart TB
    subgraph ClientTier["训练与评测客户端层"]
        SDK["官方多语言 SDK (Rust / Python stratabox / Go / TypeScript)"]
    end

    subgraph ControlTier["无状态集群控制面 (stratabox-control)"]
        IAM["IAM 多级项目鉴权与配额 (SQLite WAL)"]
        API["ApiServer 零状态入口代理 (SandboxId O(1) + 零拷贝流 + Preview 预览代理)"]
        PE["PlacementEngine (Power-of-k + 在途负载叠加 + GPU/快照亲和)"]
        Watcher["Watcher 周期心跳聚合器"]
        Watcher -->|"集群负载与快照分布视图"| PE
        Watcher -->|"节点成员视图"| API
    end

    subgraph NodeTier["计算节点运行时 (stratabox-edge + stratabox-sandbox, x86_64 & aarch64)"]
        Edge["Edge 守护进程 (五维准入 / Shim 热升级 / 冻结态 openat2 / L7 Time-Machine / Fork)"]
        FnPool["FnCall 工作槽 + Python 暖池 + GPU/MIG 分配器 + CompilerCachePool (sccache)"]
        Ctr["Container 后端 (Namespaces / 有状态 GPU&MIG / 全局 eBPF HASH_OF_MAPS / Landlock v8)"]
        MicroVM["MicroVm 后端 (Firecracker v1.18+ / 15.75M 精简内核 / 跨节点 UFFD->File 克隆)"]
        FullVM["FullVm 后端 (QEMU/KVM x86_64 & aarch64 virt / 16k-CID GuestCidLease / AF_VSOCK)"]
        Agent["沙箱内 stratabox-agent (8 字节双长度尾帧 RPC / WebSocket PTY / TcpTunnel / Chronus)"]
    end

    subgraph StorageTier["分层按需存储引擎 (stratabox-storage)"]
        EROFS["原生文件后端 EROFS + OverlayFS + Singleflight Auto OCI-to-EROFS 自动缓存"]
        FUSE["纯 Rust /dev/fuse + hf:// & AWS SigV4 S3 HTTP Range 256 KiB 分页 + 85%->70% L2 LRU 驱逐"]
        CoW["OverlayBD (ZFile + LSM-Tree + WAL ActiveRwLayer) + ublk (io_uring / LoopFuse) + 脏区间稀疏快照"]
    end

    SDK -->|"REST / Bearer Token"| IAM
    IAM --> API
    API -->|"创建调度"| PE
    API -->|"管理与数据面直连转发"| Edge
    Edge --> FnPool
    Edge <-->|"隐藏 UDS (--listen-fd 3)"| Ctr
    Edge <-->|"vsock UDS 多路复用"| MicroVM
    Edge <-->|"AF_VSOCK"| FullVM
    Ctr --- Agent
    MicroVM --- Agent
    FullVM --- Agent
    Edge --- EROFS
    EROFS --- FUSE
    MicroVM --- CoW
    FullVM --- CoW
```

### 四大执行后端对比

| 维度 | `FnCall` (`run_fncall`) | `Container` (`run_container`) | `MicroVm` (`run_microvm`) | `FullVm` (`run_vm`) |
| :--- | :--- | :--- | :--- | :--- |
| **隔离边界（`x86_64` & `aarch64`）** | 独立容器工作槽 + 常驻 Python 暖池 + GPU/MIG 租约 + `CompilerCachePool` | Linux Namespaces + `pivot_root` + 有状态 GPU/MIG + AppArmor + Landlock v8 + 双架构 Seccomp + 全局 eBPF | Firecracker `v1.18+` KVM 微虚拟机 + `15.75 MiB` `7.0.0-stratabox-microvm` 精简内核 + `virtio-pmem` DAX | QEMU/KVM (`q35` / `virt,gic-version=max`) + `virtio-pmem` DAX + `virtio-gpu-pci` DRM |
| **根文件系统与存储** | 隔离只读根 + `tmpfs` 工作目录 + 节点共享 `sccache` | 可组合 `EROFS`（S3 `Range` / `fuse.stratabox` 256 KiB 按需加载）+ `OverlayFS` + 冻结态 `openat2` I/O | 共享 `EROFS`/`virtio-pmem` DAX + **OverlayBD (`ZFile` + `LSM-Tree`) + `ublk`** CoW 块设备 + 跨节点 `UFFD`$\rightarrow$`file` 快照 & `fork(n)` | 分层根文件系统或白名单 `qcow2` 磁盘镜像 + **OverlayBD + `ublk`** CoW 块快照 |
| **宿主机控制通道** | 私有匿名管道（跳过 `aether` / `chronus`） | `pivot_root` 前预绑定隐藏 `AF_UNIX`（`--listen-fd 3`） | Firecracker `vsock` UDS 多路复用握手协议 | 内核 `/dev/vhost-vsock` 原生 `AF_VSOCK`（16,384-CID RAII `GuestCidLease`） |
| **集群突发吞吐与唤醒延迟** | **`56,104 QPS`**（热池服务侧 `< 5 ms`；`c=512` 端到端 p50 `6.18 ms`；RL 均值 `4.10 ms`） | **`1,068.7 /s`** 10 节点突发（RL 均值 `23.03 ms`；自动唤醒 **`2.0 ms`** p50） | **`189.5 /s`** 10 节点克隆（4k p50 `567 ms`）· **`131.7 /s`** 精简冷启（自动唤醒 `218.5 ms` p50） | **`39.8 /s`** 10 节点突发（1.6k 执行 p99 `167.6 ms`；自动唤醒 **`241.5 ms`** p50） |
| **集群实测规模与单实例内存** | **`105,000` 次调用**（`2,048` 并发，`100%` 暖池命中，`1.00x` 偏斜，恒定暖池） | **`40,000 / 40,000` 在线**（`4,000`/节点，`1.00x` 偏斜，单容器 **`~13 MiB`** 物理内存） | **`4,535` 在线克隆**（单 VM **`~19 MiB`** 内存，降低 `7.3x`）· **`4,155` 精简冷启**（**`~63 MiB`** 内存） | **`1,600 / 1,600` 在线**（`512 MiB` 规格，单 VM **`~265 MiB`** 物理内存，暂停释放 `8.56 GiB`） |
| **内存回收与暂停机制** | 无状态调用结束即刻复位 | 冷页驱逐 + `cgroup.freeze` + `MADV_PAGEOUT` + `memory.reclaim` | 客户机 `DAMON` + Balloon Order-9 FPR；暂停生成快照并退出 VMM（**释放 100% 内存**） | 客户机 `DAMON` + Balloon FPR；QMP `stop` + 状态迁移快照落盘 |
| **适用工作负载** | OJ 算法判题、单文件编译运行、GPU 算子微基准 | SWE-bench 仓库级修复、多轮终端代理、工具链构建 | 内核/Root 权限安全攻防、不可信高危负载、Docker-in-VM | OSWorld / WebArena 桌面交互、异构完整 OS、DRM 图形渲染 |

### 内核与存储子系统深度解析

以下折叠模块完整保留各核心子系统的 Linux 内核原语、协议设计与工程细节，按需展开查阅：

<details>
<summary><strong>1. 四大执行后端、有状态 GPU/MIG 租约、编译缓存与双架构（<code>x86_64</code> + <code>aarch64</code>）</strong></summary>

- **`FnCall`（无状态快路径与共享编译缓存）**：容器化隔离工作槽叠加常驻预热 Python 3 工作进程池，热命中调用延迟 **`< 5 ms`**（10 节点集群峰值 **`56,104 QPS`**）；内置节点共享 C++/CUDA/Rust **`CompilerCachePool`（`sccache`）** 以及 NVIDIA GPU / MIG 切片租约分配器（`none`、`shared`、`exclusive_mig`）。
- **`Container`（有状态容器、GPU/MIG 与冻结态 `openat2` 零唤醒 I/O）**：基于原生 Linux Namespaces、`MS_REC | MS_PRIVATE` 屏障、`pivot_root` 以及有状态容器 GPU / `ExclusiveMig` 隔离设备挂载（`gpu_mode`、`gpu_count`、`allocated_gpus`）；`clone` 后子进程执行**严格零堆分配**，实测支撑 **`40,000` 在线容器**（`~13 MiB`/容器，`1,068.7 /s` 突发）。针对 `Paused` 态容器的所有宿主机文件操作直接调用 **`openat2(..., RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`** 在 `~0.1 ms` 内完成（`auto_resumed = false`），零 cgroup 解冻、零 Swap 页换入。
- **`MicroVm`（跨节点 `UFFD` $\rightarrow$ `file` 稀疏快照与 `sandbox.fork(n)`）**：集成 **Firecracker `v1.18+`**（`x86_64` `vmlinux` 与 `aarch64` `Image` + `keep_bootcon`）及 **`15.75 MiB` `7.0.0-stratabox-microvm` 精简内核**（冷启 `~63 MiB`/VM，快照克隆 **`~19 MiB`/VM**，峰值 `4,535` 台）。跨节点快照通过 `SEEK_DATA`/`SEEK_HOLE` 导出 256 KiB 稀疏块至 SharedDir、Peer-Edge HTTP `Range` 或 S3 `Range`：冷节点**第 1 个克隆通过 `UFFD` 按需缺页毫秒级启动**并后台物化稀疏 `vm.mem`，**第 2..N 个克隆自动切换至 `file`（`MAP_PRIVATE`）共享宿主机页缓存**；支持 `POST /v1/sandboxes/{id}/fork`（`count = 1..128`）批量平行宇宙分叉，并由节点 `max_concurrent_snapshots` I/O 信号量限流。
- **`FullVm`（双架构 QEMU/KVM 与 16,384-CID `GuestCidLease`）**：基于 **QEMU/KVM**（`x86_64` `q35,accel=kvm` 与 `aarch64` `virt,gic-version=max,accel=kvm`），搭载无碰撞 **16,384-CID RAII `GuestCidLease`** 的 `vhost-vsock-pci`（`AF_VSOCK`）与 `virtio-gpu-pci` DRM，实测支撑 **`1,600 / 1,600` 台 512 MiB 在线虚拟机**。

</details>

<details>
<summary><strong>2. 零配置 <code>hf://</code> 与 S3 HTTP <code>Range</code> 256 KiB 按需分页、<code>85%-&gt;70%</code> L2 驱逐、8 字节二进制尾帧 RPC 与静态 <code>musl</code> 代理</strong></summary>

- **零 Loop 原生挂载与 Auto OCI-to-EROFS 远程缓存**：直接挂载原生文件后端 `EROFS`（零 `/dev/loop`），动态叠加 `Base + Workspace + Toolkit` `overlayfs`，并在未命中时通过 singleflight **Auto OCI-to-EROFS 远程缓存**自动将 OCI 镜像转换为 256 KiB 分块 EROFS 层。
- **纯 Rust `/dev/fuse`、零配置 `hf://` & 原生 AWS SigV4 S3 HTTP `Range` 与 `85%->70%` L2 驱逐器**：支持从 SharedDir/3FS、免凭证 Hugging Face 数据集（`STRATABOX_REMOTE_URI="hf://datasets/<org>/<repo>"` + 可选 `HF_ENDPOINT="https://hf-mirror.com"`，自动隔离跨域 `302` CDN 重定向请求头并在 `HEAD 403` 时回退 `GET Range: bytes=0-0` 探测）、通用 `http(s)://` 静态网关或零额外云 SDK 依赖的 **S3 HTTP `Range: bytes=offset-end`（`206 Partial Content`）** 按 256 KiB 按需拉取数据块，写入带引用计数钉住保护的 **`85% -> 70%` 高低水位 L2 LRU 缓存**（`L2ChunkEvictor`）；`stat()` 与目录遍历命中预取的本地 `meta.erofs`，实现 **0 远端数据块读取**。
- **原生 OverlayBD（`ZFile` + `LSM-Tree`）与 `ublk`（`io_uring`）虚拟机块存储引擎**：面向 `MicroVm` 与 `FullVm`，在共享 `EROFS` `virtio-pmem` DAX 只读层之上集成纯 Rust **OverlayBD** CoW 块引擎（32 KiB 帧级随机访问 zstd `ZFile` 聚合 256 KiB L2 缓存拉取、4 KiB 粒度 `LsmBlockIndex` 数据区间与 `Discard` 墓碑索引、WAL 持久化 `ActiveRwLayer` 物理脏字节 `ENOSPC` 配额、`OverlayBdSandboxSidecar` 零冷读稀疏快照导出以及 `O(dirty_blocks)` 增量层提交），并经由 Linux `ublk`（`io_uring` `IORING_OP_URING_CMD` + `UBLK_F_USER_RECOVERY` 热升级重接，宿主机无 `/dev/ublk-control` 时自动透明回退 `/dev/loopN` + `/dev/fuse`）挂载为 `/dev/ublkbN`。
- **8 字节双长度 Aether 线缆帧与 Direct-Edge 直传票据**：`edge <-> aether <-> chronus` 采用 **8 字节大端帧头 `[json_len: u32][bin_len: u32]`** + `BIN_LEN_CHUNKED = u32::MAX`（`64 KiB` 分块与 `CHUNK_ABORT_BIT` 中途异常熔断），彻底消除 Base64 33% 膨胀与 64 MiB 单帧上限；配合 `ApiServer` $O(1)$ 内存零拷贝字节流透传（`/files/raw`、`/files/tar_stream`）及短时效 **Direct-Edge HMAC-SHA256 直传票据**（`POST /v1/sandboxes/{id}/transfer_ticket` + `x-stratabox-transfer-ticket`）。
- **全双工 WebSocket PTY、`stratabox ssh` 与双架构静态 `musl` 代理**：`GET /v1/sandboxes/{id}/pty` 提供原生 RFC 6455 WebSocket 终端流（`openpty` + `TIOCSWINSZ` 动态缩放，驱动 `stratabox ssh <id>`）；`stratabox-agent` 编译为 **100% 静态链接 `{x86_64,aarch64}-unknown-linux-musl` 二进制**（`PT_INTERP == None`），兼容 Alpine 与 `FROM scratch`。

</details>

<details>
<summary><strong>3. 高密度内存共享（virtio-pmem DAX）、协同主动回收与双层 SMT 核调度 QoS</strong></summary>

- **跨虚拟机 DAX 页缓存共享**：`Firecracker` 与 `QEMU` 虚拟机支持挂载 `virtio-pmem` 设备并在客户机内启用 `-o dax`（Direct Access），绕过 Guest Page Cache 直接共享宿主机只读镜像物理页。
- **协同内存回收**：客户机内核启用 `DAMON` 冷内存监测 / 冷页回收与 `virtio-balloon` **Order-9（2 MiB）Free-Page Reporting（FPR）** 自动归还空闲内存块；容器侧结合冷文件页驱逐（`mincore` + `POSIX_FADV_DONTNEED`）及 `cgroup.freeze` + `process_madvise(MADV_PAGEOUT / MADV_WILLNEED)` + `memory.reclaim` 实现抢占式暂停与透明无感唤醒（Auto-Resume）。
- **SMT 超线程隔离核调度**：尽力而为型（`BE`）任务施加 `SCHED_IDLE` 与 `cpu.idle = 1`；延迟敏感型（`LS`）任务自动绑定 Linux `prctl(PR_SCHED_CORE)` 核调度 Cookie，在 `LS` 线程执行期间强制同物理核超线程（SMT Sibling）驱逐 `BE` 负载，保障算子与评测基准的确定性低延迟。

</details>

<details>
<summary><strong>4. 全局单对 Cgroup eBPF、L7 时间机器、SQLite WAL <code>IAM</code>、Preview 代理与 Shim 热升级</strong></summary>

- **纯 Rust `AF_NETLINK` 与单节点全局一对 Cgroup v2 eBPF 程序**：容器 `veth`、IP 与路由直接通过 `AF_NETLINK (NETLINK_ROUTE)` 套接字配置（零 `ip` 子进程），宿主机 NAT 每节点仅引导一次（零每容器 `nft` 子进程）；每台 Edge 仅加载 **1 对全局 cgroup v2 eBPF 程序**（`connect4`/`connect6` + `udp4`/`udp6`），经 `bpf_get_current_cgroup_id()` 查 `BPF_MAP_TYPE_HASH_OF_MAPS`（`LPM_TRIE` 内部表 + `::ffff:a.b.c.d` 防绕过，**零每沙箱 `BPF_PROG_LOAD`**）。
- **L7 Time-Machine 防污染代理网关与多层内核隔离**：强制执行 `knowledge_cutoff`（PyPI PEP 691/503 与 npm packument 时间回滚）与 `blocked_repos`（Git HTTP、HTTPS `CONNECT` TLS SNI、GitHub API/raw/tarball 拦截），叠加 AppArmor（`stratabox-sandbox`）、Landlock ABI v8、双架构 Seccomp-BPF（`AUDIT_ARCH_X86_64` & `AUDIT_ARCH_AARCH64`，阻断 `XFS_IOC_SWAPEXT` `0x586d`）、危险 `/proc` & `/sys` 遮蔽与隐藏控制套接字。
- **零沙箱状态控制面、O(1) Preview 预览代理、SQLite WAL `IAM` 与 `EdgeDaemon` 热升级**：`ApiServer` 以 `resting_sandbox_state_len() == 0` 对 `stratabox-<edge_id>-<code>-<uid>` 及通配符子域名预览请求（`https://{port}-{sandbox_id}.{preview_domain}` $\rightarrow$ `Aether TcpTunnel` 转发 HTTP 与 WebSocket HMR/CDP/VNC）执行 $O(1)$ 零状态路由；`IamService` 结合 $O(1)$ SHA-256 `DashMap` 热路径与**嵌入式 SQLite WAL 直写持久化**（`STRATABOX_IAM_DB_PATH`）；节点侧采用 `containerd-shim` 风格解耦（有状态沙箱不设 `PR_SET_PDEATHSIG` + 原子 `state.json` + 启动 `recover_sandboxes()` 实时 `Ping` 重接），支持守护进程零停机热升级。

</details>

### 工作区 Crate 与模块地图

仓库采用无环分层的 Cargo Workspace（[`Cargo.toml`](Cargo.toml)），配套可复现虚拟机精简内核与云集群压测工具包、全栈多节点端到端测试套件与 Harbor + `verl` 集成包（官方多语言 SDK 均在独立仓库维护，详见 [官方 SDK](#官方-sdk)）：

| 路径 | 组件名称 | 核心职责说明 |
| :--- | :--- | :--- |
| [`crates/stratabox-proto`](crates/stratabox-proto/src/lib.rs) | `stratabox-proto` | 共享线缆 DTO、`SandboxId` 编解码、**8 字节双长度 `[json_len: u32][bin_len: u32]` + `BIN_LEN_CHUNKED` RPC 帧协议**（`rpc/`）、共享零膨胀基础原语（`crypto`、`time_util`、`sigv4`、`ws`）及 `StorageProvider` / `SandboxRuntime` Trait。 |
| [`crates/stratabox-agent`](crates/stratabox-agent/src/lib.rs) | `stratabox-agent` | 静态 musl 沙箱内守护进程：`aether` 多路复用、二进制尾帧流式文件/Tar、`openpty` + `TIOCSWINSZ` WebSocket PTY、`TcpTunnel` 端口桥接、`chronus` 多会话工作器与静态 `sh` 兜底。 |
| [`crates/stratabox-storage`](crates/stratabox-storage/src/lib.rs) | `stratabox-storage` | 可组合 `EROFS` / `OverlayFS`、原生 **OverlayBD (`ZFile` + `LSM-Tree` + WAL `ActiveRwLayer`)** + **`ublk` (`io_uring` / `LoopFuse`)** VM CoW 块盘、singleflight **Auto OCI-to-EROFS 自动缓存**、`/dev/fuse` + **AWS SigV4 S3 HTTP `Range`** 256 KiB 分页、引用计数 **`85%->70%` L2 LRU 驱逐器**、`pquota` 硬配额与 `pack_diff` 脱敏。 |
| [`crates/stratabox-sandbox`](crates/stratabox-sandbox/src/lib.rs) | `stratabox-sandbox` | **`x86_64` & `aarch64`** 四大后端（`fncall` + `CompilerCachePool`、`container` + 有状态 GPU/MIG、`firecracker` + 跨节点 `UFFD`$\rightarrow$`file` 快照、`vm` + 16k-CID `GuestCidLease`）、纯 Rust `AF_NETLINK`、**全局 cgroup v2 eBPF `HASH_OF_MAPS`**、双架构 Seccomp/Landlock/AppArmor 与在线沙箱 `reattach`。 |
| [`crates/stratabox-edge`](crates/stratabox-edge/src/lib.rs) | `stratabox-edge` | 节点守护进程：五维宿主机水位准入、原生 Prometheus `/metrics`（生命周期、L2 缓存、`ublk`/OverlayBD 块存储与 UFFD 按需缺页遥测）、`containerd-shim` 原子 `state.json` 热升级、冻结态 `openat2` 零唤醒文件 I/O、**L7 Time-Machine 防污染网关**（`knowledge_cutoff` & `blocked_repos`）、`sandbox.fork(1..128)`、`max_concurrent_snapshots` 信号量与 HMAC 直传票据校验。 |
| [`crates/stratabox-control`](crates/stratabox-control/src/lib.rs) | `stratabox-control` | 集群控制面：带**嵌入式 SQLite WAL 直写持久化**的多级嵌套 `IAM`（`STRATABOX_IAM_DB_PATH`）、`Watcher`、Power-of-k `PlacementEngine`（`"gpu"`/`"mig"` 与 `cached_snapshots` 亲和）及零状态 `ApiServer`（$O(1)$ 零拷贝流 + **无状态通配符预览代理**）。 |
| [`crates/stratabox-daemon`](crates/stratabox-daemon/src/lib.rs) | `stratabox-daemon` | 组装根与双 CLI 二进制（`stratabox` 与 `stratabox-daemon`：**`ssh`**、`create`、`run`、`completion`、`cluster`、`control`、`edge`、`doctor`、`fleet`/`status`、`layer`、`ps`、`exec`、`rm`、`bench`）。 |
| [`deploy/firecracker-kernel`](deploy/firecracker-kernel/microvm.config) | `firecracker-kernel` | 源码树外可复现构建脚本（`build-vmlinux.sh`）与内核配置（`microvm.config`），产出 `15.75 MiB` `7.0.0-stratabox-microvm` 客机精简内核（`46` 个内建驱动、`0` 个 `.ko` 模块）。 |
| [`deploy/gcp-loadtest`](deploy/gcp-loadtest/README.md) | `gcp-loadtest` | 多节点 GCP Spot 嵌套虚拟化集群一键开通、制品与精简内核并发分发、2 秒粒度 Prometheus + `node_exporter` 监控及四后端突发风暴压测套件。 |
| [`integrations/harbor`](integrations/harbor/README.md) | `stratabox-harbor` | 面向 Harbor Framework 的零 Fork 环境后端插件（`stratabox_harbor:StrataBoxEnvironment`），支持全部四大后端及 GPU/MIG 分配。 |
| [`integrations/verl`](integrations/verl/README.md) | `stratabox-verl` | 官方 ByteDance `verl` / Ray / OpenRLHF / slime 分布式多轮 RL 适配器（`StrataBoxVerlTool`、`StrataBoxRolloutEnv`、`branch_trajectory` 基于 `sandbox.fork`、冻结态 `openat2` 零唤醒读奖励与 L7 防污染）。 |
| [`tests/e2e`](tests/e2e/) | `e2e` | 真实多节点集群全栈端到端测试套件，涵盖四大执行后端、HTTP 分层上传与清理、沙箱列举与 `ps`/`rm` CLI、`SyncStrataBoxClient` 事件循环内运行、批量文件与 upperdir diff、统一 `run_sandbox` 后端切换、`idle_auto_pause_ms` 自动暂停与透明唤醒、控制面 `SIGKILL` 零泄漏恢复及六类红队攻防验证。 |

---

## 系统环境要求与构建安装

### 系统与内核依赖

- **操作系统与硬件架构**：Linux **`x86_64` 或 `aarch64`**（Intel/AMD 服务器、NVIDIA Grace、AWS Graviton4 或 Apple Silicon Linux 虚拟机；推荐内核 `6.12+` 或 `7.0+`），需在具备 `CAP_SYS_ADMIN` / `root` 权限的宿主机环境运行真实挂载、命名空间、cgroup v2、Netlink 与 eBPF 操作。
- **内核特性**：原生文件后端 `erofs`、`overlayfs`、`openat2(2)`（`RESOLVE_IN_ROOT`）、`cgroups v2`（含 `memory`、`cpu`、`pids`、`cgroup.freeze`）、`/dev/fuse`、`AF_NETLINK (NETLINK_ROUTE)`、`bpf(2)`（全局 `connect4`/`connect6` + `udp4`/`udp6` over `BPF_MAP_TYPE_HASH_OF_MAPS`）、`PR_SCHED_CORE`、Landlock 以及 `/dev/kvm` + `/dev/vhost-vsock`。
- **用户态工具链**：
  - Rust `1.80+`（Edition 2021；推荐安装 `x86_64-unknown-linux-musl` 或 `aarch64-unknown-linux-musl` 目标与 `musl-tools` 以构建 100% 静态沙箱内代理）
  - Python `3.11+`
  - `erofs-utils`（提供 `mkfs.erofs`，建议 `1.7+` 以支持 `--blobdev` 与 `--chunksize`）与 `nftables`（`nft`）
  - 虚拟化、GPU 与安全可选组件：`firecracker`（`v1.18+`，用于 `MicroVm`）、`qemu-system-x86_64` / `qemu-system-aarch64`（用于 `FullVm`）、`sccache`（用于 `FnCall` `CompilerCachePool`）、`apparmor_parser`

### 内核与执行后端兼容性速查

| 后端 / 特性 | 最低要求 | 推荐配置 | 缺失时的行为说明 |
| :--- | :--- | :--- | :--- |
| **`FnCall` / `Container`** | Linux `x86_64` 或 `aarch64` + `root` / `CAP_SYS_ADMIN` + `overlayfs` + `cgroups v2` + `erofs-utils` | Linux `6.12+` / `7.0+`（无 `/dev/loop` 原生文件后端 `EROFS` + `openat2` 冻结态 I/O） | `PR_SCHED_CORE` 需 `5.14+`；Landlock / AppArmor 缺失或旧 ABI 时按宿主机支持级别自动协商 |
| **按需 256 KiB EROFS 与云分页** | `/dev/fuse` + `mkfs.erofs 1.7+`（`--blobdev`、`--chunksize`） | 同左 + SharedDir/3FS 或 AWS SigV4 S3 HTTP `Range` + 本地 NVMe（`85%->70%` L2 LRU 驱逐） | 单文件 `.erofs` 层不依赖 `/dev/fuse` 也可直接原生挂载 |
| **`MicroVm`（Firecracker）** | 宿主机 `/dev/kvm` + `firecracker v1.18+` + `vmlinux`（`x86_64`）/ `Image`（`aarch64`） | 定制 `15.75 MiB` `7.0.0-stratabox-microvm` 精简内核（[`deploy/firecracker-kernel/`](deploy/firecracker-kernel/build-vmlinux.sh)：内建 `VIRTIO_PMEM` DAX、`DAMON`、`VIRTIO_BALLOON` FPR） | 无 `/dev/kvm` 或未安装 `firecracker` 时不影响 `FnCall` / `Container` 使用 |
| **`FullVm`（QEMU/KVM）** | 宿主机 `/dev/kvm` + `/dev/vhost-vsock` + `qemu-system-{x86_64,aarch64}` | QEMU `8.2+`（`x86_64` `q35,accel=kvm`；`aarch64` `virt,gic-version=max,accel=kvm`） | 仅在请求 `backend="fullvm"` 时需要 |

### 编译与安装

从源码编译将在 `./target/release/stratabox`、`./target/release/stratabox-daemon` 生成发布二进制并附带静态 musl `stratabox-agent`（若需免编译直接将预编译二进制安装至 `PATH`，请参见 [快速开始](#快速开始)）：

```bash
# 1. 一键编译全套发布产物：同时构建 `stratabox`（短命令 CLI）、`stratabox-daemon`
#    以及零 glibc 依赖的 100% 静态 musl `stratabox-agent`（并自动执行静态 ELF 校验）
#    （首次构建需安装 musl 目标：rustup target add x86_64-unknown-linux-musl）
make build

#    等价的原生 Cargo 命令：
#      cargo build --locked --release -p stratabox-daemon
#      CC_x86_64_unknown_linux_musl=gcc cargo build --locked --release \
#        --target x86_64-unknown-linux-musl -p stratabox-agent

# 2. 1 秒完成宿主机健康体检（内核/cgroup v2、KVM、静态 musl 代理、Firecracker/jailer/vermagic、QEMU、Docker）
make doctor
# 或：./target/release/stratabox doctor

# 3. 从 PyPI 安装官方 Python SDK
pip install stratabox
# 或与同级目录 Harbor 集成一键联合可编辑安装：
# make install-harbor   # uv pip install -e ../stratabox-sdk-python -e ./integrations/harbor
```

如需运行全栈多节点端到端测试套件（`tests/e2e/`），请一并安装开发依赖（`pytest`、`pytest-asyncio`）：

```bash
pip install "stratabox[dev]"
# 或从同级本地仓库安装：
# pip install -e "../stratabox-sdk-python[dev]"
```

**Rust**、**Go** 与 **TypeScript/JavaScript** 客户端的安装与使用方式请参阅 [官方 SDK](#官方-sdk)。

---

## 快速开始

### 0. 安装预编译二进制（Linux x86_64 & aarch64）

一行命令安装并校验（SHA-256）预编译 `stratabox`、`stratabox-daemon` 与静态 musl `stratabox-agent`（root 用户默认安装至 `/usr/local/bin`，非 root 用户安装至 `~/.local/bin`；亦可从源码执行 `make build` 生成 `./target/release/stratabox`）：

```bash
curl -fsSL https://stratabox.github.io/install.sh | sh
stratabox doctor
```

> **Apple Silicon / macOS 用户提示**：StrataBox 依赖 Linux 6.12+ 内核原语（`erofs`、cgroups v2、eBPF、KVM）。可通过 **OrbStack**（`orb create ubuntu:noble stratabox`）或 **Lima**（`limactl start template://ubuntu-24.04`）启动 Ubuntu 24.04 Linux 虚拟机并在其中运行上述 `install.sh` 一键安装，或运行于 `docker run --privileged` Linux 容器内。

### 1. 启动本地集群或独立服务

使用 `stratabox-daemon cluster` 可在单机一键引导构建 `base:default` 只读 `EROFS` 基础镜像，并拉起无状态 `ControlPlane` 与多个真实 `Edge` 节点：

```bash
./target/release/stratabox-daemon cluster \
  --listen 127.0.0.1:18080 \
  --edges 2 \
  --include-tight-edge
```

在多进程或跨节点部署模式下，可将 `Edge` 节点守护进程与无状态 `ControlPlane` 独立启动，并通过共享存储目录（`--shared-3fs-dir`）同步分层镜像：

```bash
# 启动独立 Edge 计算节点
./target/release/stratabox-daemon edge \
  --edge-id edge-01 \
  --listen 127.0.0.1:19001 \
  --shared-3fs-dir /var/tmp/stratabox-shared

# 启动独立无状态 ControlPlane 并注册种子节点
./target/release/stratabox-daemon control \
  --listen 127.0.0.1:18080 \
  --seed-edge http://127.0.0.1:19001
```

### 2. 导入 OCI/Docker 镜像与构建分层存储

`stratabox-daemon layer` 提供从外部容器生态离线导入、自定义目录打包以及基础层合并的完整工具链：

```bash
# 1. 将本地 Docker 镜像（亦支持 OCI Image Layout 目录或 docker save 导出的 .tar/.tar.gz/.tar.zst）
#    离线转换为 <= 3 GiB 自动合并的多设备 256 KiB 分块 EROFS 基础层（meta.erofs + data.blob）
./target/release/stratabox-daemon layer import-oci \
  --source docker:python:3.12-slim \
  --output-dir /var/tmp/stratabox-layers/python312 \
  --layer-id base/python:3.12-slim \
  --multi-device

# 2. 将本地工具链或代码工作区目录编译为 256 KiB 分块的不可变 EROFS 镜像层
#    （可选传入 --blobdev <path> 将元数据与数据块分离输出）
./target/release/stratabox-daemon layer build \
  --source ./my-toolkit-dir \
  --output /var/tmp/stratabox-layers/my-toolkit.erofs \
  --blobdev /var/tmp/stratabox-layers/my-toolkit.blob \
  --chunk-size 262144

# 3. 离线合并多个连续基础层（默认上限 3 GiB），完整保留 overlayfs whiteout 删除语义
./target/release/stratabox-daemon layer compact \
  --output-dir /var/tmp/stratabox-layers/compacted \
  --threshold-bytes 3221225472 \
  --layer base/l1=/var/tmp/stratabox-layers/layer1 \
  --layer base/l2=/var/tmp/stratabox-layers/layer2

# 4. 将本地目录、归档或 OCI/Docker 镜像直接导出为连续单文件 5 文件远端结构
#    （blobs/<slug>/{data.blob,blob_manifest.json} + layers/<slug>/{meta.erofs,layer_id.txt,layer_manifest.json}，
#    零 chunk_*.bin 碎片），规避单目录万文件限制并一键发布至 Hugging Face Hub 数据集或静态 HTTP Range 服务
./target/release/stratabox layer publish-dir \
  --source docker:python:3.12-slim \
  --layer-id swebench/base:ubuntu22 \
  --kind base \
  --out-remote-dir ./hf_export
hf upload-large-folder stratabox/swebench-verified-erofs ./hf_export --repo-type=dataset
```

### 3. Python SDK 同步调用与完整功能示例

独立维护的 Python SDK（[`stratabox/stratabox-sdk-python`](https://github.com/stratabox/stratabox-sdk-python)，包名 `stratabox`）同时提供异步客户端（`StrataBoxClient`）与开箱即用的同步客户端（`SyncStrataBoxClient`，内置独立后台守护事件循环线程，在已存在活跃 `asyncio` 循环的 Jupyter Notebook、TRL 与 OpenRLHF 中亦可安全调用），所有 `run_*` 与 `run_*_group` 接口均支持直接 `async with client.run_container(...) as sbx:` 免 `await` 写法。

#### 面向 Jupyter、TRL 与 OpenRLHF 的同步客户端（`SyncStrataBoxClient`）

```python
from stratabox import StrataBoxContainerRunArgs, SyncStrataBoxClient

with SyncStrataBoxClient(endpoint="http://127.0.0.1:18080", token="stratabox-root-token") as client:
    with client.run_container(StrataBoxContainerRunArgs(base_layer="base:default", memory_limit_mb=512)) as sbx:
        sbx.write_files({"/workspace/test.py": "print('sync ok')\n"})
        print(sbx.run_shell("python3 /workspace/test.py").stdout.strip())

    with client.run_container_group(StrataBoxContainerRunArgs(memory_limit_mb=256), count=4) as group:
        group.pause_all()
        group.resume_all()
```

<details>
<summary><strong>展开查看异步 Python SDK 完整全览脚本与 RL 批量编排 / 退避重试 / 回收指标说明</strong></summary>

独立维护的 Python SDK（[`stratabox/stratabox-sdk-python`](https://github.com/stratabox/stratabox-sdk-python)，包名 `stratabox`）所有 `run_*` 与 `run_*_group` 接口均支持直接 `async with client.run_container(...) as sbx:` 免 `await` 写法（同时完全向后兼容 `await` 与 `async with await`）：

```python
import asyncio
from stratabox import (
    LayerKind,
    QoSClass,
    StrataBoxClient,
    StrataBoxContainerRunArgs,
    StrataBoxFnCallArgs,
    StrataBoxSandboxRunArgs,
)


async def main() -> None:
    async with StrataBoxClient(
        endpoint="http://127.0.0.1:18080",
        token="stratabox-root-token",
        max_retries=4,                # 对 HTTP 429 / 503 执行带抖动指数退避重试（优先遵循 Retry-After）
        retry_base_delay=0.05,
        retry_max_delay=2.0,
        max_connections=1024,         # 面向 512+ 并发 Rollout 洪峰的高并发连接池上限
    ) as client:
        # 1. 毫秒级无状态 FnCall（命中容器化常驻 Python 暖进程池）
        fn = await client.run_fncall(
            StrataBoxFnCallArgs(
                language="python",
                code="print(6 * 7)",
                use_warm_python=True,
            )
        )
        print(f"FnCall stdout={fn.stdout.strip()} warm_hit={fn.warm_hit}")

        # 2. HTTP 不可变分层管理：直接将本地代码仓库目录上传编译为只读 EROFS 层
        if not await client.layer_exists("ws/my-repo:v1"):
            await client.upload_layer("ws/my-repo:v1", "./my-repo-dir", kind=LayerKind.WORKSPACE)
        layers = await client.list_layers(prefix="ws/my-repo")
        print("可用镜像层:", [l.layer_id for l in layers])

        # 3. 有状态 Container：直接 `async with`、统一 `base_layer`、`idle_auto_pause_ms`、
        #    批量写文件 / upperdir 差异检测、热更新防火墙与脱敏固化
        ctr_args = StrataBoxContainerRunArgs(
            base_layer="base:default",
            workspace_layers=["ws/my-repo:v1"],
            memory_limit_mb=1024,
            cpu_cores_limit=2,
            qos_class=QoSClass.LS,
            idle_auto_pause_ms=30_000,    # 闲置 30 秒由 Rust edge 自动暂停回收内存，下一次请求自动唤醒
            network_rules={"pypi": True, "npm": False},
        )
        async with client.run_container(ctr_args) as sandbox:
            res = await sandbox.run_shell("echo hello stratabox && python3 -V")
            print(res.stdout.strip())

            # 单次 RPC 批量写入多文件，或直接打包上传整个本地目录到沙箱内
            await sandbox.write_files({
                "/workspace/a.py": "print('a')\n",
                "/workspace/sub/b.py": "print('b')\n",
            })
            await sandbox.upload_tar("./local-patch-dir", "/workspace/patches")

            # 精确审计 OverlayFS upperdir 文件变更（added / modified / deleted / opaque_dir）
            for entry in await sandbox.list_modified_files():
                print(f"{entry.change.value}: {entry.path} ({entry.size_bytes}B)")

            # 亦支持手动抢占暂停：PauseResult 区分真实 cgroup 物理回收量与 MADV_PAGEOUT 扫描虚拟地址量
            paused = await sandbox.pause()
            print(
                f"Paused: cgroup_reclaimed={paused.cgroup_reclaimed_bytes}B "
                f"advised_vma={paused.advised_vma_bytes}B"
            )
            resumed = await sandbox.run_shell("uname -srm")
            print("Auto-resumed container:", resumed.stdout.strip())

            # 进入评测判题阶段前原子收紧 cgroup eBPF / nftables 白名单，阻断外部包源访问
            await sandbox.update_network_rules({"pypi": False, "npm": False})

            # 剔除敏感构建临时文件后，将差异层固化为新的只读 EROFS 工作区层
            await sandbox.write_file("/tmp/build_secret.txt", "do_not_leak\n")
            packed = await sandbox.pack_diff(
                layer_id="ws/my-built-env:v1",
                scrub_paths=["/tmp/build_secret.txt"],
            )
            print("Packed EROFS layer:", packed.layer_id)

        # 4. RL 批量沙箱组（SandboxGroup）：免 `await` 上下文管理、受控并发与异常回滚
        async with client.run_container_group(
            ctr_args,
            count=8,                  # 亦可传入异构参数序列 `[args_0, args_1, ...]`
            concurrency=8,
            cleanup_on_error=True,    # 批次中任一沙箱创建失败时自动并发销毁已创建沙箱，零资源泄漏
        ) as group:
            await group.pause_all()
            await group.resume_all()

        # 5. 统一后端切换（`run_sandbox`）：同一份 `StrataBoxSandboxRunArgs` 与 `base_layer`
        #    一键切换 `container` / `microvm` / `fullvm`
        for backend in ("container", "microvm"):
            async with client.run_sandbox(
                StrataBoxSandboxRunArgs(
                    backend=backend,
                    base_layer="base:default",
                    memory_limit_mb=256,
                )
            ) as sbx:
                out = await sbx.run_shell("uname -s")
                print(f"{sbx.backend.value}: {out.stdout.strip()}")

        # 6. 集群沙箱列表、按项目一键清理与分层删除
        active = await client.list_sandboxes(project_id="proj-rl-run-1")
        if active:
            stopped = await client.stop_project_sandboxes("proj-rl-run-1")
            print("已清理项目沙箱:", stopped.stopped_ids)
        await client.delete_layer("ws/my-repo:v1")


if __name__ == "__main__":
    asyncio.run(main())
```

#### RL 批量编排、自动闲置暂停、退避重试与内存回收指标说明（`stratabox`）

- **批量沙箱组管理（`SandboxGroup`）**：`client.run_container_group(...)`、`client.run_microvm_group(...)`、`client.run_vm_group(...)` 与 `client.run_sandbox_group(...)` 同时支持同构批量创建 `(args, count=G)` 与异构任务列表 `[args_0, args_1, ...]`，通过 `concurrency` 限制在途并发并严格保持 `[0..G)` 返回顺序。`SandboxGroup` 继承自 `list[Sandbox]`，支持直接 `async with client.run_*_group(...) as group:` 自动清理、`pause_all()`、`resume_all()`、`stop_all()`，并在 `cleanup_on_error=True` 时对部分失败批次自动回滚销毁已创建沙箱。
- **自动闲置暂停（`idle_auto_pause_ms`）**：在任意后端运行参数中指定 `idle_auto_pause_ms` 后，Rust `stratabox-edge` 会在沙箱无在途请求达到阈值时自动冻结并回收内存；后续 Shell、文件、流式或 HTTP 请求到达时无缝自动恢复。
- **`503` / `429` 指数退避与高并发连接池**：`StrataBoxClient` 默认配置 `httpx.Limits(max_connections=1024, max_keepalive_connections=256)`，对 `retry_statuses=(429, 503)`（优先解析 `Retry-After` 头，否则按 `max_retries=4`、`retry_base_delay=0.05`、`retry_max_delay=2.0` 执行等抖动指数退避）以及创建/幂等请求的瞬时连接池抖动自动透明重试。
- **精确抢占暂停指标（`PauseResult`）**：`PauseResult` 将真实物理内存下降量记录于 `reclaimed_bytes` 与 `cgroup_reclaimed_bytes`（精确等于 cgroup v2 `memory.current` 或 VMM RSS 差值，彻底消除共享 `libc` 只读 VMA 导致的虚高统计），并通过 `advised_vma_bytes` 独立暴露 `process_madvise(MADV_PAGEOUT)` 扫描的虚拟地址字节数。

</details>

### 4. 使用短命令 CLI 进行宿主机体检与实时集群运维（`stratabox`）

`./target/release/stratabox`（推荐短命令）与 `./target/release/stratabox-daemon` 共享完整运维子命令，默认连接 `--endpoint http://127.0.0.1:18080`（`STRATABOX_ENDPOINT`）与 `--token stratabox-root-token`（`STRATABOX_TOKEN`）：

```bash
# 1 秒非破坏性宿主机环境体检（内核/cgroup v2、/dev/kvm、静态 musl 代理、Firecracker/jailer/vermagic、QEMU、残留检查）
./target/release/stratabox doctor

# 实时查看集群 Edge 节点水位、沙箱计数、自动暂停回收量与 FnCall 池状态（别名：`stratabox status`，支持 --json）
./target/release/stratabox fleet

# 直接创建沙箱，或运行一次性命令 / 实时交互会话 (-i) / 后台分离 (-d) / 免守护进程本地直跑 (--local)
./target/release/stratabox create -b container --base-layer base:default -w ws/my-repo:v1 -m 1024
./target/release/stratabox run --rm --base-layer base:default -w ws/my-repo:v1 pytest -q
./target/release/stratabox run --rm -i --base-layer base:default /bin/sh
./target/release/stratabox run --local --rm echo "daemonless local edge"

# 查看运行中沙箱列表（支持 --project-id、--state、--backend、-a/--all 与 --json 输出）
./target/release/stratabox ps --project-id proj-rl-run-1

# 打开交互式全双工 WebSocket PTY / SSH 终端（支持 -e/--env 环境变量注入与 TIOCGWINSZ 自适应窗口调整）
./target/release/stratabox ssh -e DEBUG=1 stratabox-edge-01-ctr-0123456789abcdef

# 暂停、恢复、查看详情、并行分叉与 VM 快照模板管理
./target/release/stratabox pause stratabox-edge-01-ctr-0123456789abcdef
./target/release/stratabox resume stratabox-edge-01-ctr-0123456789abcdef
./target/release/stratabox fork -n 4 stratabox-edge-01-ctr-0123456789abcdef
./target/release/stratabox snapshot ls

# 在运行中（或自动唤醒的）沙箱内执行命令并原样透传退出码
./target/release/stratabox exec stratabox-edge-01-ctr-0123456789abcdef --cwd /workspace -- pytest -q

# 查看或清理集群已注册的只读 EROFS 分层镜像
./target/release/stratabox layer ls
./target/release/stratabox layer rm ws/my-repo:v1

# 按 ID 停止指定沙箱（-f 忽略已销毁的 404）或一键清场整个 IAM 项目释放配额
./target/release/stratabox rm -f stratabox-edge-01-ctr-0123456789abcdef
./target/release/stratabox rm --project-id proj-rl-run-1

# 启用静态参数 + 集群实时资源 ID 动态补全（支持 bash、zsh、fish、powershell）
source <(./target/release/stratabox completion bash)
```

---

## 实战示例

完整可运行的端到端示例统一收录于 [`examples/`](examples/README_CN.md) 目录——所有脚本在未配置 `--endpoint` / `STRATABOX_ENDPOINT` 时均默认自动拉起临时多节点本地集群并在退出时彻底清理：

| 示例目录 | 实战主题 | 快速运行命令 |
| :--- | :--- | :--- |
| **[`examples/01_quickstart/`](examples/01_quickstart/README_CN.md)** | `stratabox` 异步（`StrataBoxClient`）与同步（`SyncStrataBoxClient` / `SyncSandboxGroup`）核心能力实战，涵盖预热 `FnCall`、HTTP 直传 `EROFS` 分层、`--microvm` 后端切换、`write_files` / `upload_tar` / `list_modified_files()`、`idle_auto_pause_ms` 自动冻结与集群清场 | `python3 examples/01_quickstart/quickstart_async.py`<br/>`python3 examples/01_quickstart/quickstart_sync.py` |
| **[`examples/02_multiturn_swe_rl/`](examples/02_multiturn_swe_rl/README_CN.md)** | 端到端多轮 SWE Agentic RL（Action-Masked GRPO + PEFT LoRA）、`FnCall` → 隔离 `TOOLKIT` 两级防作弊验证漏斗、`update_network_rules` 断网锁死、`TrajectoryWAL` 落盘及 HuggingFace TRL 同步奖励回调。已在 A100 上完成 160 步 `Qwen2.5-7B-Instruct` 实测（完整修复率 `10.0%` → `60.0%`、`1,280/1,280` 次自动冻结、`4.10 ms` `FnCall`） | `python3 examples/02_multiturn_swe_rl/train_grpo.py --mode dry-run --steps 3 --group-size 2`<br/>`python3 examples/02_multiturn_swe_rl/trl_sync_reward.py` |
| **[`examples/03_heterogeneous_4backend_rl/`](examples/03_heterogeneous_4backend_rl/README_CN.md)** | 高并发四后端异构波次 Clipped Grouped-GRPO（`--edges 3` 单波并发调度 `36` 个有状态沙箱 + `12` 个 `fncall`），融合跨层语法预检与 `idle_auto_pause_ms` 内存回收 | `python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2` |
| **[`examples/04_harbor_4backend_rl/`](examples/04_harbor_4backend_rl/README_CN.md)** | 零 Fork Harbor 框架（`stratabox_harbor:StrataBoxEnvironment` + `Verifier.verify()`）高并发四后端 RL 波次与标准 Harbor 任务导出 | `python3 examples/04_harbor_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2` |
| **[`examples/05_frontier_27b_dapo_rl/`](examples/05_frontier_27b_dapo_rl/README_CN.md)** | Frontier 27B 三轮现场自修复 + Dr.GRPO / DAPO 四后端 RL，驱动 2-Cycle `idle_auto_pause_ms`（累计回收 `92.02 GiB` 内存）与 `Avg@4` / `Pass@4` 评测 | `python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --mode dry-run --waves 1 --group-size 3 --eval-k 2` |

完整学习路径（纯 CPU dry-run 验证 → 单卡 GPU GRPO 训练 → TRL 对接）与实测遥测指标请参阅 [`examples/README_CN.md`](examples/README_CN.md)。

---

## 测试矩阵与可复现基准测试

### 多节点 GCP Spot 集群大规模突发压测

[`deploy/gcp-loadtest/`](deploy/gcp-loadtest/README.md) 提供多节点 GCP Spot 嵌套虚拟化集群自动化部署（`4 × n2-standard-32` 本地 NVMe 或 `10 × n2-standard-16` 横向扩容）、定制 `15.75 MiB` `7.0.0-stratabox-microvm` 精简内核构建分发（[`deploy/firecracker-kernel/`](deploy/firecracker-kernel/build-vmlinux.sh)）、2 秒粒度 Prometheus + `node_exporter` 指标抓取，以及覆盖 `FnCall`、`Container`、`MicroVm`、`FullVm` 四大后端的阶梯突发风暴压测套件（完整实验方法与阶梯数据表详见 [`docs/gcp_loadtest_report.md`](docs/gcp_loadtest_report.md)）：

```bash
# 可选：源码树外可复现构建 15.75 MiB 精简 Firecracker 客机内核（46 个内建驱动，0 个 .ko 模块）
./deploy/firecracker-kernel/build-vmlinux.sh --install

# 一键开通 GCP Spot 嵌套虚拟化集群、分发二进制与精简内核、执行突发压测并清场销毁
cd deploy/gcp-loadtest
cp config.env.example config.env          # 填写 GCP_PROJECT（可按需调整 EDGE_COUNT / EDGE_MACHINE_TYPE）
./01-provision-gcp.sh
./02-build-and-deploy.sh
./03-run-loadtest.sh --profile smoke      # 或 --profile medium / max（自动拉回 results/<run_id>/report.md）
./99-teardown-gcp.sh -y
```

### 单元、内核机制与端到端红队测试

```bash
# 运行全部 Rust 工作区单元与 Linux 内核集成测试
# （覆盖 FUSE 按需 EROFS、CoW 块快照、静态 musl 代理、OCI 导入、virtio-pmem DAX、DAMON、eBPF、AppArmor/Landlock v8 等）
cargo test --locked --workspace

# 运行真实多进程集群全栈 E2E 测试（含控制面 SIGKILL 强杀恢复与六大防奖励黑客红队攻防测试）
# 需先从 stratabox/stratabox-sdk-python 安装 `stratabox[dev]`
pytest -v tests/e2e/

# 各语言 SDK 的单元测试、Mock HTTP 测试与实时集群集成测试位于对应独立仓库：
#   stratabox-sdk-rust:   cargo test  (&& cargo test --test live_cluster -- --ignored)
#   stratabox-sdk-python: pytest -v tests
#   stratabox-sdk-go:     go test -race -v ./...
#   stratabox-sdk-js:     npm test    (&& npm run test:live)
```

### 单机功能与消融微基准运行器（`stratabox-daemon bench`）

在无需开通云虚拟机的本地开发场景下，`stratabox-daemon bench` 可直接验证 256 KiB `/dev/fuse` EROFS 按需分页（本地 `meta.erofs` 零远端读取 `stat()`）、`Base + Workspace + Toolkit` 挂载去重、共享页缓存 PSS 与 `pause()` 内存回收，以及 `SCHED_IDLE + PR_SCHED_CORE` SMT 核调度机制：

```bash
./target/release/stratabox-daemon bench \
  --output /var/tmp/stratabox-bench.md \
  --json-out /var/tmp/stratabox-bench.json
```

---

## 工程范围与生产架构说明

StrataBox 可在单机 `x86_64` / `aarch64` 裸金属工作站与多节点集群上零外部中间件依赖开箱即用，同时完整内置面向云原生与百节点集群的核心存储、控制面与热升级能力：

- **云与共享存储栈（`3FS` / `hf://` / S3 HTTP `Range` + `85%->70%` L2 驱逐器）**：同时支持共享 POSIX/RDMA 目录（`--shared-3fs-dir`）、零配置免凭证 Hugging Face 数据集直连（`STRATABOX_REMOTE_URI="hf://datasets/<org>/<repo>"` + `HF_ENDPOINT`，配套 `stratabox layer publish-dir` 连续 5 文件 `data.blob` 零碎片导出）、通用 `http(s)://` 静态网关与原生 AWS SigV4 **S3 HTTP `Range: bytes=offset-end`（`206 Partial Content`）**（`STRATABOX_S3_*`）256 KiB 按需分块拉取，配合 singleflight **Auto OCI-to-EROFS 远程自动缓存转换**、`meta.erofs` 元数据分离预取、`/dev/fuse`（`fuse.stratabox`）按需分页，以及带引用计数钉住保护的 **`85% -> 70%` 高低水位 L2 LRU 驱逐器**（`L2ChunkEvictor`）。跨节点虚拟机快照（`SEEK_DATA`/`SEEK_HOLE` 256 KiB 稀疏分块）支持冷节点第 1 个克隆经 **`UFFD`** 按需缺页毫秒级启动、后台异步物化稀疏 `vm.mem`，第 2..N 个克隆自动切换 **`file`（`MAP_PRIVATE`）** 共享宿主机页缓存。虚拟机可写 CoW 磁盘采用原生 **OverlayBD（`ZFile` + `LSM-Tree` + WAL `ActiveRwLayer`）+ `ublk`（`io_uring` / `LoopFuse`）** 驱动，并在 Edge `/metrics` 原生导出 L2 分块缓存、`ublk`/OverlayBD 块存储（`stratabox_storage_block_*`、`stratabox_storage_overlaybd_*`）与 UFFD 按需缺页（`stratabox_uffd_*`）全套指标。
- **零状态数据面、嵌入式 SQLite WAL `IAM` 与 Direct-Edge 直传**：`ApiServer`、`Watcher` 与 `PlacementEngine` 保持零每沙箱状态（`resting_sandbox_state_len() == 0`），以 $O(1)$ 内存流式转发 `/files/raw` 与 `/files/tar_stream`、签发短时效 **Direct-Edge HMAC-SHA256 直传票据**（`x-stratabox-transfer-ticket`），并以 $O(1)$ 路由通配符子域名预览请求（`https://{port}-{sandbox_id}.{preview_domain}`）。`IamService` 结合 $O(1)$ SHA-256 `DashMap` 热路径鉴权与**嵌入式 SQLite WAL 直写持久化**（`STRATABOX_IAM_DB_PATH`，默认 `{state_dir}/iam.sqlite3`）；面向跨可用区多活双写控制面可进一步扩展接入共享 PostgreSQL HA。
- **双架构（`x86_64` + `aarch64`）、全局 eBPF 与 `EdgeDaemon` 零停机热升级**：原生支持 `x86_64` 与 `aarch64`（Grace / Graviton4 / Apple Silicon Linux VM），采用纯 Rust `AF_NETLINK` + **单节点全局一对 cgroup v2 eBPF 程序**（`connect4`/`connect6` + `udp4`/`udp6` over `BPF_MAP_TYPE_HASH_OF_MAPS`，零每沙箱 `BPF_PROG_LOAD`），并支持 `containerd-shim` 风格在线沙箱热升级重接（`preserve_sandboxes_on_shutdown` + `recover_on_startup` 基于原子 `state.json`）。

---

## 文档索引

- [StrataBox 官方网站](https://stratabox.github.io/) — 交互式三层架构演示、四大执行后端对比与实测基准总览
- [`examples/README_CN.md`](examples/README_CN.md) — 可运行的快速上手（`stratabox` 异步/同步）、多轮 SWE RL、高并发四后端原生与 Harbor RL、以及 Frontier 27B 三轮 DAPO 实战示例索引
- [`integrations/harbor/README.md`](integrations/harbor/README.md) — Harbor Framework 零 Fork 环境后端插件安装与四大执行后端使用指南
- [`integrations/verl/README.md`](integrations/verl/README.md) — 官方 ByteDance `verl` / Ray / OpenRLHF / slime 分布式多轮 RL 适配器（`stratabox-verl`、`branch_trajectory` 基于 `sandbox.fork` 与 L7 防污染）
- [`docs/paper_spec.md`](docs/paper_spec.md) — `arXiv:2609.22978` 架构机制拆解、生产规模参数与复现验收规范
- [`docs/architecture.md`](docs/architecture.md) — 宿主机内核与虚拟化要求、工作区 Crate 架构、REST 路由契约与二进制 RPC 帧协议
- [`docs/env_report.md`](docs/env_report.md) — Linux 宿主机内核与运行时能力参考（Namespaces、EROFS/OverlayFS、cgroups v2、LSM/Seccomp/Landlock、KVM 及基准硬件配置）
- [`docs/firecracker_notes.md`](docs/firecracker_notes.md) — Firecracker `v1.18+` 内核直启、协议与 `vsock` UDS 套接字实现说明及快照恢复
- [`docs/ops/README.md`](docs/ops/README.md) — 生产集群拓扑、宿主机安全初始化、存储生命周期、可观测性与 Kubernetes 部署运维手册
- [`docs/gcp_loadtest_report.md`](docs/gcp_loadtest_report.md) — 10 节点 GCP Spot 多机集群横向扩容与突发风暴压测报告（`56,104 QPS` `FnCall`、`40,000` 在线容器、`4,535` 克隆微虚拟机、`1,600` 全功能虚拟机；复现套件位于 [`deploy/gcp-loadtest/`](deploy/gcp-loadtest/README.md)）
- [`docs/gcp_hf_rl_replay_report.md`](docs/gcp_hf_rl_replay_report.md) — 面向 9 大 Hugging Face 真实 RL 数据集与 24 个 Docker Hub OCI -> EROFS 镜像的多轨道轨迹回放基准报告（`1,127 QPS` `FnCall` 代码评测、`1,024` 并发 `SWE-smith` 容器单实例 `42.0 MiB` 物理内存、`160/160` 零唤醒 `SYS_openat2` 冻结容器补丁读取、`3.12%` 256 KiB `EROFS+FUSE` 稀疏按需读取、`400` 克隆微虚拟机及 `live-kbench` `FullVm` 内核崩溃隔离；复现套件位于 [`deploy/gcp-hf-replay/`](deploy/gcp-hf-replay/README.md)）
- [`CONTRIBUTING.md`](CONTRIBUTING.md) 与 [`SECURITY.md`](SECURITY.md) — 贡献指南、测试验证命令与安全漏洞披露策略

---

## 论文引用

如果 StrataBox 的架构实现或评测工具对您的系统研究与智能体训练基础设施有所助益，欢迎引用启发本项目架构设计的原始技术报告：

```bibtex
@techreport{huang2026dsec,
  title       = {DeepSeek Elastic Compute (DSec): A Sandbox Infrastructure for Effective Agentic Training at Scale},
  author      = {Huang, Jialiang and Tang, Hongxuan and Chen, Jingchang and Liu, Yuxuan and Chen, Yixiao and Cheng, Yuan and Tao, Yi and Zhou, Jingli and Chen, Yupeng and Chen, Haoyu and others},
  institution = {DeepSeek-AI and Tsinghua University},
  year        = {2026},
  number      = {arXiv:2609.22978},
  url         = {https://arxiv.org/abs/2609.22978}
}
```

---

## 开源许可

本项目采用双许可证授权，您可根据需要任选其一：

- **MIT License**（详见 [`LICENSE-MIT`](LICENSE-MIT)）
- **Apache License, Version 2.0**（详见 [`LICENSE-APACHE`](LICENSE-APACHE)）

除非您明确声明其他许可条款，否则向本仓库提交的任何代码或文档贡献均默认按上述 `MIT OR Apache-2.0` 双许可条款授权，不附加额外限制条件。
