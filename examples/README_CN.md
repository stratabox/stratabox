# StrataBox 实战示例与 RL 教程索引

**开箱即用的端到端实战教程，系统涵盖 StrataBox Python SDK（`stratabox`）、可组合只读 `EROFS` 分层、自动空闲内存回收、Firecracker 微虚拟机、QEMU 全系统虚拟机、多轮 SWE Agentic RL（GRPO + TRL）、高并发 36 沙箱 / `batch=48` 四后端 Clipped Grouped-GRPO、标准 Harbor 框架集成，以及面向 27B+ 强基座的三轮现场自修复 + Dr.GRPO / DAPO RL。**

[English](README.md) | [简体中文](README_CN.md) | [返回 StrataBox 主文档](../README_CN.md)

---

## 示例总览

本目录下的所有脚本均默认支持**零配置自包含模式**：不传 `--endpoint` / `STRATABOX_ENDPOINT` 时，脚本会自动定位 `./target/release/stratabox-daemon`（或 `PATH` / `STRATABOX_DAEMON_BIN`），通过 `stratabox.local_cluster()` 拉起临时本地多节点 StrataBox 集群跑完全流程，并在退出时干净清理所有子进程、挂载点与临时目录。

| 示例目录 | 演示的 StrataBox 核心能力 | 运行前置条件 | 运行命令 |
| :--- | :--- | :--- | :--- |
| **[`01_quickstart/`](01_quickstart/README_CN.md)**<br/>快速上手与 DX 能力实战 | • `< 5 ms` 无状态 `FnCall` 常驻 Python 暖池（`use_warm_python=True`）<br/>• HTTP 直传只读 `EROFS` 层全生命周期（`upload_layer` / `layer_exists` / `list_layers` / `delete_layer`）<br/>• 统一 `StrataBoxSandboxRunArgs` 与免双层 `await` 的 `async with client.run_sandbox(...)`<br/>• 单参数切换后端（`Container` ↔ `MicroVM`，`--microvm`）<br/>• `write_files` + `upload_tar` 批量注入与 OverlayFS `list_modified_files()` 真实审计<br/>• `idle_auto_pause_ms` 自动冻结回收与透明无感唤醒<br/>• 集群视图 `list_sandboxes` 与项目级一键清场 `stop_project_sandboxes`<br/>• 兼容运行中事件循环的 `SyncStrataBoxClient`、`SyncSandbox` 与 `SyncSandboxGroup` | 已编译 `stratabox-daemon` 与 `stratabox-agent` + 安装 `stratabox`（`httpx`）<br/>*（可选：`--microvm` 需要 `/dev/kvm` 与 `firecracker`）* | `python3 examples/01_quickstart/quickstart_async.py`<br/>`python3 examples/01_quickstart/quickstart_async.py --microvm`<br/>`python3 examples/01_quickstart/quickstart_sync.py` |
| **[`02_multiturn_swe_rl/`](02_multiturn_swe_rl/README_CN.md)**<br/>多轮 SWE Agentic RL 实战 | • 14 个 SWE 修 Bug 仓库（10 训练 + 4 未见留出）与只读 `TOOLKIT` 隐藏判题层<br/>• 并发 `SandboxGroup` Rollout + 推理间隙 `idle_auto_pause_ms` 自动省内存<br/>• Turn-1 `<bash>` 源码探索（`session_id` / `timeout` / `max_output_bytes` / `idempotency_key`）<br/>• 两级防作弊验证漏斗：`FnCall` 预热 AST 语法门禁 → `write_files` → `update_network_rules` eBPF/nftables 断网锁死 → `python3 -I` 隔离验证 → `list_modified_files()` 文件改动审计<br/>• 每步 `fsync` 抗崩溃 `TrajectoryWAL`（`trajectories.jsonl` + `step_metrics.jsonl`）<br/>• Action-Masked 多轮 GRPO（PyTorch + PEFT LoRA）与 HuggingFace TRL `SyncStrataBoxClient` 同步回调 | 纯 CPU dry-run 与 TRL 自测：仅需 `stratabox`（零 GPU 依赖）<br/>`--mode local-gpu`：需 `torch`、`transformers`、`peft`、`accelerate`、`bitsandbytes` | `python3 examples/02_multiturn_swe_rl/train_grpo.py --mode dry-run --steps 3 --group-size 2`<br/>`python3 examples/02_multiturn_swe_rl/train_grpo.py --mode local-gpu --model Qwen/Qwen3.5-9B --steps 160 --group-size 4`<br/>`python3 examples/02_multiturn_swe_rl/trl_sync_reward.py` |
| **[`03_heterogeneous_4backend_rl/`](03_heterogeneous_4backend_rl/README_CN.md)**<br/>高并发四后端原生 RL | • 16 题四级异构题库（每层 3 训练 + 1 留出），统一路由至 **`fncall`**、**`container`**、**`microvm`**（Firecracker KVM）与 **`fullvm`**（QEMU KVM `q35`）<br/>• **高并发 3 节点 / 36 沙箱 / `batch=48` 波次架构**：`stratabox.local_cluster(edges=3)` 单波并发调度全部 12 道训练题 × `G=4`（`36` 个有状态活沙箱 + `12` 个 `fncall`），配合自动减半防 OOM 的批量 GPU 解码<br/>• **Clipped Grouped-GRPO**：按题组 G-way 优势归一化、`ppo_epochs=2`、`clip_eps=0.2`、`mini_batch_size=16`、`micro_bs=1`、`kl_beta=0.04`、余弦波次学习率（针对 **`Qwen/Qwen3.5-9B`** 标定）<br/>• 全域 `FnCall` 语法预筛、同步 `idle_auto_pause_ms` 内存回收、`ExecResult.auto_resume_ms` 精准遥测、`--oracle-preflight`、`--backends` 子集筛选与 `fsync` `TrajectoryWAL`（`wave_metrics.jsonl`） | 纯 CPU dry-run 与预检：仅需 `stratabox`<br/>*（跑 `microvm`/`fullvm` 需 `/dev/kvm`、`firecracker`、`qemu-system-x86_64`，否则可传 `--backends fncall,container`）*<br/>`--mode local-gpu`：需 `torch`、`transformers`、`peft`、`accelerate`、`bitsandbytes` | `python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2`<br/>`python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --oracle-preflight`<br/>`python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode local-gpu --model Qwen/Qwen3.5-9B --waves 6 --group-size 4 --edges 3 --code-max-tokens 1024 --max-len 2048` |
| **[`04_harbor_4backend_rl/`](04_harbor_4backend_rl/README_CN.md)**<br/>高并发四后端 Harbor RL | • 复用同一套 16 题四级题库，一键导出标准 Harbor 任务目录（`task.toml`、`instruction.md`、`solution/solve.sh`、`tests/test.sh` 与严格数值 `reward.json`）<br/>• 零 Fork **高并发 36 Harbor 环境 / `batch=48` 波次**：通过 `EnvironmentFactory.create_environment_from_import_path("stratabox_harbor:StrataBoxEnvironment")` + 真实 `Verifier.verify()` + `download_file()` 一致性校验在 `--edges 3` 上驱动全四后端<br/>• 开箱即用的四后端 `harbor run -p ... -a oracle -e stratabox_harbor:StrataBoxEnvironment` CLI 演示<br/>• 统一支持 `--mode dry-run`、`--oracle-preflight` 与 `--mode local-gpu` Clipped Grouped-GRPO（`Qwen/Qwen3.5-9B`）及 `TrajectoryWAL` | `stratabox` + `stratabox-harbor`（`integrations/harbor`）<br/>*（可选：`/dev/kvm`、`firecracker`、`qemu-system-x86_64`，或 `--backends fncall,container`）*<br/>`--mode local-gpu`：需 `torch`、`transformers`、`peft`、`accelerate`、`bitsandbytes` | `python3 examples/04_harbor_4backend_rl/harbor_tasks.py --export-dir /tmp/stratabox-harbor-tasks`<br/>`harbor run -p /tmp/stratabox-harbor-tasks/fn-weighted-schedule -a oracle -e stratabox_harbor:StrataBoxEnvironment --ek backend=fncall`<br/>`python3 examples/04_harbor_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2`<br/>`python3 examples/04_harbor_4backend_rl/train_grpo.py --oracle-preflight`<br/>`python3 examples/04_harbor_4backend_rl/train_grpo.py --mode local-gpu --model Qwen/Qwen3.5-9B --waves 6 --group-size 4 --edges 3 --code-max-tokens 1024 --max-len 2048` |
| **[`05_frontier_27b_dapo_rl/`](05_frontier_27b_dapo_rl/README_CN.md)**<br/>Frontier 27B 三轮自修复 + Dr.GRPO / DAPO | • 12 道 Frontier 27B 高难四后端题库（8 训练 + 4 留出：MVCC+SSI、Raft Fig. 2/8、B+ 树、分段 CRC32 WAL、Firecracker 安全加固、QEMU Linux VIP 策略路由与 `tmpfs`/`SIGHUP` UDS 运维）<br/>• **真正 3-Turn 现场自修复** 驱动 36 并发有状态沙箱 **2-Cycle `idle_auto_pause_ms`**（`batch=48`、全集群 `948` 次自动休眠、**`92.023 GiB`** 内存回收）<br/>• **Dr.GRPO + DAPO**：去 `/std` 的 `r - mean(r)`、mini-batch 全局 token 归一化、Clip-Higher `[0.80, 1.28]`、正锚定动态组过滤（跳过全解与全 0 组）、结果主导防作弊奖励及低方差 **`Avg@4` / `Pass@4`** + Greedy 评测 | 纯 CPU dry-run 与预检：仅需 `stratabox`<br/>*（跑 `microvm`/`fullvm` 需 `/dev/kvm`、`firecracker`、`qemu-system-x86_64`，否则可传 `--backends fncall,container`）*<br/>`--mode local-gpu`：需 `torch`、`transformers`、`peft`、`accelerate`、`bitsandbytes` | `python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --mode dry-run --waves 1 --group-size 3 --eval-k 2`<br/>`python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --oracle-preflight`<br/>`python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --mode local-gpu --model Qwen/Qwen3.8-27B --waves 6 --group-size 6 --eval-k 4 --edges 3 --code-max-tokens 1536 --max-len 3584` |

---

## 官方 Hugging Face `hf://` EROFS 数据集打包与冷启动验证脚本

`examples/` 目录同时维护全部 5 套官方 Hugging Face EROFS 公开数据集（总计 `2,675` 个任务、`3,878` 个 5 文件连续层）的可复现打包脚本与实网 `hf://` HTTP Range 冷启动演示：

| 公开 HF EROFS 仓库 | 任务数 | 逻辑 -> EROFS 体积 | 冷启带宽节省 | 打包脚本 | `hf://` 冷启动演示 |
| :--- | ---: | :---: | :---: | :--- | :--- |
| [`stratabox/swebench-verified-erofs`](https://huggingface.co/datasets/stratabox/swebench-verified-erofs) | **500** | `1,278.6 -> 105.5 GiB`（`12.12x`） | `99.64%`（`50` 沙箱） | [`swebench_pack_3layer.py`](swebench_pack_3layer.py) | [`swebench_50_boot_demo.py`](swebench_50_boot_demo.py) |
| [`stratabox/swebench-multilingual-erofs`](https://huggingface.co/datasets/stratabox/swebench-multilingual-erofs) | **300** | `481.7 -> 457.2 GiB`（`1.05x`） | `98.10%`（`32` 沙箱） | [`swebench_multilingual_pack.py`](swebench_multilingual_pack.py) | [`swebench_multilingual_boot_demo.py`](swebench_multilingual_boot_demo.py) |
| [`stratabox/swebench-pro-erofs`](https://huggingface.co/datasets/stratabox/swebench-pro-erofs) | **731** | `2,078.4 -> 2,072.2 GiB`（`1.003x`） | `98.86%`（`30` 沙箱） | [`swebench_pro_pack.py`](swebench_pro_pack.py) | [`swebench_pro_boot_demo.py`](swebench_pro_boot_demo.py) |
| [`stratabox/livecodebench-erofs`](https://huggingface.co/datasets/stratabox/livecodebench-erofs) | **1,055** | `1,409.5 -> 9.72 GiB`（`144.95x`） | `99.90%`（`50` 沙箱） | [`livecodebench_pack.py`](livecodebench_pack.py) | [`livecodebench_boot_demo.py`](livecodebench_boot_demo.py) |
| [`stratabox/terminal-bench-erofs`](https://huggingface.co/datasets/stratabox/terminal-bench-erofs) | **89** | `81.6 -> 80.0 GiB`（`1.02x`） | `99.08%`（`25` 沙箱） | [`terminal_bench_pack.py`](terminal_bench_pack.py) | [`terminal_bench_boot_demo.py`](terminal_bench_boot_demo.py) |

只需设置 `STRATABOX_REMOTE_URI="hf://datasets/stratabox/<repo>"`（国内网络可附带 `HF_ENDPOINT="https://hf-mirror.com"`）启动 `stratabox cluster --edges 1`，即可直接运行对应演示脚本。

---

## 运行前准备

在仓库根目录执行：

```bash
# 1. 一键编译发布版 `stratabox`、`stratabox-daemon` 与 100% 静态 musl `stratabox-agent`
make build

# 2. 从 PyPI 安装官方 Python SDK（`stratabox`）
pip install stratabox
# 若在同级目录检出了本地 SDK 仓库，可直接可编辑安装：
# pip install -e ../stratabox-sdk-python

# 3.（可选，运行 `04_harbor_4backend_rl/` 时需要）同虚拟环境安装 Harbor 集成插件
uv pip install -e ../stratabox-sdk-python -e ./integrations/harbor

# 4.（可选，仅运行 `train_grpo.py --mode local-gpu` 时需要）
pip install -U torch transformers peft accelerate bitsandbytes
```

> **宿主机要求**：Linux `x86_64`（推荐内核 `6.12+` / `7.0+`）并具备 `CAP_SYS_ADMIN` / `root` 权限，用于真实挂载 `EROFS`、`OverlayFS`、Namespaces、`cgroups v2` 与 eBPF 防火墙。运行 MicroVM 需 `/dev/kvm` 与 `firecracker`（`v1.18+`）；运行 FullVM 需 `/dev/kvm` 与 `qemu-system-x86_64`。

---

## 推荐学习路径

```mermaid
flowchart LR
    S1["第 1 步：掌握异步与同步 SDK<br/>01_quickstart/quickstart_async.py<br/>01_quickstart/quickstart_sync.py"]
    S2["第 2 步：多轮 SWE RL 与 TRL<br/>02_multiturn_swe_rl/train_grpo.py<br/>--mode dry-run &amp; trl_sync_reward.py"]
    S3["第 3 步：高并发四后端原生 RL<br/>03_heterogeneous_4backend_rl/train_grpo.py<br/>36 沙箱 · batch=48 · Qwen3.5-9B"]
    S4["第 4 步：高并发四后端 Harbor RL<br/>04_harbor_4backend_rl/harbor_tasks.py<br/>harbor run + 36 环境并发波次"]
    S5["第 5 步：Frontier 27B 三轮自修复 DAPO<br/>05_frontier_27b_dapo_rl/train_dapo.py<br/>2-Cycle 自动休眠 · Dr.GRPO + DAPO"]

    S1 --> S2 --> S3 --> S4 --> S5
```

### 第 1 步 · 快速上手异步与同步 SDK 原语（`01_quickstart/`）

先阅读 [`01_quickstart/README_CN.md`](01_quickstart/README_CN.md)，逐个体验 `stratabox` 的核心原语：

```bash
# 异步全流程体验（默认 Container 后端：FnCall、EROFS 分层、批量文件、自动冻结、项目清场）
python3 examples/01_quickstart/quickstart_async.py

# 同一套代码一键切换至 Firecracker KVM 微虚拟机后端
python3 examples/01_quickstart/quickstart_async.py --microvm

# 同步 SDK 体验（SyncStrataBoxClient、SyncSandboxGroup，以及在运行中事件循环内安全调用）
python3 examples/01_quickstart/quickstart_sync.py
```

### 第 2 步 · 跑通多轮 SWE Agentic RL 与 TRL 同步回调（`02_multiturn_swe_rl/`）

接着进入 [`02_multiturn_swe_rl/README_CN.md`](02_multiturn_swe_rl/README_CN.md)，先在纯 CPU 环境下 15 秒跑通闭环，再按需切换单卡 GPU 或对接 HuggingFace TRL：

```bash
# 纯 CPU 极速闭环验证（免 GPU / PyTorch）
python3 examples/02_multiturn_swe_rl/train_grpo.py --mode dry-run --steps 3 --group-size 2

# 单卡 GPU 真实 Action-Masked 多轮 GRPO 训练（默认 Qwen/Qwen3.5-9B）
python3 examples/02_multiturn_swe_rl/train_grpo.py \
  --mode local-gpu --model Qwen/Qwen3.5-9B --steps 160 --group-size 4

# 零事件循环冲突的 HuggingFace TRL 同步奖励回调自测
python3 examples/02_multiturn_swe_rl/trl_sync_reward.py
```

### 第 3 步 · 高并发 36 沙箱 / `batch=48` 四后端原生 RL（`03_heterogeneous_4backend_rl/`）

进入 [`03_heterogeneous_4backend_rl/README_CN.md`](03_heterogeneous_4backend_rl/README_CN.md)，在 3 节点集群上以波次并发调度 `fncall`、`container`、Firecracker `microvm` 与 QEMU `fullvm`（单波 `36` 个有状态活沙箱 + `12` 个无状态 `fncall` = `48` 条轨迹）并执行 Clipped Grouped-GRPO 更新：

```bash
# 纯 CPU 高并发四后端波次演练（覆盖全部四级后端 + FnCall 语法预检 + 自动休眠 + WAL）
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2

# 16 题四后端真机 Oracle 预检（缺陷基线 < 1.0、黄金解 == 1.0、KVM 隔离验证）
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --oracle-preflight

# 高并发 6 波 Clipped Grouped-GRPO — Qwen/Qwen3.5-9B BF16（A100-40GB，320 条 WAL 轨迹）
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \
  --mode local-gpu --model Qwen/Qwen3.5-9B \
  --waves 6 --group-size 4 --edges 3 --code-max-tokens 1024 --max-len 2048
```

### 第 4 步 · 标准 Harbor 框架高并发四后端评测与 RL（`04_harbor_4backend_rl/`）

进入 [`04_harbor_4backend_rl/README_CN.md`](04_harbor_4backend_rl/README_CN.md)，导出标准 Harbor 题库目录、直接运行 `harbor run` CLI，或通过 Harbor `EnvironmentFactory` 与 `Verifier.verify()` 单波并发驱动 `36` 个有状态 `StrataBoxEnvironment`：

```bash
# 导出全部 16 个标准 Harbor 任务目录并打印四后端 `harbor run` 命令
python3 examples/04_harbor_4backend_rl/harbor_tasks.py --export-dir /tmp/stratabox-harbor-tasks

# 使用官方 Harbor CLI 对接运行中的 StrataBox 集群（以 Tier 0 FnCall 为例）
harbor run \
  -p /tmp/stratabox-harbor-tasks/fn-weighted-schedule \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=fncall

# 高并发四后端 Harbor RL 纯 CPU 波次演练与 16/16 Oracle 预检
python3 examples/04_harbor_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2
python3 examples/04_harbor_4backend_rl/train_grpo.py --oracle-preflight

# 高并发 6 波 Harbor Clipped Grouped-GRPO（Qwen/Qwen3.5-9B BF16 · A100-40GB）
python3 examples/04_harbor_4backend_rl/train_grpo.py \
  --mode local-gpu --model Qwen/Qwen3.5-9B \
  --waves 6 --group-size 4 --edges 3 --code-max-tokens 1024 --max-len 2048
```

### 第 5 步 · Frontier 27B 三轮现场自修复 + Dr.GRPO / DAPO（`05_frontier_27b_dapo_rl/`）

进入 [`05_frontier_27b_dapo_rl/README_CN.md`](05_frontier_27b_dapo_rl/README_CN.md)，在面向 27B+ 强基座标定的 12 道高难题库（MVCC+SSI、Raft Fig. 2/8、B+ 树、分段 CRC32 WAL、Firecracker KVM 安全加固、QEMU Linux VIP 策略路由与 `tmpfs`/`SIGHUP` UDS 运维）上运行真正的 3-Turn 现场自修复（2-Cycle `idle_auto_pause_ms`，累计回收 **`92.023 GiB`** 内存）、Dr.GRPO + DAPO 策略更新与低方差 `Avg@4` / `Pass@4` 评测：

```bash
# 纯 CPU 三轮自修复演练（真机覆盖 Turn-3 救活、FnCall 语法预检、2-Cycle 自动休眠与 WAL）
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --mode dry-run --waves 1 --group-size 3 --eval-k 2

# 12/12 真机 Oracle + Turn-2 公开自测 + KVM 隔离预检
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --oracle-preflight

# 生产级 6 波 Dr.GRPO + DAPO — Qwen/Qwen3.8-27B BF16（96GB 显卡，408 条多轮 WAL 轨迹）
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \
  --mode local-gpu --model Qwen/Qwen3.8-27B \
  --waves 6 --group-size 6 --eval-k 4 --edges 3 \
  --code-max-tokens 1536 --max-len 3584 \
  --clip-eps-low 0.20 --clip-eps-high 0.28 --kl-beta 0.04 --lr-max 8e-6 --lr-min 2e-6
```

### 复用已运行的 StrataBox 集群

所有示例脚本都支持传入 `--endpoint` / `--token`（或环境变量 `STRATABOX_ENDPOINT` / `STRATABOX_TOKEN`）直接连接常驻的 `stratabox-daemon cluster` 或独立 `stratabox-daemon control`，跳过临时集群启动：

```bash
./target/release/stratabox-daemon cluster --listen 127.0.0.1:18080 --edges 3

export STRATABOX_ENDPOINT=http://127.0.0.1:18080
export STRATABOX_TOKEN=stratabox-root-token
python3 examples/01_quickstart/quickstart_async.py
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --mode dry-run --waves 1 --group-size 2
```

在自包含模式下，若二进制文件不在 `./target/release/`，可通过 `STRATABOX_DAEMON_BIN` 和 `STRATABOX_AGENT_BIN` 指定路径。在无 `/dev/kvm` 的宿主机上，可向示例 03 与示例 04 传入 `--backends fncall,container`。

---

## 高并发四后端 RL 实测战报汇总

以下三组高并发四后端 RL 实测均在 **3 节点 StrataBox 集群** 上端到端完成（`--edges 3`，每波并发 **`36` 个有状态活沙箱 + `12` 个 `fncall` = `batch=48`**）：示例 `03` 与 `04` 在 `Qwen/Qwen3.5-9B` 上运行 6 波 2-Turn Clipped Grouped-GRPO（各 `320` 条 WAL 轨迹）；示例 `05` 在 `Qwen/Qwen3.8-27B` 上运行 6 波 3-Turn 现场自修复 Dr.GRPO + DAPO（`408` 条 WAL 轨迹）。下表严格拆分**沙箱侧（基础设施）**与**训练侧（策略效果）**指标。

### 1. 沙箱侧基础设施指标（`03`、`04` 与 `05`，3 节点 / 36 沙箱并发波次）

| 实测配置 | 硬件与总耗时 | 单波启动 / 判题 / 销毁均值 | 自动休眠 / 唤醒与内存回收 | 隔离校验、预筛与稳定性 | 残留沙箱 |
| :--- | :--- | :---: | :---: | :--- | :---: |
| **原生四后端（`03`）**<br/>`Qwen/Qwen3.5-9B` BF16 | `NVIDIA A100-SXM4-40GB`<br/>`16.8 GiB` 显存 · `42.64 min`（`320` 轨迹） | **`3.13 s`** / `13.63 s` / `0.44 s`<br/>*（仅占单波耗时 ~5.0%）* | **`427 P / 406 R` · `48.73 GiB`**（6 训练波）<br/>**`608 P / 406 R` · `65.62 GiB`**（全流程集群） | **`252/252`** 隔离通过（`100%`）· `36/288` FnCall 拦截<br/>**`0`** 超时 · **`0`** 沙箱报错 | **`0`** |
| **Harbor 四后端（`04`）**<br/>`Qwen/Qwen3.5-9B` BF16 | `NVIDIA A100-SXM4-40GB`<br/>`16.8 GiB` 显存 · `44.43 min`（`320` 轨迹） | **`3.15 s`** / `12.93 s` / `0.44 s`<br/>*（仅占单波耗时 ~4.5%，较原生仅 +0.02 s）* | **`424 P / 400 R` · `48.46 GiB`**（6 训练波）<br/>**`602 P / 400 R` · `64.82 GiB`**（全流程集群） | **`245/245`** 隔离通过（`100%`）· `42/287` FnCall 拦截<br/>**`0`** 超时 · **`0`** 沙箱报错 | **`0`** |
| **Frontier 三轮 DAPO（`05`）**<br/>`Qwen/Qwen3.8-27B` BF16（`v0.1.0`） | `RTX PRO 6000 Blackwell 96GB`<br/>`50.41 GiB` 显存 · `172.0 min`（`408` 轨迹） | **`3.11 s`** / `12.63 s` / `0.52 s`<br/>*（另含 `5.36 s` Turn-2 实时自测）* | **`564 P / 505 R` · `55.14 GiB`**（6 训练波 2-Cycle）<br/>**`948 P / 670 R` · `92.02 GiB`**（全流程集群） | **`210/210`** 训练隔离通过（`100%`）· `128/446` FnCall 拦截<br/>**`0`** 训练超时 · **`0`** 训练报错 | **`0`** |

> **基础设施核心结论**：横跨三轮高并发实测（累计 `1,048` 条 WAL 轨迹、仅训练波即完成 `648` 次容器 / MicroVM / FullVM 全生命周期调度），StrataBox 训练全程实现 **`0` 超时、`0` 沙箱报错、`100%` 隔离校验通过（`707/707`）与 `0` 残留沙箱**。沙箱侧编排开销合计仅占单波墙钟时间的 **`~2%–5%`**（`95%+` 时间满载于 GPU 计算）；标准 Harbor 框架封装几乎零额外编排开销（`3.15 s` 对比原生 `3.13 s`）；通过 `idle_auto_pause_ms`，2-Turn 实测回收 **`64.8–65.6 GiB`**、2-Cycle 3-Turn 27B 实测累计回收 **`92.02 GiB`** 宿主机内存。另在 `v0.1.0` 上独立执行 12 路 QEMU FullVM 并发 QMP 休眠/唤醒压测，实现 **`60/60` 全绿、`0` 报错**（12 路并发唤醒墙钟 `303–333 ms`）。

### 2. 训练侧策略与 RL 指标（`03`、`04` 与 `05`，训前/训后评测 + 6 训练波）

| 实测配置 | Token 预算与超参 | 训练题修复率 | 训练题隐藏单测均分 | 留出题（`4` 题）<br/>修复率 · 均分 | 评测截断数 | 训练波次亮点 |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **原生四后端（`03`）**<br/>`Qwen/Qwen3.5-9B` BF16 | `code_max=1024`, `max_len=2048`<br/>`lr=1.5e-5→2e-6`, `kl=0.04` | **`16.7% → 25.0%`**<br/>（`2/12 → 3/12`，**+8.3 pp**） | **`40.0% → 45.0%`**<br/>（**+5.0 pp**；`fncall` `+33.4 pp`、`container` `+13.4 pp`、`fullvm` `+6.7 pp`） | `50.0% → 0.0%`（`2/4 → 0/4`）<br/>`65.0% → 30.0%` | **`4/16 → 2/16`**<br/>（`-50%`） | Wave 1→6 均奖 `0.450 → 0.494`；单波最高解出率 **`14.6%`**（Wave 3 & 6） |
| **Harbor 四后端（`04`）**<br/>`Qwen/Qwen3.5-9B` BF16 | `code_max=1024`, `max_len=2048`<br/>`lr=1.5e-5→2e-6`, `kl=0.04` | **`16.7% → 33.3%`**<br/>（`2/12 → 4/12`，**+16.6 pp**） | **`41.7% → 55.0%`**<br/>（**+13.3 pp**；`fncall` `+46.7 pp`、`microvm` `+6.7 pp`） | `50.0% → 25.0%`（`2/4 → 1/4`）<br/>`65.0% → 55.0%` | **`4/16 → 1/16`**<br/>（`-75%`） | 峰值均奖 `0.491`（Wave 4）；单波最高解出率 **`14.6%`**（Wave 1）；训练修复率 **翻倍** |
| **Frontier 三轮 DAPO（`05`）**<br/>`Qwen/Qwen3.8-27B` BF16（`v0.1.0`） | `code_max=1536`, `max_len=3584`<br/>Dr.GRPO + DAPO `[0.80,1.28]`<br/>`lr=8e-6→2e-6`, `kl=0.04` | **`25.0% → 28.1%`**（`Avg@4`，**+3.1 pp**）<br/>`Pass@4`：`5/8 → 5/8`（`microvm` `1/2 → 2/2`） | **`49.4% → 50.6%`**（`Avg@4`，**+1.2 pp**）<br/>（`microvm` **`+35.0 pp`**、`fn-raft` **`+20.0 pp`**） | `0.0% → 0.0%`（`Avg@4`）<br/>`11.2% → 8.8%`（`68.8–81.3%` 被截断） | `24/48 → 23/48`（`Avg@4`）<br/>（训练波 `41.3%`） | Wave 1→6 **`Fix 10.4% → 29.2%`**（近 3 倍），**`R 0.367 → 0.589`**，`KL=0.0002–0.0003`，**`17`** 次 Turn-3 自修复救活 |

> **实事求是的 RL 复盘**：三组实测在紧锁 KL 下全部实现了训练集正向提升：`Qwen/Qwen3.5-9B` 在原生路径（`03`，修复率 `+8.3 pp` / 均分 `+5.0 pp`）与 Harbor 路径（`04`，修复率 `+16.6 pp` 翻倍 / 均分 `+13.3 pp`）均将评测截断削减 `50%–75%`；在 `Qwen/Qwen3.8-27B`（`05`）上，换用 12 题 Frontier 高难题库 + 3-Turn 现场自修复 + Dr.GRPO/DAPO 后，波次全解率近乎翻三倍（`10.4% → 29.2%`，均奖 `0.367 → 0.589`），训练集 `Avg@4` 提升至 `28.1%`（`microvm +25.0 pp`）并完成 `17` 次 Turn-3 报错自救，同时定位出 `1536` token 整文件截断墙是进一步打穿留出题的关键抓手（详见 [`05_frontier_27b_dapo_rl/README_CN.md`](05_frontier_27b_dapo_rl/README_CN.md)）。

### 3. 160 步多轮 SWE RL 基准参考（`02_multiturn_swe_rl/`）

在 **`NVIDIA A100-SXM4-40GB`**（7B BF16 LoRA `r=16`，`14.4 GiB` 显存；`train_grpo.py` 现已默认升级为 `Qwen/Qwen3.5-9B`）与 4 节点 StrataBox 集群上完成 160 步真实端到端实测（`G=4`，`668` 条轨迹，`45.29 分钟`）：

| 关键指标 | 实测结果 | 说明 |
| :--- | :---: | :--- |
| **10 个训练仓库 — 完整修复率** | **`10.0%` → `60.0%`** | `1/10` → `6/10` 全单测通过（**+50.0 pp**）；隐藏单测均分 `57.5% → 77.5%` |
| **15 个 EROFS 题库层直传（`upload_layer`）** | **`0.23 秒`** | 14 个代码仓 + 1 个验证工具层直传，零临时造层容器 |
| **容器创建 / `FnCall` AST / 自动唤醒** | **`23.03 ms` / `4.10 ms` / `11.95 ms`** | `640/640` 暖池命中；`1,280/1,280` 自动冻结；**0 泄漏沙箱** |
