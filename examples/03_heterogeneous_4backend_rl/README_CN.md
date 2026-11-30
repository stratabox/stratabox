# StrataBox 高并发四后端异构波次 RL

[English](README.md) | [简体中文](README_CN.md) | [返回示例总索引](../README_CN.md)

基于 **StrataBox** Python SDK（`stratabox`）构建的**高并发四后端波次 / Clipped Grouped-GRPO** 强化学习示例。

本示例在三节点 StrataBox 集群（`--edges 3`，48 vCPU）上以**多任务并发波次（Wave）**调度全部四个执行后端：每轮 Wave 同时运行 **36 个有状态沙箱**（`12 Container + 12 Firecracker MicroVM + 12 QEMU FullVM`）与 **12 条无状态 `FnCall` 轨迹**（`12 训练题 × G=4 = 48` 条并发轨迹/波次），配合单批次 GPU 解码（Turn-1 `batch=36`、Turn-2+Tier-0 `batch=48`）、`idle_auto_pause_ms` 并发内存回收、基于 `ExecResult.auto_resume_ms` 的唤醒耗时采集，以及每波次 `fsync` 的 `TrajectoryWAL` 持久化。

支持通过 `--mode dry-run` 在纯 CPU 环境（无需 GPU 与 PyTorch）运行并发四后端波次，通过 `--oracle-preflight` 验证全部 16 道题的隔离校验与参考解，或通过 `--mode local-gpu` 训练 **`Qwen/Qwen3.5-9B`**（A100-40GB 使用 BF16，小显存 GPU 自动切换 4-bit NF4 QLoRA）。

> 如需通过 **Harbor 框架**（`stratabox_harbor:StrataBoxEnvironment` + `Verifier.verify()`）运行同一套 16 题四级 RL 基准，参见 [`../04_harbor_4backend_rl/README_CN.md`](../04_harbor_4backend_rl/README_CN.md)。
>
> 如需训练 **27B+ 基座模型（`Qwen/Qwen3.8-27B`）**，参见 [`../05_frontier_27b_dapo_rl/README_CN.md`](../05_frontier_27b_dapo_rl/README_CN.md)（12 题 Frontier 题库 + 3-Turn 自修复 + Dr.GRPO / DAPO）。

---

## 文件一览

| 文件 | 职责说明 |
| :--- | :--- |
| [`tasks.py`](tasks.py)（`_het_tasks_*.py`） | 共享 16 题四级异构题库规范（每后端 3 训练 + 1 留出）、`BACKEND_POLICIES` 路由策略表、参考解 `oracle_solution`、带隔离校验的 `verify_py`、跨 Tier 统一 `[0.00, 1.30]` 奖励函数 `compute_unified_reward()`、`FnCall` 语法预检载荷构造器，以及 Harbor 目录导出器 `materialize_harbor_tasks()`（同时被 `04_harbor_4backend_rl/` 复用）。 |
| [`router_env.py`](router_env.py)（`_het_router_*.py`） | `HeterogeneousFourBackendEnv.rollout_concurrent_wave()` 与 `evaluate_concurrent()`、三节点集群入口 `open_stratabox_client()`（`stratabox.local_cluster(edges=3)` + `StrataBoxClient()`）、不可变 EROFS 工作区层上传、最多 36 个有状态异构沙箱的限流并发启停/执行/验证、跨层 `FnCall` 语法门禁、`ExecResult.auto_resume_ms` 遥测采集，以及 `fsync` `TrajectoryWAL`。 |
| [`train_grpo.py`](train_grpo.py)（`_het_grpo_*.py`） | 命令行训练入口：`--mode dry-run`（纯 CPU 并发执行、无需 PyTorch）；`--oracle-preflight`（16/16 隔离与参考解校验）；`--mode local-gpu`（惰性导入 `torch`/`transformers`/`peft`，支持 `AutoModelForCausalLM → ImageTextToText → MultimodalLM` 回退兼容 Qwen3.5/Qwen3.8，7B/9B/27B 显存自适应 BF16 vs 4-bit NF4 QLoRA，OOM 自动半切 `generate_actions(max_batch_size=48)`，以及 Clipped Grouped-GRPO `update_from_grouped_trajectories()`）。 |

---

## 高并发 3-Edge / 36-Sandbox / `batch=48` 架构

```mermaid
flowchart LR
    W["波次编排器 (train_grpo.py)<br/>12 训练题 × G=4 = 48 并发轨迹 / Wave<br/>单批 GPU 解码 (T1 batch=36 · T2+T0 batch=48)"] --> C["三节点 StrataBox 集群<br/>local_cluster(edges=3) · 48 vCPU"]

    C -->|"Tier 0: 12 条 fncall 轨迹（单轮）<br/>+ 48 并发语法预检门禁"| T0["FnCall 暖池<br/>Landlock 只读 · eBPF 断网<br/>QoS LS · 零 VM 启动"]
    C -->|"Tier 1: 12 个并发 Container（两轮）<br/>3 道 SWE 题 × G=4"| T1["Container（Linux NS + EROFS）<br/>OverlayFS 审计 · 512 MiB<br/>idle_auto_pause_ms=1500 · QoS LS"]
    C -->|"Tier 2: 12 个并发 MicroVM（两轮）<br/>3 道安全对抗题 × G=4"| T2["Firecracker MicroVM（KVM + Jailer）<br/>独立内核 (pci=off) · 断网<br/>Diff 快照 + UFFD · 384 MiB · QoS LS"]
    C -->|"Tier 3: 12 个并发 FullVM（两轮）<br/>3 道系统运维题 × G=4"| T3["QEMU FullVM（KVM q35）<br/>可写 /proc/sys 与 tmpfs · 512 MiB<br/>QMP 快照 · QoS BE"]

    T0 --> G["Clipped Grouped-GRPO 更新<br/>按题 G 路独立归一化 · ppo_epochs=2<br/>clip_eps=0.2 · mini_batch_size=16 · micro_bs=1<br/>kl_beta=0.04 · 余弦 LR + fsync WAL"]
    T1 --> G
    T2 --> G
    T3 --> G
```

### 四级后端职责与隔离边界

| Tier | 后端 | RL 任务领域（3 训练 + 1 留出） | 隔离与运行时特征 | 隔离边界要求 |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | `fncall` | 算法合成（`fn-weighted-schedule`、`fn-cron-next`、`fn-expr-eval`、`fn-holdout-semver-sort`）+ 跨层语法预检 | 预热无状态 Python 池、Landlock 只读根文件系统、eBPF 默认拒绝网络、无沙箱启停开销 | 单轮算法判题，并在唤醒有状态沙箱前通过 AST/`bash -n` 拦截语法错误补丁。 |
| **Tier 1** | `container` | 多文件 SWE 仓库修 Bug（`ctr-ledger-txn`、`ctr-dag-topo`、`ctr-http-router`、`ctr-holdout-circuit-breaker`） | 共享宿主机内核、6 类 Linux Namespace + cgroups v2 + Seccomp + AppArmor、只读 EROFS `workspace_layers`、cgroup 自动冻结（`1500 ms`） | 提供持久化多文件工作区目录树与容器级并发密度。 |
| **Tier 2** | `microvm` | 不可信输入 / 安全对抗加固（`mvm-tar-extract-guard`、`mvm-ast-expr-sandbox`、`mvm-subproc-rlimit-runner`、`mvm-holdout-ssrf-url-guard`） | Firecracker KVM + Jailer（`pivot_root`、`uid=65534`、Seccomp L2）、独立客户机内核（`pci=off`）、断网、Diff 快照 + UFFD 唤醒（`1500 ms`） | 验证器执行 tar 符号链接/解压载荷、MRO RCE、320 MB 内存分配与指数级 DoS 输入，需要硬件 KVM 隔离边界。 |
| **Tier 3** | `fullvm` | 全系统 OS / SysAdmin / 守护进程运维（`fvm-sysctl-net-remediate`、`fvm-logrotate-sighup`、`fvm-daemon-supervise`、`fvm-holdout-tmpfs-uds`） | QEMU KVM `q35`（`stratabox.fullvm=1`、`virtio-pmem` DAX、`virtio-balloon`）、可写 `/proc/sys`、`ip addr add`、`mount -t tmpfs -o noexec,nosuid,nodev`、QMP 休眠（`2000 ms`） | 修改内核 `sysctl`（`somaxconn`、`ip_local_port_range`、`vm.swappiness`、`pipe-max-size`）、挂载受限 `tmpfs` 并管理 `SIGHUP` 守护进程。 |

---

## 环境准备

在仓库根目录执行：

```bash
# 1. 编译发布版 `stratabox`、`stratabox-daemon` 与静态 musl `stratabox-agent`
make build

# 2. 安装 Python SDK（`stratabox`）
pip install "git+https://github.com/stratabox/stratabox-sdk-python.git"
# 若本地同级目录已有 SDK 源码，可执行可编辑安装：
# pip install -e ../stratabox-sdk-python

# 3.（可选，仅运行 `--mode local-gpu` 时需要）
pip install -U torch transformers peft accelerate bitsandbytes
```

> **宿主机要求**：Linux `x86_64` 且具备 `CAP_SYS_ADMIN` / `root` 权限以挂载 `EROFS`、`OverlayFS`、Namespaces 与 `cgroups v2`。运行 `microvm` 和 `fullvm` 额外需要 `/dev/kvm`、`firecracker` 与 `qemu-system-x86_64`。无 `/dev/kvm` 的机器可传 `--backends fncall,container` 运行前两级后端。

---

## 快速开始与命令行用法

### 1. 纯 CPU 四后端并发 Dry Run（无需 GPU / PyTorch）

通过 `stratabox.local_cluster(edges=3)` 自动拉起临时三节点集群、上传不可变 EROFS 层，在一轮并发波次中执行全部 4 个后端（`12 题 × G=2 = 24` 条轨迹、`18` 个并发有状态沙箱），触发 `FnCall` 语法预检拦截、`idle_auto_pause_ms` 自动休眠唤醒与 `ExecResult.auto_resume_ms` 统计，并写出 `trajectories.jsonl`、`wave_metrics.jsonl` 与 `summary_report.json`：

```bash
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \
  --mode dry-run \
  --waves 1 \
  --group-size 2 \
  --out-dir /tmp/stratabox-ex03-dry
```

在无 `/dev/kvm` 的宿主机上运行非 KVM 子集：

```bash
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \
  --mode dry-run \
  --backends fncall,container \
  --waves 1 \
  --group-size 2 \
  --out-dir /tmp/stratabox-ex03-dry-nokvm
```

### 2. 16 题四后端 Oracle 预检

在四个后端逐题验证：原始缺陷代码得分 `< 1.0`、参考解得分 `== 1.0`，且 Tier 2/3 通过客户机硬件隔离校验（`16/16`）：

```bash
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py --oracle-preflight
```

### 3. 本地 GPU 训练 — `Qwen/Qwen3.5-9B`（A100-40GB，BF16 LoRA，320 轨迹）

运行 6 个高并发训练波次（`6 × 12 × 4 = 288` 条训练轨迹 + `16` 训前评测 + `16` 训后评测 = **`320`** 条 WAL 落盘轨迹；每波次 36 个并发有状态沙箱、`batch=48` 解码；`>= 28 GiB` 使用原生 BF16，`< 28 GiB` 自动启用 4-bit NF4 QLoRA）：

```bash
python3 examples/03_heterogeneous_4backend_rl/train_grpo.py \
  --mode local-gpu \
  --model Qwen/Qwen3.5-9B \
  --waves 6 \
  --group-size 4 \
  --edges 3 \
  --code-max-tokens 1024 \
  --max-len 2048 \
  --ppo-epochs 2 \
  --mini-batch-size 16 \
  --clip-eps 0.2 \
  --kl-beta 0.04 \
  --lr-max 1.5e-5 \
  --lr-min 2e-6 \
  --max-gen-batch-size 48 \
  --out-dir ./runs/qwen35_9b_hc_native \
  --save-adapter ./runs/qwen35_9b_hc_native/lora_adapter
```

> **说明**：如需跳过训前/训后评测可加 `--skip-eval`，开启思考链模板可加 `--enable-thinking`，连接已有集群可传 `--endpoint http://127.0.0.1:18080`（或导出 `STRATABOX_ENDPOINT` / `STRATABOX_TOKEN`）。27B+ 基座模型（`Qwen/Qwen3.8-27B`）参见 [`../05_frontier_27b_dapo_rl/README_CN.md`](../05_frontier_27b_dapo_rl/README_CN.md)。

---

## 实测基准结果（`Qwen/Qwen3.5-9B` BF16 · A100-40GB）

端到端 6 波次运行结果（**6 波次 × 12 训练题 × `G=4` = `288` 条训练轨迹 + `16` 训前评测 + `16` 训后评测 = `320` 条 WAL 落盘轨迹**，每波次 `36` 并发有状态沙箱 + `12` `fncall`，`batch=48`）。下文分别列出**沙箱侧（Sandbox-Side）**基础设施指标与**训练侧（Training-Side）**策略学习指标，数值来自 `summary_report.json`。

### 实验配置总览

| 维度 | `Qwen/Qwen3.5-9B`（A100-40GB） |
| :--- | :--- |
| **GPU 与精度** | `NVIDIA A100-SXM4-40GB`（`39.49 GiB`），BF16 LoRA `r=16`（占显存 `16.80 GiB`） |
| **词表与开关** | `248,320` 词表，`enable_thinking=false`，`use_qlora=false` |
| **集群与并发** | `3` Edge（48 vCPU），每波 `36` 有状态沙箱 + `12` `fncall`（`batch=48`，零 OOM） |
| **Token 与 GRPO 超参** | `code_max_tokens=1024`，`max_len=2048`，`ppo_epochs=2`，`mini_batch_size=16`，`kl_beta=0.04`，`lr=1.5e-5→2e-6` |
| **总耗时与轨迹数** | **`42.64 分钟`** · `320` 条轨迹落盘 |

---

### 1. 沙箱侧遥测（Sandbox-Side · StrataBox 三节点集群，216 个训练有状态沙箱）

| 后端 | 创建数 | 平均启动（`p95`） | 平均 T1 执行 | 平均验证 | 平均销毁 | 语法预检 暖池/调用（拒绝，均值） | 自动休眠 / 唤醒 | 回收内存 | 隔离校验 | 超时 / 错误 | 三节点均衡 (`e1/e2/e3`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **T0 `fncall`** | `0` | — | — | `250.08 ms` | — | `72/72`（`15`，`80.08 ms`） | `0P / 0R` | `0.00 MB` | `57/57` (`100%`) | `0 / 0` | 无状态 |
| **T1 `container`** | `72` | `462.38 ms`（`638.17 ms`） | `545.59 ms` | `611.52 ms` | `209.35 ms` | `72/72`（`7`，`81.24 ms`） | `141P / 134R` | `247.41 MB` | `65/65` (`100%`) | `0 / 0` | `24 / 23 / 25` |
| **T2 `microvm`** | `72` | `936.88 ms`（`1351.70 ms`） | `1390.69 ms` | `1768.11 ms` | `400.30 ms` | `72/72`（`14`，`73.26 ms`） | `142P / 128R` | `13,552.71 MB` | `58/58` (`100%`) | `0 / 0` | `22 / 29 / 21` |
| **T3 `fullvm`** | `72` | `1443.99 ms`（`1886.60 ms`） | `1034.48 ms` | `3615.54 ms` | `397.09 ms` | `24/72`*（`0`，`100.98 ms`） | `144P / 144R` | `36,096.22 MB` | `72/72` (`100%`) | `0 / 0` | `20 / 14 / 38` |
| **6 波次训练合计** | **`216`** | **36 沙箱并发墙钟 `2.97–3.46 s`**（均 `3.13 s`） | — | 均 `13.63 s` | 均 `0.44 s` | `240/288`（拦截 `36` 次） | **`427P / 406R`** | **`48.73 GiB`**（`49,896.34 MB`） | **`252/252` (`100%`)** | **`0 / 0`** | **`0` 残留** |

- **全周期集群总回收（`fleet_final`，含训前/训后评测与收尾休眠）**：累计 **`608` 次自动休眠**、**`406` 次自动唤醒**、回收 **`65.624 GiB`** 宿主机内存，结束时 **`0` 残留沙箱**。
- **启动耗时稳定性**：36 个异构沙箱并发拉起耗时从 Wave 1 的 `3,459.3 ms` 变化至 Wave 6 的 `3,065.2 ms`。
- **12 路 QEMU FullVM 并发 QMP 休眠/唤醒压测**：验证 `v0.1.0` 的 QMP `connect_until_ready` 重试机制，12 台 QEMU FullVM 连续 5 轮同步休眠与同步唤醒（**`60/60` 成功、`0` 报错**，12 路并发唤醒总墙钟 `303–333 ms`，单机平均唤醒 `253–269 ms`，回收 `13.18 GiB` 内存，`0` 残留）。
- **唤醒耗时遥测**：[`router_env.py`](router_env.py) 从 Turn-1 与验证 `ExecResult.auto_resume_ms` 采集唤醒延迟。
- \*注：`fullvm` 的 3 道训练题中 1 道为 Python（`24/24` 命中 Python 暖池）、2 道为 Bash（`48` 次 `bash -n` 语法检查，不经过 Python 暖池）。

---

### 2. 训练侧指标（Training-Side · `Qwen/Qwen3.5-9B` Clipped Grouped-GRPO）

| Wave | 学习率 LR | 平均奖励 | 波次全解率 | 波次单测通过率 | 有效任务组 | 优化步数 | Loss | KL | Clip 比例 | 最长序列 | 截断 (`/48`) | GPU 生成 + 更新 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **W1** | `1.50e-5` | `0.4496` | `10.4%` | `29.2%` | `9/12` | `6` | `-0.000788` | `0.000419` | `0.0015` | `1839` | `17` | `129.0s + 192.9s` |
| **W2** | `1.38e-5` | `0.4600` | `10.4%` | `31.2%` | `11/12` | `6` | `-0.000337` | `0.000585` | `0.0022` | `1774` | `13` | `130.4s + 229.1s` |
| **W3** | `1.05e-5` | `0.4729` | `14.6%` | `30.4%` | `12/12` | `6` | `-0.000370` | `0.000929` | `0.0015` | `1861` | `13` | `130.3s + 246.0s` |
| **W4** | `6.49e-6` | `0.4512` | `8.3%` | `29.6%` | `11/12` | `6` | `-0.000395` | `0.001002` | `0.0010` | `1776` | `14` | `130.3s + 232.9s` |
| **W5** | `3.24e-6` | `0.4335` | `6.2%` | `29.2%` | `11/12` | `6` | `-0.000270` | `0.001280` | `0.0013` | `1825` | `17` | `130.0s + 233.1s` |
| **W6** | `2.00e-6` | **`0.4940`** | **`14.6%`** | **`32.9%`** | `10/12` | `6` | `+0.000051` | `0.001182` | `0.0014` | `1777` | `12` | `130.6s + 214.2s` |

- **训前 → 训后确定性评测（9B）**：
  - **12 道训练题**：全解率 **`2/12 (16.7%) → 3/12 (25.0%)`（+8.3 pp）**，平均单测通过率 **`40.0% → 45.0%`（+5.0 pp）**（其中 `fncall` 通过率 `33.3% → 66.7%`，`fn-weighted-schedule` 新解出；`container` 全解率 `33.3% → 66.7%`，`ctr-ledger-txn` 新解出，通过率 `53.3% → 66.7%`；`fullvm` 通过率 `40.0% → 46.7%`；`microvm` 从 `33.3% → 0.0%` 回退）。
  - **4 道留出题**：全解率 `2/4 (50.0%) → 0/4 (0.0%)`，平均单测通过率 `65.0% → 30.0%`（评测截断从 `4/16 → 2/16` 减半，训练期在 `code_max_tokens=1024` 下有 `86/288`（`29.9%`）条轨迹截断，集中在 `fncall` `47/72` 与 `microvm` `23/72`）。
