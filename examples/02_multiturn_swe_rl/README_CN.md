# 基于 StrataBox 的多轮 SWE Agentic RL 示例

[English](README.md) | [简体中文](README_CN.md)

基于 **StrataBox** 与 `stratabox` Python SDK 构建的多轮软件工程（SWE）强化学习训练与评测管线。

本示例将两轮交互式 GRPO 训练循环与 StrataBox 的核心原语结合：直接上传不可变 `EROFS` 层、`idle_auto_pause_ms` 推理间隙自动休眠与内存回收、无状态 `FnCall` 语法预筛、cgroup v2 eBPF 网络出口封锁、OverlayFS upperdir 改动审计，以及面向 HuggingFace TRL 的同步奖励回调。默认 `--mode dry-run` 可在无 GPU、未安装 PyTorch 的纯 CPU 环境下于 15 秒内完成本地集群端到端验证。

---

## 目录结构

| 文件 | 职责说明 |
| :--- | :--- |
| [`tasks.py`](tasks.py) | 任务注册表、提示词解析函数与隔离判题脚本 `TOOLKIT_VERIFIER_SCRIPT`（`_swe_repo_bank_a.py` 与 `_swe_repo_bank_b.py` 分别存放 10 个训练仓库与 4 个留出仓库及参考修复）。 |
| [`env_runner.py`](env_runner.py) | 多轮环境 `StrataBoxSweEnv` 与双阶段验证漏斗（`_swe_cluster.py` 提供本地集群管理 `LocalStrataBoxCluster`、二进制发现与 `fsync` 轨迹日志 `TrajectoryWAL`）。 |
| [`train_grpo.py`](train_grpo.py) | 训练入口 CLI：支持 `--mode dry-run`（`_swe_dryrun.py`）与 `--mode local-gpu` Action-Masked 多轮 LoRA GRPO 引擎（`_swe_grpo_core.py`，按需延迟导入 GPU 依赖）。 |
| [`trl_sync_reward.py`](trl_sync_reward.py) | 基于 `SyncStrataBoxClient` 的 HuggingFace TRL `GRPOTrainer` 同步 `reward_func(prompts, completions)` 实现与独立自测脚本。 |

---

## 多轮 Rollout 与验证漏斗架构

```mermaid
flowchart LR
    subgraph Layers["0. 直传 EROFS 层"]
        UL["upload_layer() + layer_exists()<br/>14 个代码仓 Workspace 层 + 1 个 Toolkit 验证层"]
    end

    subgraph Group["1. 并发拉起 GRPO 沙箱组（count = G）"]
        SG["run_sandbox_group(StrataBoxSandboxRunArgs,<br/>idle_auto_pause_ms=1500)"]
    end

    subgraph Turn1["2. 第 1 轮：探索源码与单测"]
        G1["策略模型生成 Turn 1<br/>（推理期间 Edge 自动休眠空闲沙箱）"]
        B1["run_shell(&lt;bash&gt;, session_id='swe_main',<br/>timeout=3s, idempotency_key=...)"]
        G1 -->|"RPC 自动唤醒"| B1
    end

    subgraph Turn2["3. 第 2 轮：补丁生成与双阶段验证"]
        G2["策略模型生成 Turn 2<br/>（推理期间 Edge 自动休眠空闲沙箱）"]
        FN["阶段 1：无状态 FnCall<br/>预热 Python 池 AST 语法检查 (~4.1 ms)"]
        WF["阶段 2a：write_files 写入补丁<br/>+ update_network_rules 封锁外网出口"]
        VR["阶段 2b：verifier_isolated 独立会话<br/>python3 -I /opt/harness/hidden_verifier.py"]
        AU["阶段 2c：list_modified_files()<br/>审计 OverlayFS upperdir 文件变更"]
        G2 --> FN -->|"AST_OK"| WF --> VR --> AU
    end

    subgraph Update["4. Action-Masked GRPO 更新 + WAL 持久化"]
        GRPO["组内奖励归一化 Advantage<br/>屏蔽非动作 Token 梯度<br/>LoRA 反向传播 + KL 正则"]
        WAL["TrajectoryWAL（每步 fsync）<br/>trajectories.jsonl + step_metrics.jsonl"]
        GRPO --> WAL
    end

    UL --> SG --> G1
    B1 -->|"Stdout/Stderr 观测回显"| G2
    AU -->|"Reward + 文件审计"| GRPO
```

---

## 环境准备

1. **在仓库根目录编译 StrataBox 二进制**：
   ```bash
   cargo build --locked --release -p stratabox-agent -p stratabox-daemon
   ```
2. **安装 Python SDK（`stratabox`）**：
   ```bash
   pip install "git+https://github.com/stratabox/stratabox-sdk-python.git"
   ```
3. *（可选，仅 `--mode local-gpu` 需要）* 安装 PyTorch、Transformers、PEFT 与 BitsAndBytes：
   ```bash
   pip install -U torch transformers peft accelerate bitsandbytes
   ```

---

## 快速运行

### 1. 纯 CPU 端到端闭环验证（无需 GPU / PyTorch）

自动拉起本地多节点 `stratabox-daemon cluster`、上传 15 个 EROFS 层、并发执行 `<bash>` 探查与双阶段验证、触发 `idle_auto_pause_ms` 自动休眠与唤醒，并将轨迹与步级指标写入磁盘：

```bash
python examples/02_multiturn_swe_rl/train_grpo.py \
  --mode dry-run \
  --steps 3 \
  --group-size 2
```

默认输出路径为 `/tmp/stratabox-swe-rl-run/`。可通过 `--output-dir ./my_run` 指定输出目录，或通过 `--endpoint http://127.0.0.1:18080`（环境变量 `STRATABOX_ENDPOINT`）连接已运行的 StrataBox 集群。

查看轨迹与指标记录：

```bash
head -n 1 /tmp/stratabox-swe-rl-run/trajectories.jsonl | python3 -m json.tool
cat /tmp/stratabox-swe-rl-run/step_metrics.jsonl
```

### 2. 单卡 GPU 多轮 GRPO 训练

使用 `--mode local-gpu` 启动 **`Qwen/Qwen3.5-9B`** 训练。引擎按显存容量自适应加载：`>= 46 GiB`（A100-80G / H100）使用全批原生 BF16 + SDPA；`28–46 GiB`（如 A100-40G）使用原生 BF16 并启用 248k 词表 `micro_bs=min(2, G)` 控制峰值显存；`< 28 GiB`（如 L4 / T4）自动切换 4-bit NF4 QLoRA（传入 `--enable-thinking` 可开启思考块）：

```bash
python examples/02_multiturn_swe_rl/train_grpo.py \
  --mode local-gpu \
  --model Qwen/Qwen3.5-9B \
  --steps 160 \
  --group-size 4 \
  --lr 1.8e-5 \
  --kl-beta 0.02 \
  --output-dir ./runs/qwen35_9b_swe_grpo \
  --save-adapter ./runs/qwen35_9b_swe_grpo/lora_adapter
```

### 3. HuggingFace TRL `GRPOTrainer` 同步回调自测

验证 `SyncStrataBoxClient` 在普通同步线程以及运行中的 `asyncio` 事件循环内执行批量沙箱评测（自测无需安装 `trl`）：

```bash
python examples/02_multiturn_swe_rl/trl_sync_reward.py
```

---

## 核心工程设计约束

1. **动作掩码（`encode_trajectory_with_action_mask`）**：多轮轨迹交替包含模型输出（`role == "assistant"`）与沙箱回显（`role == "user"`）。仅对 `assistant` 动作 token 标记掩码 `1`，系统提示与环境回显全部标记为 `0`，确保策略梯度只更新动作决策与代码补丁。
2. **空闲自动休眠（`idle_auto_pause_ms`）**：多轮 RL 中沙箱在策略模型批量解码期间处于空闲等待状态。配置 `idle_auto_pause_ms` 后，Rust 边缘节点自动冻结超时空闲沙箱并回收冷页内存，下一次 RPC 到达时自动恢复执行。
3. **双阶段验证漏斗（`FnCall` -> 有状态沙箱）**：先通过无状态预热 Python 池（`StrataBoxFnCallArgs(use_warm_python=True)`）执行 `ast.parse()`（约 `4.10 ms`），在唤醒状态沙箱、写入文件及启动测试进程前过滤语法错误补丁。
4. **判题隔离与防篡改（`Toolkit` 层 + `python3 -I` + `update_network_rules`）**：
   - 隐藏用例保留在宿主机侧，`hidden_verifier.py` 挂载在只读 `TOOLKIT` 层，与可写 `WORKSPACE` 层分离。
   - 写入补丁后调用 `update_network_rules({"pypi": False, "npm": False})`，通过 cgroup v2 eBPF 与 `nftables` 关闭外网出口。
   - 判题进程在独立会话 `verifier_isolated` 中以 `python3 -I` 启动（忽略 `PYTHONPATH` 与用户目录包），并使用单次随机生成的 `secret_marker` 校验结构化 JSON 输出。
   - 评测后调用 `list_modified_files()` 审计 OverlayFS upperdir 变更，配合每步 `fsync` 的 `TrajectoryWAL` 持久化保存。
5. **事件循环安全的 `SyncStrataBoxClient`**：内部维护独立后台事件循环线程，可在同步训练框架及已有 `asyncio` 事件循环中安全调用 `SyncSandboxGroup`。

---

## 实测基准数据：A100 160 步端到端参考（7B BF16 LoRA）

> 默认模型已更新为 **`Qwen/Qwen3.5-9B`**（支持 `< 28 GiB` 自动 4-bit QLoRA 与 248k 词表 `micro_bs` 控制）。以下为该 10 训练仓 + 4 留出仓任务集上的 160 步参考实测数据（7B BF16 LoRA `r=16`，占用 `14.4 GiB / 39.49 GiB` 显存，`NVIDIA A100-SXM4-40GB`，4 节点 StrataBox 集群，`group_size = 4`，持久化 `668` 条轨迹，总耗时 `45.29 分钟`）：

### 策略评测指标

| 评测集 | RL 训前（Zero-shot 7B） | RL 160 步训后 | 变化幅度 |
| :--- | :---: | :---: | :---: |
| **10 个训练仓库 — 完整修复率** | `10.0%`（1/10） | **`60.0%`（6/10）** | **+50.0 pp** |
| **10 个训练仓库 — 隐藏单测平均通过率** | `57.5%` | **`77.5%`** | **+20.0 pp** |
| **4 个未见留出仓 — 完整修复率** | `25.0%`（1/4） | `25.0%`（1/4） | 0.0 pp |

### StrataBox 基础设施遥测

| 指标 | 实测值 | 说明 |
| :--- | :---: | :--- |
| **15 个 EROFS 层直传耗时** | **`0.23 秒`**（`0.229 s`） | 本地目录直接 `upload_layer()`，无临时构建容器 |
| **容器沙箱平均创建延迟** | **`23.03 ms`** | 叠加 `Base + Workspace + Toolkit` OverlayFS 与命名空间 |
| **`FnCall` 预热 Python AST 预筛** | **`4.10 ms`** | `640 / 640` 次命中预热池（`100%` warm hit） |
| **`idle_auto_pause_ms` 自动休眠命中** | **`1,280 / 1,280` 次** | 160 步 × 4 沙箱 × 2 轮推理窗口 `100%` 自动冻结 |
| **自动唤醒执行延迟** | **`11.95 ms`** | 下一次 RPC 自动恢复，文件系统与会话状态完整保留 |
| **4 节点调度分布与清理** | `166 / 175 / 161 / 138` | 分布于 `edge-01`/`02`/`03`/`edge-tight`，终局 **0 残留沙箱** |
