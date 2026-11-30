# 基于 StrataBox 与 Harbor 的四后端异构 RL 示例

[English](README.md) | [简体中文](README_CN.md)

基于 Harbor Framework 插件 [`stratabox_harbor:StrataBoxEnvironment`](../../integrations/harbor/README.md) 的四后端异构强化学习示例，采用多任务并发波次（Wave）与 Clipped Grouped-GRPO 训练闭环，将任务按隔离需求路由到 StrataBox 的四个执行后端（`fncall`、`container`、`microvm`、`fullvm`）。

默认拉起 3 节点 StrataBox 边缘集群（`48 vCPU / 192 沙箱上限`），每个训练波次并发运行 `12 道训练题 × G=4 = 48` 个 Harbor 环境（含 `36` 个有状态环境：`12 container + 12 microvm + 12 fullvm`，以及 `12` 个无状态 `fncall` 环境），在 GPU 侧以 `batch=48` 合批解码，期间触发有状态沙箱的 `idle_auto_pause_ms` 内存回收，随后并发执行 Harbor `Verifier.verify()` 并以 Clipped Grouped-GRPO 更新共享 LoRA 策略：

| 层级 | StrataBox 后端 | 任务领域 | 隔离边界与运行时 | 职责说明 |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | `fncall` | 算法合成 + 语法预筛 | 预热无状态容器槽 + 常驻 Python 池、Landlock 只读根文件系统、eBPF 默认断网 | 单轮算法题判题，并执行全链路补丁的 `ast.parse` / `bash -n` 预检，过滤语法错误补丁 |
| **Tier 1** | `container` | 多文件 SWE 代码修复（2 轮） | Linux Namespaces + cgroups v2 + Landlock + Seccomp + AppArmor；挂载 EROFS `base:default` 与 `workspace_layers` | 面向多文件有状态代码仓库提供快速创建与高并发密度 |
| **Tier 2** | `microvm` | 不可信输入与资源防护（2 轮） | Firecracker KVM + Jailer（`pci=off`）、独立客户机内核、`no-network`、UFFD 快照暂停/恢复 | 隔离路径穿越/软链 `.tar.gz` 载荷、AST 载荷与内存/fork 压测 |
| **Tier 3** | `fullvm` | Linux OS / 内核 `sysctl` / 挂载与守护进程运维（2 轮） | QEMU KVM `q35`（`stratabox.fullvm=1`）、可写 `/proc/sys`、`mount -t tmpfs`、QMP 快照暂停/恢复 | 支持修改内核参数、挂载带 `noexec,nosuid,nodev` 的 `tmpfs` 以及通过 `SIGHUP`/UDS 管理守护进程 |

本目录直接复用 [`../03_heterogeneous_4backend_rl/tasks.py`](../03_heterogeneous_4backend_rl/tasks.py) 中的 16 道共享题库（每层 `3 训练 + 1 Holdout`），并提供纯 CPU 的 `--mode dry-run`，无需 GPU 或 PyTorch 即可验证 Harbor 四后端并发波次流程。

---

## Wave 架构流程

```mermaid
flowchart TB
    W["波次循环（6 Waves x 12 题 x G=4 = 每波 48 个 Harbor 环境）"] --> HF["Harbor EnvironmentFactory\n(stratabox_harbor:StrataBoxEnvironment)"]

    subgraph C["3-Edge StrataBox 集群（48 vCPU / 192 沙箱上限）"]
        HF -->|"12 个环境"| B0["Tier 0: FnCall 预热池\n无状态槽 + 常驻 Python"]
        HF -->|"12 个有状态环境"| B1["Tier 1: Container\nNamespaces + EROFS 题库层"]
        HF -->|"12 个有状态环境"| B2["Tier 2: Firecracker MicroVM\nKVM + Jailer + UFFD 自动休眠"]
        HF -->|"12 个有状态环境"| B3["Tier 3: QEMU FullVM (q35)\n独立内核 + QMP 自动休眠"]
    end

    B1 & B2 & B3 -->|"Turn-1 batch=36\n140 tok + 并发 exec()"| G2["合批 GPU 解码\nbatch=48 (36 Turn-2 + 12 FnCall)\n36 个有状态环境自动休眠并回收宿主机内存"]
    B0 --> G2

    G2 --> PG["并发 Tier-0 FnCall 语法预筛\n(ast.parse / bash -n)"]
    PG -->|"语法合法补丁"| VF["并发 Harbor Verifier.verify()\n+ download_file() 一致性校验\n(自动唤醒)"]
    PG -->|"语法错误补丁"| SKIP["跳过沙箱判题唤醒\n仅记录负向奖励"]

    VF & SKIP --> GRPO["Clipped Grouped-GRPO 更新\n按题组内归一化 | ppo_epochs=2\nclip_eps=0.2 | mini_batch=16 | micro_bs=1 | kl_beta=0.04"]
    GRPO --> WAL["TrajectoryWAL (每波 fsync JSONL)\n+ summary_report.json"]
```

---

## 目录文件说明

| 文件 | 职责 |
| :--- | :--- |
| [`harbor_tasks.py`](harbor_tasks.py) | 任务桥接与 CLI 导出器：导入 [`../03_heterogeneous_4backend_rl/tasks.py`](../03_heterogeneous_4backend_rl/tasks.py) 的 16 题共享规范，封装 `materialize_harbor_tasks()`，导出 Harbor 任务目录并输出四后端 `harbor run` 命令。 |
| [`harbor_env.py`](harbor_env.py) | `HarborFourBackendEnv` 对外接口与符号重导出，底层拆分为 [`_hbr_env_telemetry.py`](_hbr_env_telemetry.py)（`TrajectoryWAL`、`open_stratabox_cluster` 与指标聚合）、[`_hbr_env_rollout.py`](_hbr_env_rollout.py)（并发波次 `execute_rollout_wave`）、[`_hbr_env_verify.py`](_hbr_env_verify.py)（Turn-1 执行与 `Verifier` 判题）和 [`_hbr_env_preflight.py`](_hbr_env_preflight.py)（`run_harbor_oracle_preflight`）。 |
| [`train_grpo.py`](train_grpo.py) | 命令行入口，支持 `--mode dry-run`、`--oracle-preflight` 与 `--mode local-gpu`，底层拆分为 [`_hbr_grpo_dryrun.py`](_hbr_grpo_dryrun.py)、[`_hbr_grpo_model.py`](_hbr_grpo_model.py)、[`_hbr_grpo_engine.py`](_hbr_grpo_engine.py) 与 [`_hbr_grpo_runner.py`](_hbr_grpo_runner.py)。 |
| [`README.md`](README.md) / [`README_CN.md`](README_CN.md) | 架构说明、Harbor CLI 命令、训练参数与基准测试数据。 |

---

## 环境准备

1. **在仓库根目录编译 StrataBox 发布版二进制**：
   ```bash
   make build
   ```
2. **在同一个 Python 3.12 虚拟环境中安装 SDK 与 Harbor 插件**：
   ```bash
   uv venv --python 3.12 ./integrations/harbor/.venv
   uv pip install --python ./integrations/harbor/.venv/bin/python \
     -e ../stratabox-sdk-python \
     -e ./integrations/harbor
   ```
3. *（可选，仅 `--mode local-gpu` 训练需要）* 安装 PyTorch、Transformers、PEFT 与 BitsAndBytes：
   ```bash
   uv pip install -U --python ./integrations/harbor/.venv/bin/python \
     torch transformers peft accelerate bitsandbytes
   ```

> **宿主机要求**：运行 `microvm` 与 `fullvm` 需要 `/dev/kvm`、`firecracker`（`v1.18+`）以及 `qemu-system-x86_64`。若当前机器无 `/dev/kvm`，可传入 `--backends fncall,container` 仅运行前两层后端。

---

## 快速开始

### 1. 纯 CPU 四后端并发 Wave Dry Run

通过 `stratabox.local_cluster(edges=3)` 自动拉起 3 节点本地集群、上传 EROFS 工作区层，并发执行包含四后端的 Harbor 波次（`12 题 x G=2 = 24` 个 Harbor 环境），验证 `FnCall` 语法预筛、`Verifier.verify()` 与组内优势归一化，并输出 `trajectories.jsonl`、`wave_metrics.jsonl` 与 `summary_report.json`：

```bash
./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/train_grpo.py \
  --mode dry-run \
  --waves 1 \
  --group-size 2 \
  --out-dir /tmp/harbor-4b-dry-run
```

> **在 CPU 上验证 `idle_auto_pause_ms` 内存回收**：附加 `--simulated-think-sec 2.0 --idle-auto-pause-ms 1000`，可观察 `container` / `microvm` / `fullvm` 在模拟解码等待期间自动休眠回收内存，并在 `Verifier.verify()` 阶段自动唤醒。

### 2. 16/16 全后端 Harbor Oracle 预检

逐题校验初始缺陷代码得分 `< 1.0`、参考解经 Harbor `Verifier.verify()` 得分 `1.0` 且通过后端隔离检查，并核对 `download_file("/logs/verifier/reward.txt", ...)` 与 `reward.json` 一致：

```bash
./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/train_grpo.py \
  --oracle-preflight
```

### 3. 导出 Harbor 任务目录并运行 `harbor run` CLI

将 16 道题导出为 Harbor 目录结构（`task.toml`、`instruction.md`、`environment/`、`solution/solve.sh`、`tests/test.sh`），并输出各后端 CLI 命令：

```bash
./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/harbor_tasks.py \
  --export-dir /tmp/stratabox-harbor-tasks
```

启动本地 StrataBox 集群（`./target/release/stratabox-daemon cluster --listen 127.0.0.1:18080 --edges 3`）后，可按后端单独运行 `harbor run -p ... -a oracle`：

```bash
export STRATABOX_ENDPOINT=http://127.0.0.1:18080
export STRATABOX_TOKEN=stratabox-root-token

# Tier 0：FnCall（无状态预热 Python 池）
./integrations/harbor/.venv/bin/harbor run \
  -p /tmp/stratabox-harbor-tasks/fn-weighted-schedule \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=fncall \
  --ek fncall_use_warm_python=true

# Tier 1：Container（Linux Namespaces + EROFS）
./integrations/harbor/.venv/bin/harbor run \
  -p /tmp/stratabox-harbor-tasks/ctr-ledger-txn \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=container \
  --ek base_layer=base:default \
  --ek idle_auto_pause_ms=5000

# Tier 2：Firecracker MicroVM（KVM + Jailer + 断网隔离）
./integrations/harbor/.venv/bin/harbor run \
  -p /tmp/stratabox-harbor-tasks/mvm-tar-extract-guard \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=microvm \
  --ek base_layer=base:default \
  --ek idle_auto_pause_ms=5000

# Tier 3：QEMU FullVM（Linux 内核 + 可写 /proc/sys）
./integrations/harbor/.venv/bin/harbor run \
  -p /tmp/stratabox-harbor-tasks/fvm-sysctl-net-remediate \
  -a oracle \
  -e stratabox_harbor:StrataBoxEnvironment \
  --ek backend=fullvm \
  --ek base_layer=base:default \
  --ek idle_auto_pause_ms=5000
```

> 导出的 `solution/solve.sh` 包含辅助文件回退写入逻辑，即使尚未预先上传 EROFS `workspace_layers`，上述 `harbor run` 命令也可独立运行通过。

### 4. 单卡 GPU 训练（`--mode local-gpu`，`Qwen/Qwen3.5-9B` BF16 · A100-40GB）

执行训前 16 题并发评测（`batch=16`）、6 轮训练波次（每波 `36` 个有状态 Harbor 环境 + `12` 个 FnCall 环境 = `48` 条轨迹，共 `288` 条训练轨迹），以及训后 16 题并发评测（总计 `320` 条 WAL 轨迹）：

```bash
./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/train_grpo.py \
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
  --out-dir ./runs/harbor_hc_9b \
  --save-adapter ./runs/harbor_hc_9b/lora_adapter
```

若集群已外部部署，传入 `--endpoint http://127.0.0.1:18080`（或设置 `STRATABOX_ENDPOINT`）即可连接；无需训前/训后评测时可添加 `--skip-eval`。27B+ 模型训练示例参见 [`../05_frontier_27b_dapo_rl/README_CN.md`](../05_frontier_27b_dapo_rl/README_CN.md)。

---

## 基准测试结果（`Qwen/Qwen3.5-9B` BF16 on A100-40GB）

6 波次端到端运行结果（`NVIDIA A100-SXM4-40GB`，`39.49 GiB` 显存，BF16 占用 `16.80 GiB`；`3` 个 StrataBox 边缘节点；每波并发 `36` 个有状态 Harbor 环境 + `12` 个 FnCall 环境，共记录 `320` 条轨迹，总耗时 `44.43 分钟`）。

### 1. 沙箱侧指标

| 指标 | 结果 | 说明 |
| :--- | :--- | :--- |
| **端到端总耗时 / 落盘轨迹数** | **`44.43 min`** / **`320` 条** | 16 条训前评测 + `6 x 48` 条训练 + 16 条训后评测 |
| **超时数 / 沙箱错误数** | **`0` 超时 / `0` 错误** | 四后端全部 320 条轨迹零失败 |
| **结束残留沙箱数** | **`0`** | 每波次及评测后全部清理销毁 |
| **隔离断言通过率** | **`245 / 245`（100%）** | `fncall 53/53`、`container 67/67`、`microvm 55/55`、`fullvm 70/70` |
| **单波 48 环境并发启动耗时（`Start48`）** | **`~3.15 s`**（`3056–3258 ms`） | 并发启动 48 个 Harbor 环境（含 36 个 Container/MicroVM/FullVM） |
| **单波 48 环境并发销毁耗时（`Stop48`）** | **`~0.44 s`**（`380–491 ms`） | 48 个 Harbor 环境并发销毁 |
| **集群自动休眠 / 唤醒次数** | **`602` 次休眠 / `400` 次唤醒** | `batch=48` GPU 解码期间自动触发 |
| **宿主机累计回收内存（`idle_auto_pause_ms`）** | **`64.82 GiB`**（`64.817 GiB`） | 每波次回收约 `8.1–8.3 GiB` 宿主机内存 |
| **Tier-0 `FnCall` 语法预筛** | **`287` 次调用 / 拦截 `42` 次** | `239` 次预热池命中；提前拦截语法错误补丁 |

各后端训练波次细分指标（每后端 `72` 条训练轨迹 / `72` 个 Harbor 环境）：

| 后端 | 平均启动 | P95 启动 | 平均 T1 执行 | 平均 Harbor 判题 | 平均销毁 | 休眠 / 唤醒 | 回收内存 | 隔离校验 | 超时 / 错误 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`fncall`** | `0.45 ms` | `3.33 ms` | — | `874.10 ms` | `0.16 ms` | `0 / 0` | `0.00 MiB` | `53/53` | `0 / 0` |
| **`container`** | `916.92 ms` | `1070.05 ms` | `550.61 ms` | `754.23 ms` | `261.46 ms` | `138 / 133` | `273.65 MiB` | `67/67` | `0 / 0` |
| **`microvm`** | `947.43 ms` | `1412.14 ms` | `1378.20 ms` | `1379.58 ms` | `396.87 ms` | `144 / 127` | `13,635.75 MiB` | `55/55` | `0 / 0` |
| **`fullvm`** | `1490.25 ms` | `2037.50 ms` | `1069.17 ms` | `3837.49 ms` | `398.64 ms` | `142 / 140` | `35,710.09 MiB` | `70/70` | `0 / 0` |

### 2. 训练策略侧指标

| 评测维度 / 训练指标 | 训前基线（Pre-RL） | 训后结果（6 Waves） | 变化幅度 |
| :--- | ---: | ---: | ---: |
| **训练集（Train-12）完全修复率** | **`2 / 12`（`16.7%`）** | **`4 / 12`（`33.3%`）** | **`+16.6 pp`**（2.0x） |
| **训练集（Train-12）平均测试通过率** | **`41.7%`** | **`55.0%`** | **`+13.3 pp`** |
| **留出集（Holdout-4）完全修复率** | `2 / 4`（`50.0%`） | `1 / 4`（`25.0%`） | `-25.0 pp` |
| **留出集（Holdout-4）平均测试通过率** | `65.0%` | `55.0%` | `-10.0 pp` |
| **全 16 题评测输出截断数（`trunc`）** | **`4 / 16`**（训练 `3` + 留出 `1`） | **`1 / 16`**（训练 `1` + 留出 `0`） | **`-75%`**（减少 `3` 题） |
| **实际推理批大小（`effective_gen_bs`）** | `48` | `48`（6 波次未切块） | `0` 次 OOM 减半 |
| **Clipped GRPO KL / 截断比例** | `0.000363` / `0.26%`（W1） | `0.001466` / `0.12%`（W6） | `max KL = 0.002400` |

训练集（Train-12）分后端结果：
- **`fncall`**：修复率 `1/3 (33.3%) -> 2/3 (66.7%)`，通过率 `33.3% -> 80.0%`（`+46.7 pp`）；`fn-weighted-schedule` 与 `fn-expr-eval` 从 `1024` token 截断收敛为 `441` / `488` token 通过。
- **`container`**：修复率 `1/3 (33.3%) -> 1/3 (33.3%)`，通过率 `53.3% -> 53.3%`。
- **`microvm`**：修复率 `0/3 (0.0%) -> 1/3 (33.3%)`，通过率 `33.3% -> 40.0%`（`mvm-tar-extract-guard` 从 `0.8` 提升至 `1.0`）。
- **`fullvm`**：修复率 `0/3 (0.0%) -> 0/3 (0.0%)`，通过率 `46.7% -> 46.7%`（`fvm-sysctl-net-remediate` 从 `0.6` 提升至 `0.8`）。

### 3. 与原生 SDK 示例（Example 03）同配置对比

相同硬件与超参下（`A100-SXM4-40GB`、`Qwen/Qwen3.5-9B`、`3` 节点、`6` 波次、`320` 条轨迹）：
- **原生 SDK（[Example 03](../03_heterogeneous_4backend_rl/README_CN.md)）**：总耗时 `42.64 min`，`0` 超时 / `0` 错误，`608` 休眠 / `406` 唤醒，回收 `65.62 GiB`，Train Fix `16.7% -> 25.0%`（Pass `40.0% -> 45.0%`）。
- **Harbor 插件（Example 04）**：总耗时 `44.43 min`，`0` 超时 / `0` 错误，`602` 休眠 / `400` 唤醒，回收 `64.82 GiB`，Train Fix `16.7% -> 33.3%`（Pass `41.7% -> 55.0%`）。

通过 Harbor 协议栈（`EnvironmentFactory` + `TrialPaths` + `Verifier.verify()` + `download_file`）在 320 条轨迹下增加 `+1.79 分钟`（`+4.2%`）端到端耗时。

---

## 实现说明

1. **`reward.json` 数值字段约束与 `verifier_meta.json` 分离**：
   - Harbor 的 `Verifier._parse_reward_json()` 要求 `/logs/verifier/reward.json` 中所有值均为 `int` 或 `float`。`tests/test.sh` 将数值指标（`reward`、`raw_pass_ratio`、`passed`、`total`、`all_passed`、`isolation_ok`、`err_code`）写入 `reward.json` 与 `reward.txt`，将字符串诊断信息（`isolation_note`、`details`）写入 `verifier_meta.json`。
2. **`default_exec_timeout_sec` 超时配置**：
   - Harbor 的 `Verifier.verify()` 调用 `environment.exec()` 时传入 `timeout_sec=None`，回退使用 `StrataBoxEnvironment` 的 `default_exec_timeout_sec`。`create_routed_env()` 将其设为 `max(exec_timeout_sec, verifier_timeout_sec) + 8`，覆盖判题执行与自动唤醒耗时。
3. **合批解码期间的 `idle_auto_pause_ms`**：
   - `batch=48` GPU 解码期间，StrataBox 边缘节点冻结容器、为 MicroVM 创建 UFFD 快照并以 QMP 挂起 FullVM，每波次回收约 `8.3 GiB` 宿主机内存，在 `Verifier.verify()` 调用时自动恢复。
4. **Tier-0 `FnCall` 语法预筛**：
   - 未通过 `ast.parse` 或 `bash -n` 的补丁直接由 Tier-0 `FnCall` 拦截，避免唤醒处于休眠状态的 MicroVM 与 FullVM。
5. **后端隔离校验与 `[0.00, 1.30]` 统一奖励尺度**：
   - Tier 2（`microvm`）检查 `hypervisor`、`stratabox.layers=`、`pci=off` 以及 `1.1.1.1:443` 出网阻断；Tier 3（`fullvm`）检查 `stratabox.fullvm=1` 以及内核参数、挂载点和守护进程状态。
