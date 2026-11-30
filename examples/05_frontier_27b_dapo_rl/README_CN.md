# Frontier 27B 三轮自修复 + Dr.GRPO / DAPO 四后端 RL 示例

[English](README.md) | [简体中文](README_CN.md) | [返回示例总览](../README_CN.md)

面向 27B 级基座模型（`Qwen/Qwen3.8-27B`）设计的 **3-Turn 现场自修复 + Dr.GRPO / DAPO** 四后端强化学习示例，基于 **StrataBox** Python SDK（`stratabox`）构建。

相比面向 9B 模型标定的 [`03_heterogeneous_4backend_rl/`](../03_heterogeneous_4backend_rl/README_CN.md)（27B 在该题库训前可达 `~70–80%`，易出现简单题零方差饱和与标准 GRPO `/std` 缩放及长度偏置问题），本示例同步升级了题库难度、多轮交互闭环与策略优化算法：

- **12 道四后端题库**（`8` 训练 + `4` 留出，每后端 2+1）：MVCC + 可串行化快照隔离（SSI）、Raft Figure 2 / Figure 8 日志复制、B+ 树分裂/删除合并/范围查询、分段 CRC32 WAL 崩溃恢复与压缩、Firecracker KVM AST/RLIMIT/SSRF 安全加固、QEMU KVM Linux VIP 策略路由与 `tmpfs`/`SIGHUP` UDS 守护进程管理。
- **3-Turn 现场自修复闭环**：Turn 1 有状态 `<bash>` 探查 → Turn 2 候选补丁 + `FnCall` 语法预检 + 沙箱内运行公开自测（通过者快路径进入隐测）→ Turn 3 将 `stderr`/traceback 回传给失败轨迹做针对性修复，每波在 36 个并发有状态沙箱（12 容器 + 12 MicroVM + 12 FullVM）+ `12 fncall`（`48` 轨迹/波）上驱动两轮 `idle_auto_pause_ms` 自动休眠与唤醒周期。
- **Dr.GRPO + DAPO 策略更新**：不除 `/std` 的均值中心化优势 `adv = r - mean(r)`、mini-batch 全局 token 级归一化、DAPO 非对称 Clip-Higher `[0.80, 1.28]`、正锚定动态组过滤（跳过全解组与全 0 组）以及结果主导奖励（`pass_ratio == 0.0` 时固定返回 `0.0`）。
- **`Avg@K` / `Pass@K` + Greedy 评测**：训前与训后同时测量 48 并发 `Avg@4` / `Pass@4` 与确定性 Greedy `Pass@1`。

---

## 目录结构

| 文件 | 作用说明 |
| :--- | :--- |
| [`frontier_tasks.py`](frontier_tasks.py) | 题库统一导出入口：重导出 12 题四后端套件（`8` 训练 + `4` 留出）、`PUBLIC_TEST_CMDS` / `FNCALL_PUBLIC_TESTS`、3-Turn Prompt 构造函数、Harbor 物化工具与 `compute_frontier_reward()`。 |
| `_f27_tasks_*.py` | 模块化题库实现：`_f27_tasks_spec.py`（共享规范加载与奖励）、`_f27_tasks_t0_ssi_raft.py`、`_f27_tasks_t0_bplus.py`、`_f27_tasks_t1_t2.py`、`_f27_tasks_t3.py` 与 `_f27_tasks_prompts.py`（目录组装、Prompt 与 Harbor 物化）。 |
| [`dapo_env.py`](dapo_env.py) | 环境统一导出入口：重导出 `Frontier3TurnEnv`、`open_stratabox_client()`、`TrajectoryWAL` 及遥测/评测汇总函数。 |
| `_f27_env_*.py` | 环境子模块：`_f27_env_wal.py`（WAL 与遥测汇总）、`_f27_env_preflight.py`（EROFS 层上传与 Oracle 预检）、`_f27_env_verify.py`（隐藏判题与沙箱销毁）与 `_f27_env_rollout.py`（3-Turn 波次编排）。 |
| [`train_dapo.py`](train_dapo.py) | CLI 启动入口：支持 `--mode dry-run`、`--oracle-preflight` 与 `--mode local-gpu`。 |
| `_f27_dapo_*.py` | 训练器子模块：`_f27_dapo_dryrun.py`（`DryRun3TurnPolicyEngine`）、`_f27_dapo_loss.py`（多轮动作掩码对齐与 Dr.GRPO/DAPO 损失更新）、`_f27_dapo_gpu.py`（`LocalDAPOEngine`）与 `_f27_dapo_runner.py`（端到端训练管线）。 |

---

## 3-Turn 现场自修复与 2-Cycle 自动休眠架构

```mermaid
flowchart LR
    W["波次编排器 (train_dapo.py)<br/>8 道训练题 × G=6 = 48 轨迹/波<br/>36 并发有状态沙箱 + 12 FnCall"] --> T1["Turn 1：有状态探查<br/>36 沙箱并发拉起 (~3.1s) + &lt;bash&gt; 查源码"]

    T1 -->|"GPU 批量解码 #1<br/>（自动休眠周期 #1）"| T2["Turn 2：候选补丁 + 公开自测<br/>FnCall 语法预检 → 沙箱内运行公开单测"]

    T2 -->|"公开自测通过（快路径）"| V["隐藏判题（48 并发）<br/>防伪造隔离校验 + 结果奖励 [0, 1.55]"]
    T2 -->|"公开自测失败 / 语法错误<br/>GPU 批量解码 #2（自动休眠周期 #2）"| T3["Turn 3：针对性自修复<br/>注入沙箱 stderr / traceback 重修"]
    T3 -->|"二次语法预检"| V

    V --> U["Dr.GRPO + DAPO 更新<br/>adv = r - mean(r) · 全局 Token 归一化<br/>Clip-Higher [0.80, 1.28] · 过滤全解/全 0 组<br/>fsync TrajectoryWAL + Avg@K / Pass@K 评测"]
```

### 12 道四后端题库

| 分层 | 后端 | 训练题（每层 `2` 题） | 留出题（每层 `1` 题） |
| :--- | :--- | :--- | :--- |
| **Tier 0** | `fncall` | `fn-mvcc-ssi-engine`（MVCC + 可串行化快照隔离 + 写偏斜 / 三事务环检测）<br/>`fn-raft-log-replicator`（Raft RequestVote + Fig. 2 过期 AppendEntries 防截断 + Fig. 8 提交安全） | `fn-holdout-bplus-range`（`order=4` B+ 树：分裂、删除借位/合并/缩根与叶子链表范围查询） |
| **Tier 1** | `container` | `ctr-ledger-txn`（多文件 ACID 账本与原子回滚）<br/>`ctr-http-router`（多文件前缀树/中间件 HTTP 路由） | `ctr-holdout-event-wal`（多文件分段 CRC32 WAL：断尾截断、轮转与压缩） |
| **Tier 2** | `microvm` | `mvm-ast-expr-sandbox`（防御 MRO RCE 与大指数 DoS 的 AST 沙箱求值器）<br/>`mvm-subproc-rlimit-runner`（带 RLIMIT 内存/CPU/超时隔离的子进程执行器） | `mvm-holdout-ssrf-url-guard`（拦截内网/回环/IPv6 映射网段与重定向的 SSRF 防护器） |
| **Tier 3** | `fullvm` | `fvm-daemon-supervise`（HTTP 守护进程拉活与故障恢复）<br/>`fvm-policy-route-vip`（Linux 回环 VIP `10.200.10.1/32` + `ip rule`/`table 100` 策略路由 + sysctl + TCP 服务 + `--cleanup`） | `fvm-holdout-tmpfs-quota-svc`（`tmpfs` `remount,noexec,nosuid,nodev` + `pipe-max-size`/`somaxconn` + `0660` UDS + `SIGHUP` 热重载） |

---

## 运行命令

### 1. 纯 CPU 3-Turn 四后端演练

拉起 3 节点本地 StrataBox 集群，验证四后端并发、Turn-2 失败 → Turn-3 自修复、`FnCall` 语法预检、2-Cycle `idle_auto_pause_ms`、Dr.GRPO/DAPO 组过滤与 `TrajectoryWAL` 落盘：

```bash
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \
  --mode dry-run \
  --waves 1 \
  --group-size 3 \
  --eval-k 2 \
  --out-dir /tmp/stratabox-ex05-dry
```

在无 `/dev/kvm` 的宿主机上可只运行前两层后端：

```bash
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \
  --mode dry-run --backends fncall,container --waves 1 --group-size 3 --eval-k 2
```

### 2. 12/12 Oracle + 公开自测 + KVM 隔离预检

验证全部 12 题的缺陷基线 `< 1.0`、Turn-2 公开自测返回 `0`、参考解得分 `1.0` 且四层隔离校验通过：

```bash
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py --oracle-preflight
```

### 3. 本地 GPU 训练 — `Qwen/Qwen3.8-27B` BF16（96GB 显卡，408 条 WAL 轨迹）

执行训前 `Avg@4` + Greedy 评测（60 条）、6 波并发 3-Turn 训练（`6 × 8 × 6 = 288` 条，每波 36 个有状态沙箱）与训后 `Avg@4` + Greedy 评测（60 条）：

```bash
python3 examples/05_frontier_27b_dapo_rl/train_dapo.py \
  --mode local-gpu \
  --model Qwen/Qwen3.8-27B \
  --waves 6 \
  --group-size 6 \
  --eval-k 4 \
  --edges 3 \
  --code-max-tokens 1536 \
  --max-len 3584 \
  --ppo-epochs 2 \
  --mini-batch-size 16 \
  --clip-eps-low 0.20 \
  --clip-eps-high 0.28 \
  --kl-beta 0.04 \
  --lr-max 8e-6 \
  --lr-min 2e-6 \
  --out-dir ./runs/frontier_27b_dapo \
  --save-adapter ./runs/frontier_27b_dapo/lora_adapter
```

---

## 实测基准结果（`Qwen/Qwen3.8-27B` BF16 · RTX PRO 6000 Blackwell 96GB）

在 StrataBox `v0.1.0`（3 节点，48 vCPU）+ `NVIDIA RTX PRO 6000 Blackwell Server Edition`（`94.97 GiB` 显存，BF16 LoRA `r=16`，`79.69M` 可训练参数，占用 `50.41 GiB`，`enable_thinking=False`）上完成测试，耗时 `172.0 分钟`，保存 `408` 条 3-Turn WAL 轨迹。沙箱侧与训练侧指标拆分如下。

### 1. 沙箱侧基础设施遥测（36 并发有状态沙箱 · 2-Cycle 自动休眠）

| 后端 | 训练创建数 | 启动均值 (`p95`) | Turn 1 执行 | Turn 2 自测 | 隐测判题 | 销毁均值 | 语法预检 (`拦截`, 均值) | 自动休眠 / 唤醒 | 回收内存 | 隔离校验 | 超时 / 报错 | 节点均衡 (`e1/e2/e3`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **T0 `fncall`** | `0` | — | — | `129.56 ms` | `157.93 ms` | — | `132` (`42`, `65.58 ms`) | `0P / 0R` | `0.00 MB` | `53/53` (`100%`) | `0 / 0` | 无状态 |
| **T1 `container`** | `72` | `587.20 ms` (`803.42 ms`) | `535.73 ms` | `236.10 ms` | `520.79 ms` | `193.50 ms` | `79` (`0`, `45.63 ms`) | `215P / 210R` | `500.66 MB` | `67/67` (`100%`) | `0 / 0` | `29 / 25 / 18` |
| **T2 `microvm`** | `72` | `1029.26 ms` (`1495.50 ms`) | `997.86 ms` | `755.29 ms` | `747.38 ms` | `388.17 ms` | `124` (`59`, `84.48 ms`) | `185P / 149R` | `14,855.54 MB` | `36/36` (`100%`) | `0 / 0` | `22 / 18 / 32` |
| **T3 `fullvm`** | `72` | `1473.76 ms` (`2060.52 ms`) | `918.41 ms` | `1679.86 ms` | `3129.93 ms` | `395.89 ms` | `111` (`27`, `115.50 ms`) | `164P / 146R` | `41,110.80 MB` | `54/54` (`100%`) | `0 / 0` | `25 / 28 / 19` |
| **6 波训练汇总** | `216` | 36 沙箱墙钟 `3.03–3.22 s` | 均 `1.18 s` | 均 `5.36 s` | 均 `12.63 s` | 均 `0.52 s` | `446` (`128` 拦截) | `564P / 505R` | `55.14 GiB` | `210/210` (`100%`) | `0 / 0` | `0` 残留 |

- **全集群汇总（`fleet_final`，408 条轨迹）**：累计 `948` 次 Auto-Pause、`670` 次 Auto-Resume，动态回收内存 `92.023 GiB`（单波 36 并发回收 `8.8 ~ 10.1 GiB`），`0` 残留沙箱、`0` 泄漏 cgroup（`stratabox doctor`：`8 passed, 0 failed`）。
- **Greedy 评测 TTL 处理**：首次基准运行中训后 Greedy 评测显式关闭了自动休眠（`idle_auto_pause_ms_override=0`），导致 `341.6s` 评测窗口内 2 个留出题沙箱触发默认 `300s` 活跃 TTL 回收。当前 `_f27_env_rollout.py` 在 Greedy 评测中同样保持 `idle_auto_pause_ms` 开启，使空闲沙箱进入休眠而非触发活跃 TTL。

### 2. 训练侧 RL 指标（Dr.GRPO + DAPO + 3-Turn 自修复）

| Wave | LR | 均奖 `R` | 全解率 `Fix%` | 隐测均分 `Pass%` | 有效组 (`跳过全0`) | 优化步 | `KL` | Clip 比例 | Turn-3 恢复 | 截断数 (`/48`) | GPU 生成 + 更新 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **W1** | `8.00e-6` | `0.3667` | `10.4%` | `31.2%` | `6/8` (`2`) | `6` | `0.000151` | `0.0002` | `2/32` | `20` | `745.4s + 370.6s` |
| **W2** | `7.43e-6` | `0.5281` | `20.8%` | `41.7%` | `6/8` (`2`) | `6` | `0.000204` | `0.0004` | `2/27` | `19` | `801.7s + 355.5s` |
| **W3** | `5.93e-6` | `0.5385` | `25.0%` | `40.4%` | `7/8` (`1`) | `6` | `0.000237` | `0.0004` | `3/31` | `24` | `842.0s + 463.5s` |
| **W4** | `4.07e-6` | `0.5115` | `25.0%` | `37.5%` | `7/8` (`1`) | `6` | `0.000254` | `0.0004` | `2/27` | `16` | `824.4s + 438.7s` |
| **W5** | `2.57e-6` | `0.5354` | `25.0%` | `40.4%` | `8/8` (`0`) | `6` | `0.000251` | `0.0003` | `2/31` | `21` | `892.7s + 575.5s` |
| **W6** | `2.00e-6` | `0.5885` | `29.2%` | `42.9%` | `7/8` (`1`) | `6` | `0.000307` | `0.0005` | `0/28` | `19` | `814.3s + 416.9s` |

- **训练趋势**：6 波训练均奖从 `0.367` 升至 `0.589`（+60.5%），波次全解率从 `10.4%` 升至 `29.2%`，隐测均分从 `31.2%` 升至 `42.9%`（+11.7 pp），KL 保持在 `0.00015 ~ 0.00031`，408 条轨迹中有 `17` 条借由 Turn-3 沙箱报错在第三轮修复为 `100%` 通过。
- **训前 → 训后 `Avg@4` / `Pass@4` 评测**：
  - **训练集 `Avg@4`（32 条轨迹）**：`25.0% → 28.1%`（+3.1 pp），隐测均分 `49.4% → 50.6%`（+1.2 pp），均奖 `0.6281 → 0.6547`，`Pass@4` 保持 `5/8 (62.5%)`。
  - **各层明细**：`microvm` 提升 `37.5% → 62.5%`（+25.0 pp，`Pass@4 1/2 → 2/2`，`mvm-subproc-rlimit-runner` `75% → 100%`，`mvm-ast-expr-sandbox` 借由 Turn-3 修复从 `0% → 25%`）；`fn-raft-log-replicator` 隐测均分 `65% → 85%`（+20.0 pp）；`ctr-ledger-txn` 从 W1 `1/6 (63%)` 升至 W6 `4/6 (90%)`，`ctr-http-router` 从 W1 `2/6 (60%)` 升至 W5 `5/6 (97%)` / W6 `4/6 (80%)`。
  - **单次 Greedy `Pass@1` 对照（8 道训练题）**：`2/8 (25.0%) → 1/8 (12.5%)`（`ctr-http-router` `100% → 80%`），说明小规模高难题集需结合多次采样 `Avg@K` 评估。
- **瓶颈归因 — `1536` Token 整文件重写截断**：
  - 288 条训练轨迹中，被截断轨迹（`119/288 = 41.3%`）全解率仅 `1.7%`（均分 `6.7%`），完整输出轨迹（`169/288 = 58.7%`）全解率为 `37.3%`（均分 `61.8%`）；全流程 96 次 `syntax_error` 中有 `94` 次（`97.9%`）由 `code_max_tokens=1536` 截断引起。
  - 改动较短的 `container`（均长 `745 tok`，截断率 `9.8%`）提升最明显，而需要整文件输出长代码的留出题（训前 `13/16 = 81.3%`、训后 `11/16 = 68.8%` 截断）维持在 `0%`。
  - **后续优化方向**：将补丁格式从整文件重写改为局部 `SEARCH / REPLACE` diff 块（或配合 `vLLM`/`SGLang` 推理服务将 `--code-max-tokens` 调至 `2560–3072`），可消除中途截断并缩短生成耗时。
