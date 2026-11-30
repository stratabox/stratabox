# 01 · StrataBox 快速上手与 DX 能力实战

[English](README.md) | [简体中文](README_CN.md) | [全部示例索引](../README_CN.md)

本目录提供两份开箱即用的 StrataBox Python SDK（`stratabox`）实战脚本，完整演示异步客户端（`StrataBoxClient`）与同步客户端（`SyncStrataBoxClient`）的核心工作流。

两份脚本默认均为**零配置自包含模式**：只要你不传 `--endpoint` 或 `STRATABOX_ENDPOINT`，脚本会自动定位本地 `stratabox-daemon`，拉起一个临时的多节点本地集群跑完全部演示，并在退出时干净回收进程与挂载点——不留任何僵尸进程或残留目录。

---

## 文件一览

| 脚本 | 涉及的 SDK 核心对象 | 演示内容 |
| :--- | :--- | :--- |
| [`quickstart_async.py`](quickstart_async.py) | `StrataBoxClient`、`Sandbox` | `FnCall` 常驻 Python 暖池（`< 5 ms` 热命中）；`upload_layer` / `layer_exists` / `list_layers` / `delete_layer` 不可变层管理；统一 `StrataBoxSandboxRunArgs` + 免双层 `await` 的 `async with client.run_sandbox(...)`；`--microvm` 一键切换 `Container` ↔ `MicroVM`；`write_files` + `upload_tar` + `list_modified_files()`；`idle_auto_pause_ms` 自动冻结与无感唤醒；`list_sandboxes` + `stop_project_sandboxes`。 |
| [`quickstart_sync.py`](quickstart_sync.py) | `SyncStrataBoxClient`、`SyncSandbox`、`SyncSandboxGroup` | 纯同步写法操作单沙箱与批量沙箱组（`pause_all` / `resume_all` / 退出自动 `stop_all`）；重点演示在**已有运行中 `asyncio` 事件循环内**安全调用 `SyncStrataBoxClient`（Jupyter / Hugging Face TRL / OpenRLHF 奖励函数的标准接法）。 |

---

## 运行前准备

在仓库根目录执行：

```bash
# 1. 一键编译发布版 stratabox、stratabox-daemon 与 100% 静态 musl stratabox-agent
make build

# 2. 安装 Python SDK (`stratabox`)
pip install "git+https://github.com/stratabox/stratabox-sdk-python.git"
# 或者如果你在同级目录检出了 SDK 仓库，直接可编辑安装：
# pip install -e ../stratabox-sdk-python
```

> **环境提示**：真实挂载 `EROFS`、`OverlayFS`、Namespaces 与 `cgroups v2` 需要在 Linux `x86_64` 上具备 `CAP_SYS_ADMIN` / `root` 权限。若使用 `--microvm` 模式，宿主机还需提供 `/dev/kvm` 并在 `PATH` 中安装 `firecracker`（`v1.18+`）。

---

## 运行方式

### 1. 默认自包含模式（自动拉起临时本地集群并清理）

```bash
# 异步版快速上手（默认使用 Container 后端）
python3 examples/01_quickstart/quickstart_async.py

# 同一套代码加一个参数切到 Firecracker MicroVM 硬件隔离后端
python3 examples/01_quickstart/quickstart_async.py --microvm

# 同步版快速上手（纯同步 + 批量沙箱组 + 运行中事件循环内调用）
python3 examples/01_quickstart/quickstart_sync.py
```

### 2. 连接已运行的 StrataBox 集群

先在一个终端启动常驻集群：

```bash
./target/release/stratabox-daemon cluster --listen 127.0.0.1:18080 --edges 2
```

再通过命令行参数或环境变量接入：

```bash
python3 examples/01_quickstart/quickstart_async.py \
  --endpoint http://127.0.0.1:18080 \
  --token stratabox-root-token

# 或者通过环境变量指定
export STRATABOX_ENDPOINT=http://127.0.0.1:18080
export STRATABOX_TOKEN=stratabox-root-token
python3 examples/01_quickstart/quickstart_sync.py --group-size 4
```

在自包含模式下，如果需要显式指定二进制位置，也可以通过 `STRATABOX_DAEMON_BIN` 和 `STRATABOX_AGENT_BIN` 环境变量覆盖自动探测路径。

---

## 核心原语说明

### 1. `FnCall` 常驻 Python 暖池（`use_warm_python=True`）
`client.run_fncall(StrataBoxFnCallArgs(..., use_warm_python=True))` 将无状态短函数直接调度至预热的隔离 Python 工作进程池（热命中 `warm_hit=True` 延迟 `< 5 ms`），无需占用有状态容器槽位或启动会话多路复用器。

### 2. HTTP 不可变层目录（`upload_layer` / `layer_exists` / `list_layers` / `delete_layer`）
`upload_layer("ws/my-repo:v1", local_dir, kind=LayerKind.WORKSPACE)` 将本地目录确定性打包并在节点侧编译为只读去重的 `EROFS` 分层，供并发沙箱零拷贝共享内核页缓存。配合 `layer_exists()` 可跳过重复上传，使用 `delete_layer()` 可回收临时测试层。

### 3. 统一 `StrataBoxSandboxRunArgs` 与直接 `async with client.run_sandbox(...)`
所有 `run_*` 与 `run_*_group` 返回的句柄同时实现 `__await__` 与 `__aenter__`/`__aexit__`，支持直接编写 `async with client.run_sandbox(...) as sbx:` 并在退出作用域时确定性销毁沙箱。通过修改 `backend` 字段（如 `--microvm`）即可在 `BackendKind.CONTAINER` 与 `BackendKind.MICROVM` 间切换。

### 4. 批量文件注入与 Upperdir 变更审计（`write_files` / `upload_tar` / `list_modified_files`）
`write_files()` 与 `upload_tar()` 支持在单次 RPC 内写入多文件映射或完整目录树。执行完成后，`list_modified_files()` 直接扫描底层 OverlayFS 可写层（容器读取宿主机侧 upperdir，VM 读取客体 `/mnt/rw/upper`），返回独立于沙箱内 `git` 状态的 `added` / `modified` / `deleted` / `opaque_dir` 审计记录（`ModifiedFileEntry.change`）。

### 5. 自动空闲冻结（`idle_auto_pause_ms`）与透明唤醒
配置 `idle_auto_pause_ms=1000` 后，当沙箱在设定窗口内无在途 RPC 时，`stratabox-edge` 会自动冻结进程并回收物理内存页（状态转为 `PAUSED`）。后续 `run_shell()` 或文件操作到达时，边缘节点自动将其透明恢复至 `RUNNING` 状态并保留文件系统与进程上下文。

### 6. 集群枚举与项目级批量清理（`list_sandboxes` / `stop_project_sandboxes`）
`list_sandboxes(project_id=...)` 支持跨计算节点查询活跃沙箱列表；`stop_project_sandboxes(project_id)` 可单次批量停止指定项目下的全部活跃沙箱（`BatchStopResult.stopped_ids`），立即释放 IAM 配额。

### 7. 兼容运行中事件循环的 `SyncStrataBoxClient` 与 `SyncSandboxGroup`
`SyncStrataBoxClient` 在独立后台守护线程中维护私有 `asyncio` 事件循环，提供标准同步 `with client.run_sandbox_group(..., count=G) as group:` 接口，可在普通同步脚本、Jupyter Notebook 以及已有事件循环的同步 RL 奖励回调中直接调用。

---

## 下一步推荐阅读

跑通这两份快速上手脚本后，推荐继续查看 [`../02_multiturn_swe_rl/`](../02_multiturn_swe_rl/README_CN.md)，了解如何把这些原语组合成一套完整的多轮 SWE 智能体强化学习（GRPO）训练与反奖励黑客评测流水线。
