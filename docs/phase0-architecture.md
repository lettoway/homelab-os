# Homelab OS — Phase 0 架构与安全护栏说明

## 1. 模块边界

Homelab OS 控制平面采用单一 Go 二进制 `homelabd`，各层次职责严格隔离：

- `cmd/homelabd`：控制面入口，负责解析 CLI 参数、初始化状态存储、启动事务恢复、挂载 REST API 并响应 `SIGINT`/`SIGTERM` 优雅退出。
- `cmd/rescue-tui`：预留 TTY1 本地救援终端菜单入口（Phase 0 最小可编译骨架）。
- `internal/api`：基于 Go 标准库 `net/http` 的控制面 HTTP JSON API，不直接操作文件系统，所有读写经由 `state.TxManager` 完成。
- `internal/core/osadapter`：宿主机执行器抽象层。所有底层命令执行与系统文件写入必须经由 `OSAdapter` 接口，严禁领域模块直接调用 `os/exec` 或 `os.WriteFile` 修改系统目录。
  - `WriteFileAtomic`：同目录临时文件 -> `Write` -> `Sync` -> `Close` -> `Rename`；父目录 `fsync` 通过 `//go:build unix` 与 `//go:build windows` 条件编译实现跨平台兼容。
  - `MockAdapter`：纯内存文件系统 + 命令记录器，支持按路径和命令名注入模拟错误。
  - `DryRunAdapter`：拦截宿主机写操作与命令执行，输出结构化审计日志与拟执行摘要。
- `internal/core/state`：声明式配置唯一真相源（`state.yaml`）、Sidecar SHA-256 校验（`state.yaml.sha256`）、快照管理与持久化 Commit-Confirm 事务状态机（`TxManager`）。
- `internal/mod/{hardware,network,compute,storage}`：领域模块接口契约占位，严禁在 Phase 0 编写任何真实宿主机破坏性操作。

## 2. 启动参数与真相源优先级

- `--listen`：默认 `127.0.0.1:8080`，仅监听本机回环避免默认暴露到外网。
- `--state-dir`：运行时状态根目录（默认 `/var/lib/homelab-os`），包含：
  - `state.yaml`：整机声明式总配置（唯一真相源，不含内嵌 checksum）。
  - `state.yaml.sha256`：原始字节的 SHA-256 十六进制摘要。
  - `active_tx.json`：活跃/未确认事务持久化状态（无活跃事务时不存在）。
  - `snapshots/<tx_id>/`：变更前快照目录（含旧版 `state.yaml`、`state.yaml.sha256` 与最后写入的完成标记 `meta.json`）。
- `--seed-config`：仅当 `<state-dir>/state.yaml` **不存在** 时生效；读取并经 `Validate` 校验后原子写入 `state.yaml` 与 `state.yaml.sha256`。若 `state.yaml` 已存在，直接忽略 `--seed-config`。
- `--dry-run`：启用模拟模式，拦截宿主机写操作与命令执行，但允许读写 `--state-dir` 内的状态文件演练完整事务。
- `--safe-mode`：强制安全模式，仅开放 `/healthz`、只读状态查询与手动回滚，拒绝新的 `apply` 请求。

## 3. Commit-Confirm 事务状态机流转

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> PRECHECKING : Apply()
    PRECHECKING --> IDLE : 校验失败（无落盘）
    PRECHECKING --> SNAPSHOTTING : 校验通过
    SNAPSHOTTING --> APPLYING : 快照 + meta.json 完成 -> 写 active_tx.json
    APPLYING --> ROLLING_BACK : 写状态或执行失败
    APPLYING --> PENDING_CONFIRM : 执行成功（启动超时定时器）
    PENDING_CONFIRM --> COMMITTED : Confirm(txID)（先停定时器再删 active_tx.json）
    PENDING_CONFIRM --> ROLLING_BACK : 超时自动回滚 / Rollback(txID)
    ROLLING_BACK --> ROLLED_BACK : 快照恢复成功并删 active_tx.json
    COMMITTED --> IDLE
    ROLLED_BACK --> IDLE
```

## 4. 防竞态与重启恢复机制

1. **快照先于事务文件**：`SNAPSHOTTING` 阶段先原子写入快照 `state.yaml`、`state.yaml.sha256`，最后写入 `meta.json` 作为完成标记；仅在快照完整完成后，才原子写入 `active_tx.json`。
2. **互斥锁防竞态**：`Confirm(txID)`、`Rollback(txID)` 与超时自动回滚 goroutine 共享同一把 `TxManager.mu` 互斥锁。`Confirm` 拿到锁后校验 `txID` 与 `PENDING_CONFIRM` 状态，立即调用 `cancelTimer()` 取消定时器并清理 `active_tx.json`。超时 goroutine 拿到锁后先检查 `timerCtx.Err() != nil` 与 `activeTx` 是否匹配，防止已提交后被误回滚。
3. **重启自动恢复与安全模式兜底**：`homelabd` 启动初始化 `TxManager` 时检查 `active_tx.json`：
   - 若存在且对应 `snapshot_dir/meta.json` 完整 -> 自动从快照恢复旧版 `state.yaml` 与 `state.yaml.sha256`，打印告警日志并清理 `active_tx.json`。
   - 若 `meta.json` 缺失、快照损坏或恢复失败 -> 保留 `active_tx.json` 并自动切入 `safe-mode`，拒绝新 `apply`，等待人工介入。
