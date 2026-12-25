# OpenWrt Builder 产物与目录契约（`v0.1.0-beta.2` 正式规范）

本文档定义 `homelab-os`（方案 A：可写根分区 + 独立 `/var/lib/homelab-os` 持久化分区）内置 OpenWrt 编译闭环（`internal/mod/openwrtbuilder`，Go 原生重写并 1:1 对齐 InfraForge 关键安全契约）的持久化目录、校验规则与多架构产物映射规范。

---

## 1. 持久化目录约定

在独立持久化分区挂载点 `/var/lib/homelab-os` 下，OpenWrt 构建器使用以下标准目录结构（容器运行前自动对齐非 root `builder` 用户 UID/GID，防止宿主机 `root:root` 触发 `Permission denied`）：

```text
/var/lib/homelab-os/
├── state.yaml                   # 整机声明式唯一真相源
├── state.yaml.sha256            # Sidecar SHA-256 原始字节校验
├── last_tx_event.json           # 最近一次 Commit-Confirm / 回滚审计记录
├── snapshots/                   # 变更前快照目录
├── vms/openwrt/                 # OpenWrt 运行态镜像与 domain.xml
├── compose/                     # Docker Compose 托管项目
└── openwrt-builder/             # OpenWrt 构建器持久化根目录
    ├── src/                     # OpenWrt 源码工作树（持久化复用）
    ├── dl/                      # 源码下载缓存（跨构建持久化复用）
    ├── artifacts/               # 按 job_id 归档的编译产物（.img.gz + .manifest + SHA256SUMS + .sha256）
    ├── reports/                 # 脱敏 Markdown 两级核查报告
    ├── profiles/                # 持久化白名单、历史构建记录（已剥离初始密码）与配置模板
    ├── backups/                 # 现网 OpenWrt sysupgrade 备份包（0600 权限 + .sha256）
    └── logs/                    # 7 天 JSONL 轮转脱敏编译日志（0600 权限）
```

- 在纯 Live ISO 环境下若尚未挂载独立持久化分区，上述路径平滑退化至内存态/临时可写层，不影响 `homelabd` 开机就绪；容器挂载优先绑定方案 A 目录，也兼容命名卷回退。

---

## 2. 产物命名、校验格式与多架构映射（已核验闭环）

### 2.1 多架构目标产物映射规则

| `target_arch` | `boot_target` | 典型输出文件名模式 |
| :--- | :--- | :--- |
| `x86/64` | `seabios` | `openwrt-x86-64-generic-squashfs-combined.img.gz` |
| `x86/64` | `uefi` | `openwrt-x86-64-generic-squashfs-combined-efi.img.gz` |
| `x86/64` | `both` | 同时产出 `squashfs-combined.img.gz` 与 `squashfs-combined-efi.img.gz` |
| `armsr/armv8` | `uefi` | `openwrt-armsr-armv8-generic-squashfs-combined-efi.img.gz` |
| 通用清单 | - | `openwrt-<target>-<subtarget>-generic.manifest` |

### 2.2 `SHA256SUMS` 与 Sidecar 校验契约

1. 构建完成后，产物先以 `:ro` 只读卷方式导出至 `.part` 临时文件，计算 SHA-256 并原子 `rename` 至 `artifacts/<job_id>/<artifact_name>`；
2. 每个 `<job_id>` 产物目录**同时生成**两类校验文件：
   - 汇总文件 `SHA256SUMS`（标准 GNU `sha256sum` 格式：`<64位小写hex>  <filename>`）；
   - 单文件 Sidecar `<artifact_name>.sha256`（纯 64 位小写 hex 字符串）。
3. `POST /api/v1/compute/openwrt/import` 接收 `{ source: "builder", builder_job_id, artifact_name, expected_sha256, bios_mode, expected_format: "img.gz" }` 时，执行 4 道安全护栏：
   - `artifact_name` 仅允许纯文件名，且经 `filepath.EvalSymlinks` 校验不得越界至 `artifacts/<job_id>` 之外（越界返回 `403`）；
   - 后端重算文件真实 `SHA-256`，与请求 `expected_sha256` 及 Sidecar/`.sha256` / `SHA256SUMS` 三方核对（不符返回 `400`）；
   - 严禁将 `.manifest` 文件作为固件导入（返回 `400`）；
   - 仅停留在 `READY_FOR_DEPLOY` 预检态，绝不自动触发 `deploy`。

---

## 3. `dl/` 缓存清理策略与防误删红线（已核验闭环）

1. **精确触发时机**：
   - 自动触发：在 `make download` 完成后、或自愈状态机识别 `CorruptDownload`（哈希错误 / `unexpected end of file` / `not in gzip format`）时；
   - 手动触发：通过 `POST /api/v1/openwrt/builder/cache/clean`（需队列空闲、非 `dry-run` 下显式确认 `confirm_top_level_only: true`）。
2. **浅层防误删规则**：
   - 严格限定为 **`find dl -maxdepth 1 -type f -size -1024c -delete`**（或等效 Go 非递归遍历 `os.ReadDir(dlDir)`，仅删除 `Size < 1024` 字节的顶层普通文件）；
   - **严禁**删除 `>= 1024` 字节的正常完整缓存包、任何子目录、以及 `artifacts/`、`profiles/`、`backups/`、`reports/` 目录。

---

## 4. 敏感信息与日志落盘红线

- `99-homelab-init` 中的可选初始 `root` 密码与 `live/probe` / `live/backup` 的临时 SSH `secret` 仅在内存中使用（`[]byte` 并在 `defer` 中清零），绝不写入 `profiles/` 历史记录、`logs/` 环形缓冲或 JSONL 文件、`.config` 预览与 Markdown 核查报告；
- `/var/lib/homelab-os/openwrt-builder/logs/` 采用 7 天 JSONL 轮转（权限 `0600`），写入前强制执行正则与关键字脱敏。
