# OpenWrt Builder 产物与目录契约（`v0.1.0-beta.1` 预留规范）

本文档定义 `homelab-os`（方案 A：可写根分区 + 独立 `/var/lib/homelab-os` 持久化分区）与外部/未来内置 OpenWrt 构建器（对齐 InfraForge 现有构建链路）之间的**只读接口契约**。

> **范围说明**：`v0.1.0-beta.1` 不搬运 OpenWrt 编译工具链或源码构建脚本（留待 `v0.1.0-beta.2`），仅锁定持久化目录规范与固件导入校验契约。

---

## 1. 持久化目录约定

在独立持久化分区挂载点 `/var/lib/homelab-os` 下预留以下子目录：

```text
/var/lib/homelab-os/
├── state.yaml                 # 整机声明式唯一真相源
├── state.yaml.sha256          # Sidecar SHA-256 原始字节校验
├── last_tx_event.json         # 最近一次 Commit-Confirm / 回滚审计记录
├── snapshots/                 # 变更前快照目录
├── vms/openwrt/               # OpenWrt 运行态镜像与 domain.xml
├── compose/                   # Docker Compose 托管项目
└── openwrt-builder/           # [beta.1 预留] OpenWrt 构建器持久化根目录
    ├── dl/                    # 源码下载缓存（跨构建持久化复用）
    ├── artifacts/             # 构建输出产物目录（.img.gz + .manifest + SHA256SUMS）
    └── profiles/              # 机型/软件集配置模板（.config / diffconfig）
```

- 在纯 Live ISO 环境下若尚未挂载独立持久化分区，上述路径平滑退化至内存态/临时可写层，不影响 `homelabd` 开机就绪。

---

## 2. 产物命名与校验契约（只读对齐 InfraForge 观测结果）

经只读核查本机 InfraForge 仓库（`InfraForge/publish/artifacts/` 与 `src/InfraForge.App/Program.cs`），现有 OpenWrt x86_64 产物命名如下：

1. **UEFI (OVMF) 引导镜像**：`openwrt-x86-64-generic-squashfs-combined-efi.img.gz`
2. **SeaBIOS 传统引导镜像**：`openwrt-x86-64-generic-squashfs-combined.img.gz`
3. **软件包清单**：`openwrt-x86-64-generic.manifest`

`homelabd` 导入接口（`POST /api/v1/compute/openwrt/import`）的契约要求：
- 仅接受标准后缀：`.img`、`.img.gz`、`.qcow2`、`.vmdk`；
- `.img.gz` 解压强制流式读取并受 `2 GiB` 上限保护（防 gzip 炸弹）；
- 导入完成后自动计算并原子写入 Sidecar 校验文件 `firmware.sha256`；
- 构建器输出目录应同步提供 `SHA256SUMS`（标准 `sha256sum` 格式）供 `beta.2` 自动化拉取前置校验。

---

## 3. `dl/` 缓存与防误删红线

为避免清理构建中间产物时误删耗时下载的源码包缓存，任何自动清理脚本必须严格遵守：
1. **浅层检索规则**：清理或巡检 `dl/` 顶层零散临时文件时，必须使用 `find dl -maxdepth 1`（或等效的非递归目录遍历），严禁无约束 `rm -rf dl/*` 或深层递归误删有效归档；
2. **原子落盘**：新产物必须先写入 `.part` 临时文件并完成 SHA-256 校验后再原子 `rename` 至 `artifacts/`，避免 `homelabd` 导入半截镜像。

---

## 4. `v0.1.0-beta.2` 待核验项

本机 InfraForge 源码中已确认 `squashfs-combined-efi.img.gz` 与 `squashfs-combined.img.gz` 产物路径，以下细节将在 `beta.2` 正式接入构建编排前进一步核验：
- [ ] InfraForge 远端构建机中 `dl/` 缓存清理脚本的精确触发时机与保留策略；
- [ ] 构建产物目录是否统一生成 `SHA256SUMS`（还是按单文件 `.sha256` sidecar 输出）；
- [ ] 多架构目标（如 `x86/64` 以外的 `armsr/armv8`）产物命名映射规则。
