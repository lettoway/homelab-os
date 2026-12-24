# Homelab OS — Proxmox VE (PVE) 实测验收清单

> **重要隔离提示**：所有测试必须在**全新独立的测试 VM** 上进行，严禁触碰或修改 PVE 上任何现有生产/业务虚拟机（例如现有 VM 101）及其磁盘、网桥或 PCIe 直通配置。

---

## 1. 新建独立测试 VM 推荐规格

在 PVE Web 界面创建一台全新测试 VM（例如 `VM 901`，名称 `homelab-os-test`）：

| 项目 | 推荐配置 | 说明 |
| --- | --- | --- |
| **机型（Machine）** | `q35` | 与 OpenWrt / PCIe 直通拓扑保持一致 |
| **BIOS / 固件** | `OVMF (UEFI)` 或 `SeaBIOS` | 优先测 `SeaBIOS` 或 `OVMF`（双引导项均已预置） |
| **CPU** | `host`，`2`～`4` 核 | 需开启宿主机嵌套虚拟化以支持内部 OpenWrt KVM |
| **内存** | `4096 MiB` | 满足宿主机 + OpenWrt + Docker Compose 演练 |
| **系统盘（OS Disk）** | `32 GiB` VirtIO-SCSI / VirtIO-BLK | 模拟系统盘（验收 `is_os_disk: true` 保护） |
| **独立空白测试盘** | `16 GiB` VirtIO-SCSI（不分区、不挂载） | 用于验证 MergerFS / ZFS 入池与系统盘隔离 |
| **网卡（NIC）** | ≥ 2 张 VirtIO 网卡（建议 3 张） | 分别模拟 `WAN`、`LAN_BRIDGE`、`MGMT_RESCUE` |
| **串口（Serial Port）** | 添加 `Serial Port 0` (`socket`) | 用于核对 `console=ttyS0,115200n8` 串口输出 |
| **光驱（CD/DVD）** | 挂载校验通过的 `homelab-os-*.iso` | 调整引导顺序优先从光驱启动 |

---

## 2. ISO 产物校验与引导验证

### 2.1 上传 PVE 前哈希核对
- [ ] 从 GitHub Actions `build-iso.yml #4`（run `51594373731`）下载 `homelab-iso-artifacts` 并解压。
- [ ] 核对 `.iso` 的 SHA-256 与 `SHA256SUMS` 一致。
- [ ] 检查 `build-manifest.txt` 中 `git_commit`、`debian_suite` 与关键包版本符合预期。

### 2.2 引导与控制台验证
- [ ] 启动测试 VM，确认 GRUB 菜单显示双启动项：
  - `Homelab OS (AIO + IOMMU)`（默认）
  - `Homelab OS (Safe Mode - No IOMMU/VFIO)`
- [ ] 默认项正常引导，无 `error: file '/live/vmlinuz' not found` 等 GRUB 报错。
- [ ] 串口（PVE `xterm.js` / `qm terminal`）正常输出启动过程并最终停在 `homelab-os login:`。
- [ ] TTY1（PVE `noVNC`）自动托管并展示 `/usr/local/bin/rescue-tui` 救援菜单，无崩溃循环。
- [ ] 验证默认主机名为 `homelab-os`（`hostname` 返回 `homelab-os`）。

---

## 3. 服务状态与 Web UI 基础检查

登录终端后执行：

```bash
systemctl status systemd-networkd homelabd --no-pager
ls -la /run/homelab-os/homelabd.sock
curl -s http://127.0.0.1:8080/healthz | jq .
curl -s --unix-socket /run/homelab-os/homelabd.sock http://localhost/healthz | jq .
```

- [ ] `systemd-networkd.service` 与 `homelabd.service` 均为 `active (running)`。
- [ ] `/run/homelab-os/homelabd.sock` 存在且权限为 `0660`。
- [ ] `/healthz` 返回 `status: "ok"`、`safe_mode: false`、`tx_state: "IDLE"`。
- [ ] `GET /` 返回内嵌 4-Tab HTML 面板（可通过 SSH 端口转发 `ssh -L 18080:127.0.0.1:8080 user@<vm-ip>` 在本机浏览器打开 `http://127.0.0.1:18080/`，无需暴露非回环端口）。
- [ ] 在 Web UI **Tab 1（概览与硬件）** 中核对：
  - `GET /api/v1/state` 展示默认 `single_nic_side` 与 `revision: 1`；
  - `GET /api/v1/hardware/inventory` 正确列出测试 VM 的多张网卡、MAC、PCIe 地址、驱动与磁盘。

---

## 4. OpenWrt 镜像导入与 `50-homelab-*` 网络切换校验

### 4.1 `50-homelab-*` 网络预览与应用
- [ ] 在 Web UI **Tab 2（网络）** 点击“刷新预览”（`GET /api/v1/network/preview`），确认生成文件均带 `50-homelab-` 前缀。
- [ ] 在 `/etc/systemd/network/` 预先创建一个非托管测试文件（如 `10-host-manual.network`），执行网络应用与回滚后确认该非托管文件完好无损。
- [ ] 测试单张网卡 **Blink 物理定位**（`POST /api/v1/network/blink`，时长 `5` 秒），确认返回 `200` 且并发重复触发返回 `409 Conflict`。
- [ ] 验证 Commit-Confirm 事务闭环：通过 `/api/v1/tx/apply` 发起配置变更后，顶部出现 `PENDING_CONFIRM` 提示条；分别演练 `Confirm` 提交与超时自动回滚。

### 4.2 OpenWrt 固件导入与 XML 渲染
- [ ] 准备测试用 `.img.gz` 固件放入测试 VM `/tmp/openwrt-test.img.gz`。
- [ ] 在 **Tab 3（OpenWrt 与 Compose）** 执行导入（`POST /api/v1/compute/openwrt/import`），确认生成 `/var/lib/homelab-os/vms/openwrt/openwrt.img` 与 `firmware.sha256`。
- [ ] 执行 `Deploy`（`POST /api/v1/compute/openwrt/deploy`），核对生成的 `domain.xml` 网桥配置（`br-lan` / `br-wan`）合法且 `virsh list --all` 可见 `openwrt`。

---

## 5. 存储盘隔离门禁与挂载测试

- [ ] 在 **Tab 4（存储与共享）** 检查 `GET /api/v1/storage/disks`：
  - 系统盘明确标记为 **`is_os_disk: true` / 系统盘（不可入池）**，前端复选框置灰禁用；
  - 独立空白测试盘（例如 `/dev/sdb`）标记为 **可入池数据盘**。
- [ ] **系统盘保护红线测试**：通过 `curl` 尝试向 `/api/v1/storage/pools/plan` 提交系统盘或系统盘分区（如 `/dev/sda1`），确认后端硬拦截并返回 `403 Forbidden`。
- [ ] **MergerFS 两步式建池**：
  1. 仅勾选独立空白测试盘，先点击 `Plan` 确认生成合规转义单元名（如 `mnt-pools-testpool.mount`）且含 `# HOMELAB-OS MANAGED`；
  2. 勾选 `confirm: true` 后点击 `Create`，验证 `/etc/systemd/system/mnt-pools-testpool.mount` 创建并挂载成功；
  3. 验证未选中的其他盘完全未被触碰。
- [ ] **SMB / NFS 共享预览与回滚**：
  - 预览 `GET /api/v1/storage/shares/preview`，确认 Samba 仅操作 `# BEGIN/END HOMELAB-OS MANAGED` 块，NFS 仅操作 `/etc/exports.d/50-homelab.exports`。
- [ ] **安全销毁**：点击 `Destroy` 并二次确认，验证托管 `.mount` 单元被干净卸载并移除。

---

## 6. `rescue-tui` 离线救援与回滚演练

- [ ] **在线模式**：`homelabd` 运行时，执行 `rescue-tui --action status`，确认通过 `/run/homelab-os/homelabd.sock` 返回在线 `/healthz` 状态。
- [ ] **离线兜底模式**：手动停止 `homelabd`（`systemctl stop homelabd`），验证：
  - `rescue-tui --action status` 自动提示进入离线救援模式并读取本地 `state.yaml`；
  - `rescue-tui --action clear-passthrough` 原子清空直通列表、`revision + 1` 并同步更新 `state.yaml.sha256`；
  - `rescue-tui --action reset-network` 仅清理 `/etc/systemd/network/50-homelab-*` 托管文件，保留 `10-host-manual.network`；
  - `rescue-tui --action rollback-snapshot` 能恢复最近一个带完整 `meta.json` 的快照并清理 `active_tx.json`。
- [ ] 重新启动 `homelabd`（`systemctl start homelabd`），确认服务恢复正常且无校验错误。

---

## 7. 验收通过判定与清理

- [ ] 以上 6 个阶段核心项全部勾选通过。
- [ ] 测试完毕后可直接销毁独立测试 VM（`VM 901`），确认 PVE 宿主机及现有生产 VM（如 VM 101）零变动。
- [ ] 回到本地仓库执行 `v0.1.0-alpha.1` 打标与推送，触发 GitHub Release 自动归档。
