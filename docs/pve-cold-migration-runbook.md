# PVE 非核心停机样本（如 VM 102）只读冷迁移演练说明

本说明用于指导在不触碰现网运行中 VM（如 VM 100/101/103）的前提下，对已停机的非核心样本机（如 **VM 102**）执行**只读拉取式冷迁移**预检与副本导出。

> **红线约定**：
> 1. 全程仅对源盘执行**只读读取**，绝不自动关停、修改或删除源 PVE VM；
> 2. 导出产物先落盘至 `.part` 临时文件并计算 `SHA-256`，校验通过后再原子 `rename` 至目标文件（若目标已存在则拒绝静默覆盖）。

---

## 步骤 1：只读预检配置与生成 `domain.xml`

通过 `homelabd` 只读预检接口提交源 `.conf` 原文：

```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/compute/pve/plan \
  -H "Content-Type: application/json" \
  -d "$(jq -Rs '{conf: .}' < /etc/pve/qemu-server/102.conf)"
```

核对返回报告中的：
- `blocked`: 必须为 `false`（若含 `hostpciX` 且命中宿主机管理网口则会被 fail-closed 拦截）；
- `missing_bridges`: 确认目标宿主机已准备对应网桥（如将 `vmbr0` 映射至 `br-lan`）；
- `storage_conversions`: 查看系统生成的只读 `qemu-img convert` / `vma extract` 建议命令。

---

## 步骤 2：只读导出磁盘副本（三类后端对应方式）

1. **`local` 目录存储**：使用 `DiskMigrator` 流式直拷 `.qcow2`/`.raw` 至 `/var/lib/homelab-os/vms/<vm>/`，自动生成 `.sha256` 校验文件；
2. **`local-lvm` / `local-zfs` 块存储**：在源 PVE 上通过 `qemu-img convert -f raw -O qcow2` 只读导出为 `.qcow2.part` 后校验 SHA-256 再原子改名；
3. **`vzdump` 备份归档**：对 `.vma.zst` 执行 `zstd -d` + `vma extract` + `qemu-img convert` 转换为 `.qcow2` 并生成 `.sha256`。

---

## 步骤 3：在隔离环境导入验证

在独立测试环境（如隔离测试机 VM 104）中使用 `virt-xml-validate domain.xml domain` 校验后执行 `virsh define`，确认启动、网卡 MAC 保留及串口输出正常后再决定后续切换。
