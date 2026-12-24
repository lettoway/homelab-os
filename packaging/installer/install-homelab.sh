#!/usr/bin/env bash
# Homelab OS 物理机系统盘安装脚本框架（强隔离安全门禁：--target-disk 必填，绝不触碰其他数据盘）
set -euo pipefail

TARGET_DISK=""
ASSUME_YES="false"
DRY_RUN="false"

usage() {
  cat <<'EOF'
用法: packaging/installer/install-homelab.sh --target-disk <dev> [--dry-run] [--yes]

选项:
  --target-disk <dev>  目标系统盘块设备路径（必填，例如 /dev/nvme0n1 或 /dev/sda）
  --dry-run            仅输出分区与安全隔离计划，不修改任何磁盘
  --yes                跳过交互式二次确认（仅建议在自动化无人值守场景使用）
  -h, --help           显示此帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-disk)
      TARGET_DISK="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --yes)
      ASSUME_YES="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[错误] 未知参数: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# 强制安全门禁 1：必须显式指定 --target-disk，严禁自动选盘或擦除全盘
if [[ -z "${TARGET_DISK}" ]]; then
  echo "[安全拦截] 必须显式指定 --target-disk <dev>（禁止自动挑盘或默认擦除任何磁盘）。" >&2
  usage >&2
  exit 2
fi

# 强制安全门禁 2：基础设备路径格式校验
if [[ ! "${TARGET_DISK}" =~ ^/dev/[a-zA-Z0-9._/-]+$ ]] || [[ "${TARGET_DISK}" == *".."* ]]; then
  echo "[安全拦截] 非法块设备路径: '${TARGET_DISK}'" >&2
  exit 2
fi

echo "=== Homelab OS 系统盘安装计划 ==="
echo "目标系统盘   : ${TARGET_DISK}"
echo "数据盘隔离   : 严格锁定仅操作 ${TARGET_DISK}，绝不扫描或触碰其他任何磁盘"
echo "分区表格式   : GPT"
echo "  分区 1     : 512 MiB  EFI System Partition (FAT32, /boot/efi)"
echo "  分区 2     : 剩余空间 Homelab OS 根分区 (ext4, /)"
echo "状态目录初始化:"
echo "  /var/lib/homelab-os/{snapshots,compose,vms/openwrt} (0750)"
echo "  /etc/homelab-os/state.default.yaml (安全单网口默认种子)"
echo "引导安装     : grub-install (UEFI/BIOS) + 双启动项（IOMMU 默认 / Safe Mode）"

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[Dry-Run] 仅输出安装与分区隔离计划，未对 ${TARGET_DISK} 执行任何写入操作。"
  exit 0
fi

if [[ ! -b "${TARGET_DISK}" ]]; then
  echo "[错误] 目标路径不是有效的块设备: ${TARGET_DISK}" >&2
  exit 1
fi

if [[ "${ASSUME_YES}" != "true" ]]; then
  echo ""
  echo "[高危确认] 即将清空目标系统盘 ${TARGET_DISK} 上的所有分区（其他磁盘不受影响）。"
  read -r -p "请输入大写的 YES 以继续，其他任意输入将中止: " CONFIRM
  if [[ "${CONFIRM}" != "YES" ]]; then
    echo "[已取消] 未执行任何磁盘写入操作。"
    exit 1
  fi
fi

echo "[提示] 当前为 Phase 3 安装器框架；实际物理机落盘将在目标 Debian Live 环境中接入 squashfs 解包与 grub-install。"
exit 0
