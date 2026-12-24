#!/usr/bin/env bash
# 基于 qemu-system-x86_64 的无头 ISO 引导与串口冒烟验证脚本
# 退出码约定:
#   0 = 引导成功并检测到预期内核/系统启动日志
#   1 = 引导失败或超时
#   2 = 参数非法、ISO 不存在或缺少 qemu-system-x86_64 依赖
set -euo pipefail

ISO_PATH=""
TIMEOUT_SEC=360

usage() {
  cat <<'EOF'
用法: packaging/iso/smoke-test-qemu.sh --iso <path> [--timeout <sec>]

选项:
  --iso <path>      待测试的 Homelab OS ISO 文件路径（必填）
  --timeout <sec>   最大等待引导超时秒数（默认: 360）
  -h, --help        显示此帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iso)
      ISO_PATH="${2:-}"
      shift 2
      ;;
    --timeout)
      TIMEOUT_SEC="${2:-}"
      shift 2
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

if [[ -z "${ISO_PATH}" ]]; then
  echo "[错误] 必须提供 --iso <path>" >&2
  exit 2
fi

if [[ ! -f "${ISO_PATH}" ]]; then
  echo "[错误] ISO 文件不存在: ${ISO_PATH}" >&2
  exit 2
fi

if ! [[ "${TIMEOUT_SEC}" =~ ^[0-9]+$ ]] || [[ "${TIMEOUT_SEC}" -lt 10 ]]; then
  echo "[错误] 非法 --timeout 值: '${TIMEOUT_SEC}'（需为 >= 10 的整数秒）" >&2
  exit 2
fi

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
  echo "[错误] 未找到 qemu-system-x86_64，请先安装 QEMU。" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)"
SERIAL_LOG="${TMP_DIR}/serial.log"
QEMU_PID=""

cleanup() {
  if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
    kill -TERM "${QEMU_PID}" 2>/dev/null || true
    sleep 1
    kill -KILL "${QEMU_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

ACCEL_ARGS=(-cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  echo "[信息] 检测到可用 /dev/kvm，启用 KVM 硬件加速"
  ACCEL_ARGS=(-enable-kvm -cpu host)
else
  echo "[信息] 未检测到可用 /dev/kvm，降级使用 TCG 软件仿真"
fi

echo "[信息] 启动 QEMU 无头引导冒烟: iso=${ISO_PATH}, timeout=${TIMEOUT_SEC}s"
qemu-system-x86_64 \
  "${ACCEL_ARGS[@]}" \
  -m 2048 \
  -smp 2 \
  -nographic \
  -monitor none \
  -serial "file:${SERIAL_LOG}" \
  -cdrom "${ISO_PATH}" \
  -boot d \
  -no-reboot >/dev/null 2>&1 &
QEMU_PID=$!

DEADLINE=$(( $(date +%s) + TIMEOUT_SEC ))
KERNEL_SEEN="false"
INIT_SEEN="false"

while [[ $(date +%s) -lt ${DEADLINE} ]]; do
  if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
    echo "[错误] QEMU 进程在引导完成前异常退出。" >&2
    if [[ -f "${SERIAL_LOG}" ]]; then
      echo "--- 串口日志末尾 ---" >&2
      tail -n 50 "${SERIAL_LOG}" >&2 || true
    fi
    exit 1
  fi

  if [[ -f "${SERIAL_LOG}" ]]; then
    if grep -qE "Linux version [0-9]+\." "${SERIAL_LOG}" 2>/dev/null; then
      KERNEL_SEEN="true"
    fi
    if grep -qE "(systemd\[1\]|Homelab OS|homelabd|rescue-tui|login:)" "${SERIAL_LOG}" 2>/dev/null; then
      INIT_SEEN="true"
    fi
    if [[ "${KERNEL_SEEN}" == "true" && "${INIT_SEEN}" == "true" ]]; then
      echo "[通过] 串口日志已检测到 Linux 内核与系统初始化启动标识。"
      exit 0
    fi
  fi
  sleep 2
done

echo "[失败] 等待 ${TIMEOUT_SEC}s 超时，未检测到完整引导标识（kernel=${KERNEL_SEEN}, init=${INIT_SEEN}）。" >&2
if [[ -f "${SERIAL_LOG}" ]]; then
  echo "--- 串口日志末尾 ---" >&2
  tail -n 60 "${SERIAL_LOG}" >&2 || true
fi
exit 1
