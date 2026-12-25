#!/usr/bin/env bash
# Homelab OS ISO 自动化构建入口（基于 Debian live-build，构建全程隔离在临时目录中）
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

SUITE="trixie"
MIRROR="https://deb.debian.org/debian"
VERSION="v0.1.0-dev"
ARCH="amd64"
OUTPUT_DIR="${REPO_ROOT}/dist/iso"
BACKPORTS="false"
DRY_RUN="false"

usage() {
  cat <<'EOF'
用法: packaging/iso/build.sh [选项]

选项:
  --suite <trixie|bookworm>  目标 Debian 发行版代号（默认: trixie）
  --backports                启用 backports 源（仅对 bookworm 生效，trixie 自动忽略）
  --mirror <URL>             Debian APT 镜像地址（默认: https://deb.debian.org/debian）
  --version <vX.Y.Z>         构建版本号（默认: v0.1.0-dev）
  --arch <amd64>             目标架构（默认: amd64）
  --output-dir <path>        产物输出目录（默认: dist/iso）
  --dry-run                  仅校验配置与包清单并打印拟执行计划，不执行实际构建
  -h, --help                 显示此帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --suite)
      SUITE="${2:-}"
      shift 2
      ;;
    --backports)
      BACKPORTS="true"
      shift
      ;;
    --mirror)
      MIRROR="${2:-}"
      shift 2
      ;;
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --arch)
      ARCH="${2:-}"
      shift 2
      ;;
    --output-dir)
      OUTPUT_DIR="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN="true"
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

case "${SUITE}" in
  trixie|bookworm) ;;
  *)
    echo "[错误] 不支持的 --suite 值: '${SUITE}'（仅支持 trixie 或 bookworm）" >&2
    exit 2
    ;;
esac

if [[ "${SUITE}" == "trixie" && "${BACKPORTS}" == "true" ]]; then
  echo "[提示] 当前 --suite 为 trixie，无需启用 bookworm-backports，已自动忽略 --backports"
  BACKPORTS="false"
fi

if [[ ! "${MIRROR}" =~ ^https?:// ]]; then
  echo "[错误] 非法 --mirror 地址: '${MIRROR}'（必须以 http:// 或 https:// 开头）" >&2
  exit 2
fi

if [[ "${ARCH}" != "amd64" ]]; then
  echo "[错误] 当前 Phase 3 仅支持 --arch amd64，收到: '${ARCH}'" >&2
  exit 2
fi

# 1. 校验必需模板、包清单、服务单元与 Go 入口源码完整性
REQUIRED_FILES=(
  "${SCRIPT_DIR}/auto/config"
  "${SCRIPT_DIR}/config/bootloaders/grub-pc/grub.cfg"
  "${SCRIPT_DIR}/config/package-lists/00-base.list.chroot"
  "${SCRIPT_DIR}/config/package-lists/10-network-aio.list.chroot"
  "${SCRIPT_DIR}/config/package-lists/20-compute.list.chroot"
  "${SCRIPT_DIR}/config/package-lists/30-storage-nas.list.chroot"
  "${SCRIPT_DIR}/config/includes.chroot/etc/systemd/system/homelabd.service"
  "${SCRIPT_DIR}/config/includes.chroot/etc/systemd/system/getty@tty1.service.d/override.conf"
  "${SCRIPT_DIR}/config/includes.chroot/etc/homelab-os/state.default.yaml"
  "${SCRIPT_DIR}/config/hooks/live/010-enable-services.hook.chroot"
  "${SCRIPT_DIR}/config/hooks/live/020-configure-network-defaults.hook.chroot"
  "${SCRIPT_DIR}/config/hooks/live/099-cleanup.hook.chroot"
  "${REPO_ROOT}/cmd/homelabd/main.go"
  "${REPO_ROOT}/cmd/rescue-tui/main.go"
  "${REPO_ROOT}/cmd/homelab-install/main.go"
)

for req in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "${req}" ]]; then
    echo "[错误] 缺少必需构建文件: ${req}" >&2
    exit 1
  fi
done

ISO_NAME="homelab-os-${VERSION}-${SUITE}-${ARCH}.iso"
GIT_SHA="$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo "unknown")"

echo "=== Homelab OS ISO 构建配置摘要 ==="
echo "Version      : ${VERSION}"
echo "Git Commit   : ${GIT_SHA}"
echo "Debian Suite : ${SUITE}"
echo "Backports    : ${BACKPORTS}"
echo "Arch         : ${ARCH}"
echo "APT Mirror   : ${MIRROR} (GPG 校验强制开启)"
echo "APT Areas    : main contrib non-free-firmware"
echo "Output Dir   : ${OUTPUT_DIR}"
echo "Output ISO   : ${ISO_NAME}"
echo "Artifacts    : ${ISO_NAME}, SHA256SUMS, build-manifest.txt"
echo "Binary Inject: config/includes.chroot/usr/local/bin/homelabd (0755)"
echo "               config/includes.chroot/usr/local/bin/rescue-tui (0755)"
echo "               config/includes.chroot/usr/local/bin/homelab-install (0755)"
echo "--- 预置包清单摘要 ---"
for plist in "${SCRIPT_DIR}"/config/package-lists/*.list.chroot; do
  pkg_count="$(grep -Ev '^\s*(#|$)' "${plist}" | wc -l | tr -d ' ')"
  echo "  $(basename "${plist}"): ${pkg_count} 个包"
done

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "--- Dry-Run 拟执行计划 ---"
  echo "1. 创建隔离临时工作目录: mktemp -d"
  echo "2. 交叉编译并注入: CGO_ENABLED=0 GOOS=linux GOARCH=${ARCH} go build ./cmd/homelabd & ./cmd/rescue-tui"
  echo "3. 配置 live-build: HOMELAB_SUITE=${SUITE} HOMELAB_BACKPORTS=${BACKPORTS} HOMELAB_MIRROR=${MIRROR} lb config"
  echo "4. 执行构建: lb build"
  echo "5. 生成产物: ${OUTPUT_DIR}/${ISO_NAME}, ${OUTPUT_DIR}/SHA256SUMS, ${OUTPUT_DIR}/build-manifest.txt"
  if ! command -v lb >/dev/null 2>&1; then
    echo "[提示] 当前环境未安装 live-build (lb)，--dry-run 模式已跳过实际构建并安全退出。"
  else
    echo "[提示] --dry-run 模式已完成校验，未执行实际构建。"
  fi
  exit 0
fi

# 2. 实际构建前置工具检查
if ! command -v lb >/dev/null 2>&1; then
  echo "[错误] 未找到 live-build (lb)，请在 Debian 容器或安装 live-build 后运行。" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

cp -a "${SCRIPT_DIR}/auto" "${WORK_DIR}/auto"
cp -a "${SCRIPT_DIR}/config" "${WORK_DIR}/config"
chmod 0755 "${WORK_DIR}/auto/config"
chmod 0755 "${WORK_DIR}"/config/hooks/live/*.hook.chroot

# 3. 准备并注入双二进制至 chroot /usr/local/bin
BIN_TARGET_DIR="${WORK_DIR}/config/includes.chroot/usr/local/bin"
mkdir -p "${BIN_TARGET_DIR}"

if [[ -n "${HOMELAB_PREBUILT_BIN_DIR:-}" && -f "${HOMELAB_PREBUILT_BIN_DIR}/homelabd" && -f "${HOMELAB_PREBUILT_BIN_DIR}/rescue-tui" && -f "${HOMELAB_PREBUILT_BIN_DIR}/homelab-install" ]]; then
  echo "[信息] 复用预编译二进制目录: ${HOMELAB_PREBUILT_BIN_DIR}"
  install -m 0755 "${HOMELAB_PREBUILT_BIN_DIR}/homelabd" "${BIN_TARGET_DIR}/homelabd"
  install -m 0755 "${HOMELAB_PREBUILT_BIN_DIR}/rescue-tui" "${BIN_TARGET_DIR}/rescue-tui"
  install -m 0755 "${HOMELAB_PREBUILT_BIN_DIR}/homelab-install" "${BIN_TARGET_DIR}/homelab-install"
else
  if ! command -v go >/dev/null 2>&1; then
    echo "[错误] 未找到 Go 编译器且未提供 HOMELAB_PREBUILT_BIN_DIR。" >&2
    exit 1
  fi
  echo "[信息] 交叉编译静态三二进制 (GOOS=linux GOARCH=${ARCH})..."
  (
    cd "${REPO_ROOT}"
    CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -trimpath -ldflags="-s -w" -o "${BIN_TARGET_DIR}/homelabd" ./cmd/homelabd
    CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -trimpath -ldflags="-s -w" -o "${BIN_TARGET_DIR}/rescue-tui" ./cmd/rescue-tui
    CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -trimpath -ldflags="-s -w" -o "${BIN_TARGET_DIR}/homelab-install" ./cmd/homelab-install
  )
  chmod 0755 "${BIN_TARGET_DIR}/homelabd" "${BIN_TARGET_DIR}/rescue-tui" "${BIN_TARGET_DIR}/homelab-install"
fi

# 4. 在隔离目录中执行 live-build
export HOMELAB_SUITE="${SUITE}"
export HOMELAB_ARCH="${ARCH}"
export HOMELAB_MIRROR="${MIRROR}"
export HOMELAB_VERSION="${VERSION}"
export HOMELAB_BACKPORTS="${BACKPORTS}"

(
  cd "${WORK_DIR}"
  lb config
  lb build
)

# 5. 收集产物、计算 SHA256SUMS 并生成 build-manifest.txt
mkdir -p "${OUTPUT_DIR}"
BUILT_ISO="$(find "${WORK_DIR}" -maxdepth 1 -type f -name '*.iso' | head -n 1 || true)"
if [[ -z "${BUILT_ISO}" || ! -f "${BUILT_ISO}" ]]; then
  echo "[错误] live-build 未生成 .iso 产物。" >&2
  exit 1
fi

cp -f "${BUILT_ISO}" "${OUTPUT_DIR}/${ISO_NAME}"
(
  cd "${OUTPUT_DIR}"
  sha256sum "${ISO_NAME}" > SHA256SUMS
)

if command -v xorriso >/dev/null 2>&1; then
  echo "=== ISO /live/ 文件清单 ==="
  xorriso -indev "${OUTPUT_DIR}/${ISO_NAME}" -ls /live 2>/dev/null || true
fi

BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
PKG_LIST_SNAPSHOT="${WORK_DIR}/binary/live/filesystem.packages"
{
  echo "Homelab OS Build Manifest"
  echo "========================="
  echo "build_time_utc=${BUILD_TIME}"
  echo "version=${VERSION}"
  echo "git_commit=${GIT_SHA}"
  echo "debian_suite=${SUITE}"
  echo "backports_enabled=${BACKPORTS}"
  echo "arch=${ARCH}"
  echo "mirror=${MIRROR}"
  echo "iso_file=${ISO_NAME}"
  if [[ -f "${PKG_LIST_SNAPSHOT}" ]]; then
    echo ""
    echo "[Key Package Versions]"
    grep -E '^(linux-image-|systemd|qemu-system-x86|libvirt-daemon-system|docker\.io|docker-compose|nftables|ethtool)' "${PKG_LIST_SNAPSHOT}" || true
  fi
} > "${OUTPUT_DIR}/build-manifest.txt"

echo "[完成] ISO 构建与校验产物已输出至: ${OUTPUT_DIR}"
