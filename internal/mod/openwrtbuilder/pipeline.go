package openwrtbuilder

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

const MaxSelfHealRounds = 3

var (
	// OfficialBaseLayerPackages 官方底层 8 核心包（保留官方主源，剔除第三方重复目录）。
	OfficialBaseLayerPackages = []string{
		"golang", "nftables", "firewall4", "luci-base", "dnsmasq", "dnsmasq-full", "curl", "openssl",
	}
	// ThirdPartyUpperLayerPackages 第三方上层 13 包（仅当第三方含 Makefile 时才删主源旧目录）。
	ThirdPartyUpperLayerPackages = []string{
		"xray-core", "sing-box", "chinadns-ng", "hysteria", "v2ray-geoip", "v2ray-geosite",
		"geoview", "luci-app-openclash", "luci-app-passwall2", "luci-app-tailscale", "tailscale",
		"luci-app-store", "taskd",
	}
	reFailedPkg = regexp.MustCompile(`(?i)package/(?:feeds/[^/]+/)?([a-zA-Z0-9_.-]+)\s+failed to build|ERROR:\s+package/[^\s/]+/([a-zA-Z0-9_.-]+)\s+failed`)
)

// ValidateSafeToken 校验 branch / target_arch / vm_name 等参数：禁止空、以 '-' 开头、含空白或控制字符。
func ValidateSafeToken(field, val string) error {
	t := strings.TrimSpace(val)
	if t == "" {
		return fmt.Errorf("%s 不能为空", field)
	}
	if strings.HasPrefix(t, "-") {
		return fmt.Errorf("%s 不允许以 '-' 开头（收到 %q）", field, val)
	}
	for _, r := range t {
		if r <= 0x20 || r == 0x7f || r == ';' || r == '|' || r == '&' || r == '`' || r == '$' || r == '\\' || r == '\'' || r == '"' {
			return fmt.Errorf("%s 包含非法空白或控制/特殊字符（收到 %q）", field, val)
		}
	}
	return nil
}

// ValidateRepoURL 校验源码仓库 URL：仅允许 http:// 或 https://，且禁止空白/控制字符。
func ValidateRepoURL(raw string) error {
	t := strings.TrimSpace(raw)
	if !strings.HasPrefix(t, "https://") && !strings.HasPrefix(t, "http://") {
		return fmt.Errorf("repo_url 仅允许 http:// 或 https:// 协议（收到 %q）", raw)
	}
	if err := ValidateSafeToken("repo_url", t); err != nil {
		return err
	}
	return nil
}

// BuildDotConfigSeed 按目标架构、引导格式与三层白名单生成 .config 种子片段（纯 LF）。
func BuildDotConfigSeed(targetArch, bootTarget string, mergedProtected []string) string {
	parts := strings.Split(strings.TrimSpace(targetArch), "/")
	target, subtarget := "x86", "64"
	if len(parts) >= 1 && parts[0] != "" {
		target = parts[0]
	}
	if len(parts) >= 2 && parts[1] != "" {
		subtarget = parts[1]
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "CONFIG_TARGET_%s=y\n", target)
	fmt.Fprintf(&sb, "CONFIG_TARGET_%s_%s=y\n", target, subtarget)
	if strings.EqualFold(target, "x86") && strings.EqualFold(subtarget, "64") {
		sb.WriteString("CONFIG_TARGET_x86_64_DEVICE_generic=y\n")
	}
	sb.WriteString("CONFIG_TARGET_ROOTFS_SQUASHFS=y\n")
	sb.WriteString("CONFIG_GRUB_IMAGES=y\n")
	bt := strings.ToLower(strings.TrimSpace(bootTarget))
	if bt == "uefi" || bt == "both" || strings.Contains(bt, "efi") {
		sb.WriteString("CONFIG_GRUB_EFI_IMAGES=y\n")
	}
	sb.WriteString("CONFIG_TARGET_IMAGES_GZIP=y\n")
	sb.WriteString("CONFIG_CCACHE=y\n")
	for _, pkg := range sortUniqueStrings(mergedProtected) {
		fmt.Fprintf(&sb, "CONFIG_PACKAGE_%s=y\n", pkg)
	}
	return toLF(sb.String())
}

// BuildPipelineScript 构造完整 OpenWrt 容器内编译脚本（对齐 InfraForge：条件去重、Golang<1.23 升级、断链修复、luci-app-tailscale 映射、make defconfig、find dl -maxdepth 1 -type f -size -1024c -delete）。
func BuildPipelineScript(
	repoURL, branch, targetArch, bootTarget string,
	parallelJobs int,
	dedupeFeeds bool,
	cleanDLBefore bool,
	previewOnly bool,
	whitelist WhitelistConfig,
	initScriptContent string,
) string {
	if parallelJobs < 1 {
		parallelJobs = 1
	}
	dotCfg := BuildDotConfigSeed(targetArch, bootTarget, whitelist.Merged())
	dotCfgB64 := base64.StdEncoding.EncodeToString([]byte(dotCfg))
	initB64 := base64.StdEncoding.EncodeToString([]byte(toLF(initScriptContent)))

	var sb strings.Builder
	sb.WriteString("set -eo pipefail\n")
	sb.WriteString("echo \"__HOMELAB_STAGE__:prepare:$(date -u +%s)\"\n")
	sb.WriteString("WORK_ROOT=\"${BUILD_WORKSPACE:-$HOME/openwrt}\"\n")
	sb.WriteString("SRC_DIR=\"$WORK_ROOT/src\"\n")
	sb.WriteString("mkdir -p \"$WORK_ROOT/dl\" \"$WORK_ROOT/artifacts\"\n")
	fmt.Fprintf(&sb, "if [ -d \"$SRC_DIR/.git\" ]; then cd \"$SRC_DIR\"; git fetch --tags origin; git checkout -f '%s' || git checkout -B '%s' 'origin/%s'; else rm -rf \"$SRC_DIR\"; git clone --depth=1 --branch '%s' '%s' \"$SRC_DIR\"; cd \"$SRC_DIR\"; fi\n",
		escapeSingleQuoted(branch), escapeSingleQuoted(branch), escapeSingleQuoted(branch), escapeSingleQuoted(branch), escapeSingleQuoted(repoURL))
	sb.WriteString("ln -sfn \"$WORK_ROOT/dl\" \"$SRC_DIR/dl\"\n")
	sb.WriteString("echo \"__HOMELAB_STAGE__:feeds:$(date -u +%s)\"\n")

	if dedupeFeeds {
		sb.WriteString("./scripts/feeds update -a\n")
		for _, basePkg := range OfficialBaseLayerPackages {
			fmt.Fprintf(&sb, "rm -rf feeds/small/%s feeds/small/*/%s feeds/kenzo/%s feeds/kenzo/*/%s 2>/dev/null || true\n", basePkg, basePkg, basePkg, basePkg)
		}
		for _, upperPkg := range ThirdPartyUpperLayerPackages {
			fmt.Fprintf(&sb, "if find feeds/small feeds/kenzo -maxdepth 3 -type f -path '*/%s/Makefile' 2>/dev/null | grep -q .; then rm -rf feeds/packages/*/%s feeds/luci/applications/%s package/lean/%s; fi\n", upperPkg, upperPkg, upperPkg, upperPkg)
		}
		sb.WriteString("GO_MK='feeds/packages/lang/golang/golang/Makefile'\n")
		sb.WriteString("if [ -f \"$GO_MK\" ] && grep -Eq 'PKG_VERSION:=1\\.(1[0-9]|2[0-2])\\.' \"$GO_MK\"; then rm -rf feeds/packages/lang/golang && git clone --depth=1 https://github.com/sbwml/packages_lang_golang.git feeds/packages/lang/golang; fi\n")
		if themeSpec, ok := ThemeRepositoryMap[strings.ToLower(whitelist.ActiveTheme)]; ok {
			fmt.Fprintf(&sb, "mkdir -p package/custom && rm -rf package/custom/%s && git clone --depth=1 '%s' package/custom/%s\n",
				whitelist.ActiveTheme, escapeSingleQuoted(themeSpec.RepoURL), whitelist.ActiveTheme)
		}
		sb.WriteString("find package/feeds -xtype l -delete 2>/dev/null || true\n")
		sb.WriteString("./scripts/feeds update -i && ./scripts/feeds install -a -f\n")
	} else {
		sb.WriteString("./scripts/feeds update -a && find package/feeds -xtype l -delete 2>/dev/null || true && ./scripts/feeds install -a -f\n")
	}

	sb.WriteString("mkdir -p files/etc/uci-defaults\n")
	fmt.Fprintf(&sb, "echo '%s' | base64 -d > files/etc/uci-defaults/99-homelab-init && chmod +x files/etc/uci-defaults/99-homelab-init\n", initB64)
	fmt.Fprintf(&sb, "echo '%s' | base64 -d > .config\n", dotCfgB64)
	sb.WriteString("if grep -q '^CONFIG_PACKAGE_luci-app-tailscale=y$' .config && ! find package/feeds -maxdepth 2 -name 'luci-app-tailscale' 2>/dev/null | grep -q .; then\n")
	sb.WriteString("  if [ -e package/feeds/luci/luci-app-tailscale-community ]; then echo 'CONFIG_PACKAGE_luci-app-tailscale-community=y' >> .config; elif [ -e package/feeds/kenzo/luci-app-vantage-tailscale ]; then echo 'CONFIG_PACKAGE_luci-app-vantage-tailscale=y' >> .config; fi\n")
	sb.WriteString("fi\n")
	sb.WriteString("make defconfig\n")

	if previewOnly {
		sb.WriteString("grep -E '^(CONFIG_TARGET_|CONFIG_GRUB_|CONFIG_CCACHE=|CONFIG_VIRTIO_SUPPORT=|CONFIG_USE_APK=|CONFIG_LINUX_|CONFIG_PACKAGE_)' .config | grep '=y$' | sort || true\n")
		sb.WriteString("exit 0\n")
		return toLF(sb.String())
	}

	if cleanDLBefore {
		sb.WriteString("find dl -maxdepth 1 -type f -size -1024c -delete 2>/dev/null || true\n")
	}
	sb.WriteString("echo \"__HOMELAB_STAGE__:compile:$(date -u +%s)\"\n")
	sb.WriteString("make download -j\"$(nproc)\"\n")
	sb.WriteString("find dl -maxdepth 1 -type f -size -1024c -delete 2>/dev/null || true\n")
	fmt.Fprintf(&sb, "make -j%d V=s\n", parallelJobs)
	sb.WriteString("echo \"__HOMELAB_STAGE__:package:$(date -u +%s)\"\n")
	return toLF(sb.String())
}

// CleanDLCacheTopLevelSmallFiles 严格等价于 `find dl -maxdepth 1 -type f -size -1024c -delete`：
// 仅检查 dlDir 顶层普通文件，仅删除 Size < 1024 字节的残缺文件，严禁删除正常缓存包、子目录或其它目录。
func CleanDLCacheTopLevelSmallFiles(dlDir string, dryRun bool) (matched []string, freedBytes int64, err error) {
	entries, err := os.ReadDir(dlDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, 0, nil
		}
		return nil, 0, err
	}
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, iErr := e.Info()
		if iErr != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() < 1024 {
			matched = append(matched, e.Name())
			freedBytes += info.Size()
			if !dryRun {
				if rErr := os.Remove(filepath.Join(dlDir, e.Name())); rErr != nil {
					return matched, freedBytes, rErr
				}
			}
		}
	}
	return matched, freedBytes, nil
}

// SelfHealDecision 描述三轮自愈状态机的单轮决策结果。
type SelfHealDecision struct {
	Round                   int    `json:"round"`
	Category                string `json:"category"` // RateLimit403 | CorruptDownload | GoToolchainTooOld | PackageCompileError | Unknown
	ErrorFingerprint        string `json:"error_fingerprint"`
	OffendingPackage        string `json:"offending_package,omitempty"`
	Action                  string `json:"action"`
	ShouldRetry             bool   `json:"should_retry"`
	AbortedForProtectedCore bool   `json:"aborted_for_protected_core"`
}

// DecideSelfHeal 实现三轮自愈状态机（错误指纹重复熔断 + 保护三层白名单不被自动剔除）。
func DecideSelfHeal(round int, logTail string, seenFingerprints map[string]struct{}, protected []string) SelfHealDecision {
	fp := computeErrorFingerprint(logTail)
	cat, offending := classifyFailure(logTail)
	protSet := toLowerSet(protected)

	if round > MaxSelfHealRounds {
		return SelfHealDecision{Round: round, Category: cat, ErrorFingerprint: fp, OffendingPackage: offending, Action: "已达最大自愈轮次(3)，停止重试", ShouldRetry: false}
	}
	if _, dup := seenFingerprints[fp]; dup {
		return SelfHealDecision{Round: round, Category: cat, ErrorFingerprint: fp, OffendingPackage: offending, Action: "检测到重复错误指纹，立即熔断防死循环", ShouldRetry: false}
	}
	seenFingerprints[fp] = struct{}{}

	switch cat {
	case "CorruptDownload":
		return SelfHealDecision{Round: round, Category: cat, ErrorFingerprint: fp, Action: "执行 find dl -maxdepth 1 -type f -size -1024c -delete 清理残缺包后续编", ShouldRetry: true}
	case "GoToolchainTooOld":
		return SelfHealDecision{Round: round, Category: cat, ErrorFingerprint: fp, Action: "切换 sbwml/packages_lang_golang 升级 Golang 工具链后续编", ShouldRetry: true}
	case "PackageCompileError":
		if _, isProtected := protSet[strings.ToLower(offending)]; isProtected {
			if round < MaxSelfHealRounds {
				return SelfHealDecision{Round: round, Category: cat, ErrorFingerprint: fp, OffendingPackage: offending, Action: "核心白名单包严禁取消勾选，更新 feed 并 -j1 重试", ShouldRetry: true}
			}
			return SelfHealDecision{Round: round, Category: cat, ErrorFingerprint: fp, OffendingPackage: offending, Action: "核心白名单包经 3 轮仍失败，严禁自动剔除，中止编译", ShouldRetry: false, AbortedForProtectedCore: true}
		}
		return SelfHealDecision{Round: round, Category: cat, ErrorFingerprint: fp, OffendingPackage: offending, Action: fmt.Sprintf("非核心包 %s 编译失败，取消勾选后续编", offending), ShouldRetry: true}
	default:
		return SelfHealDecision{Round: round, Category: cat, ErrorFingerprint: fp, Action: "切换 -j1 V=s 精确重试", ShouldRetry: round < MaxSelfHealRounds}
	}
}

func classifyFailure(logTail string) (category, offending string) {
	low := strings.ToLower(logTail)
	if strings.Contains(low, "hash of the downloaded file") || strings.Contains(low, "unexpected end of file") || strings.Contains(low, "not in gzip format") {
		return "CorruptDownload", ""
	}
	if strings.Contains(low, "requires go >=") || strings.Contains(low, "go.mod requires go") {
		return "GoToolchainTooOld", ""
	}
	if m := reFailedPkg.FindStringSubmatch(logTail); len(m) == 3 {
		if m[1] != "" {
			return "PackageCompileError", m[1]
		}
		return "PackageCompileError", m[2]
	}
	return "Unknown", ""
}

func computeErrorFingerprint(logTail string) string {
	var picked []string
	for _, line := range strings.Split(toLF(logTail), "\n") {
		low := strings.ToLower(line)
		if strings.Contains(low, "error") || strings.Contains(low, "failed") || strings.Contains(low, "403") {
			picked = append(picked, strings.TrimSpace(line))
		}
	}
	if len(picked) > 10 {
		picked = picked[len(picked)-10:]
	}
	canonical := strings.Join(picked, "\n")
	if canonical == "" {
		canonical = strings.TrimSpace(logTail)
	}
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// ParseSHA256Sidecar 解析单文件 .sha256 sidecar 内容：
// 同时兼容纯 64 位十六进制哈希与 GNU sha256sum 标准格式（`<64-hex>  <filename>`）；
// 空内容或首字段非 64 位合法十六进制字符串时返回错误。
func ParseSHA256Sidecar(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("sidecar 校验文件为空")
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", errors.New("sidecar 校验文件为空")
	}
	first := strings.ToLower(fields[0])
	if len(first) != 64 {
		return "", fmt.Errorf("sidecar 哈希长度非法（期望 64 位 hex，实际 %d 位）", len(first))
	}
	if _, err := hex.DecodeString(first); err != nil {
		return "", fmt.Errorf("sidecar 包含非十六进制字符: %w", err)
	}
	return first, nil
}

// ArchiveBuildArtifacts 在编译完成后从 src/bin/targets/<target_arch>/ 收集 .img.gz 与 .manifest 产物，
// 按 `.part` 写入 -> 计算 SHA-256 -> 原子 rename 契约归档至 artifacts/<job_id>/，
// 自动生成汇总 SHA256SUMS 与单文件 <artifact>.sha256（GNU sha256sum 标准格式），并回填 ArtifactRecord 列表。
func ArchiveBuildArtifacts(rootDir, jobID, targetArch string) ([]ArtifactRecord, error) {
	if err := ValidateSafeToken("job_id", jobID); err != nil {
		return nil, err
	}
	archParts := make([]string, 0, 2)
	for _, seg := range strings.Split(strings.TrimSpace(targetArch), "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		archParts = append(archParts, seg)
	}
	if len(archParts) == 0 {
		archParts = []string{"x86", "64"}
	}

	targetDir := filepath.Join(append([]string{rootDir, "src", "bin", "targets"}, archParts...)...)
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		return nil, fmt.Errorf("读取编译输出目录 %s 失败: %w", targetDir, err)
	}

	var matched []string
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".img.gz") || strings.HasSuffix(lower, ".manifest") {
			matched = append(matched, name)
		}
	}
	sort.Strings(matched)
	if len(matched) == 0 {
		return nil, fmt.Errorf("编译输出目录 %s 中未发现 .img.gz 或 .manifest 产物", targetDir)
	}

	dstDir := filepath.Join(rootDir, "artifacts", jobID)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, fmt.Errorf("创建归档目录 %s 失败: %w", dstDir, err)
	}

	records := make([]ArtifactRecord, 0, len(matched))
	sumLines := make([]string, 0, len(matched))

	for _, name := range matched {
		srcPath := filepath.Join(targetDir, name)
		dstPath := filepath.Join(dstDir, name)
		partPath := dstPath + ".part"

		size, sumHex, copyErr := archiveSingleFileAtomic(srcPath, partPath, dstPath)
		if copyErr != nil {
			return nil, fmt.Errorf("归档产物 %s 失败: %w", name, copyErr)
		}

		// 再次核对已落盘产物的 SHA-256
		actualSize, actualHex, verifyErr := sha256OfFile(dstPath)
		if verifyErr != nil {
			return nil, fmt.Errorf("校验归档产物 %s 失败: %w", name, verifyErr)
		}
		verifyStatus := "MATCH"
		if actualHex != sumHex || actualSize != size {
			verifyStatus = "MISMATCH"
		}

		// GNU sha256sum 标准格式：`<64-hex>  <filename>\n`
		line := fmt.Sprintf("%s  %s", actualHex, name)
		if err := osadapter.WriteFileAtomic(dstPath+".sha256", []byte(line+"\n"), 0o644); err != nil {
			return nil, fmt.Errorf("写入 sidecar %s.sha256 失败: %w", name, err)
		}
		sumLines = append(sumLines, line)

		importable := verifyStatus == "MATCH" && strings.HasSuffix(strings.ToLower(name), ".img.gz")
		records = append(records, ArtifactRecord{
			Name:           name,
			SizeBytes:      actualSize,
			ExpectedSHA256: sumHex,
			ActualSHA256:   actualHex,
			VerifyStatus:   verifyStatus,
			Importable:     importable,
		})
	}

	if err := osadapter.WriteFileAtomic(filepath.Join(dstDir, "SHA256SUMS"), []byte(strings.Join(sumLines, "\n")+"\n"), 0o644); err != nil {
		return nil, fmt.Errorf("写入汇总 SHA256SUMS 失败: %w", err)
	}
	return records, nil
}

func archiveSingleFileAtomic(srcPath, partPath, dstPath string) (int64, string, error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return 0, "", err
	}
	defer in.Close()

	out, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, "", err
	}

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if err != nil {
		_ = out.Close()
		_ = os.Remove(partPath)
		return 0, "", err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(partPath)
		return 0, "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(partPath)
		return 0, "", err
	}
	if err := os.Rename(partPath, dstPath); err != nil {
		_ = os.Remove(partPath)
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// ParseStageMarkers 从容器 stdout 中解析 `__HOMELAB_STAGE__:<name>:<unix_sec>` 阶段时间戳。
func ParseStageMarkers(stdout string) map[string]time.Time {
	res := make(map[string]time.Time)
	for _, line := range strings.Split(toLF(stdout), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "__HOMELAB_STAGE__:") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 3 {
			continue
		}
		sec, err := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
		if err != nil || sec <= 0 {
			continue
		}
		res[strings.TrimSpace(parts[1])] = time.Unix(sec, 0).UTC()
	}
	return res
}
