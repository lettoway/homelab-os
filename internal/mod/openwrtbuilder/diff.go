package openwrtbuilder

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// FirmwareDiffLevel 表示两级换盘门禁的评估结果。
type FirmwareDiffLevel string

const (
	DiffLevelPass    FirmwareDiffLevel = "PASS"
	DiffLevelWarning FirmwareDiffLevel = "WARNING"
	DiffLevelBlocked FirmwareDiffLevel = "BLOCKED"

	CrossGenWarningBanner = "检测到跨代变更，仅建议分层迁入业务配置，禁止整包 sysupgrade -r"
)

// X86KernelBuiltinSymbolMap x86/64 目标下静态内置于内核的驱动与符号映射（防止误报 Blocked）。
var X86KernelBuiltinSymbolMap = map[string]string{
	"kmod-virtio-blk": "CONFIG_VIRTIO_BLK=y",
	"kmod-virtio-net": "CONFIG_VIRTIO_NET=y",
	"kmod-virtio-scsi": "CONFIG_SCSI_VIRTIO=y",
	"kmod-crypto-aes": "CONFIG_CRYPTO_AES_NI_INTEL=y",
}

var (
	reDotConfigPkg     = regexp.MustCompile(`^\s*CONFIG_PACKAGE_([A-Za-z0-9_.+-]+)=y\s*$`)
	reDotConfigKernel  = regexp.MustCompile(`^\s*CONFIG_LINUX_(\d+)_(\d+)=y\s*$`)
	reKernelMajorMinor = regexp.MustCompile(`(\d+\.\d+)`)
	reDropbearPwdOn    = regexp.MustCompile(`uci\s+set\s+dropbear\.@dropbear\[0\]\.PasswordAuth=['"]?on['"]?`)
	reDropbearRootOn   = regexp.MustCompile(`uci\s+set\s+dropbear\.@dropbear\[0\]\.RootPasswordAuth=['"]?on['"]?`)
	reDropbearPwdOff   = regexp.MustCompile(`uci\s+set\s+dropbear\.@dropbear\[0\]\.(?:PasswordAuth|RootPasswordAuth)=['"]?(?:off|0)['"]?`)
	reDropbearLanBind  = regexp.MustCompile(`(?i)uci\s+set\s+dropbear\.@dropbear\[0\]\.Interface=['"]?lan['"]?`)
)

// LiveRouterBaseline 保存现网（或离线导入的）基线信息。
type LiveRouterBaseline struct {
	PackageManager    string            `json:"package_manager,omitempty"` // opkg | apk
	InstalledPackages []string          `json:"installed_packages"`
	PackageVersions   map[string]string `json:"package_versions,omitempty"`
	FirewallFramework string            `json:"firewall_framework,omitempty"` // fw3/iptables | fw4/nftables
	KernelVersion     string            `json:"kernel_version,omitempty"`
	ActiveTheme       string            `json:"active_theme,omitempty"`
	Network           *FirstBootInitConfig `json:"network,omitempty"`
}

// NetworkBaselineDiffItem 记录单条网络基线对比结果。
type NetworkBaselineDiffItem struct {
	Field        string `json:"field"`
	LiveValue    string `json:"live_value,omitempty"`
	PlannedValue string `json:"planned_value,omitempty"`
	Matches      bool   `json:"matches"`
}

// CrossGenCompatibilityCheck 记录包管理器/防火墙/内核大版本跨代变更。
type CrossGenCompatibilityCheck struct {
	HasCrossGenChange bool     `json:"has_cross_gen_change"`
	LivePM            string   `json:"live_pm,omitempty"`
	TargetPM          string   `json:"target_pm,omitempty"`
	LiveFirewall      string   `json:"live_firewall,omitempty"`
	TargetFirewall    string   `json:"target_firewall,omitempty"`
	LiveKernelMajor   string   `json:"live_kernel_major,omitempty"`
	TargetKernelMajor string   `json:"target_kernel_major,omitempty"`
	Reasons           []string `json:"reasons,omitempty"`
	BannerMessage     string   `json:"banner_message,omitempty"`
}

// ArtifactMetadataCheck 记录编译后产物格式、体积与哈希校验结果。
type ArtifactMetadataCheck struct {
	ExpectedFormat    string `json:"expected_format"`
	ActualFileName    string `json:"actual_file_name,omitempty"`
	BootFormatMatches bool   `json:"boot_format_matches"`
	CompressedBytes   int64  `json:"compressed_bytes"`
	UncompressedBytes int64  `json:"uncompressed_bytes"`
	SizeAnomaly       bool   `json:"size_anomaly"`
	SHA256            string `json:"sha256,omitempty"`
	Detail            string `json:"detail"`
}

// FirmwareDiffReport 是阶段一（预审）或阶段二（终核）的两级门禁核查报告。
type FirmwareDiffReport struct {
	Stage                       string                     `json:"stage"` // pre_build | post_build
	Level                       FirmwareDiffLevel          `json:"level"` // PASS | WARNING | BLOCKED
	PackageSourceLabel          string                     `json:"package_source_label"`
	GeneratedAt                 string                     `json:"generated_at"`
	HardBlockedViolations       []string                   `json:"hard_blocked_violations,omitempty"`
	MissingHardRedlinePackages  []string                   `json:"missing_hard_redline_packages,omitempty"`
	MissingBusinessPackages     []string                   `json:"missing_business_packages,omitempty"`
	KernelBuiltinSatisfied      []string                   `json:"kernel_builtin_satisfied,omitempty"`
	CompatibleAliasMatched      []string                   `json:"compatible_alias_matched,omitempty"`
	AddedPackages               []string                   `json:"added_packages,omitempty"`
	RemovedNonProtectedPackages []string                   `json:"removed_non_protected_packages,omitempty"`
	NetworkDiffs                []NetworkBaselineDiffItem  `json:"network_diffs,omitempty"`
	SSHBaselinePassed           bool                       `json:"ssh_baseline_passed"`
	SSHBaselineViolations       []string                   `json:"ssh_baseline_violations,omitempty"`
	CrossGen                    CrossGenCompatibilityCheck `json:"cross_gen"`
	ArtifactCheck               *ArtifactMetadataCheck     `json:"artifact_check,omitempty"`
	Recommendations             []string                   `json:"recommendations,omitempty"`
	Summary                     string                     `json:"summary"`
}

// ParseDotConfigPackages 解析 .config 中全部 CONFIG_PACKAGE_<name>=y 项。
func ParseDotConfigPackages(dotConfig string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, line := range strings.Split(toLF(dotConfig), "\n") {
		if m := reDotConfigPkg.FindStringSubmatch(line); len(m) == 2 {
			out[strings.ToLower(strings.TrimSpace(m[1]))] = struct{}{}
		}
	}
	return out
}

// ParseManifestPackages 解析 OpenWrt .manifest（每行格式：<pkg> - <version>）。
func ParseManifestPackages(manifest string) map[string]string {
	out := make(map[string]string)
	for _, raw := range strings.Split(toLF(manifest), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, " - "); idx > 0 {
			pkg := strings.ToLower(strings.TrimSpace(line[:idx]))
			ver := strings.TrimSpace(line[idx+3:])
			if pkg != "" {
				out[pkg] = ver
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {
			ver := ""
			if len(fields) > 1 {
				ver = fields[1]
			}
			out[strings.ToLower(fields[0])] = ver
		}
	}
	return out
}

// InspectInitScriptSSHBaseline 核查 99-homelab-init 的 SSH/Dropbear 红线基线。
func InspectInitScriptSSHBaseline(initScript string) []string {
	text := toLF(initScript)
	var violations []string
	if strings.TrimSpace(text) == "" {
		return []string{"SSH 基线红线：首次启动脚本 99-homelab-init 为空，缺少 Dropbear 登录保护配置"}
	}
	if !reDropbearPwdOn.MatchString(text) {
		violations = append(violations, "SSH 基线红线：缺失 dropbear.@dropbear[0].PasswordAuth='on'")
	}
	if !reDropbearRootOn.MatchString(text) {
		violations = append(violations, "SSH 基线红线：缺失 dropbear.@dropbear[0].RootPasswordAuth='on'")
	}
	if reDropbearPwdOff.MatchString(text) {
		violations = append(violations, "SSH 基线红线：检测到关闭 Dropbear 密码登录指令")
	}
	if reDropbearLanBind.MatchString(text) {
		violations = append(violations, "SSH 基线红线：存在 dropbear.@dropbear[0].Interface='lan' 强绑定，会拦截 tailscale0 远程 SSH")
	}
	return violations
}

// EvaluatePreBuild 执行阶段一编译前预审（.config + 99-homelab-init）。
func EvaluatePreBuild(
	live *LiveRouterBaseline,
	dotConfig string,
	kernelBuiltinConfig string,
	initScript string,
	protected []string,
	plannedNet FirstBootInitConfig,
) *FirmwareDiffReport {
	pkgSet := ParseDotConfigPackages(dotConfig)
	vers := make(map[string]string, len(pkgSet))
	for k := range pkgSet {
		vers[k] = ""
	}
	return buildDiffReport("pre_build", ".config（编译前预审）", live, pkgSet, vers, dotConfig, kernelBuiltinConfig, initScript, protected, plannedNet, nil)
}

// EvaluatePostBuild 执行阶段二编译后终核（.manifest 优先，必须结合 .config 识别 x86/64 内核内置驱动防误报 Blocked）。
func EvaluatePostBuild(
	live *LiveRouterBaseline,
	manifest string,
	dotConfig string,
	kernelBuiltinConfig string,
	initScript string,
	protected []string,
	plannedNet FirstBootInitConfig,
	expectedFormat string,
	artifactPath string,
	compressedBytes int64,
	uncompressedBytes int64,
	sha256Hex string,
) *FirmwareDiffReport {
	var pkgSet map[string]struct{}
	var vers map[string]string
	sourceLabel := ".manifest（编译后终核）"
	if strings.TrimSpace(manifest) != "" {
		vers = ParseManifestPackages(manifest)
		pkgSet = make(map[string]struct{}, len(vers))
		for k := range vers {
			pkgSet[k] = struct{}{}
		}
	} else {
		pkgSet = ParseDotConfigPackages(dotConfig)
		vers = make(map[string]string, len(pkgSet))
		for k := range pkgSet {
			vers[k] = ""
		}
		sourceLabel = ".config（无 .manifest，已回退解析）"
	}

	artCheck := evaluateArtifactMeta(expectedFormat, artifactPath, compressedBytes, uncompressedBytes, sha256Hex)
	return buildDiffReport("post_build", sourceLabel, live, pkgSet, vers, dotConfig, kernelBuiltinConfig, initScript, protected, plannedNet, artCheck)
}

func buildDiffReport(
	stage, sourceLabel string,
	live *LiveRouterBaseline,
	targetPkgs map[string]struct{},
	targetVers map[string]string,
	dotConfig, kernelBuiltinConfig, initScript string,
	protected []string,
	plannedNet FirstBootInitConfig,
	artCheck *ArtifactMetadataCheck,
) *FirmwareDiffReport {
	if len(protected) == 0 {
		protected = StaticProtectedCorePackages
	}
	protectedList := sortUniqueStrings(protected)
	redlineSet := toLowerSet(HardRedlinePackages)
	dotCfgLF := toLF(dotConfig)
	kcfgLF := toLF(kernelBuiltinConfig)

	var missingHard, missingBiz, builtinOK, aliasOK []string
	for _, pkg := range protectedList {
		low := strings.ToLower(pkg)
		if _, ok := targetPkgs[low]; ok {
			continue
		}
		if detail, ok := matchX86KernelBuiltin(low, dotCfgLF, kcfgLF); ok {
			builtinOK = append(builtinOK, detail)
			continue
		}
		if detail, ok := matchCompatibleAlias(low, targetPkgs); ok {
			aliasOK = append(aliasOK, detail)
			continue
		}
		if _, isRed := redlineSet[low]; isRed {
			missingHard = append(missingHard, pkg)
		} else {
			missingBiz = append(missingBiz, pkg)
		}
	}

	sshViolations := InspectInitScriptSSHBaseline(initScript)
	var hardViolations []string
	for _, hp := range missingHard {
		hardViolations = append(hardViolations, "缺失红线核心包："+hp)
	}
	hardViolations = append(hardViolations, sshViolations...)

	netDiffs := compareNetworkBaseline(live, plannedNet)
	hasNetDiff := false
	for _, d := range netDiffs {
		if !d.Matches {
			hasNetDiff = true
			break
		}
	}

	var added, removedNonProt []string
	if live != nil && len(live.InstalledPackages) > 0 {
		liveSet := toLowerSet(live.InstalledPackages)
		protSet := toLowerSet(protectedList)
		for p := range targetPkgs {
			if _, ok := liveSet[p]; !ok {
				added = append(added, p)
			}
		}
		for p := range liveSet {
			if _, ok := targetPkgs[p]; !ok {
				if _, isP := protSet[p]; !isP {
					removedNonProt = append(removedNonProt, p)
				}
			}
		}
		sort.Strings(added)
		sort.Strings(removedNonProt)
	}

	crossGen := evaluateCrossGen(live, targetPkgs, targetVers, dotCfgLF)

	level := DiffLevelPass
	if len(hardViolations) > 0 {
		level = DiffLevelBlocked
	} else if len(missingBiz) > 0 || hasNetDiff || crossGen.HasCrossGenChange || (artCheck != nil && (!artCheck.BootFormatMatches || artCheck.SizeAnomaly)) {
		level = DiffLevelWarning
	}

	var recs []string
	if len(hardViolations) > 0 {
		recs = append(recs, "命中红线硬拦截，已禁用固件换盘；请补齐缺失红线包或修正 99-homelab-init 后重新核查。")
	}
	if len(missingBiz) > 0 {
		recs = append(recs, fmt.Sprintf("存在 %d 项业务级缺失包，换盘前需显式二次确认（acknowledge_warnings: true）。", len(missingBiz)))
	}
	if crossGen.HasCrossGenChange {
		recs = append(recs, CrossGenWarningBanner)
	}
	if artCheck != nil && (!artCheck.BootFormatMatches || artCheck.SizeAnomaly) {
		recs = append(recs, "产物元信息告警："+artCheck.Detail)
	}
	if len(recs) == 0 {
		recs = append(recs, "红线核心、业务白名单、SSH 与网络基线均已达标，可执行受控换盘。")
	}

	summary := fmt.Sprintf("绿牌通过：全部红线与业务白名单完整，新增 %d 个包。", len(added))
	if level == DiffLevelBlocked {
		summary = fmt.Sprintf("红牌拦截：发现 %d 项红线违规（缺失红线包 %d、SSH 基线违规 %d），禁止换盘。", len(hardViolations), len(missingHard), len(sshViolations))
	} else if level == DiffLevelWarning {
		summary = fmt.Sprintf("黄牌告警：业务级缺失 %d 项、跨代变更=%v，换盘需二次确认。", len(missingBiz), crossGen.HasCrossGenChange)
	}

	return &FirmwareDiffReport{
		Stage:                       stage,
		Level:                       level,
		PackageSourceLabel:          sourceLabel,
		GeneratedAt:                 time.Now().UTC().Format(time.RFC3339),
		HardBlockedViolations:       hardViolations,
		MissingHardRedlinePackages:  missingHard,
		MissingBusinessPackages:     missingBiz,
		KernelBuiltinSatisfied:      builtinOK,
		CompatibleAliasMatched:      aliasOK,
		AddedPackages:               added,
		RemovedNonProtectedPackages: removedNonProt,
		NetworkDiffs:                netDiffs,
		SSHBaselinePassed:           len(sshViolations) == 0,
		SSHBaselineViolations:       sshViolations,
		CrossGen:                    crossGen,
		ArtifactCheck:               artCheck,
		Recommendations:             recs,
		Summary:                     summary,
	}
}

func matchX86KernelBuiltin(pkgLower, dotCfgLF, kcfgLF string) (string, bool) {
	sym, ok := X86KernelBuiltinSymbolMap[pkgLower]
	if !ok {
		return "", false
	}
	if !strings.Contains(dotCfgLF, "CONFIG_TARGET_x86_64=y") {
		return "", false
	}
	if strings.Contains(kcfgLF, sym) {
		return fmt.Sprintf("%s (Kernel Built-in: %s)", pkgLower, sym), true
	}
	if strings.Contains(dotCfgLF, "CONFIG_VIRTIO_SUPPORT=y") {
		return fmt.Sprintf("%s (Kernel Built-in Fallback: CONFIG_VIRTIO_SUPPORT=y)", pkgLower), true
	}
	return "", false
}

func matchCompatibleAlias(pkgLower string, targetPkgs map[string]struct{}) (string, bool) {
	if pkgLower == "luci-app-tailscale" {
		if _, ok := targetPkgs["luci-app-tailscale-community"]; ok {
			return "luci-app-tailscale -> luci-app-tailscale-community", true
		}
		if _, ok := targetPkgs["luci-app-vantage-tailscale"]; ok {
			return "luci-app-tailscale -> luci-app-vantage-tailscale", true
		}
	}
	if pkgLower == "iptables-nft" {
		_, hasFw4 := targetPkgs["firewall4"]
		_, hasIpt := targetPkgs["iptables"]
		_, hasLeg := targetPkgs["iptables-zz-legacy"]
		if hasFw4 && (hasIpt || hasLeg) {
			return "iptables-nft ~= firewall4 + iptables", true
		}
	}
	return "", false
}

func compareNetworkBaseline(live *LiveRouterBaseline, planned FirstBootInitConfig) []NetworkBaselineDiffItem {
	var liveNet *FirstBootInitConfig
	if live != nil {
		liveNet = live.Network
	}
	add := func(field, l, p string) NetworkBaselineDiffItem {
		lt, pt := strings.TrimSpace(l), strings.TrimSpace(p)
		return NetworkBaselineDiffItem{
			Field:        field,
			LiveValue:    lt,
			PlannedValue: pt,
			Matches:      lt == "" || strings.EqualFold(lt, pt),
		}
	}
	var lIP, lMask, lGW, lDNS, lDHCP string
	if liveNet != nil {
		lIP, lMask, lGW = liveNet.LanIP, liveNet.Netmask, liveNet.Gateway
		lDNS = strings.Join(strings.Fields(liveNet.DNS), " ")
		if liveNet.DisableLanDHCP {
			lDHCP = "1"
		} else {
			lDHCP = "0"
		}
	}
	pDHCP := "0"
	if planned.DisableLanDHCP {
		pDHCP = "1"
	}
	return []NetworkBaselineDiffItem{
		add("network.lan.ipaddr", lIP, planned.LanIP),
		add("network.lan.netmask", lMask, planned.Netmask),
		add("network.lan.gateway", lGW, planned.Gateway),
		add("network.lan.dns", lDNS, strings.Join(strings.Fields(planned.DNS), " ")),
		add("dhcp.lan.ignore", lDHCP, pDHCP),
	}
}

func evaluateCrossGen(live *LiveRouterBaseline, targetPkgs map[string]struct{}, targetVers map[string]string, dotCfgLF string) CrossGenCompatibilityCheck {
	var reasons []string
	var livePM, targetPM, liveFW, targetFW, liveKern, targetKern string

	if live != nil {
		livePM = strings.ToLower(strings.TrimSpace(live.PackageManager))
		liveFW = live.FirewallFramework
		if m := reKernelMajorMinor.FindStringSubmatch(live.KernelVersion); len(m) == 2 {
			liveKern = m[1]
		}
	}

	if _, ok := targetPkgs["apk"]; ok || strings.Contains(dotCfgLF, "CONFIG_USE_APK=y") {
		targetPM = "apk"
	} else if len(targetPkgs) > 0 {
		targetPM = "opkg"
	}
	if livePM != "" && targetPM != "" && livePM != targetPM {
		reasons = append(reasons, fmt.Sprintf("包管理器跨代变更：%s -> %s", livePM, targetPM))
	}

	if _, ok := targetPkgs["firewall4"]; ok {
		targetFW = "fw4/nftables"
	} else if _, ok := targetPkgs["firewall"]; ok {
		targetFW = "fw3/iptables"
	}
	if liveFW != "" && targetFW != "" && !strings.EqualFold(liveFW, targetFW) {
		reasons = append(reasons, fmt.Sprintf("防火墙框架跨代变更：%s -> %s", liveFW, targetFW))
	}

	if kv, ok := targetVers["kernel"]; ok && kv != "" {
		if m := reKernelMajorMinor.FindStringSubmatch(kv); len(m) == 2 {
			targetKern = m[1]
		}
	} else {
		for _, line := range strings.Split(dotCfgLF, "\n") {
			if m := reDotConfigKernel.FindStringSubmatch(line); len(m) == 3 {
				targetKern = m[1] + "." + m[2]
				break
			}
		}
	}
	if liveKern != "" && targetKern != "" && liveKern != targetKern {
		reasons = append(reasons, fmt.Sprintf("内核大版本跨代变更：%s -> %s", liveKern, targetKern))
	}

	banner := ""
	if len(reasons) > 0 {
		banner = CrossGenWarningBanner
	}
	return CrossGenCompatibilityCheck{
		HasCrossGenChange: len(reasons) > 0,
		LivePM:            livePM,
		TargetPM:          targetPM,
		LiveFirewall:      liveFW,
		TargetFirewall:    targetFW,
		LiveKernelMajor:   liveKern,
		TargetKernelMajor: targetKern,
		Reasons:           reasons,
		BannerMessage:     banner,
	}
}

func evaluateArtifactMeta(expectedFormat, artifactPath string, compressed, uncompressed int64, sha256Hex string) *ArtifactMetadataCheck {
	fileName := ""
	if strings.TrimSpace(artifactPath) != "" {
		fileName = filepath.Base(artifactPath)
	}
	expEFI := strings.Contains(strings.ToLower(expectedFormat), "efi")
	actEFI := strings.Contains(strings.ToLower(fileName), "efi")
	bootOK := fileName != "" && (expEFI == actEFI)
	sizeAnomaly := compressed <= 0 || compressed < 8*1024*1024 || (uncompressed > 0 && uncompressed < 32*1024*1024)
	var notes []string
	if !bootOK {
		notes = append(notes, fmt.Sprintf("引导格式不匹配（期望 %s，实际 %s）", expectedFormat, fileName))
	}
	if sizeAnomaly {
		notes = append(notes, fmt.Sprintf("镜像体积异常偏小（压缩=%dB，解压=%dB）", compressed, uncompressed))
	}
	detail := "校验正常"
	if len(notes) > 0 {
		detail = strings.Join(notes, "；")
	}
	return &ArtifactMetadataCheck{
		ExpectedFormat:    expectedFormat,
		ActualFileName:    fileName,
		BootFormatMatches: bootOK,
		CompressedBytes:   compressed,
		UncompressedBytes: uncompressed,
		SizeAnomaly:       sizeAnomaly,
		SHA256:            sha256Hex,
		Detail:            detail,
	}
}

// RenderSanitizedMarkdownReport 渲染经过强脱敏的 Markdown 两级核查报告（纯 LF）。
func RenderSanitizedMarkdownReport(report *FirmwareDiffReport) string {
	if report == nil {
		return "# Homelab OS OpenWrt 固件核查报告\n\n尚未生成核查报告。\n"
	}
	var sb strings.Builder
	sb.WriteString("# Homelab OS OpenWrt 新老固件对比与两级门禁核查报告\n\n")
	fmt.Fprintf(&sb, "- **核查阶段**：`%s`\n", report.Stage)
	fmt.Fprintf(&sb, "- **门禁结论**：`%s`\n", report.Level)
	fmt.Fprintf(&sb, "- **包清单来源**：`%s`\n", report.PackageSourceLabel)
	fmt.Fprintf(&sb, "- **生成时间**：`%s`\n", report.GeneratedAt)
	fmt.Fprintf(&sb, "- **摘要**：%s\n\n", report.Summary)

	if report.CrossGen.HasCrossGenChange {
		fmt.Fprintf(&sb, "> [!WARNING]\n> **%s**\n\n", report.CrossGen.BannerMessage)
		for _, r := range report.CrossGen.Reasons {
			fmt.Fprintf(&sb, "- %s\n", r)
		}
		sb.WriteByte('\n')
	}

	sb.WriteString("## 1. 红线硬拦截项\n\n")
	if len(report.HardBlockedViolations) == 0 {
		sb.WriteString("- 无红线违规。\n")
	} else {
		for _, v := range report.HardBlockedViolations {
			fmt.Fprintf(&sb, "- %s\n", v)
		}
	}

	sb.WriteString("\n## 2. 业务级缺失与兼容满足\n\n")
	if len(report.MissingBusinessPackages) == 0 {
		sb.WriteString("- 无业务级缺失包。\n")
	} else {
		for _, p := range report.MissingBusinessPackages {
			fmt.Fprintf(&sb, "- 缺失业务包：`%s`\n", p)
		}
	}
	for _, kb := range report.KernelBuiltinSatisfied {
		fmt.Fprintf(&sb, "- 内核内置满足：`%s`\n", kb)
	}
	for _, al := range report.CompatibleAliasMatched {
		fmt.Fprintf(&sb, "- 兼容等效满足：`%s`\n", al)
	}

	sb.WriteString("\n## 3. 网络与 SSH 基线\n\n")
	fmt.Fprintf(&sb, "- **SSH/Dropbear 基线**：`%v`\n", report.SSHBaselinePassed)
	for _, nd := range report.NetworkDiffs {
		fmt.Fprintf(&sb, "- `%s`: live=`%s`, planned=`%s`, matches=`%v`\n", nd.Field, nd.LiveValue, nd.PlannedValue, nd.Matches)
	}

	if report.ArtifactCheck != nil {
		sb.WriteString("\n## 4. 产物元信息\n\n")
		fmt.Fprintf(&sb, "- 文件：`%s` | 压缩：%d B | 解压：%d B | SHA256：`%s`\n",
			report.ArtifactCheck.ActualFileName, report.ArtifactCheck.CompressedBytes, report.ArtifactCheck.UncompressedBytes, report.ArtifactCheck.SHA256)
	}

	return SanitizeText(toLF(sb.String()))
}
