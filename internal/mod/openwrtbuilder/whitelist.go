package openwrtbuilder

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const DefaultActiveThemePackage = "luci-theme-material3"

var (
	// ErrProtectedPackageRemoval 表示尝试移除第一层红线锁定包。
	ErrProtectedPackageRemoval = errors.New("安全红线拦截: 禁止移除第一层硬件与红线核心锁定包")
	validPkgNameRegex          = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,95}$`)
)

// HardRedlinePackages 红线级硬拦截包清单（12 包，缺失即 Blocked，严禁取消勾选）。
var HardRedlinePackages = []string{
	// 引导与系统核心
	"base-files", "grub2", "partx-utils", "e2fsprogs",
	// 虚拟化与网卡驱动
	"kmod-virtio-blk", "kmod-virtio-net", "kmod-virtio-scsi",
	"kmod-e1000e", "kmod-igb", "kmod-r8169",
	// 远程通道
	"tailscale", "kmod-tun",
}

// StaticProtectedCorePackages 第一层（硬件驱动与引导）+ 第二层（核心业务与管理）28 个默认防删白名单（1:1 对齐 InfraForge）。
var StaticProtectedCorePackages = []string{
	// 第一层：核心驱动与引导
	"base-files", "kmod-e1000e", "kmod-igb", "kmod-r8169",
	"kmod-virtio-net", "kmod-virtio-blk", "kmod-virtio-scsi",
	"kmod-crypto-aes", "grub2", "partx-utils", "e2fsprogs",
	// 第二层：核心业务与管理
	"luci", "luci-base", "luci-compat",
	"luci-app-openclash", "tailscale", "luci-app-tailscale",
	"luci-app-frpc", "luci-app-frps", "frpc", "frps",
	"ruby", "ruby-yaml", "curl", "ca-bundle",
	"coreutils-nohup", "iptables-nft", "ip-full", "kmod-tun",
}

// ThemeRepoSpec 描述独立主题及其可选配套配置仓库。
type ThemeRepoSpec struct {
	RepoURL             string `json:"repo_url"`
	CompanionConfigRepo string `json:"companion_config_repo,omitempty"`
}

// ThemeRepositoryMap 独立主题仓库自动映射表（对齐 InfraForge）。
var ThemeRepositoryMap = map[string]ThemeRepoSpec{
	"luci-theme-material3": {
		RepoURL: "https://github.com/AngelaCoolJx/luci-theme-material3.git",
	},
	"luci-theme-argon": {
		RepoURL:             "https://github.com/jerrykuku/luci-theme-argon.git",
		CompanionConfigRepo: "https://github.com/jerrykuku/luci-app-argon-config.git",
	},
}

// WhitelistConfig 表示三层防删白名单的持久化结构。
type WhitelistConfig struct {
	RedlineLocked   []string `json:"redline_locked"`
	CoreBusiness    []string `json:"core_business"`
	ActiveTheme     string   `json:"active_theme"`
	UserLocked      []string `json:"user_locked"`
	EffectiveMerged []string `json:"effective_merged"`
}

// WhitelistUpdateRequest 是 PUT /api/v1/openwrt/builder/whitelist 的请求体。
type WhitelistUpdateRequest struct {
	ActiveTheme   string   `json:"active_theme"`
	CoreBusiness  []string `json:"core_business,omitempty"`
	UserLocked    []string `json:"user_locked"`
	RedlineLocked []string `json:"redline_locked,omitempty"` // 若前端传回，用于校验是否试图移除红线包
}

// DefaultWhitelistConfig 返回默认三层防删白名单配置。
func DefaultWhitelistConfig() WhitelistConfig {
	redlineSet := toLowerSet(HardRedlinePackages)
	var business []string
	for _, p := range StaticProtectedCorePackages {
		if _, isRed := redlineSet[strings.ToLower(p)]; !isRed {
			business = append(business, p)
		}
	}
	cfg := WhitelistConfig{
		RedlineLocked: sortUniqueStrings(HardRedlinePackages),
		CoreBusiness:  sortUniqueStrings(business),
		ActiveTheme:   DefaultActiveThemePackage,
		UserLocked:    []string{},
	}
	cfg.EffectiveMerged = cfg.Merged()
	return cfg
}

// Merged 返回三层合并去重排序后的全部防删包清单。
func (w WhitelistConfig) Merged() []string {
	all := make([]string, 0, len(w.RedlineLocked)+len(w.CoreBusiness)+len(w.UserLocked)+1)
	all = append(all, w.RedlineLocked...)
	all = append(all, w.CoreBusiness...)
	if strings.TrimSpace(w.ActiveTheme) != "" {
		all = append(all, strings.TrimSpace(w.ActiveTheme))
	}
	all = append(all, w.UserLocked...)
	return sortUniqueStrings(all)
}

// ValidateAndApplyWhitelistUpdate 校验白名单更新请求：
// 若尝试移除第一层红线锁定包，显式返回 ErrProtectedPackageRemoval 并列出违规包名，严禁静默忽略。
func ValidateAndApplyWhitelistUpdate(current WhitelistConfig, req WhitelistUpdateRequest) (WhitelistConfig, error) {
	// 1. 校验若传入了 redline_locked，是否试图删除任何红线核心包
	if req.RedlineLocked != nil {
		gotSet := toLowerSet(req.RedlineLocked)
		var missing []string
		for _, must := range HardRedlinePackages {
			if _, ok := gotSet[strings.ToLower(must)]; !ok {
				missing = append(missing, must)
			}
		}
		if len(missing) > 0 {
			return current, fmt.Errorf("%w: 违规尝试移除 [%s]", ErrProtectedPackageRemoval, strings.Join(missing, ", "))
		}
	}

	// 2. 校验主题名与包名合法性
	theme := strings.TrimSpace(req.ActiveTheme)
	if theme == "" {
		theme = current.ActiveTheme
		if theme == "" {
			theme = DefaultActiveThemePackage
		}
	}
	if !strings.HasPrefix(strings.ToLower(theme), "luci-theme-") {
		theme = "luci-theme-" + theme
	}
	if !validPkgNameRegex.MatchString(theme) {
		return current, fmt.Errorf("非法主题包名 %q", req.ActiveTheme)
	}

	cleanUser := make([]string, 0, len(req.UserLocked))
	for _, p := range req.UserLocked {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		if !validPkgNameRegex.MatchString(t) {
			return current, fmt.Errorf("非法自定义锁定包名 %q", p)
		}
		cleanUser = append(cleanUser, t)
	}

	business := current.CoreBusiness
	if req.CoreBusiness != nil {
		cleanBiz := make([]string, 0, len(req.CoreBusiness))
		for _, p := range req.CoreBusiness {
			t := strings.TrimSpace(p)
			if t == "" {
				continue
			}
			if !validPkgNameRegex.MatchString(t) {
				return current, fmt.Errorf("非法业务包名 %q", p)
			}
			cleanBiz = append(cleanBiz, t)
		}
		business = sortUniqueStrings(cleanBiz)
	}

	updated := WhitelistConfig{
		RedlineLocked: sortUniqueStrings(HardRedlinePackages),
		CoreBusiness:  business,
		ActiveTheme:   theme,
		UserLocked:    sortUniqueStrings(cleanUser),
	}
	updated.EffectiveMerged = updated.Merged()
	return updated, nil
}

func toLowerSet(items []string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, s := range items {
		if t := strings.ToLower(strings.TrimSpace(s)); t != "" {
			m[t] = struct{}{}
		}
	}
	return m
}
