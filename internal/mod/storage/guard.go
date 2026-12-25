package storage

import (
	"fmt"
	stdpath "path"
	"regexp"
	"strings"

	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

const (
	AllowedMountPrefixPools   = "/mnt/pools/"
	AllowedMountPrefixHomelab = "/srv/homelab/"
)

var (
	poolNameRegex   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,31}$`)
	nvmePartRegex   = regexp.MustCompile(`^(/dev/nvme[0-9]+n[0-9]+)p[0-9]+$`)
	sdVdPartRegex   = regexp.MustCompile(`^(/dev/(?:sd|vd)[a-z]+)[0-9]+$`)
	byIDPartRegex   = regexp.MustCompile(`^(/dev/disk/by-id/.+)-part[0-9]+$`)
	devPrefixChecks = []string{"/dev/sd", "/dev/nvme", "/dev/vd", "/dev/disk/by-id/"}
)

// ValidatePoolName 校验存储池名：仅允许 ^[a-zA-Z][a-zA-Z0-9_-]{0,31}$。
func ValidatePoolName(name string) error {
	if !poolNameRegex.MatchString(name) {
		return fmt.Errorf("%w: 非法池名 %q（仅允许 ^[a-zA-Z][a-zA-Z0-9_-]{0,31}$）", ErrInvalidPoolSpec, name)
	}
	return nil
}

// NormalizeBaseDisk 将 Linux 分区路径归一至基础整盘路径，防止通过传入分区绕过 is_os_disk 检查。
// 示例：/dev/sda1 -> /dev/sda，/dev/nvme0n1p2 -> /dev/nvme0n1，/dev/vda1 -> /dev/vda。
func NormalizeBaseDisk(dev string) string {
	clean := stdpath.Clean(strings.TrimSpace(dev))
	if m := nvmePartRegex.FindStringSubmatch(clean); len(m) == 2 {
		return m[1]
	}
	if m := sdVdPartRegex.FindStringSubmatch(clean); len(m) == 2 {
		return m[1]
	}
	if m := byIDPartRegex.FindStringSubmatch(clean); len(m) == 2 {
		return m[1]
	}
	return clean
}

// ValidateDevicePath 校验单个 Linux 块设备路径格式与允许前缀。
func ValidateDevicePath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: 设备路径不能为空", ErrInvalidPoolSpec)
	}
	if strings.ContainsAny(raw, " \t\r\n\"'\\") || strings.Contains(raw, "..") {
		return "", fmt.Errorf("%w: 设备路径 %q 包含非法字符或路径穿越", ErrInvalidPoolSpec, raw)
	}

	clean := stdpath.Clean(raw)
	allowed := false
	for _, prefix := range devPrefixChecks {
		if strings.HasPrefix(clean, prefix) && len(clean) > len(prefix) {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", fmt.Errorf("%w: 不支持的设备路径前缀 %q（仅允许 /dev/sd*、/dev/nvme*、/dev/vd*、/dev/disk/by-id/*）", ErrInvalidPoolSpec, raw)
	}
	return clean, nil
}

// ValidateDiskSelection 校验整组设备路径：格式合法、不重复、挂载点 + 唯一标识（WWN/by-id/PARTUUID）双重防漂移拦截，且 fail-closed。
func ValidateDiskSelection(disks []string, inv *hardware.Inventory) ([]string, error) {
	if len(disks) == 0 {
		return nil, fmt.Errorf("%w: 至少需要指定 1 块数据盘", ErrInvalidPoolSpec)
	}

	knownDisks := make(map[string]hardware.DiskInfo)
	osWWNs := make(map[string]struct{})
	osByIDs := make(map[string]struct{})
	osPartUUIDs := make(map[string]struct{})

	if inv != nil {
		for _, d := range inv.Disks {
			isOS := d.IsOSDisk || hasProtectedOSMount(d.Mountpoints)
			d.IsOSDisk = isOS
			if p := stdpath.Clean(strings.TrimSpace(d.Path)); p != "" && p != "." {
				knownDisks[p] = d
			}
			if d.Name != "" {
				knownDisks["/dev/"+strings.TrimPrefix(d.Name, "/dev/")] = d
			}
			for _, bid := range d.ByIDPaths {
				cb := stdpath.Clean(strings.TrimSpace(bid))
				if cb != "" && cb != "." {
					knownDisks[cb] = d
					knownDisks[NormalizeBaseDisk(cb)] = d
					if isOS {
						osByIDs[strings.ToLower(cb)] = struct{}{}
						osByIDs[strings.ToLower(NormalizeBaseDisk(cb))] = struct{}{}
					}
				}
			}
			if isOS {
				if w := strings.ToLower(strings.TrimSpace(d.WWN)); w != "" {
					osWWNs[w] = struct{}{}
				}
				for _, pu := range d.PartUUIDs {
					if normPU := strings.ToLower(strings.TrimSpace(pu)); normPU != "" {
						osPartUUIDs[normPU] = struct{}{}
					}
				}
			}
		}
	}

	seen := make(map[string]struct{}, len(disks))
	cleaned := make([]string, 0, len(disks))
	for _, raw := range disks {
		dev, err := ValidateDevicePath(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[dev]; dup {
			return nil, fmt.Errorf("%w: 设备 %s 重复指定", ErrInvalidPoolSpec, dev)
		}
		seen[dev] = struct{}{}

		// Fail-closed 兜底：若未能探测到任何宿主机磁盘，严禁静默放行物理块设备
		if len(knownDisks) == 0 {
			return nil, fmt.Errorf("%w: 未探测到任何宿主机磁盘，出于系统盘保护红线拒绝所有物理块设备操作", ErrInvalidPoolSpec)
		}

		baseDisk := NormalizeBaseDisk(dev)
		if _, hitByID := osByIDs[strings.ToLower(dev)]; hitByID {
			return nil, fmt.Errorf("%w: %s 命中系统盘 by-id 唯一标识", ErrOSDiskProtected, dev)
		}
		if _, hitByID := osByIDs[strings.ToLower(baseDisk)]; hitByID {
			return nil, fmt.Errorf("%w: %s (基础盘 %s) 命中系统盘 by-id 唯一标识", ErrOSDiskProtected, dev, baseDisk)
		}

		info, okExact := knownDisks[dev]
		infoBase, okBase := knownDisks[baseDisk]
		if !okExact && !okBase {
			return nil, fmt.Errorf("%w: 未在硬件探测清单中找到设备 %s（基础盘 %s）", ErrInvalidPoolSpec, dev, baseDisk)
		}

		matched := info
		if !okExact {
			matched = infoBase
		}
		if matched.IsOSDisk || hasProtectedOSMount(matched.Mountpoints) {
			return nil, fmt.Errorf("%w: %s (基础盘 %s)", ErrOSDiskProtected, dev, baseDisk)
		}
		if w := strings.ToLower(strings.TrimSpace(matched.WWN)); w != "" {
			if _, hit := osWWNs[w]; hit {
				return nil, fmt.Errorf("%w: %s 的 WWN (%s) 与系统盘重合（防盘符漂移拦截）", ErrOSDiskProtected, dev, matched.WWN)
			}
		}
		for _, bid := range matched.ByIDPaths {
			if _, hit := osByIDs[strings.ToLower(stdpath.Clean(bid))]; hit {
				return nil, fmt.Errorf("%w: %s 的 by-id (%s) 与系统盘重合（防盘符漂移拦截）", ErrOSDiskProtected, dev, bid)
			}
		}
		for _, pu := range matched.PartUUIDs {
			if _, hit := osPartUUIDs[strings.ToLower(strings.TrimSpace(pu))]; hit {
				return nil, fmt.Errorf("%w: %s 的 PARTUUID (%s) 与系统盘重合（防盘符漂移拦截）", ErrOSDiskProtected, dev, pu)
			}
		}

		cleaned = append(cleaned, dev)
	}
	return cleaned, nil
}

func hasProtectedOSMount(mps []string) bool {
	for _, mp := range mps {
		switch strings.TrimSpace(mp) {
		case "/", "/boot", "/boot/efi":
			return true
		}
	}
	return false
}

// ValidateMountpoint 校验挂载点或共享路径：严格位于 /mnt/pools/ 或 /srv/homelab/ 带尾斜杠前缀之下。
func ValidateMountpoint(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: 路径不能为空", ErrInvalidPoolSpec)
	}
	if strings.ContainsAny(raw, " \t\r\n\"'\\") || strings.Contains(raw, "..") {
		return "", fmt.Errorf("%w: 路径 %q 包含非法字符或路径穿越", ErrInvalidPoolSpec, raw)
	}
	if !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: 路径 %q 必须为 POSIX 绝对路径", ErrInvalidPoolSpec, raw)
	}

	clean := stdpath.Clean(raw)
	inPools := strings.HasPrefix(clean, AllowedMountPrefixPools) && len(clean) > len(AllowedMountPrefixPools)
	inHomelab := strings.HasPrefix(clean, AllowedMountPrefixHomelab) && len(clean) > len(AllowedMountPrefixHomelab)
	if !inPools && !inHomelab {
		return "", fmt.Errorf("%w: 路径 %q 必须严格位于 %s 或 %s 之下", ErrInvalidPoolSpec, clean, AllowedMountPrefixPools, AllowedMountPrefixHomelab)
	}
	return clean, nil
}

// ResolvePoolMountpoint 若未指定挂载点，返回默认 /mnt/pools/<name>，并执行挂载点安全校验。
func ResolvePoolMountpoint(poolName, mountpoint string) (string, error) {
	if err := ValidatePoolName(poolName); err != nil {
		return "", err
	}
	mp := strings.TrimSpace(mountpoint)
	if mp == "" {
		mp = AllowedMountPrefixPools + poolName
	}
	return ValidateMountpoint(mp)
}

// ValidateZFSLayout 校验 ZFS 拓扑关键字及最小盘数要求。
func ValidateZFSLayout(layout string, diskCount int) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(layout))
	switch norm {
	case "", "single":
		if diskCount < 1 {
			return "", fmt.Errorf("%w: single 拓扑至少需要 1 块盘，当前 %d", ErrInvalidPoolSpec, diskCount)
		}
		return norm, nil
	case "mirror":
		if diskCount < 2 {
			return "", fmt.Errorf("%w: mirror 拓扑至少需要 2 块盘，当前 %d", ErrInvalidPoolSpec, diskCount)
		}
		return norm, nil
	case "raidz1":
		if diskCount < 3 {
			return "", fmt.Errorf("%w: raidz1 拓扑至少需要 3 块盘，当前 %d", ErrInvalidPoolSpec, diskCount)
		}
		return norm, nil
	default:
		return "", fmt.Errorf("%w: 不支持的 ZFS layout %q（仅支持 single | mirror | raidz1）", ErrInvalidPoolSpec, layout)
	}
}
