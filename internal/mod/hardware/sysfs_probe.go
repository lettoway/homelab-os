package hardware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	stdpath "path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

const (
	sysClassNetDir   = "/sys/class/net"
	sysIOMMUGroups   = "/sys/kernel/iommu_groups"
	sysPCIDevicesDir = "/sys/bus/pci/devices"
)

// SysfsProber 是基于 Linux /sys 与 lsblk 的只读硬件探测器。
type SysfsProber struct{}

// NewSysfsProber 创建默认只读硬件探测器实例。
func NewSysfsProber() *SysfsProber {
	return &SysfsProber{}
}

// Probe 聚合执行网卡、IOMMU 分组与磁盘的只读探测。
func Probe(ctx context.Context, adapter osadapter.OSAdapter) (*Inventory, error) {
	return NewSysfsProber().Probe(ctx, adapter)
}

// Probe 实现 Prober 接口，返回完整硬件聚合视图。
func (p *SysfsProber) Probe(ctx context.Context, adapter osadapter.OSAdapter) (*Inventory, error) {
	if adapter == nil {
		return nil, errors.New("osadapter 不能为空")
	}

	nics, err := p.ProbeNICs(ctx, adapter)
	if err != nil {
		return nil, err
	}
	iommuEnabled, groups, err := p.ProbeIOMMU(ctx, adapter)
	if err != nil {
		return nil, err
	}
	disks, err := p.ProbeDisks(ctx, adapter)
	if err != nil {
		return nil, err
	}

	return &Inventory{
		NICs:         nics,
		IOMMUEnabled: iommuEnabled,
		IOMMUGroups:  groups,
		Disks:        disks,
	}, nil
}

// ProbeNICs 通过 /sys/class/net 与软链接解析探测宿主机网卡信息。
func (p *SysfsProber) ProbeNICs(ctx context.Context, adapter osadapter.OSAdapter) ([]NICInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	entries, err := adapter.ReadDir(sysClassNetDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || adapter.IsDryRun() {
			return []NICInfo{}, nil
		}
		return nil, fmt.Errorf("读取 %s 失败: %w", sysClassNetDir, err)
	}

	sort.Strings(entries)
	nics := make([]NICInfo, 0, len(entries))
	for _, name := range entries {
		if name == "lo" {
			continue
		}
		baseDir := stdpath.Join(sysClassNetDir, name)
		nic := NICInfo{
			Name:      name,
			MAC:       readTrimmed(adapter, stdpath.Join(baseDir, "address")),
			OperState: readTrimmed(adapter, stdpath.Join(baseDir, "operstate")),
		}

		if speedStr := readTrimmed(adapter, stdpath.Join(baseDir, "speed")); speedStr != "" {
			if spd, convErr := strconv.Atoi(speedStr); convErr == nil && spd > 0 {
				nic.SpeedMbps = spd
			}
		}

		// 通过 /sys/class/net/<name>/device 逐级向上解析标准 PCI BDF（兼容物理网卡直连与 virtio 嵌套总线）
		nic.PCIAddr = ResolvePCIBDF(adapter, stdpath.Join(baseDir, "device"))
		// 通过 /sys/class/net/<name>/device/driver 软链接末段提取 driver
		if drvTarget, linkErr := adapter.ReadLink(stdpath.Join(baseDir, "device", "driver")); linkErr == nil && drvTarget != "" {
			nic.Driver = linkBase(drvTarget)
		}

		nics = append(nics, nic)
	}
	return nics, nil
}

// ProbeIOMMU 探测 /sys/kernel/iommu_groups 下的分组及设备信息。
// 若目录不存在或为空，返回 (false, []IOMMUGroup{}, nil)，不报错。
func (p *SysfsProber) ProbeIOMMU(ctx context.Context, adapter osadapter.OSAdapter) (bool, []IOMMUGroup, error) {
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}

	groupDirs, err := adapter.ReadDir(sysIOMMUGroups)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || adapter.IsDryRun() {
			return false, []IOMMUGroup{}, nil
		}
		return false, nil, fmt.Errorf("读取 %s 失败: %w", sysIOMMUGroups, err)
	}
	if len(groupDirs) == 0 {
		return false, []IOMMUGroup{}, nil
	}

	groupIDs := make([]int, 0, len(groupDirs))
	for _, g := range groupDirs {
		id, convErr := strconv.Atoi(g)
		if convErr != nil {
			continue
		}
		groupIDs = append(groupIDs, id)
	}
	sort.Ints(groupIDs)

	groups := make([]IOMMUGroup, 0, len(groupIDs))
	for _, id := range groupIDs {
		devDir := stdpath.Join(sysIOMMUGroups, strconv.Itoa(id), "devices")
		devNames, devErr := adapter.ReadDir(devDir)
		if devErr != nil {
			if errors.Is(devErr, os.ErrNotExist) {
				continue
			}
			return false, nil, fmt.Errorf("读取 %s 失败: %w", devDir, devErr)
		}
		sort.Strings(devNames)

		devices := make([]IOMMUDevice, 0, len(devNames))
		for _, pciAddr := range devNames {
			devPath := stdpath.Join(devDir, pciAddr)
			pciPath := stdpath.Join(sysPCIDevicesDir, pciAddr)

			vendor := firstNonEmpty(
				readTrimmed(adapter, stdpath.Join(devPath, "vendor")),
				readTrimmed(adapter, stdpath.Join(pciPath, "vendor")),
			)
			deviceID := firstNonEmpty(
				readTrimmed(adapter, stdpath.Join(devPath, "device")),
				readTrimmed(adapter, stdpath.Join(pciPath, "device")),
			)
			classID := firstNonEmpty(
				readTrimmed(adapter, stdpath.Join(devPath, "class")),
				readTrimmed(adapter, stdpath.Join(pciPath, "class")),
			)

			var driver string
			if drvTarget, linkErr := adapter.ReadLink(stdpath.Join(devPath, "driver")); linkErr == nil && drvTarget != "" {
				driver = linkBase(drvTarget)
			} else if drvTarget, linkErr := adapter.ReadLink(stdpath.Join(pciPath, "driver")); linkErr == nil && drvTarget != "" {
				driver = linkBase(drvTarget)
			}

			devices = append(devices, IOMMUDevice{
				PCIAddr: pciAddr,
				Vendor:  vendor,
				Device:  deviceID,
				Class:   classID,
				Driver:  driver,
			})
		}

		groups = append(groups, IOMMUGroup{
			ID:      id,
			Devices: devices,
		})
	}

	if len(groups) == 0 {
		return false, []IOMMUGroup{}, nil
	}
	return true, groups, nil
}

type lsblkOutput struct {
	BlockDevices []lsblkDevice `json:"blockdevices"`
}

type lsblkDevice struct {
	Name        string          `json:"name"`
	Path        string          `json:"path"`
	Size        json.RawMessage `json:"size"`
	Model       string          `json:"model"`
	Serial      string          `json:"serial"`
	Tran        string          `json:"tran"`
	WWN         string          `json:"wwn"`
	PartUUID    string          `json:"partuuid"`
	Mountpoint  *string         `json:"mountpoint"`
	Mountpoints []*string       `json:"mountpoints"`
	Children    []lsblkDevice   `json:"children"`
}

// ProbeDisks 通过 lsblk -J 与 /dev/disk/by-id 获取磁盘列表、唯一标识（WWN/by-id/PARTUUID）并标记系统盘。
func (p *SysfsProber) ProbeDisks(ctx context.Context, adapter osadapter.OSAdapter) ([]DiskInfo, error) {
	stdout, stderr, err := adapter.RunCommand(ctx, "lsblk", "-J", "-o", "NAME,PATH,SIZE,MODEL,SERIAL,TRAN,WWN,PARTUUID,MOUNTPOINTS")
	if err != nil {
		if adapter.IsDryRun() {
			return []DiskInfo{}, nil
		}
		return nil, fmt.Errorf("执行 lsblk 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}

	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" || (adapter.IsDryRun() && !strings.HasPrefix(trimmed, "{")) {
		return []DiskInfo{}, nil
	}

	var parsed lsblkOutput
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return nil, fmt.Errorf("解析 lsblk JSON 输出失败: %w", err)
	}

	byIDMap := probeDiskByIDMap(adapter)

	disks := make([]DiskInfo, 0, len(parsed.BlockDevices))
	for _, dev := range parsed.BlockDevices {
		mps := collectMountpoints(dev)
		partUUIDs := collectPartUUIDs(dev)
		byIDs := collectByIDPaths(dev, byIDMap)
		disks = append(disks, DiskInfo{
			Name:        dev.Name,
			Path:        dev.Path,
			Size:        parseFlexSize(dev.Size),
			Model:       strings.TrimSpace(dev.Model),
			Serial:      strings.TrimSpace(dev.Serial),
			Tran:        strings.TrimSpace(dev.Tran),
			PCIAddr:     extractBlockPCIAddr(adapter, dev.Name),
			WWN:         strings.TrimSpace(dev.WWN),
			ByIDPaths:   byIDs,
			PartUUIDs:   partUUIDs,
			Mountpoints: mps,
			IsOSDisk:    hasOSMountpoint(mps),
		})
	}
	return disks, nil
}

func collectPartUUIDs(dev lsblkDevice) []string {
	seen := make(map[string]struct{})
	var out []string
	var walk func(d lsblkDevice)
	walk = func(d lsblkDevice) {
		if u := strings.TrimSpace(d.PartUUID); u != "" {
			if _, ok := seen[u]; !ok {
				seen[u] = struct{}{}
				out = append(out, u)
			}
		}
		for _, child := range d.Children {
			walk(child)
		}
	}
	walk(dev)
	return out
}

func probeDiskByIDMap(adapter osadapter.OSAdapter) map[string][]string {
	res := make(map[string][]string)
	entries, err := adapter.ReadDir("/dev/disk/by-id")
	if err != nil {
		return res
	}
	sort.Strings(entries)
	for _, name := range entries {
		linkPath := stdpath.Join("/dev/disk/by-id", name)
		target, lErr := adapter.ReadLink(linkPath)
		if lErr != nil || target == "" {
			continue
		}
		devName := linkBase(target)
		if devName == "" {
			continue
		}
		res[devName] = append(res[devName], linkPath)
	}
	return res
}

func collectByIDPaths(dev lsblkDevice, byIDMap map[string][]string) []string {
	if len(byIDMap) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	var walk func(d lsblkDevice)
	walk = func(d lsblkDevice) {
		for _, p := range byIDMap[d.Name] {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
		for _, child := range d.Children {
			walk(child)
		}
	}
	walk(dev)
	return out
}

var pciBDFPattern = regexp.MustCompile(`[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]`)

// extractBlockPCIAddr 尽力从 /sys/block/<name>/device 软链接中提取关联 PCIe 地址，失败时返回空字符串不报错。
func extractBlockPCIAddr(adapter osadapter.OSAdapter, devName string) string {
	if strings.TrimSpace(devName) == "" {
		return ""
	}
	target, err := adapter.ReadLink(stdpath.Join("/sys/block", devName, "device"))
	if err != nil || target == "" {
		return ""
	}
	matches := pciBDFPattern.FindAllString(target, -1)
	if len(matches) == 0 {
		return ""
	}
	return strings.ToLower(matches[len(matches)-1])
}

func collectMountpoints(dev lsblkDevice) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(mp string) {
		mp = strings.TrimSpace(mp)
		if mp == "" {
			return
		}
		if _, ok := seen[mp]; !ok {
			seen[mp] = struct{}{}
			out = append(out, mp)
		}
	}

	var walk func(d lsblkDevice)
	walk = func(d lsblkDevice) {
		if d.Mountpoint != nil {
			add(*d.Mountpoint)
		}
		for _, mp := range d.Mountpoints {
			if mp != nil {
				add(*mp)
			}
		}
		for _, child := range d.Children {
			walk(child)
		}
	}
	walk(dev)
	return out
}

func hasOSMountpoint(mps []string) bool {
	for _, mp := range mps {
		switch mp {
		case "/", "/boot", "/boot/efi":
			return true
		}
	}
	return false
}

func parseFlexSize(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	var strVal string
	if err := json.Unmarshal(raw, &strVal); err == nil {
		return strings.TrimSpace(strVal)
	}
	return s
}

func readTrimmed(adapter osadapter.OSAdapter, p string) string {
	data, err := adapter.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func linkBase(target string) string {
	slash := strings.ReplaceAll(strings.TrimSpace(target), "\\", "/")
	slash = strings.TrimRight(slash, "/")
	return stdpath.Base(slash)
}

var pciBDFRegex = regexp.MustCompile(`^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$`)

// ExtractPCIBDFFromPath 从任意设备路径中逐级向上查找第一个匹配标准 PCI BDF 的路径段（小写）。
// 兼容物理网卡直连路径（如 ".../0000:01:00.0"）与 virtio 等嵌套总线路径（如 ".../0000:06:12.0/virtio1"）。
func ExtractPCIBDFFromPath(rawPath string) string {
	p := strings.ReplaceAll(strings.TrimSpace(rawPath), "\\", "/")
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	for {
		base := stdpath.Base(p)
		if pciBDFRegex.MatchString(base) {
			return strings.ToLower(base)
		}
		parent := stdpath.Dir(p)
		if parent == p || parent == "." || parent == "/" || parent == "" {
			break
		}
		p = parent
	}
	return ""
}

// ResolvePCIBDF 解析 sysfs 网卡 device 路径对应的标准 PCI BDF：
// 1. 先通过 adapter.ReadLink 读取软链接目标并向上提取 BDF（支持物理网卡直连与 MockAdapter 嵌套路径）；
// 2. 若未命中（如真实 Linux virtio 网卡的相对链接 "../../../virtio1"），使用 filepath.EvalSymlinks 获取真实规范路径后逐级向上查找；
// 3. 若仍未命中，尝试读取父目录（/sys/class/net/<iface>）软链接；
// 4. 若均找不到合法 BDF，返回空字符串以保持 fail-closed 行为。
func ResolvePCIBDF(adapter osadapter.OSAdapter, deviceLinkPath string) string {
	if adapter != nil {
		if target, err := adapter.ReadLink(deviceLinkPath); err == nil && target != "" {
			if bdf := ExtractPCIBDFFromPath(target); bdf != "" {
				return bdf
			}
		}
	}
	if resolved, err := filepath.EvalSymlinks(deviceLinkPath); err == nil && resolved != "" {
		if bdf := ExtractPCIBDFFromPath(resolved); bdf != "" {
			return bdf
		}
	}
	if adapter != nil {
		if parentTarget, err := adapter.ReadLink(stdpath.Dir(deviceLinkPath)); err == nil && parentTarget != "" {
			if bdf := ExtractPCIBDFFromPath(parentTarget); bdf != "" {
				return bdf
			}
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
