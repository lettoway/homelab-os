package network

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	stdpath "path"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

// ErrMgmtInterfaceProtected 表示目标直通设备疑似承载宿主机管理连接或无法安全排除冲突，按 fail-closed 原则拦截。
var ErrMgmtInterfaceProtected = errors.New("安全红线拦截: 目标 PCIe 设备疑似承载宿主机管理网口或无法安全排除冲突（如需恢复可使用 rescue-tui --action clear-passthrough）")

// ManagementGuardSnapshot 记录当前探测到的宿主机活跃管理接口与受保护 PCIe 集合。
type ManagementGuardSnapshot struct {
	DefaultRouteIfaces []string `json:"default_route_ifaces"`
	MgmtIPIfaces       []string `json:"mgmt_ip_ifaces"`
	ProtectedIfaces    []string `json:"protected_ifaces"`
	ProtectedPCIs      []string `json:"protected_pcis"`
}

// ProbeActiveManagementInterfaces 探测宿主机当前承载管理连接的网口：
// 1. 读取 /proc/net/route 获取默认路由出接口；
// 2. 通过只读命令 ip -o -4 addr show 获取已绑定非回环 IPv4 管理地址的接口；
// 3. 若上述接口为网桥，通过 /sys/class/net/<br>/brif 展开其下属物理成员网口；
// 4. 通过 /sys/class/net/<iface>/device 软链接解析对应的 PCIe 地址。
func ProbeActiveManagementInterfaces(ctx context.Context, adapter osadapter.OSAdapter) (*ManagementGuardSnapshot, error) {
	if adapter == nil {
		return nil, errors.New("osadapter 不能为空")
	}

	snap := &ManagementGuardSnapshot{}
	protectedIfaceSet := make(map[string]struct{})
	addIface := func(name string, target *[]string) {
		n := strings.TrimSpace(name)
		if n == "" || n == "lo" {
			return
		}
		if target != nil {
			*target = appendUnique(*target, n)
		}
		protectedIfaceSet[n] = struct{}{}
	}

	// 1. 从 /proc/net/route 提取默认路由出接口（Destination == 00000000）
	if routeBytes, err := adapter.ReadFile("/proc/net/route"); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(routeBytes)))
		first := true
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if first {
				first = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == "00000000" {
				addIface(fields[0], &snap.DefaultRouteIfaces)
			}
		}
	}

	// 2. 从 ip -o -4 addr show 提取宿主机管理 IP 绑定接口
	if stdout, _, err := adapter.RunCommand(ctx, "ip", "-o", "-4", "addr", "show"); err == nil && strings.TrimSpace(stdout) != "" {
		scanner := bufio.NewScanner(strings.NewReader(stdout))
		for scanner.Scan() {
			// 示例: "2: enp1s0    inet 192.168.5.11/24 brd 192.168.5.255 scope global dynamic enp1s0"
			fields := strings.Fields(scanner.Text())
			if len(fields) >= 4 && fields[2] == "inet" {
				iface := strings.TrimSuffix(fields[1], ":")
				if idx := strings.IndexByte(iface, '@'); idx > 0 {
					iface = iface[:idx]
				}
				if !strings.HasPrefix(fields[3], "127.") {
					addIface(iface, &snap.MgmtIPIfaces)
				}
			}
		}
	}

	// 3. 展开网桥成员（/sys/class/net/<br>/brif）
	initialIfaces := make([]string, 0, len(protectedIfaceSet))
	for name := range protectedIfaceSet {
		initialIfaces = append(initialIfaces, name)
	}
	for _, name := range initialIfaces {
		if members, err := adapter.ReadDir(stdpath.Join("/sys/class/net", name, "brif")); err == nil {
			for _, m := range members {
				addIface(m, nil)
			}
		}
	}

	// 4. 映射受保护物理网口至小写 PCIe 地址
	protectedPCISet := make(map[string]struct{})
	for name := range protectedIfaceSet {
		snap.ProtectedIfaces = appendUnique(snap.ProtectedIfaces, name)
		if linkTarget, err := adapter.ReadLink(stdpath.Join("/sys/class/net", name, "device")); err == nil && linkTarget != "" {
			pci := strings.ToLower(stdpath.Base(strings.ReplaceAll(strings.TrimRight(linkTarget, "/\\"), "\\", "/")))
			if pci != "" && pci != "." && pci != "/" {
				protectedPCISet[pci] = struct{}{}
				snap.ProtectedPCIs = appendUnique(snap.ProtectedPCIs, pci)
			}
		}
	}

	return snap, nil
}

// ValidatePassthroughAgainstManagement 在分配或直通 PCIe 网卡前执行宿主机管理网口防误切保护（fail-closed）：
// - 若目标 PCIe 列表为空，直接放行；
// - 若探测不到任何活跃管理网口或受保护 PCIe 映射，无法安全排除冲突，按 fail-closed 原则直接拦截；
// - 若目标设备直接命中活跃管理网口（默认路由出接口、管理 IP 绑定接口或其网桥成员），或与管理网口位于同一 IOMMU 分组，直接拦截。
func ValidatePassthroughAgainstManagement(ctx context.Context, adapter osadapter.OSAdapter, targetPCIs []string, inv *hardware.Inventory) error {
	if len(targetPCIs) == 0 {
		return nil
	}

	snap, err := ProbeActiveManagementInterfaces(ctx, adapter)
	if err != nil {
		return fmt.Errorf("%w: 探测宿主机管理网口失败: %v", ErrMgmtInterfaceProtected, err)
	}

	// 若同时提供 hardware.Inventory，也把探测到的受保护网口对应的 NICInfo.PCIAddr 补充进来
	protectedPCIs := make(map[string]string)
	for _, pci := range snap.ProtectedPCIs {
		protectedPCIs[strings.ToLower(pci)] = "active-mgmt"
	}
	if inv != nil {
		protectedIfaceSet := make(map[string]struct{}, len(snap.ProtectedIfaces))
		for _, n := range snap.ProtectedIfaces {
			protectedIfaceSet[n] = struct{}{}
		}
		for _, nic := range inv.NICs {
			if _, ok := protectedIfaceSet[nic.Name]; ok {
				if norm := strings.ToLower(strings.TrimSpace(nic.PCIAddr)); norm != "" {
					protectedPCIs[norm] = nic.Name
				}
			}
		}
	}

	// Fail-closed：无法确定当前宿主机管理网口或其 PCIe 映射时，拒绝放行任何直通设备
	if len(snap.ProtectedIfaces) == 0 || len(protectedPCIs) == 0 {
		return fmt.Errorf("%w: 探测信息缺失（protected_ifaces=%d, protected_pcis=%d），无法安全排除管理网口冲突",
			ErrMgmtInterfaceProtected, len(snap.ProtectedIfaces), len(protectedPCIs))
	}

	// 构建 IOMMU 分组索引（若启用 IOMMU）
	pciToGroup := make(map[string]*hardware.IOMMUGroup)
	if inv != nil && inv.IOMMUEnabled {
		for i := range inv.IOMMUGroups {
			grp := &inv.IOMMUGroups[i]
			for _, dev := range grp.Devices {
				norm := strings.ToLower(strings.TrimSpace(dev.PCIAddr))
				if norm != "" {
					pciToGroup[norm] = grp
				}
			}
		}
	}

	for _, target := range targetPCIs {
		normTarget := strings.ToLower(strings.TrimSpace(target))
		if normTarget == "" {
			continue
		}
		if iface, hit := protectedPCIs[normTarget]; hit {
			return fmt.Errorf("%w: 设备 %s 正被宿主机管理网口 (%s) 占用", ErrMgmtInterfaceProtected, target, iface)
		}
		if grp, ok := pciToGroup[normTarget]; ok {
			for _, dev := range grp.Devices {
				normDev := strings.ToLower(strings.TrimSpace(dev.PCIAddr))
				if iface, hit := protectedPCIs[normDev]; hit {
					return fmt.Errorf("%w: 设备 %s 与宿主机管理网口 %s (%s) 位于同一 IOMMU 分组 %d",
						ErrMgmtInterfaceProtected, target, iface, dev.PCIAddr, grp.ID)
				}
			}
		}
	}

	return nil
}

func appendUnique(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}
