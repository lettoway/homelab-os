package network

import (
	"fmt"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

// ValidateIOMMUPassthrough 结合只读硬件拓扑（hardware.Inventory）拦截危险的 PCIe 直通分组：
// 1. 先执行 Phase 0 静态 state.Validate(cfg)；
// 2. 当 inv != nil 且 inv.IOMMUEnabled == true 时，检查每个待直通设备所在的 IOMMU 分组：
//    - 若同组包含任意 MGMT_RESCUE 端口 PCIe 设备 -> 立即拦截；
//    - 若同组包含任意 is_os_disk=true 且 pci_addr 非空的系统盘关联设备 -> 立即拦截。
func ValidateIOMMUPassthrough(cfg *state.State, inv *hardware.Inventory) error {
	if err := state.Validate(cfg); err != nil {
		return err
	}
	if inv == nil || !inv.IOMMUEnabled || len(cfg.Hardware.PassthroughDevices) == 0 {
		return nil
	}

	// 收集 MGMT_RESCUE 端口 PCIe 地址（小写）
	mgmtPCIs := make(map[string]string)
	for _, port := range cfg.Network.Ports {
		if port.Role == state.PortRoleMgmtRescue {
			if norm := strings.ToLower(strings.TrimSpace(port.PCIAddr)); norm != "" {
				mgmtPCIs[norm] = port.Name
			}
		}
	}

	// 收集系统盘关联 PCIe 地址（小写）
	osDiskPCIs := make(map[string]string)
	for _, disk := range inv.Disks {
		if disk.IsOSDisk {
			if norm := strings.ToLower(strings.TrimSpace(disk.PCIAddr)); norm != "" {
				osDiskPCIs[norm] = disk.Name
			}
		}
	}

	// 构建 pci_addr -> IOMMUGroup 索引
	pciToGroup := make(map[string]*hardware.IOMMUGroup)
	for i := range inv.IOMMUGroups {
		grp := &inv.IOMMUGroups[i]
		for _, dev := range grp.Devices {
			norm := strings.ToLower(strings.TrimSpace(dev.PCIAddr))
			if norm != "" {
				pciToGroup[norm] = grp
			}
		}
	}

	for _, target := range cfg.Hardware.PassthroughDevices {
		normTarget := strings.ToLower(strings.TrimSpace(target))
		grp, found := pciToGroup[normTarget]
		if !found {
			continue
		}

		for _, dev := range grp.Devices {
			normDev := strings.ToLower(strings.TrimSpace(dev.PCIAddr))
			if portName, isMgmt := mgmtPCIs[normDev]; isMgmt {
				return fmt.Errorf(
					"IOMMU 安全红线拦截: 待直通设备 %s 与 MGMT_RESCUE 端口 %s (%s) 位于同一 IOMMU 分组 %d",
					target, portName, dev.PCIAddr, grp.ID,
				)
			}
			if diskName, isOS := osDiskPCIs[normDev]; isOS {
				return fmt.Errorf(
					"IOMMU 安全红线拦截: 待直通设备 %s 与系统盘 %s (%s) 位于同一 IOMMU 分组 %d",
					target, diskName, dev.PCIAddr, grp.ID,
				)
			}
		}
	}

	return nil
}
