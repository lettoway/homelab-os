// Package hardware 提供宿主机硬件的只读探测能力（网卡、PCIe/IOMMU 分组、磁盘与系统盘识别）。
// 安全护栏：本包严格只读，不包含任何宿主机写操作，所有文件与命令访问均经由 osadapter.OSAdapter。
package hardware

import (
	"context"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

// NICInfo 描述单个物理/虚拟网卡的只读探测信息。
type NICInfo struct {
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	PCIAddr   string `json:"pci_addr,omitempty"`
	Driver    string `json:"driver,omitempty"`
	SpeedMbps int    `json:"speed_mbps"`
	OperState string `json:"operstate"`
}

// IOMMUDevice 描述 IOMMU 分组中的单个 PCIe 设备。
type IOMMUDevice struct {
	PCIAddr string `json:"pci_addr"`
	Vendor  string `json:"vendor,omitempty"`
	Device  string `json:"device,omitempty"`
	Class   string `json:"class,omitempty"`
	Driver  string `json:"driver,omitempty"`
}

// IOMMUGroup 描述一个宿主机 IOMMU 隔离分组及其下属设备。
type IOMMUGroup struct {
	ID      int           `json:"id"`
	Devices []IOMMUDevice `json:"devices"`
}

// DiskInfo 描述宿主机块设备及其系统盘标记与唯一标识（用于防盘符漂移校验）。
type DiskInfo struct {
	Name        string   `json:"name"`
	Path        string   `json:"path"`
	Size        string   `json:"size"`
	Model       string   `json:"model,omitempty"`
	Serial      string   `json:"serial,omitempty"`
	Tran        string   `json:"tran,omitempty"`
	PCIAddr     string   `json:"pci_addr,omitempty"`
	WWN         string   `json:"wwn,omitempty"`
	ByIDPaths   []string `json:"by_id_paths,omitempty"`
	PartUUIDs   []string `json:"partuuids,omitempty"`
	Mountpoints []string `json:"mountpoints,omitempty"`
	IsOSDisk    bool     `json:"is_os_disk"`
}

// Inventory 聚合整机硬件只读探测视图。
type Inventory struct {
	NICs         []NICInfo    `json:"nics"`
	IOMMUEnabled bool         `json:"iommu_enabled"`
	IOMMUGroups  []IOMMUGroup `json:"iommu_groups"`
	Disks        []DiskInfo   `json:"disks"`
}

// Prober 定义只读硬件探测接口。
type Prober interface {
	Probe(ctx context.Context, adapter osadapter.OSAdapter) (*Inventory, error)
	ProbeNICs(ctx context.Context, adapter osadapter.OSAdapter) ([]NICInfo, error)
	ProbeIOMMU(ctx context.Context, adapter osadapter.OSAdapter) (bool, []IOMMUGroup, error)
	ProbeDisks(ctx context.Context, adapter osadapter.OSAdapter) ([]DiskInfo, error)
}
