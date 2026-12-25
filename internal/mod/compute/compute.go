// Package compute 提供 OpenWrt KVM 软路由与 Docker Compose 双引擎生命周期编排。
// 所有文件写入与外部命令（virsh / docker compose）均严格经由 osadapter.OSAdapter 执行。
package compute

import (
	"context"
	"errors"

	"github.com/lettoway/homelab-os/internal/core/state"
)

var (
	// ErrInvalidProjectName 表示 Compose 项目名不符合安全正则或包含路径穿越风险。
	ErrInvalidProjectName = errors.New("非法 Compose 项目名（仅允许 ^[a-z0-9][a-z0-9_-]{0,62}$）")
	// ErrInvalidTail 表示日志 tail 参数超出允许范围 [1, 2000]。
	ErrInvalidTail = errors.New("tail 参数超出允许范围（1..2000）")
	// ErrInvalidFirmwarePath 表示固件路径包含路径穿越或非 .img/.img.gz/.qcow2/.vmdk 后缀。
	ErrInvalidFirmwarePath = errors.New("非法固件路径或文件后缀（仅支持 .img、.img.gz、.qcow2 与 .vmdk 且禁止路径穿越）")
	// ErrFirmwareSizeExceeded 表示固件解压后体积超过安全上限。
	ErrFirmwareSizeExceeded = errors.New("固件解压体积超过安全上限")
)

// OpenWrtVMSpec 定义 OpenWrt 虚拟机渲染与部署规格。
type OpenWrtVMSpec struct {
	Name       string     `json:"name"`
	Mode       state.Mode `json:"mode"`
	VCPUs      int        `json:"vcpus"`
	MemoryMiB  int        `json:"memory_mib"`
	BootMode   string     `json:"boot_mode"`             // "bios" | "uefi"
	DiskPath   string     `json:"disk_path,omitempty"`
	DiskFormat string     `json:"disk_format,omitempty"` // "raw" | "qcow2" | "vmdk"
	NVRAMPath  string     `json:"nvram_path,omitempty"`  // UEFI 引导时的 OVMF NVRAM 文件路径
	LANBridge  string     `json:"lan_bridge,omitempty"`
	WANBridge  string     `json:"wan_bridge,omitempty"`
	WANPCIAddr string     `json:"wan_pci_addr,omitempty"`
}

// FirmwareImportResult 描述 OpenWrt 固件导入结果。
type FirmwareImportResult struct {
	ImagePath    string `json:"image_path"`
	ChecksumPath string `json:"checksum_path"`
	Format       string `json:"format"` // "raw" | "qcow2" | "vmdk"
	SHA256       string `json:"sha256"`
	SizeBytes    int64  `json:"size_bytes"`
}

// OpenWrtStatus 描述 OpenWrt 虚拟机的当前运行状态。
type OpenWrtStatus struct {
	Name          string `json:"name"`
	State         string `json:"state"`
	DomainXMLPath string `json:"domain_xml_path"`
	DryRun        bool   `json:"dry_run"`
}

// ComposeServiceStatus 描述单个 Docker Compose 服务的状态与端口映射摘要。
type ComposeServiceStatus struct {
	Name   string   `json:"name"`
	State  string   `json:"state"`
	Status string   `json:"status"`
	Ports  []string `json:"ports,omitempty"`
}

// ComposeProjectStatus 描述整个 Compose 项目的状态响应。
type ComposeProjectStatus struct {
	Project     string                 `json:"project"`
	ComposePath string                 `json:"compose_path"`
	Services    []ComposeServiceStatus `json:"services"`
}

// OpenWrtEngine 定义 OpenWrt KVM 引擎契约。
type OpenWrtEngine interface {
	ImportFirmware(ctx context.Context, sourcePath string) (*FirmwareImportResult, error)
	Deploy(ctx context.Context, spec OpenWrtVMSpec) (*OpenWrtStatus, error)
	Start(ctx context.Context) error
	Stop(ctx context.Context, force bool) error
	Status(ctx context.Context) (*OpenWrtStatus, error)
}

// ComposeEngine 定义 Docker Compose 引擎契约。
type ComposeEngine interface {
	ListProjects(ctx context.Context) ([]string, error)
	Deploy(ctx context.Context, project, composeYAML, envContent string) error
	Up(ctx context.Context, project string) error
	Down(ctx context.Context, project string) error
	Status(ctx context.Context, project string) (*ComposeProjectStatus, error)
	Logs(ctx context.Context, project string, tail int) (string, error)
}
