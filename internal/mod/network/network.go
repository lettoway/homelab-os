// Package network 提供 Homelab OS 的 systemd-networkd 声明式编译、托管前缀应用/回滚、
// ethtool -p 物理闪烁定位、IOMMU 交叉预检与网关连通性探针。
package network

import (
	"context"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
)

const (
	// ManagedFilePrefix 是 homelabd 托管的 systemd-networkd 配置文件统一前缀。
	// 回滚与重置仅允许操作带此前缀的文件，严禁触碰宿主机非托管文件。
	ManagedFilePrefix = "50-homelab-"
	// DefaultNetworkdDir 是 Debian systemd-networkd 默认配置目录。
	DefaultNetworkdDir = "/etc/systemd/network"
	// DefaultLANBridge 核心局域网桥名称。
	DefaultLANBridge = "br-lan"
	// DefaultWANBridge 独立 WAN 降级网桥名称。
	DefaultWANBridge = "br-wan"
)

// PortRole 定义物理网口的 4 种标准角色，与 state.PortRole 保持严格一致。
type PortRole string

const (
	RoleWAN        PortRole = "WAN"
	RoleLANBridge  PortRole = "LAN_BRIDGE"
	RoleMgmtRescue PortRole = "MGMT_RESCUE"
	RoleUnassigned PortRole = "UNASSIGNED"
)

// Port 表示网络领域层的物理网口模型。
type Port struct {
	Name    string   `json:"name" yaml:"name"`
	MAC     string   `json:"mac" yaml:"mac"`
	PCIAddr string   `json:"pci_addr,omitempty" yaml:"pci_addr,omitempty"`
	Role    PortRole `json:"role" yaml:"role"`
}

// RenderedFile 表示编译生成的单个 systemd-networkd 托管文件。
type RenderedFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// PreviewResult 表示网络配置编译后的变更预览清单。
type PreviewResult struct {
	NetworkDir string         `json:"network_dir"`
	Create     []string       `json:"create"`
	Update     []string       `json:"update"`
	Delete     []string       `json:"delete"`
	Files      []RenderedFile `json:"files"`
	Commands   []string       `json:"commands"`
}

// Manager 定义网络模块的领域接口契约。
type Manager interface {
	Preview(ctx context.Context, cfg *state.State) (*PreviewResult, error)
	ApplyManagedFiles(ctx context.Context, cfg *state.State) (*PreviewResult, error)
	RollbackManagedFiles(ctx context.Context, previous *state.State) error
	BlinkNIC(ctx context.Context, iface string, durationSec int) error
}

// Service 聚合 NetworkdManager 与 Blinker，实现完整的 Manager 接口。
type Service struct {
	*NetworkdManager
	*Blinker
}

// NewService 创建默认网络服务实例。
func NewService(networkDir string, adapter osadapter.OSAdapter) *Service {
	return &Service{
		NetworkdManager: NewNetworkdManager(networkDir, adapter),
		Blinker:         NewBlinker(adapter),
	}
}
