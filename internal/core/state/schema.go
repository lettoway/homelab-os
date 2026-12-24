package state

// Mode 定义 Homelab OS 的整机网络拓扑运行模式。
type Mode string

const (
	ModeSingleNICSide  Mode = "single_nic_side"
	ModeDualNICRouter  Mode = "dual_nic_router"
	ModeMultiNICRouter Mode = "multi_nic_router"
)

// PortRole 定义物理网口的角色枚举。
type PortRole string

const (
	PortRoleWAN        PortRole = "WAN"
	PortRoleLANBridge  PortRole = "LAN_BRIDGE"
	PortRoleMgmtRescue PortRole = "MGMT_RESCUE"
	PortRoleUnassigned PortRole = "UNASSIGNED"
)

// State 表示整机声明式总配置（对应 <state-dir>/state.yaml）。
// 注意：结构体中刻意不包含任何内嵌 checksum 字段，完整性校验由同目录 sidecar 文件 state.yaml.sha256 负责。
type State struct {
	SchemaVersion string       `yaml:"schema_version" json:"schema_version"`
	Revision      int          `yaml:"revision" json:"revision"`
	UpdatedAt     string       `yaml:"updated_at" json:"updated_at"`
	Mode          Mode         `yaml:"mode" json:"mode"`
	Network       NetworkSpec  `yaml:"network" json:"network"`
	Hardware      HardwareSpec `yaml:"hardware" json:"hardware"`
	Storage       StorageSpec  `yaml:"storage" json:"storage"`
	Compute       ComputeSpec  `yaml:"compute" json:"compute"`
}

// DefaultRescueCIDR 是 multi_nic_router 模式下 MGMT_RESCUE 口的默认保底静态地址。
const DefaultRescueCIDR = "192.168.99.1/24"

// NetworkSpec 描述网络层声明式配置。
type NetworkSpec struct {
	Ports         []PortSpec `yaml:"ports" json:"ports"`
	RescueCIDR    string     `yaml:"rescue_cidr,omitempty" json:"rescue_cidr,omitempty"`
	LANFallbackIP string     `yaml:"lan_fallback_ip,omitempty" json:"lan_fallback_ip,omitempty"`
}

// PortSpec 描述单个物理网口的声明式配置。
type PortSpec struct {
	Name    string   `yaml:"name" json:"name"`
	MAC     string   `yaml:"mac" json:"mac"`
	PCIAddr string   `yaml:"pci_addr,omitempty" json:"pci_addr,omitempty"`
	Role    PortRole `yaml:"role" json:"role"`
}

// HardwareSpec 描述硬件直通等底层硬件配置。
type HardwareSpec struct {
	PassthroughDevices []string `yaml:"passthrough_devices" json:"passthrough_devices"`
}

// StorageSpec 描述存储池与文件共享配置。
type StorageSpec struct {
	Pools  []StoragePool  `yaml:"pools" json:"pools"`
	Shares []StorageShare `yaml:"shares,omitempty" json:"shares,omitempty"`
}

// StoragePool 描述单个数据池配置（保留 Devices 兼容旧种子配置，支持 Disks/Mountpoint/Layout/ReadOnly）。
type StoragePool struct {
	Name       string   `yaml:"name" json:"name"`
	Type       string   `yaml:"type,omitempty" json:"type,omitempty"`
	Mountpoint string   `yaml:"mountpoint,omitempty" json:"mountpoint,omitempty"`
	Devices    []string `yaml:"devices,omitempty" json:"devices,omitempty"`
	Disks      []string `yaml:"disks,omitempty" json:"disks,omitempty"`
	Layout     string   `yaml:"layout,omitempty" json:"layout,omitempty"`
	ReadOnly   bool     `yaml:"readonly,omitempty" json:"readonly,omitempty"`
}

// StorageShare 描述 SMB / NFS 文件共享配置。
type StorageShare struct {
	Name        string `yaml:"name" json:"name"`
	Protocol    string `yaml:"protocol" json:"protocol"` // "smb" | "nfs"
	Path        string `yaml:"path" json:"path"`
	Pool        string `yaml:"pool,omitempty" json:"pool,omitempty"`
	ReadOnly    bool   `yaml:"readonly,omitempty" json:"readonly,omitempty"`
	AllowedCIDR string `yaml:"allowed_cidr,omitempty" json:"allowed_cidr,omitempty"`
}

// ComputeSpec 描述计算负载清单（Phase 0 占位结构）。
type ComputeSpec struct {
	OpenWrt         OpenWrtSpec      `yaml:"openwrt" json:"openwrt"`
	ComposeProjects []ComposeProject `yaml:"compose_projects" json:"compose_projects"`
}

// OpenWrtSpec 描述 OpenWrt 软路由实例占位字段。
type OpenWrtSpec struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Image   string `yaml:"image,omitempty" json:"image,omitempty"`
}

// ComposeProject 描述 Docker Compose 项目占位字段。
type ComposeProject struct {
	Name string `yaml:"name" json:"name"`
	Path string `yaml:"path,omitempty" json:"path,omitempty"`
}

// Clone 返回 State 的深拷贝，避免并发读写时共享底层切片。
func (s *State) Clone() *State {
	if s == nil {
		return nil
	}
	cp := *s
	if s.Network.Ports != nil {
		cp.Network.Ports = make([]PortSpec, len(s.Network.Ports))
		copy(cp.Network.Ports, s.Network.Ports)
	}
	if s.Hardware.PassthroughDevices != nil {
		cp.Hardware.PassthroughDevices = make([]string, len(s.Hardware.PassthroughDevices))
		copy(cp.Hardware.PassthroughDevices, s.Hardware.PassthroughDevices)
	}
	if s.Storage.Pools != nil {
		cp.Storage.Pools = make([]StoragePool, len(s.Storage.Pools))
		for i, p := range s.Storage.Pools {
			cpPool := p
			if p.Devices != nil {
				cpPool.Devices = make([]string, len(p.Devices))
				copy(cpPool.Devices, p.Devices)
			}
			if p.Disks != nil {
				cpPool.Disks = make([]string, len(p.Disks))
				copy(cpPool.Disks, p.Disks)
			}
			cp.Storage.Pools[i] = cpPool
		}
	}
	if s.Storage.Shares != nil {
		cp.Storage.Shares = make([]StorageShare, len(s.Storage.Shares))
		copy(cp.Storage.Shares, s.Storage.Shares)
	}
	if s.Compute.ComposeProjects != nil {
		cp.Compute.ComposeProjects = make([]ComposeProject, len(s.Compute.ComposeProjects))
		copy(cp.Compute.ComposeProjects, s.Compute.ComposeProjects)
	}
	return &cp
}
