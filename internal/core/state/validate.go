package state

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// IsValidMode 检查运行模式是否在合法枚举范围内。
func IsValidMode(m Mode) bool {
	switch m {
	case ModeSingleNICSide, ModeDualNICRouter, ModeMultiNICRouter:
		return true
	default:
		return false
	}
}

// IsValidPortRole 检查网口角色是否在合法枚举范围内。
func IsValidPortRole(r PortRole) bool {
	switch r {
	case PortRoleWAN, PortRoleLANBridge, PortRoleMgmtRescue, PortRoleUnassigned:
		return true
	default:
		return false
	}
}

// Validate 对声明式配置执行静态与红线预检。
// 至少拦截以下红线：
// 1. MGMT_RESCUE 端口若设置了非空 pci_addr，严禁出现在 hardware.passthrough_devices 中（忽略大小写）；
// 2. dual_nic_router / multi_nic_router 模式下至少存在一个 WAN 和一个 LAN_BRIDGE；
//    multi_nic_router 模式下至少存在一个 MGMT_RESCUE；
// 3. 同一物理 mac（忽略大小写）不得重复分配；同一非空 pci_addr（忽略大小写）不得重复分配；
// 4. 端口 role 和 mode 必须在合法枚举内。
func Validate(cfg *State) error {
	if cfg == nil {
		return errors.New("配置不能为空")
	}
	if strings.TrimSpace(cfg.SchemaVersion) == "" {
		return errors.New("schema_version 不能为空")
	}
	if cfg.SchemaVersion != "v1" {
		return fmt.Errorf("不支持的 schema_version: %q（当前仅支持 v1）", cfg.SchemaVersion)
	}
	if cfg.Revision < 1 {
		return fmt.Errorf("revision 必须大于等于 1，当前值: %d", cfg.Revision)
	}
	if cfg.UpdatedAt != "" {
		if _, err := time.Parse(time.RFC3339, cfg.UpdatedAt); err != nil {
			return fmt.Errorf("updated_at 必须是合法的 RFC3339 时间戳: %w", err)
		}
	}
	if !IsValidMode(cfg.Mode) {
		return fmt.Errorf("非法运行模式 mode: %q", cfg.Mode)
	}

	// 可选 IPv4 CIDR 字段校验（缺省时向后兼容跳过）
	if strings.TrimSpace(cfg.Network.RescueCIDR) != "" {
		if err := ValidateIPv4HostCIDR(cfg.Network.RescueCIDR); err != nil {
			return fmt.Errorf("network.rescue_cidr 非法: %w", err)
		}
	}
	if strings.TrimSpace(cfg.Network.LANFallbackIP) != "" {
		if err := ValidateIPv4HostCIDR(cfg.Network.LANFallbackIP); err != nil {
			return fmt.Errorf("network.lan_fallback_ip 非法: %w", err)
		}
	}

	// 构建直通设备集合（统一小写）用于冲突校验
	passthroughSet := make(map[string]struct{}, len(cfg.Hardware.PassthroughDevices))
	for _, dev := range cfg.Hardware.PassthroughDevices {
		norm := strings.ToLower(strings.TrimSpace(dev))
		if norm == "" {
			return errors.New("hardware.passthrough_devices 中包含空 PCIe 地址")
		}
		if _, dup := passthroughSet[norm]; dup {
			return fmt.Errorf("hardware.passthrough_devices 中存在重复 PCIe 地址: %s", dev)
		}
		passthroughSet[norm] = struct{}{}
	}

	seenNames := make(map[string]struct{}, len(cfg.Network.Ports))
	seenMACs := make(map[string]string, len(cfg.Network.Ports))
	seenPCIs := make(map[string]string, len(cfg.Network.Ports))

	var wanCount, lanCount, mgmtCount int

	for i, port := range cfg.Network.Ports {
		name := strings.TrimSpace(port.Name)
		if name == "" {
			return fmt.Errorf("network.ports[%d] 缺少端口名称 name", i)
		}
		if _, dup := seenNames[name]; dup {
			return fmt.Errorf("端口名称重复: %s", name)
		}
		seenNames[name] = struct{}{}

		if !IsValidPortRole(port.Role) {
			return fmt.Errorf("端口 %s 的角色 role 非法: %q", name, port.Role)
		}

		macRaw := strings.TrimSpace(port.MAC)
		if macRaw == "" {
			return fmt.Errorf("端口 %s 缺少 MAC 地址", name)
		}
		if _, err := net.ParseMAC(macRaw); err != nil {
			return fmt.Errorf("端口 %s 的 MAC 地址 %q 格式非法: %w", name, port.MAC, err)
		}
		normMAC := strings.ToLower(macRaw)
		if prevPort, dup := seenMACs[normMAC]; dup {
			return fmt.Errorf("物理 MAC 地址 %s 重复分配给端口 %s 与 %s", port.MAC, prevPort, name)
		}
		seenMACs[normMAC] = name

		normPCI := strings.ToLower(strings.TrimSpace(port.PCIAddr))
		if normPCI != "" {
			if prevPort, dup := seenPCIs[normPCI]; dup {
				return fmt.Errorf("PCIe 地址 %s 重复分配给端口 %s 与 %s", port.PCIAddr, prevPort, name)
			}
			seenPCIs[normPCI] = name

			// 红线：MGMT_RESCUE 端口严禁加入直通列表
			if port.Role == PortRoleMgmtRescue {
				if _, conflict := passthroughSet[normPCI]; conflict {
					return fmt.Errorf("安全红线冲突: MGMT_RESCUE 端口 %s 的 PCIe 地址 %s 严禁出现在 hardware.passthrough_devices 中", name, port.PCIAddr)
				}
			}
		}

		switch port.Role {
		case PortRoleWAN:
			wanCount++
		case PortRoleLANBridge:
			lanCount++
		case PortRoleMgmtRescue:
			mgmtCount++
		}
	}

	// 模式角色完整性检查
	switch cfg.Mode {
	case ModeDualNICRouter:
		if wanCount < 1 {
			return errors.New("dual_nic_router 模式下必须至少存在一个 WAN 端口")
		}
		if lanCount < 1 {
			return errors.New("dual_nic_router 模式下必须至少存在一个 LAN_BRIDGE 端口")
		}
	case ModeMultiNICRouter:
		if wanCount < 1 {
			return errors.New("multi_nic_router 模式下必须至少存在一个 WAN 端口")
		}
		if lanCount < 1 {
			return errors.New("multi_nic_router 模式下必须至少存在一个 LAN_BRIDGE 端口")
		}
		if mgmtCount < 1 {
			return errors.New("multi_nic_router 模式下必须至少存在一个 MGMT_RESCUE 端口")
		}
	}

	return nil
}

// ValidateIPv4HostCIDR 使用 netip.ParsePrefix 校验合法的 IPv4 主机 CIDR：
// 1. 必须为纯 IPv4 地址；
// 2. 掩码长度必须在 1..30 之间；
// 3. IP 不得为所属网段的纯网络地址或广播地址。
func ValidateIPv4HostCIDR(raw string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("解析 CIDR %q 失败: %w", raw, err)
	}
	addr := p.Addr()
	if !addr.Is4() {
		return fmt.Errorf("%q 必须为合法 IPv4 前缀", raw)
	}
	bits := p.Bits()
	if bits < 1 || bits > 30 {
		return fmt.Errorf("%q 的前缀长度 /%d 必须在 1..30 之间", raw, bits)
	}

	netAddr := p.Masked().Addr()
	if addr == netAddr {
		return fmt.Errorf("%q 不能为纯网络地址", raw)
	}

	// 计算 IPv4 广播地址：将主机位全部置 1
	ip4 := netAddr.As4()
	netUint := binary.BigEndian.Uint32(ip4[:])
	hostMask := uint32(1)<<(32-bits) - 1
	bcastUint := netUint | hostMask
	var bcastBytes [4]byte
	binary.BigEndian.PutUint32(bcastBytes[:], bcastUint)
	bcastAddr := netip.AddrFrom4(bcastBytes)
	if addr == bcastAddr {
		return fmt.Errorf("%q 不能为广播地址", raw)
	}
	return nil
}

