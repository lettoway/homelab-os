// Package pveimport 提供 Proxmox VE 虚拟机配置文件（/etc/pve/qemu-server/<vmid>.conf）的只读解析、
// libvirt domain.xml 转换以及前置安全冲突预检。
// 安全护栏：本包严格只读，绝不自动关停、修改或删除任何源 PVE 虚拟机。
package pveimport

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	diskKeyRegex    = regexp.MustCompile(`^(virtio|scsi|sata|ide)(\d+)$`)
	netKeyRegex     = regexp.MustCompile(`^net(\d+)$`)
	hostpciKeyRegex = regexp.MustCompile(`^hostpci(\d+)$`)
	shortPCIRegex   = regexp.MustCompile(`^[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$`)
	fullPCIRegex    = regexp.MustCompile(`^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$`)
)

// PVEDisk 描述从 PVE .conf 解析出的单块磁盘或光驱。
type PVEDisk struct {
	Key        string `json:"key"`     // 如 scsi0, virtio0, ide2
	Bus        string `json:"bus"`     // virtio | scsi | sata | ide
	Index      int    `json:"index"`
	Storage    string `json:"storage"` // 如 local-lvm, local-zfs, local
	Volume     string `json:"volume"`  // 如 vm-101-disk-0
	RawValue   string `json:"raw_value"`
	IsCDROM    bool   `json:"is_cdrom"`
	Discard    bool   `json:"discard"`
	SSD        bool   `json:"ssd"`
	Size       string `json:"size,omitempty"`
}

// PVENet 描述从 PVE .conf 解析出的单张网卡配置（严格保留原始 MAC 地址）。
type PVENet struct {
	Key      string `json:"key"` // net0, net1
	Index    int    `json:"index"`
	Model    string `json:"model"` // virtio | e1000 | rtl8139
	MAC      string `json:"mac"`
	Bridge   string `json:"bridge"`
	VLANTag  int    `json:"vlan_tag,omitempty"`
	LinkDown bool   `json:"link_down,omitempty"`
}

// PVEHostPCI 描述从 PVE .conf 解析出的 PCIe 直通设备（已统一规范为 0000:XX:XX.X）。
type PVEHostPCI struct {
	Key        string `json:"key"`
	Index      int    `json:"index"`
	RawAddr    string `json:"raw_addr"`
	PCIAddr    string `json:"pci_addr"`
	PCIExpress bool   `json:"pcie"`
}

// PVEConfig 描述 PVE 虚拟机当前活跃配置（已隔离 [snapshot] 等历史章节）。
type PVEConfig struct {
	Name       string       `json:"name"`
	Cores      int          `json:"cores"`
	Sockets    int          `json:"sockets"`
	MemoryMiB  int          `json:"memory_mib"`
	Machine    string       `json:"machine"` // q35 | i440fx
	BIOS       string       `json:"bios"`    // seabios | ovmf
	HasEFIDisk bool         `json:"has_efidisk"`
	BootOrder  []string     `json:"boot_order,omitempty"`
	SCSIHW     string       `json:"scsihw,omitempty"`
	Serial0    string       `json:"serial0,omitempty"`
	Disks      []PVEDisk    `json:"disks"`
	Nets       []PVENet     `json:"nets"`
	HostPCIs   []PVEHostPCI `json:"hostpcis,omitempty"`
	Snapshots  []string     `json:"snapshots,omitempty"`
}

// ParseConf 解析 Proxmox VE qemu-server .conf 原文。
// 遇到 [snapshot] 等章节头时立即停止合并入当前活跃配置，仅记录章节名到 Snapshots，严禁快照配置污染活跃 VM。
func ParseConf(raw string) (*PVEConfig, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("PVE 配置内容不能为空")
	}

	cfg := &PVEConfig{
		Name:      "pve-migrated-vm",
		Cores:     1,
		Sockets:   1,
		MemoryMiB: 512,
		Machine:   "q35",
		BIOS:      "seabios",
	}

	inSnapshotSection := false
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// 遇到 [snap1] / [PENDING] 等章节头：立即停止混入活跃配置，仅单独归档章节名
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			secName := strings.TrimSpace(line[1 : len(line)-1])
			if secName != "" {
				cfg.Snapshots = append(cfg.Snapshots, secName)
			}
			inSnapshotSection = true
			continue
		}
		if inSnapshotSection {
			continue
		}

		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colonIdx])
		val := strings.TrimSpace(line[colonIdx+1:])

		switch key {
		case "name":
			if val != "" {
				cfg.Name = val
			}
		case "cores":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				cfg.Cores = n
			}
		case "sockets":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				cfg.Sockets = n
			}
		case "memory":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				cfg.MemoryMiB = n
			}
		case "machine":
			low := strings.ToLower(val)
			if strings.Contains(low, "i440fx") || strings.HasPrefix(low, "pc-i440fx") {
				cfg.Machine = "i440fx"
			} else {
				cfg.Machine = "q35"
			}
		case "bios":
			if strings.EqualFold(val, "ovmf") {
				cfg.BIOS = "ovmf"
			} else {
				cfg.BIOS = "seabios"
			}
		case "efidisk0":
			cfg.HasEFIDisk = true
			cfg.BIOS = "ovmf"
		case "scsihw":
			cfg.SCSIHW = val
		case "serial0":
			cfg.Serial0 = val
		case "boot":
			cfg.BootOrder = parseBootOrder(val)
		default:
			if m := diskKeyRegex.FindStringSubmatch(key); len(m) == 3 {
				idx, _ := strconv.Atoi(m[2])
				cfg.Disks = append(cfg.Disks, parseDiskEntry(key, m[1], idx, val))
				continue
			}
			if m := netKeyRegex.FindStringSubmatch(key); len(m) == 2 {
				idx, _ := strconv.Atoi(m[1])
				netEntry, err := parseNetEntry(key, idx, val)
				if err != nil {
					return nil, fmt.Errorf("解析 %s 失败: %w", key, err)
				}
				cfg.Nets = append(cfg.Nets, netEntry)
				continue
			}
			if m := hostpciKeyRegex.FindStringSubmatch(key); len(m) == 2 {
				idx, _ := strconv.Atoi(m[1])
				pciEntry, err := parseHostPCIEntry(key, idx, val)
				if err != nil {
					return nil, fmt.Errorf("解析 %s 失败: %w", key, err)
				}
				cfg.HostPCIs = append(cfg.HostPCIs, pciEntry)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("扫描 PVE 配置失败: %w", err)
	}

	sort.Slice(cfg.Disks, func(i, j int) bool { return cfg.Disks[i].Key < cfg.Disks[j].Key })
	sort.Slice(cfg.Nets, func(i, j int) bool { return cfg.Nets[i].Index < cfg.Nets[j].Index })
	sort.Slice(cfg.HostPCIs, func(i, j int) bool { return cfg.HostPCIs[i].Index < cfg.HostPCIs[j].Index })

	return cfg, nil
}

func parseBootOrder(val string) []string {
	var order []string
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "order=") {
			rawOrder := strings.TrimPrefix(part, "order=")
			for _, item := range strings.Split(rawOrder, ";") {
				if t := strings.TrimSpace(item); t != "" {
					order = append(order, t)
				}
			}
		}
	}
	return order
}

func parseDiskEntry(key, bus string, idx int, val string) PVEDisk {
	d := PVEDisk{
		Key:      key,
		Bus:      bus,
		Index:    idx,
		RawValue: val,
	}
	parts := strings.Split(val, ",")
	if len(parts) > 0 {
		first := strings.TrimSpace(parts[0])
		if strings.EqualFold(first, "none") {
			d.IsCDROM = true
		} else if colon := strings.IndexByte(first, ':'); colon > 0 {
			d.Storage = strings.TrimSpace(first[:colon])
			d.Volume = strings.TrimSpace(first[colon+1:])
		} else {
			d.Volume = first
		}
	}
	for _, opt := range parts[1:] {
		opt = strings.TrimSpace(opt)
		kv := strings.SplitN(opt, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		switch k {
		case "media":
			if strings.EqualFold(v, "cdrom") {
				d.IsCDROM = true
			}
		case "discard":
			if strings.EqualFold(v, "on") || v == "1" {
				d.Discard = true
			}
		case "ssd":
			if v == "1" || strings.EqualFold(v, "on") {
				d.SSD = true
			}
		case "size":
			d.Size = v
		}
	}
	return d
}

func parseNetEntry(key string, idx int, val string) (PVENet, error) {
	n := PVENet{
		Key:   key,
		Index: idx,
		Model: "virtio",
	}
	for i, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		if i == 0 && (k == "virtio" || k == "e1000" || k == "rtl8139" || k == "vmxnet3") {
			n.Model = k
			if v != "" {
				if _, err := net.ParseMAC(v); err != nil {
					return n, fmt.Errorf("MAC 地址 %q 格式非法: %w", v, err)
				}
				n.MAC = strings.ToLower(v)
			}
			continue
		}
		switch k {
		case "bridge":
			n.Bridge = v
		case "tag":
			if tag, err := strconv.Atoi(v); err == nil && tag > 0 && tag <= 4094 {
				n.VLANTag = tag
			}
		case "link_down":
			n.LinkDown = (v == "1")
		}
	}
	return n, nil
}

func parseHostPCIEntry(key string, idx int, val string) (PVEHostPCI, error) {
	h := PVEHostPCI{
		Key:   key,
		Index: idx,
	}
	parts := strings.Split(val, ",")
	if len(parts) == 0 {
		return h, errors.New("空的 hostpci 配置")
	}
	rawAddr := strings.TrimSpace(parts[0])
	if strings.HasPrefix(rawAddr, "mapping=") {
		return h, fmt.Errorf("暂不支持 PVE 资源映射 %q，请提供具体 PCIe BDF 地址", rawAddr)
	}
	h.RawAddr = rawAddr
	norm, err := normalizePCIAddr(rawAddr)
	if err != nil {
		return h, err
	}
	h.PCIAddr = norm

	for _, opt := range parts[1:] {
		opt = strings.TrimSpace(opt)
		if strings.EqualFold(opt, "pcie=1") {
			h.PCIExpress = true
		}
	}
	return h, nil
}

func normalizePCIAddr(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if fullPCIRegex.MatchString(trimmed) {
		return strings.ToLower(trimmed), nil
	}
	if shortPCIRegex.MatchString(trimmed) {
		return "0000:" + strings.ToLower(trimmed), nil
	}
	return "", fmt.Errorf("非法 PCIe 地址 %q（支持 01:00.0 或 0000:01:00.0）", raw)
}
