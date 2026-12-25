package pveimport

import (
	"context"
	"encoding/xml"
	"fmt"
	stdpath "path"
	"regexp"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
	"github.com/lettoway/homelab-os/internal/mod/network"
)

var (
	safeNameRegex = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
	pciSplitRegex = regexp.MustCompile(`^([0-9a-fA-F]{4}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-7])$`)
)

// StorageConversionHint 描述单个 PVE 磁盘的只读搬运/转换建议（绝不自动执行）。
type StorageConversionHint struct {
	DiskKey          string `json:"disk_key"`
	SourceStorage    string `json:"source_storage"`
	SourceVolume     string `json:"source_volume"`
	TargetImagePath  string `json:"target_image_path"`
	SuggestedCommand string `json:"suggested_command"`
}

// MigrationPlan 是 PVE 配置只读解析、domain.xml 渲染与前置安全冲突预检的结构化报告。
type MigrationPlan struct {
	Config             *PVEConfig              `json:"config"`
	DomainXML          string                  `json:"domain_xml"`
	Blocked            bool                    `json:"blocked"`
	BlockingReasons    []string                `json:"blocking_reasons,omitempty"`
	Warnings           []string                `json:"warnings,omitempty"`
	MissingBridges     []string                `json:"missing_bridges,omitempty"`
	StorageConversions []StorageConversionHint `json:"storage_conversions,omitempty"`
}

// libvirt Domain XML 结构体（对齐 libvirt RelaxNG domain schema）
type xmlDomain struct {
	XMLName  xml.Name     `xml:"domain"`
	Type     string       `xml:"type,attr"`
	Name     string       `xml:"name"`
	Memory   xmlMemory    `xml:"memory"`
	VCPU     xmlVCPU      `xml:"vcpu"`
	OS       xmlOS        `xml:"os"`
	Features *xmlFeatures `xml:"features,omitempty"`
	Devices  xmlDevices   `xml:"devices"`
}

type xmlMemory struct {
	Unit  string `xml:"unit,attr"`
	Value int    `xml:",chardata"`
}

type xmlVCPU struct {
	Placement string `xml:"placement,attr"`
	Value     int    `xml:",chardata"`
}

type xmlOS struct {
	Type   xmlOSType  `xml:"type"`
	Loader *xmlLoader `xml:"loader,omitempty"`
	NVRAM  string     `xml:"nvram,omitempty"`
	Boots  []xmlBoot  `xml:"boot,omitempty"`
}

type xmlOSType struct {
	Arch    string `xml:"arch,attr"`
	Machine string `xml:"machine,attr"`
	Value   string `xml:",chardata"`
}

type xmlLoader struct {
	Readonly string `xml:"readonly,attr"`
	Type     string `xml:"type,attr"`
	Path     string `xml:",chardata"`
}

type xmlBoot struct {
	Dev string `xml:"dev,attr"`
}

type xmlFeatures struct {
	ACPI *struct{} `xml:"acpi"`
	APIC *struct{} `xml:"apic"`
}

type xmlDevices struct {
	Disks      []xmlDisk      `xml:"disk"`
	Interfaces []xmlInterface `xml:"interface"`
	Hostdevs   []xmlHostdev   `xml:"hostdev,omitempty"`
	Serials    []xmlSerial    `xml:"serial,omitempty"`
	Consoles   []xmlConsole   `xml:"console,omitempty"`
}

type xmlDisk struct {
	Type   string        `xml:"type,attr"`
	Device string        `xml:"device,attr"`
	Driver xmlDiskDriver `xml:"driver"`
	Source xmlDiskSource `xml:"source"`
	Target xmlDiskTarget `xml:"target"`
}

type xmlDiskDriver struct {
	Name    string `xml:"name,attr"`
	Type    string `xml:"type,attr"`
	Discard string `xml:"discard,attr,omitempty"`
}

type xmlDiskSource struct {
	File string `xml:"file,attr"`
}

type xmlDiskTarget struct {
	Dev string `xml:"dev,attr"`
	Bus string `xml:"bus,attr"`
}

type xmlInterface struct {
	Type   string             `xml:"type,attr"`
	MAC    *xmlMAC            `xml:"mac,omitempty"`
	Source xmlInterfaceSource `xml:"source"`
	VLAN   *xmlVLAN           `xml:"vlan,omitempty"`
	Model  xmlInterfaceModel  `xml:"model"`
}

type xmlMAC struct {
	Address string `xml:"address,attr"`
}

type xmlInterfaceSource struct {
	Bridge string `xml:"bridge,attr"`
}

type xmlVLAN struct {
	Tag xmlVLANTag `xml:"tag"`
}

type xmlVLANTag struct {
	ID int `xml:"id,attr"`
}

type xmlInterfaceModel struct {
	Type string `xml:"type,attr"`
}

type xmlHostdev struct {
	Mode    string           `xml:"mode,attr"`
	Type    string           `xml:"type,attr"`
	Managed string           `xml:"managed,attr"`
	Source  xmlHostdevSource `xml:"source"`
}

type xmlHostdevSource struct {
	Address xmlPCIAddress `xml:"address"`
}

type xmlPCIAddress struct {
	Domain   string `xml:"domain,attr"`
	Bus      string `xml:"bus,attr"`
	Slot     string `xml:"slot,attr"`
	Function string `xml:"function,attr"`
}

type xmlSerial struct {
	Type   string          `xml:"type,attr"`
	Target xmlSerialTarget `xml:"target"`
}

type xmlSerialTarget struct {
	Type  string          `xml:"type,attr"`
	Port  int             `xml:"port,attr"`
	Model *xmlSerialModel `xml:"model,omitempty"`
}

type xmlSerialModel struct {
	Name string `xml:"name,attr"`
}

type xmlConsole struct {
	Type   string           `xml:"type,attr"`
	Target xmlConsoleTarget `xml:"target"`
}

type xmlConsoleTarget struct {
	Type string `xml:"type,attr"`
	Port int    `xml:"port,attr"`
}

// RenderLibvirtXML 将解析后的 PVEConfig 转换为符合 libvirt RelaxNG schema 的 domain.xml。
func RenderLibvirtXML(cfg *PVEConfig, diskTargetDir string) ([]byte, error) {
	if cfg == nil {
		return nil, fmt.Errorf("PVEConfig 不能为空")
	}
	vmName := sanitizeVMName(cfg.Name)
	if strings.TrimSpace(diskTargetDir) == "" {
		diskTargetDir = stdpath.Join("/var/lib/homelab-os/vms", vmName)
	}

	vcpus := cfg.Cores * cfg.Sockets
	if vcpus < 1 {
		vcpus = 1
	}
	mem := cfg.MemoryMiB
	if mem < 256 {
		mem = 256
	}

	machine := "q35"
	if cfg.Machine == "i440fx" {
		machine = "pc"
	}

	osCfg := xmlOS{
		Type: xmlOSType{
			Arch:    "x86_64",
			Machine: machine,
			Value:   "hvm",
		},
		Boots: mapBootOrder(cfg.BootOrder),
	}
	if cfg.BIOS == "ovmf" || cfg.HasEFIDisk {
		osCfg.Loader = &xmlLoader{
			Readonly: "yes",
			Type:     "pflash",
			Path:     "/usr/share/OVMF/OVMF_CODE.fd",
		}
		osCfg.NVRAM = fmt.Sprintf("/var/lib/libvirt/qemu/nvram/%s_VARS.fd", vmName)
	}

	devices := xmlDevices{}

	// 磁盘映射（非 CDROM 统一映射为可迁移的 qcow2 文件路径，保留 discard=unmap）
	diskIdx := 0
	for _, d := range cfg.Disks {
		if d.IsCDROM {
			continue
		}
		bus := "virtio"
		devPrefix := "vd"
		if d.Bus == "scsi" {
			bus = "scsi"
			devPrefix = "sd"
		} else if d.Bus == "sata" {
			bus = "sata"
			devPrefix = "sd"
		}
		devName := fmt.Sprintf("%s%c", devPrefix, 'a'+diskIdx)
		diskIdx++

		drv := xmlDiskDriver{Name: "qemu", Type: "qcow2"}
		if d.Discard {
			drv.Discard = "unmap"
		}
		devices.Disks = append(devices.Disks, xmlDisk{
			Type:   "file",
			Device: "disk",
			Driver: drv,
			Source: xmlDiskSource{File: stdpath.Join(diskTargetDir, d.Key+".qcow2")},
			Target: xmlDiskTarget{Dev: devName, Bus: bus},
		})
	}

	// 网卡映射：严格保留原始 MAC 地址、网桥与 VLAN Tag
	for _, n := range cfg.Nets {
		bridge := n.Bridge
		if bridge == "" {
			bridge = network.DefaultLANBridge
		}
		model := n.Model
		if model == "" || model == "vmxnet3" {
			model = "virtio"
		}
		iface := xmlInterface{
			Type:   "bridge",
			Source: xmlInterfaceSource{Bridge: bridge},
			Model:  xmlInterfaceModel{Type: model},
		}
		if n.MAC != "" {
			iface.MAC = &xmlMAC{Address: n.MAC}
		}
		if n.VLANTag > 0 {
			iface.VLAN = &xmlVLAN{Tag: xmlVLANTag{ID: n.VLANTag}}
		}
		devices.Interfaces = append(devices.Interfaces, iface)
	}

	// PCIe 直通设备映射
	for _, hp := range cfg.HostPCIs {
		m := pciSplitRegex.FindStringSubmatch(hp.PCIAddr)
		if len(m) != 5 {
			return nil, fmt.Errorf("无效 PCIe 地址 %q", hp.PCIAddr)
		}
		devices.Hostdevs = append(devices.Hostdevs, xmlHostdev{
			Mode:    "subsystem",
			Type:    "pci",
			Managed: "yes",
			Source: xmlHostdevSource{
				Address: xmlPCIAddress{
					Domain:   "0x" + strings.ToLower(m[1]),
					Bus:      "0x" + strings.ToLower(m[2]),
					Slot:     "0x" + strings.ToLower(m[3]),
					Function: "0x" + strings.ToLower(m[4]),
				},
			},
		})
	}

	// 串口控制台（默认启用或显式配置 serial0）
	devices.Serials = []xmlSerial{
		{
			Type: "pty",
			Target: xmlSerialTarget{
				Type:  "isa-serial",
				Port:  0,
				Model: &xmlSerialModel{Name: "isa-serial"},
			},
		},
	}
	devices.Consoles = []xmlConsole{
		{
			Type:   "pty",
			Target: xmlConsoleTarget{Type: "serial", Port: 0},
		},
	}

	dom := xmlDomain{
		Type:     "kvm",
		Name:     vmName,
		Memory:   xmlMemory{Unit: "MiB", Value: mem},
		VCPU:     xmlVCPU{Placement: "static", Value: vcpus},
		OS:       osCfg,
		Features: &xmlFeatures{ACPI: &struct{}{}, APIC: &struct{}{}},
		Devices:  devices,
	}

	body, err := xml.MarshalIndent(dom, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("序列化 domain.xml 失败: %w", err)
	}
	return append([]byte(xml.Header), append(body, '\n')...), nil
}

// PlanMigration 执行只读解析、domain.xml 渲染与前置冲突预检（网桥缺失、存储后端搬运提示、管理网口/IOMMU fail-closed 拦截）。
func PlanMigration(ctx context.Context, adapter osadapter.OSAdapter, rawConf string, inv *hardware.Inventory, availableBridges []string) (*MigrationPlan, error) {
	cfg, err := ParseConf(rawConf)
	if err != nil {
		return nil, err
	}

	vmName := sanitizeVMName(cfg.Name)
	targetDir := stdpath.Join("/var/lib/homelab-os/vms", vmName)
	xmlBytes, err := RenderLibvirtXML(cfg, targetDir)
	if err != nil {
		return nil, err
	}

	plan := &MigrationPlan{
		Config:    cfg,
		DomainXML: string(xmlBytes),
	}

	if len(cfg.Snapshots) > 0 {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("检测到 %d 个历史快照章节 (%s)，已自动隔离未混入活跃配置", len(cfg.Snapshots), strings.Join(cfg.Snapshots, ", ")))
	}

	// 1. 网桥缺失检查
	bridgeSet := make(map[string]struct{}, len(availableBridges))
	for _, b := range availableBridges {
		if t := strings.TrimSpace(b); t != "" {
			bridgeSet[t] = struct{}{}
		}
	}
	missingSeen := make(map[string]struct{})
	for _, n := range cfg.Nets {
		if n.Bridge == "" {
			continue
		}
		if _, ok := bridgeSet[n.Bridge]; !ok {
			if _, dup := missingSeen[n.Bridge]; !dup {
				missingSeen[n.Bridge] = struct{}{}
				plan.MissingBridges = append(plan.MissingBridges, n.Bridge)
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("网桥 %s 在目标宿主机中缺失，迁移前需映射至 br-lan / br-wan 或先创建对应网桥", n.Bridge))
			}
		}
	}

	// 2. 存储后端转换建议（仅生成只读提示命令，绝不自动执行）
	for _, d := range cfg.Disks {
		if d.IsCDROM {
			continue
		}
		targetImg := stdpath.Join(targetDir, d.Key+".qcow2")
		var cmdHint string
		switch strings.ToLower(d.Storage) {
		case "local-lvm":
			cmdHint = fmt.Sprintf("qemu-img convert -f raw -O qcow2 /dev/pve/%s %s", d.Volume, targetImg)
		case "local-zfs":
			cmdHint = fmt.Sprintf("qemu-img convert -f raw -O qcow2 /dev/zvol/rpool/data/%s %s", d.Volume, targetImg)
		case "vzdump":
			cmdHint = fmt.Sprintf("vma extract /var/lib/vz/dump/%s /tmp/vma-extract && qemu-img convert -O qcow2 /tmp/vma-extract/*.raw %s", d.Volume, targetImg)
		default:
			cmdHint = fmt.Sprintf("qemu-img convert -O qcow2 /var/lib/vz/images/%s %s", d.Volume, targetImg)
		}
		plan.StorageConversions = append(plan.StorageConversions, StorageConversionHint{
			DiskKey:          d.Key,
			SourceStorage:    d.Storage,
			SourceVolume:     d.Volume,
			TargetImagePath:  targetImg,
			SuggestedCommand: cmdHint,
		})
	}

	// 3. hostpciX 管理网口与 IOMMU 冲突预检（复用 mgmt_guard.go fail-closed 逻辑）
	if len(cfg.HostPCIs) > 0 {
		targetPCIs := make([]string, 0, len(cfg.HostPCIs))
		for _, hp := range cfg.HostPCIs {
			targetPCIs = append(targetPCIs, hp.PCIAddr)
		}
		if err := network.ValidatePassthroughAgainstManagement(ctx, adapter, targetPCIs, inv); err != nil {
			plan.Blocked = true
			plan.BlockingReasons = append(plan.BlockingReasons, err.Error())
		}
	}

	return plan, nil
}

func mapBootOrder(order []string) []xmlBoot {
	seen := make(map[string]struct{})
	var boots []xmlBoot
	add := func(dev string) {
		if _, ok := seen[dev]; !ok {
			seen[dev] = struct{}{}
			boots = append(boots, xmlBoot{Dev: dev})
		}
	}
	for _, item := range order {
		low := strings.ToLower(item)
		switch {
		case strings.HasPrefix(low, "ide") && strings.HasSuffix(low, "2"):
			add("cdrom")
		case strings.HasPrefix(low, "net"):
			add("network")
		case strings.HasPrefix(low, "scsi") || strings.HasPrefix(low, "virtio") || strings.HasPrefix(low, "sata") || strings.HasPrefix(low, "ide"):
			add("hd")
		}
	}
	if len(boots) == 0 {
		boots = append(boots, xmlBoot{Dev: "hd"})
	}
	return boots
}

func sanitizeVMName(name string) string {
	clean := safeNameRegex.ReplaceAllString(strings.TrimSpace(name), "-")
	clean = strings.Trim(clean, "-.")
	if clean == "" {
		return "pve-migrated-vm"
	}
	return clean
}
