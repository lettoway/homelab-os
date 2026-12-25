package compute

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	stdpath "path"
	"regexp"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
)

const (
	// DefaultOpenWrtVMName 默认 OpenWrt 虚拟机名称。
	DefaultOpenWrtVMName = "openwrt"
	// DefaultLANBridge 默认 LAN 网桥名称。
	DefaultLANBridge = "br-lan"
	// DefaultWANBridge 默认降级 WAN 网桥名称。
	DefaultWANBridge = "br-wan"
	// DefaultMaxFirmwareBytes 默认固件最大解压体积（2 GiB），防 gzip 炸弹。
	DefaultMaxFirmwareBytes int64 = 2 * 1024 * 1024 * 1024
)

var pciAddrRegex = regexp.MustCompile(`^([0-9a-fA-F]{4}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-7])$`)

// OpenWrtManager 实现 OpenWrt KVM 固件导入、XML 渲染与生命周期管理。
type OpenWrtManager struct {
	stateDir         string
	adapter          osadapter.OSAdapter
	vmName           string
	maxFirmwareBytes int64
}

// NewOpenWrtManager 创建 OpenWrtManager 实例。
func NewOpenWrtManager(stateDir string, adapter osadapter.OSAdapter) *OpenWrtManager {
	return &OpenWrtManager{
		stateDir:         strings.ReplaceAll(strings.TrimRight(stateDir, "/\\"), "\\", "/"),
		adapter:          adapter,
		vmName:           DefaultOpenWrtVMName,
		maxFirmwareBytes: DefaultMaxFirmwareBytes,
	}
}

// SetMaxFirmwareBytes 允许测试注入更小的固件解压体积上限。
func (m *OpenWrtManager) SetMaxFirmwareBytes(limit int64) {
	if limit > 0 {
		m.maxFirmwareBytes = limit
	}
}

func (m *OpenWrtManager) vmDir() string {
	return stdpath.Join(m.stateDir, "vms", m.vmName)
}

func (m *OpenWrtManager) defaultImagePath() string {
	return stdpath.Join(m.vmDir(), "openwrt.img")
}

func (m *OpenWrtManager) domainXMLPath() string {
	return stdpath.Join(m.vmDir(), "domain.xml")
}

func (m *OpenWrtManager) checksumPath() string {
	return stdpath.Join(m.vmDir(), "firmware.sha256")
}

// ValidateFirmwareSourcePath 校验固件源路径是否合法：
// 禁止路径穿越（..），后缀支持 .img、.img.gz、.qcow2 与 .vmdk。
// 返回值 format 为 "raw" | "qcow2" | "vmdk"，isGzip 表示是否需要流式 gzip 解压。
func ValidateFirmwareSourcePath(sourcePath string) (isGzip bool, err error) {
	_, gz, err := InspectFirmwareSourcePath(sourcePath)
	return gz, err
}

// InspectFirmwareSourcePath 解析并校验固件源路径的扩展名与压缩标志。
func InspectFirmwareSourcePath(sourcePath string) (format string, isGzip bool, err error) {
	trimmed := strings.TrimSpace(sourcePath)
	if trimmed == "" {
		return "", false, fmt.Errorf("%w: 路径不能为空", ErrInvalidFirmwarePath)
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", false, fmt.Errorf("%w: 路径包含非法空字符", ErrInvalidFirmwarePath)
	}

	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return "", false, fmt.Errorf("%w: 检测到路径穿越段 '..'", ErrInvalidFirmwarePath)
		}
	}

	base := stdpath.Base(normalized)
	if base == "" || base == "." || base == "/" {
		return "", false, fmt.Errorf("%w: 缺少有效文件名", ErrInvalidFirmwarePath)
	}

	lower := strings.ToLower(base)
	switch {
	case strings.HasSuffix(lower, ".img.gz"):
		return "raw", true, nil
	case strings.HasSuffix(lower, ".img"):
		return "raw", false, nil
	case strings.HasSuffix(lower, ".qcow2"):
		return "qcow2", false, nil
	case strings.HasSuffix(lower, ".vmdk"):
		return "vmdk", false, nil
	default:
		return "", false, fmt.Errorf("%w: 不支持的后缀 %q", ErrInvalidFirmwarePath, base)
	}
}

// DetectImageFormat 结合魔数与文件名后缀自动识别镜像格式（raw / qcow2 / vmdk）。
func DetectImageFormat(data []byte, fallback string) string {
	if len(data) >= 4 {
		// QCOW2 魔数: "QFI\xfb"
		if data[0] == 'Q' && data[1] == 'F' && data[2] == 'I' && data[3] == 0xfb {
			return "qcow2"
		}
		// VMDK sparse 魔数: "KDMV"
		if data[0] == 'K' && data[1] == 'D' && data[2] == 'M' && data[3] == 'V' {
			return "vmdk"
		}
	}
	if fallback != "" {
		return fallback
	}
	return "raw"
}

// ImportFirmware 导入 .img/.img.gz/.qcow2/.vmdk 固件，执行安全与解压限额校验，自动识别格式、计算 SHA-256 并原子写入。
func (m *OpenWrtManager) ImportFirmware(ctx context.Context, sourcePath string) (*FirmwareImportResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	extFormat, isGzip, err := InspectFirmwareSourcePath(sourcePath)
	if err != nil {
		return nil, err
	}

	raw, err := m.adapter.ReadFile(sourcePath)
	if err != nil {
		return nil, fmt.Errorf("读取源固件 %s 失败: %w", sourcePath, err)
	}

	var imgData []byte
	if isGzip {
		gzReader, gzErr := gzip.NewReader(bytes.NewReader(raw))
		if gzErr != nil {
			return nil, fmt.Errorf("初始化 gzip 解压器失败: %w", gzErr)
		}
		defer gzReader.Close()

		limited := io.LimitReader(gzReader, m.maxFirmwareBytes+1)
		decompressed, readErr := io.ReadAll(limited)
		if readErr != nil {
			return nil, fmt.Errorf("流式解压固件失败: %w", readErr)
		}
		if int64(len(decompressed)) > m.maxFirmwareBytes {
			return nil, fmt.Errorf("%w: 超过最大允许体积 %d 字节", ErrFirmwareSizeExceeded, m.maxFirmwareBytes)
		}
		imgData = decompressed
	} else {
		if int64(len(raw)) > m.maxFirmwareBytes {
			return nil, fmt.Errorf("%w: 超过最大允许体积 %d 字节", ErrFirmwareSizeExceeded, m.maxFirmwareBytes)
		}
		imgData = raw
	}

	detectedFormat := DetectImageFormat(imgData, extFormat)
	sum := sha256.Sum256(imgData)
	shaHex := hex.EncodeToString(sum[:])

	imgFileName := "openwrt.img"
	switch detectedFormat {
	case "qcow2":
		imgFileName = "openwrt.qcow2"
	case "vmdk":
		imgFileName = "openwrt.vmdk"
	}
	imgPath := stdpath.Join(m.vmDir(), imgFileName)
	shaPath := m.checksumPath()

	if err := m.adapter.WriteFileAtomic(imgPath, imgData, 0o644); err != nil {
		return nil, fmt.Errorf("原子写入镜像 %s 失败: %w", imgPath, err)
	}
	if err := m.adapter.WriteFileAtomic(shaPath, []byte(shaHex+"\n"), 0o644); err != nil {
		return nil, fmt.Errorf("原子写入校验文件 %s 失败: %w", shaPath, err)
	}

	return &FirmwareImportResult{
		ImagePath:    imgPath,
		ChecksumPath: shaPath,
		Format:       detectedFormat,
		SHA256:       shaHex,
		SizeBytes:    int64(len(imgData)),
	}, nil
}

// libvirt Domain XML 结构体定义（对齐 libvirt RelaxNG domain schema）
type libvirtDomain struct {
	XMLName  xml.Name         `xml:"domain"`
	Type     string           `xml:"type,attr"`
	Name     string           `xml:"name"`
	Memory   libvirtMemory    `xml:"memory"`
	VCPU     libvirtVCPU      `xml:"vcpu"`
	OS       libvirtOS        `xml:"os"`
	Features *libvirtFeatures `xml:"features,omitempty"`
	Devices  libvirtDevices   `xml:"devices"`
}

type libvirtMemory struct {
	Unit  string `xml:"unit,attr"`
	Value int    `xml:",chardata"`
}

type libvirtVCPU struct {
	Placement string `xml:"placement,attr,omitempty"`
	Value     int    `xml:",chardata"`
}

type libvirtFeatures struct {
	ACPI *struct{} `xml:"acpi"`
	APIC *struct{} `xml:"apic"`
}

type libvirtOS struct {
	Type   libvirtOSType  `xml:"type"`
	Loader *libvirtLoader `xml:"loader,omitempty"`
	NVRAM  string         `xml:"nvram,omitempty"`
}

type libvirtOSType struct {
	Arch    string `xml:"arch,attr"`
	Machine string `xml:"machine,attr"`
	Value   string `xml:",chardata"`
}

type libvirtLoader struct {
	Readonly string `xml:"readonly,attr"`
	Type     string `xml:"type,attr"`
	Path     string `xml:",chardata"`
}

type libvirtDevices struct {
	Disks      []libvirtDisk      `xml:"disk"`
	Interfaces []libvirtInterface `xml:"interface"`
	Hostdevs   []libvirtHostdev   `xml:"hostdev,omitempty"`
	Serials    []libvirtSerial    `xml:"serial,omitempty"`
	Consoles   []libvirtConsole   `xml:"console,omitempty"`
}

type libvirtSerial struct {
	Type   string              `xml:"type,attr"`
	Target libvirtSerialTarget `xml:"target"`
}

type libvirtSerialTarget struct {
	Type  string              `xml:"type,attr"`
	Port  int                 `xml:"port,attr"`
	Model *libvirtSerialModel `xml:"model,omitempty"`
}

type libvirtSerialModel struct {
	Name string `xml:"name,attr"`
}

type libvirtConsole struct {
	Type   string               `xml:"type,attr"`
	Target libvirtConsoleTarget `xml:"target"`
}

type libvirtConsoleTarget struct {
	Type string `xml:"type,attr"`
	Port int    `xml:"port,attr"`
}

type libvirtDisk struct {
	Type   string            `xml:"type,attr"`
	Device string            `xml:"device,attr"`
	Driver libvirtDiskDriver `xml:"driver"`
	Source libvirtDiskSource `xml:"source"`
	Target libvirtDiskTarget `xml:"target"`
}

type libvirtDiskDriver struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type libvirtDiskSource struct {
	File string `xml:"file,attr"`
}

type libvirtDiskTarget struct {
	Dev string `xml:"dev,attr"`
	Bus string `xml:"bus,attr"`
}

type libvirtInterface struct {
	Type   string                 `xml:"type,attr"`
	Source libvirtInterfaceSource `xml:"source"`
	Model  libvirtInterfaceModel  `xml:"model"`
}

type libvirtInterfaceSource struct {
	Bridge string `xml:"bridge,attr"`
}

type libvirtInterfaceModel struct {
	Type string `xml:"type,attr"`
}

type libvirtHostdev struct {
	Mode    string               `xml:"mode,attr"`
	Type    string               `xml:"type,attr"`
	Managed string               `xml:"managed,attr"`
	Source  libvirtHostdevSource `xml:"source"`
}

type libvirtHostdevSource struct {
	Address libvirtPCIAddress `xml:"address"`
}

type libvirtPCIAddress struct {
	Domain   string `xml:"domain,attr"`
	Bus      string `xml:"bus,attr"`
	Slot     string `xml:"slot,attr"`
	Function string `xml:"function,attr"`
}

// RenderOpenWrtXML 是纯函数，根据 OpenWrtVMSpec 校验参数并渲染合法的 libvirt Domain XML。
func RenderOpenWrtXML(spec OpenWrtVMSpec) ([]byte, error) {
	if spec.Name == "" {
		spec.Name = DefaultOpenWrtVMName
	}
	if !state.IsValidMode(spec.Mode) {
		return nil, fmt.Errorf("非法运行模式 mode: %q", spec.Mode)
	}
	if spec.VCPUs < 1 {
		return nil, fmt.Errorf("vcpus 最小为 1，当前值: %d", spec.VCPUs)
	}
	if spec.MemoryMiB < 256 {
		return nil, fmt.Errorf("memory_mib 最小为 256 MiB，当前值: %d", spec.MemoryMiB)
	}

	bootMode := strings.ToLower(strings.TrimSpace(spec.BootMode))
	if bootMode == "" {
		bootMode = "bios"
	}
	if bootMode != "bios" && bootMode != "uefi" {
		return nil, fmt.Errorf("非法引导方式 boot_mode: %q（仅支持 bios 或 uefi）", spec.BootMode)
	}

	lanBridge := strings.TrimSpace(spec.LANBridge)
	if lanBridge == "" {
		lanBridge = DefaultLANBridge
	}
	wanBridge := strings.TrimSpace(spec.WANBridge)
	if wanBridge == "" {
		wanBridge = DefaultWANBridge
	}
	diskPath := strings.TrimSpace(spec.DiskPath)
	if diskPath == "" {
		diskPath = "/var/lib/homelab-os/vms/openwrt/openwrt.img"
	}

	diskFormat := strings.ToLower(strings.TrimSpace(spec.DiskFormat))
	if diskFormat == "" {
		switch {
		case strings.HasSuffix(strings.ToLower(diskPath), ".qcow2"):
			diskFormat = "qcow2"
		case strings.HasSuffix(strings.ToLower(diskPath), ".vmdk"):
			diskFormat = "vmdk"
		default:
			diskFormat = "raw"
		}
	}
	if diskFormat != "raw" && diskFormat != "qcow2" && diskFormat != "vmdk" {
		return nil, fmt.Errorf("非法磁盘镜像格式 disk_format: %q（仅支持 raw | qcow2 | vmdk）", spec.DiskFormat)
	}

	osCfg := libvirtOS{
		Type: libvirtOSType{
			Arch:    "x86_64",
			Machine: "q35",
			Value:   "hvm",
		},
	}
	if bootMode == "uefi" {
		nvramPath := strings.TrimSpace(spec.NVRAMPath)
		if nvramPath == "" {
			nvramPath = fmt.Sprintf("/var/lib/libvirt/qemu/nvram/%s_VARS.fd", spec.Name)
		}
		osCfg.Loader = &libvirtLoader{
			Readonly: "yes",
			Type:     "pflash",
			Path:     "/usr/share/OVMF/OVMF_CODE.fd",
		}
		osCfg.NVRAM = nvramPath
	}

	devices := libvirtDevices{
		Disks: []libvirtDisk{
			{
				Type:   "file",
				Device: "disk",
				Driver: libvirtDiskDriver{Name: "qemu", Type: diskFormat},
				Source: libvirtDiskSource{File: diskPath},
				Target: libvirtDiskTarget{Dev: "vda", Bus: "virtio"},
			},
		},
		Interfaces: []libvirtInterface{
			{
				Type:   "bridge",
				Source: libvirtInterfaceSource{Bridge: lanBridge},
				Model:  libvirtInterfaceModel{Type: "virtio"},
			},
		},
		Serials: []libvirtSerial{
			{
				Type: "pty",
				Target: libvirtSerialTarget{
					Type:  "isa-serial",
					Port:  0,
					Model: &libvirtSerialModel{Name: "isa-serial"},
				},
			},
		},
		Consoles: []libvirtConsole{
			{
				Type:   "pty",
				Target: libvirtConsoleTarget{Type: "serial", Port: 0},
			},
		},
	}

	// dual_nic_router / multi_nic_router 模式下配置 WAN：优先 PCIe 直通，否则降级挂载 br-wan
	if spec.Mode == state.ModeDualNICRouter || spec.Mode == state.ModeMultiNICRouter {
		pciTrimmed := strings.TrimSpace(spec.WANPCIAddr)
		if pciTrimmed != "" {
			matches := pciAddrRegex.FindStringSubmatch(pciTrimmed)
			if len(matches) != 5 {
				return nil, fmt.Errorf("非法 WAN PCIe 地址格式: %q（示例 0000:01:00.0）", spec.WANPCIAddr)
			}
			devices.Hostdevs = append(devices.Hostdevs, libvirtHostdev{
				Mode:    "subsystem",
				Type:    "pci",
				Managed: "yes",
				Source: libvirtHostdevSource{
					Address: libvirtPCIAddress{
						Domain:   "0x" + strings.ToLower(matches[1]),
						Bus:      "0x" + strings.ToLower(matches[2]),
						Slot:     "0x" + strings.ToLower(matches[3]),
						Function: "0x" + strings.ToLower(matches[4]),
					},
				},
			})
		} else {
			devices.Interfaces = append(devices.Interfaces, libvirtInterface{
				Type:   "bridge",
				Source: libvirtInterfaceSource{Bridge: wanBridge},
				Model:  libvirtInterfaceModel{Type: "virtio"},
			})
		}
	} else if strings.TrimSpace(spec.WANPCIAddr) != "" {
		// 即使在 single_nic_side 下传了 pci_addr，也做格式校验以防静默忽略非法输入
		if !pciAddrRegex.MatchString(strings.TrimSpace(spec.WANPCIAddr)) {
			return nil, fmt.Errorf("非法 WAN PCIe 地址格式: %q", spec.WANPCIAddr)
		}
	}

	dom := libvirtDomain{
		Type:     "kvm",
		Name:     spec.Name,
		Memory:   libvirtMemory{Unit: "MiB", Value: spec.MemoryMiB},
		VCPU:     libvirtVCPU{Placement: "static", Value: spec.VCPUs},
		OS:       osCfg,
		Features: &libvirtFeatures{ACPI: &struct{}{}, APIC: &struct{}{}},
		Devices:  devices,
	}

	body, err := xml.MarshalIndent(dom, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("序列化 libvirt Domain XML 失败: %w", err)
	}
	return append([]byte(xml.Header), append(body, '\n')...), nil
}

// Deploy 渲染 Domain XML、原子落盘并调用 virsh define。
func (m *OpenWrtManager) Deploy(ctx context.Context, spec OpenWrtVMSpec) (*OpenWrtStatus, error) {
	if spec.Name == "" {
		spec.Name = m.vmName
	}
	if spec.DiskPath == "" {
		spec.DiskPath = m.defaultImagePath()
	}

	xmlBytes, err := RenderOpenWrtXML(spec)
	if err != nil {
		return nil, err
	}

	xmlPath := m.domainXMLPath()
	if err := m.adapter.WriteFileAtomic(xmlPath, xmlBytes, 0o644); err != nil {
		return nil, fmt.Errorf("原子写入 %s 失败: %w", xmlPath, err)
	}

	if _, stderr, err := m.adapter.RunCommand(ctx, "virsh", "define", xmlPath); err != nil {
		return nil, fmt.Errorf("执行 virsh define 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}

	return &OpenWrtStatus{
		Name:          spec.Name,
		State:         "defined",
		DomainXMLPath: xmlPath,
		DryRun:        m.adapter.IsDryRun(),
	}, nil
}

// Start 启动 OpenWrt 虚拟机。
func (m *OpenWrtManager) Start(ctx context.Context) error {
	if _, stderr, err := m.adapter.RunCommand(ctx, "virsh", "start", m.vmName); err != nil {
		return fmt.Errorf("执行 virsh start 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// Stop 关闭 OpenWrt 虚拟机（force=true 时使用 destroy，否则使用 shutdown）。
func (m *OpenWrtManager) Stop(ctx context.Context, force bool) error {
	subcmd := "shutdown"
	if force {
		subcmd = "destroy"
	}
	if _, stderr, err := m.adapter.RunCommand(ctx, "virsh", subcmd, m.vmName); err != nil {
		return fmt.Errorf("执行 virsh %s 失败: %w (stderr: %s)", subcmd, err, strings.TrimSpace(stderr))
	}
	return nil
}

// Status 查询 OpenWrt 虚拟机运行状态。
func (m *OpenWrtManager) Status(ctx context.Context) (*OpenWrtStatus, error) {
	stdout, stderr, err := m.adapter.RunCommand(ctx, "virsh", "domstate", m.vmName)
	if err != nil {
		if m.adapter.IsDryRun() {
			return &OpenWrtStatus{
				Name:          m.vmName,
				State:         "dry-run",
				DomainXMLPath: m.domainXMLPath(),
				DryRun:        true,
			}, nil
		}
		return nil, fmt.Errorf("执行 virsh domstate 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}

	vmState := strings.TrimSpace(stdout)
	if m.adapter.IsDryRun() && strings.HasPrefix(vmState, "[DRY-RUN]") {
		vmState = "dry-run"
	}
	if vmState == "" {
		vmState = "unknown"
	}
	return &OpenWrtStatus{
		Name:          m.vmName,
		State:         vmState,
		DomainXMLPath: m.domainXMLPath(),
		DryRun:        m.adapter.IsDryRun(),
	}, nil
}

// EnsureOpenWrtVMSpecDefaults 填充默认参数（用于 API 层便捷处理）。
func EnsureOpenWrtVMSpecDefaults(spec *OpenWrtVMSpec) error {
	if spec == nil {
		return errors.New("规格不能为空")
	}
	if spec.Name == "" {
		spec.Name = DefaultOpenWrtVMName
	}
	if spec.VCPUs == 0 {
		spec.VCPUs = 2
	}
	if spec.MemoryMiB == 0 {
		spec.MemoryMiB = 512
	}
	if spec.BootMode == "" {
		spec.BootMode = "bios"
	}
	return nil
}
