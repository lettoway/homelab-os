package pveimport

import (
	"context"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

const sampleSeaBIOSRouterConf = `# 脱敏样本 1：SeaBIOS 软路由样式
name: openwrt-router
cores: 2
sockets: 1
memory: 2048
machine: q35
bios: seabios
boot: order=virtio0;ide2
scsihw: virtio-scsi-single
virtio0: local-lvm:vm-101-disk-0,discard=on,size=2G
net0: virtio=52:54:00:aa:bb:01,bridge=vmbr0
net1: virtio=52:54:00:aa:bb:02,bridge=vmbr1
serial0: socket
`

const sampleUEFIVLANConf = `# 脱敏样本 2：UEFI/OVMF + VLAN + scsi0
name: debian-nas
cores: 4
sockets: 1
memory: 4096
machine: q35
bios: ovmf
efidisk0: local-zfs:vm-201-disk-0,efitype=4m,size=1M
boot: order=scsi0;net0
scsihw: virtio-scsi-single
scsi0: local-zfs:vm-201-disk-1,discard=on,ssd=1,size=64G
net0: virtio=52:54:00:cc:dd:01,bridge=vmbr0,tag=20
serial0: socket
`

const sampleWithSnapshotConf = `# 脱敏样本 3：含历史 [snap1] 快照章节防污染
name: prod-app
cores: 2
memory: 2048
machine: i440fx
bios: seabios
scsi0: local-lvm:vm-301-disk-0,size=32G
net0: e1000=52:54:00:ee:ff:01,bridge=vmbr0

[snap1]
cores: 16
memory: 65536
hostpci0: 01:00.0,pcie=1
net0: virtio=00:00:00:00:00:01,bridge=vmbr99
`

const sampleHostPCIConflictConf = `# 脱敏样本 4：带 hostpci0（短格式 02:00.0）与宿主机管理口冲突
name: router-passthrough
cores: 2
memory: 2048
machine: q35
bios: seabios
scsi0: local-lvm:vm-401-disk-0,size=4G
net0: virtio=52:54:00:11:22:33,bridge=br-lan
hostpci0: 02:00.0,pcie=1
`

func TestParseConfAndSnapshotIsolation(t *testing.T) {
	cfg, err := ParseConf(sampleWithSnapshotConf)
	if err != nil {
		t.Fatalf("解析带快照配置失败: %v", err)
	}
	if cfg.Cores != 2 || cfg.MemoryMiB != 2048 || cfg.Machine != "i440fx" {
		t.Fatalf("历史快照章节污染了活跃配置: %+v", cfg)
	}
	if len(cfg.HostPCIs) != 0 {
		t.Fatalf("快照中的 hostpci0 不应混入活跃配置: %+v", cfg.HostPCIs)
	}
	if len(cfg.Nets) != 1 || cfg.Nets[0].MAC != "52:54:00:ee:ff:01" || cfg.Nets[0].Bridge != "vmbr0" {
		t.Fatalf("活跃网卡 MAC/Bridge 被快照污染: %+v", cfg.Nets)
	}
	if len(cfg.Snapshots) != 1 || cfg.Snapshots[0] != "snap1" {
		t.Fatalf("预期单独归档 snap1 章节名: %+v", cfg.Snapshots)
	}
}

func TestPlanMigrationSeaBIOSAndUEFI(t *testing.T) {
	mock := osadapter.NewMockAdapter()

	// 1. SeaBIOS 样本：不注入 OVMF loader/nvram，保留 MAC 与 serial0，标出缺失网桥 vmbr0/vmbr1
	plan1, err := PlanMigration(context.Background(), mock, sampleSeaBIOSRouterConf, nil, []string{"br-lan"})
	if err != nil {
		t.Fatalf("SeaBIOS PlanMigration 失败: %v", err)
	}
	if plan1.Blocked {
		t.Fatalf("无直通冲突的 SeaBIOS 样本不应被阻断: %+v", plan1.BlockingReasons)
	}
	var dom1 xmlDomain
	if err := xml.Unmarshal([]byte(plan1.DomainXML), &dom1); err != nil {
		t.Fatalf("SeaBIOS 输出非合法 XML: %v", err)
	}
	if dom1.OS.Loader != nil || dom1.OS.NVRAM != "" {
		t.Fatalf("SeaBIOS 不得注入 UEFI loader/nvram: %+v", dom1.OS)
	}
	if len(dom1.Devices.Interfaces) != 2 || dom1.Devices.Interfaces[0].MAC.Address != "52:54:00:aa:bb:01" {
		t.Fatalf("未保留原始 MAC 地址: %+v", dom1.Devices.Interfaces)
	}
	if len(dom1.Devices.Serials) != 1 || len(plan1.MissingBridges) != 2 || len(plan1.StorageConversions) != 1 {
		t.Fatalf("SeaBIOS 转换报告摘要异常: missing=%v conv=%+v", plan1.MissingBridges, plan1.StorageConversions)
	}

	// 2. UEFI/OVMF + VLAN 样本：注入 loader + nvram，保留 VLAN tag=20
	plan2, err := PlanMigration(context.Background(), mock, sampleUEFIVLANConf, nil, []string{"vmbr0"})
	if err != nil {
		t.Fatalf("UEFI PlanMigration 失败: %v", err)
	}
	var dom2 xmlDomain
	if err := xml.Unmarshal([]byte(plan2.DomainXML), &dom2); err != nil {
		t.Fatalf("UEFI 输出非合法 XML: %v", err)
	}
	if dom2.OS.Loader == nil || dom2.OS.NVRAM == "" {
		t.Fatalf("UEFI 模式必须注入 loader 与 nvram: %+v", dom2.OS)
	}
	if dom2.Devices.Interfaces[0].VLAN == nil || dom2.Devices.Interfaces[0].VLAN.Tag.ID != 20 {
		t.Fatalf("UEFI 样本未保留 VLAN tag=20: %+v", dom2.Devices.Interfaces[0])
	}
	if !strings.Contains(plan2.StorageConversions[0].SuggestedCommand, "zvol") {
		t.Fatalf("预期针对 local-zfs 生成 zvol 转换提示: %+v", plan2.StorageConversions[0])
	}
}

func TestPlanMigrationHostPCIManagementConflictFailClosed(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	_ = mock.WriteFileAtomic("/proc/net/route", []byte("Iface\tDestination\tGateway\nbr-lan\t00000000\t0105A8C0\n"), 0o644)
	mock.InjectCommandResult("ip", osadapter.CommandResult{
		Stdout: "2: br-lan    inet 192.168.5.11/24 brd 192.168.5.255 scope global br-lan\n",
	})
	mock.SetDir("/sys/class/net/br-lan/brif", []string{"enp2s0"})
	mock.SetSymlink("/sys/class/net/enp2s0/device", "../../../0000:02:00.0")

	inv := &hardware.Inventory{
		IOMMUEnabled: true,
		IOMMUGroups: []hardware.IOMMUGroup{
			{ID: 5, Devices: []hardware.IOMMUDevice{{PCIAddr: "0000:02:00.0"}}},
		},
	}

	plan, err := PlanMigration(context.Background(), mock, sampleHostPCIConflictConf, inv, []string{"br-lan"})
	if err != nil {
		t.Fatalf("PlanMigration 应返回结构化阻断报告而非解析错误: %v", err)
	}
	if !plan.Blocked || len(plan.BlockingReasons) == 0 {
		t.Fatalf("hostpci0 (02:00.0 -> 0000:02:00.0) 命中宿主机管理口必须 fail-closed 阻断: %+v", plan)
	}
}

func TestPlanMigrationVirtioNestedPCIManagementConflict(t *testing.T) {
	// 1. 模拟 QEMU/PVE virtio 嵌套总线路径 .../0000:06:12.0/virtio1，传入 hostpci0: 0000:06:12.0 必须命中管理口冲突阻断
	mock := osadapter.NewMockAdapter()
	_ = mock.WriteFileAtomic("/proc/net/route", []byte("Iface\tDestination\tGateway\nens18\t00000000\t0105A8C0\n"), 0o644)
	mock.InjectCommandResult("ip", osadapter.CommandResult{
		Stdout: "2: ens18    inet 192.168.5.18/24 brd 192.168.5.255 scope global ens18\n",
	})
	mock.SetDir("/sys/class/net", []string{"ens18", "lo"})
	mock.SetSymlink("/sys/class/net/ens18/device", "../../../devices/pci0000:00/0000:00:1e.0/0000:06:12.0/virtio1")

	inv, err := hardware.Probe(context.Background(), mock)
	if err != nil {
		t.Fatalf("hardware.Probe 失败: %v", err)
	}
	if len(inv.NICs) != 1 || inv.NICs[0].PCIAddr != "0000:06:12.0" {
		t.Fatalf("virtio 嵌套路径应准确解析为 0000:06:12.0，实际: %+v", inv.NICs)
	}

	virtioConflictConf := "name: virtio-conflict\ncores: 2\nmemory: 1024\nhostpci0: 0000:06:12.0\n"
	plan, err := PlanMigration(context.Background(), mock, virtioConflictConf, inv, []string{"br-lan"})
	if err != nil {
		t.Fatalf("PlanMigration 失败: %v", err)
	}
	if !plan.Blocked || len(plan.BlockingReasons) == 0 {
		t.Fatalf("virtio 嵌套管理口 0000:06:12.0 必须触发 fail-closed 阻断: %+v", plan)
	}

	// 2. 若嵌套路径不含任何合法 PCI BDF，则保持 fail-closed 阻断（绝不放行）
	mockNoBDF := osadapter.NewMockAdapter()
	_ = mockNoBDF.WriteFileAtomic("/proc/net/route", []byte("Iface\tDestination\tGateway\nens18\t00000000\t0105A8C0\n"), 0o644)
	mockNoBDF.SetSymlink("/sys/class/net/ens18/device", "../../../virtio1")
	plan2, err := PlanMigration(context.Background(), mockNoBDF, "name: unknown-bdf\ncores: 2\nmemory: 1024\nhostpci0: 0000:07:00.0\n", nil, nil)
	if err != nil {
		t.Fatalf("PlanMigration 失败: %v", err)
	}
	if !plan2.Blocked {
		t.Fatalf("管理口找不到合法 BDF 时必须 fail-closed 阻断: %+v", plan2)
	}
}
