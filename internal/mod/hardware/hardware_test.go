package hardware

import (
	"context"
	"testing"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

func TestProbeFullInventoryWithMock(t *testing.T) {
	mock := osadapter.NewMockAdapter()

	// 1. 模拟 /sys/class/net（包含 lo 与两张物理网卡）
	_ = mock.WriteFileAtomic("/sys/class/net/lo/operstate", []byte("unknown\n"), 0o644)

	_ = mock.WriteFileAtomic("/sys/class/net/enp1s0/address", []byte("52:54:00:12:34:01\n"), 0o644)
	_ = mock.WriteFileAtomic("/sys/class/net/enp1s0/operstate", []byte("up\n"), 0o644)
	_ = mock.WriteFileAtomic("/sys/class/net/enp1s0/speed", []byte("2500\n"), 0o644)
	mock.SetSymlink("/sys/class/net/enp1s0/device", "../../../0000:01:00.0")
	mock.SetSymlink("/sys/class/net/enp1s0/device/driver", "../../../../bus/pci/drivers/igc")

	_ = mock.WriteFileAtomic("/sys/class/net/enp2s0/address", []byte("52:54:00:12:34:02\n"), 0o644)
	_ = mock.WriteFileAtomic("/sys/class/net/enp2s0/operstate", []byte("down\n"), 0o644)
	_ = mock.WriteFileAtomic("/sys/class/net/enp2s0/speed", []byte("-1\n"), 0o644)
	mock.SetSymlink("/sys/class/net/enp2s0/device", "../../../0000:02:00.0")
	mock.SetSymlink("/sys/class/net/enp2s0/device/driver", "../../../../bus/pci/drivers/r8169")

	// 2. 模拟 /sys/kernel/iommu_groups
	_ = mock.WriteFileAtomic("/sys/kernel/iommu_groups/12/devices/0000:01:00.0/vendor", []byte("0x8086\n"), 0o644)
	_ = mock.WriteFileAtomic("/sys/kernel/iommu_groups/12/devices/0000:01:00.0/device", []byte("0x15f3\n"), 0o644)
	_ = mock.WriteFileAtomic("/sys/kernel/iommu_groups/12/devices/0000:01:00.0/class", []byte("0x020000\n"), 0o644)
	mock.SetSymlink("/sys/kernel/iommu_groups/12/devices/0000:01:00.0/driver", "../../../../bus/pci/drivers/igc")

	// 3. 模拟 lsblk -J（混合数字与字符串 size，以及子分区 /boot/efi 与 / 挂载点）
	lsblkJSON := `{
		"blockdevices": [
			{
				"name": "nvme0n1",
				"path": "/dev/nvme0n1",
				"size": "512G",
				"model": "Samsung SSD 980",
				"serial": "S123456",
				"tran": "nvme",
				"mountpoints": [null],
				"children": [
					{"name": "nvme0n1p1", "path": "/dev/nvme0n1p1", "size": "512M", "mountpoints": ["/boot/efi"]},
					{"name": "nvme0n1p2", "path": "/dev/nvme0n1p2", "size": "511.5G", "mountpoints": ["/"]}
				]
			},
			{
				"name": "sda",
				"path": "/dev/sda",
				"size": 4000787030016,
				"model": "WDC WD40EFAX",
				"serial": "WD-998877",
				"tran": "sata",
				"mountpoints": ["/mnt/tank"]
			}
		]
	}`
	mock.InjectCommandResult("lsblk", osadapter.CommandResult{Stdout: lsblkJSON})

	inv, err := Probe(context.Background(), mock)
	if err != nil {
		t.Fatalf("Probe 失败: %v", err)
	}

	// 验证 NIC
	if len(inv.NICs) != 2 {
		t.Fatalf("预期探测到 2 张物理网卡（排除 lo），实际 %d", len(inv.NICs))
	}
	if inv.NICs[0].Name != "enp1s0" || inv.NICs[0].PCIAddr != "0000:01:00.0" || inv.NICs[0].Driver != "igc" || inv.NICs[0].SpeedMbps != 2500 {
		t.Fatalf("enp1s0 探测结果异常: %+v", inv.NICs[0])
	}
	if inv.NICs[1].Name != "enp2s0" || inv.NICs[1].SpeedMbps != 0 || inv.NICs[1].Driver != "r8169" {
		t.Fatalf("enp2s0 探测结果异常: %+v", inv.NICs[1])
	}

	// 验证 IOMMU
	if !inv.IOMMUEnabled || len(inv.IOMMUGroups) != 1 || inv.IOMMUGroups[0].ID != 12 {
		t.Fatalf("IOMMU 探测异常: enabled=%v groups=%+v", inv.IOMMUEnabled, inv.IOMMUGroups)
	}
	dev := inv.IOMMUGroups[0].Devices[0]
	if dev.PCIAddr != "0000:01:00.0" || dev.Vendor != "0x8086" || dev.Device != "0x15f3" || dev.Driver != "igc" {
		t.Fatalf("IOMMU 设备详情异常: %+v", dev)
	}

	// 验证磁盘与 is_os_disk
	if len(inv.Disks) != 2 {
		t.Fatalf("预期探测到 2 块磁盘，实际 %d", len(inv.Disks))
	}
	if !inv.Disks[0].IsOSDisk || inv.Disks[0].Size != "512G" {
		t.Fatalf("nvme0n1 应被标记为系统盘: %+v", inv.Disks[0])
	}
	if inv.Disks[1].IsOSDisk || inv.Disks[1].Size != "4000787030016" {
		t.Fatalf("sda 不应被标记为系统盘且应兼容数字 size: %+v", inv.Disks[1])
	}
}

func TestProbeWithoutIOMMUDoesNotFail(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	mock.InjectCommandResult("lsblk", osadapter.CommandResult{Stdout: `{"blockdevices":[]}`})

	inv, err := Probe(context.Background(), mock)
	if err != nil {
		t.Fatalf("无 IOMMU 环境下 Probe 不应报错: %v", err)
	}
	if inv.IOMMUEnabled {
		t.Fatalf("无 IOMMU 环境应返回 iommu_enabled=false")
	}
	if len(inv.IOMMUGroups) != 0 {
		t.Fatalf("无 IOMMU 环境应返回空分组切片")
	}

	// 显式空目录场景也不应报错
	mock.SetDir("/sys/kernel/iommu_groups", []string{})
	inv2, err := Probe(context.Background(), mock)
	if err != nil {
		t.Fatalf("空 IOMMU 目录不应报错: %v", err)
	}
	if inv2.IOMMUEnabled || len(inv2.IOMMUGroups) != 0 {
		t.Fatalf("空 IOMMU 目录应返回 disabled 且空切片: %+v", inv2)
	}
}
