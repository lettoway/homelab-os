package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/lettoway/homelab-os/internal/mod/hardware"
	"github.com/lettoway/homelab-os/internal/mod/storage"
)

func sampleInstallInventory() *hardware.Inventory {
	return &hardware.Inventory{
		Disks: []hardware.DiskInfo{
			{
				Name:        "sda",
				Path:        "/dev/sda",
				IsOSDisk:    true,
				WWN:         "0x5000000000000001",
				ByIDPaths:   []string{"/dev/disk/by-id/ata-OS-DISK"},
				Mountpoints: []string{"/", "/boot/efi"},
			},
			{
				Name:      "sdb",
				Path:      "/dev/sdb",
				IsOSDisk:  false,
				WWN:       "0x5000000000000002",
				ByIDPaths: []string{"/dev/disk/by-id/ata-TARGET-DISK"},
			},
		},
	}
}

func TestBuildInstallPlanDryRunAndGuards(t *testing.T) {
	inv := sampleInstallInventory()

	// 1. 默认 dry-run 预览通过，包含 EFI + rootfs + /var/lib/homelab-os 三分区及 openwrt-builder 目录约定
	plan, err := BuildInstallPlan(InstallOptions{
		TargetDisk: "/dev/sdb",
		DryRun:     true,
	}, inv)
	if err != nil {
		t.Fatalf("dry-run 计划生成失败: %v", err)
	}
	if len(plan.Partitions) != 3 || plan.Partitions[0].Mountpoint != "/boot/efi" || plan.Partitions[1].Mountpoint != "/" || plan.Partitions[2].Mountpoint != "/var/lib/homelab-os" {
		t.Fatalf("方案 A 三分区布局异常: %+v", plan.Partitions)
	}
	hasBuilderDir := false
	for _, d := range plan.PersistentDirs {
		if d == OpenWrtBuilderDir {
			hasBuilderDir = true
		}
	}
	if !hasBuilderDir {
		t.Fatalf("持久化目录清单应预留 %s，实际: %v", OpenWrtBuilderDir, plan.PersistentDirs)
	}

	// 2. OS 盘（含 by-id 与分区）必须被强制拦截
	for _, osTarget := range []string{"/dev/sda", "/dev/sda1", "/dev/disk/by-id/ata-OS-DISK"} {
		_, err := BuildInstallPlan(InstallOptions{
			TargetDisk:  osTarget,
			ConfirmWipe: osTarget,
			DryRun:      false,
		}, inv)
		if !errors.Is(err, storage.ErrOSDiskProtected) {
			t.Fatalf("系统盘 %q 必须返回 ErrOSDiskProtected，实际: %v", osTarget, err)
		}
	}

	// 3. 真实模式未传 --confirm-wipe 或不匹配必须拦截
	if _, err := BuildInstallPlan(InstallOptions{
		TargetDisk: "/dev/sdb",
		DryRun:     false,
	}, inv); !errors.Is(err, ErrConfirmWipeMismatch) {
		t.Fatalf("缺少 --confirm-wipe 应返回 ErrConfirmWipeMismatch，实际: %v", err)
	}
	if _, err := BuildInstallPlan(InstallOptions{
		TargetDisk:  "/dev/sdb",
		ConfirmWipe: "/dev/sdc",
		DryRun:      false,
	}, inv); !errors.Is(err, ErrConfirmWipeMismatch) {
		t.Fatalf("不匹配的 --confirm-wipe 应返回 ErrConfirmWipeMismatch，实际: %v", err)
	}
}

func TestRenderFstabRejectsDevHardcoding(t *testing.T) {
	if _, err := RenderFstab([]FstabEntry{
		{IdentifierType: "UUID", IdentifierValue: "/dev/sdb2", Mountpoint: "/", FSType: "ext4"},
	}); err == nil {
		t.Fatalf("fstab 严禁包含 /dev/ 硬编码设备名")
	}

	out, err := RenderFstab([]FstabEntry{
		{IdentifierType: "PARTUUID", IdentifierValue: "11112222-3333-4444-5555-666677778888", Mountpoint: "/var/lib/homelab-os", FSType: "ext4", Options: "defaults,noatime", Dump: 0, Pass: 2},
	})
	if err != nil {
		t.Fatalf("合法 PARTUUID fstab 渲染失败: %v", err)
	}
	if !strings.Contains(out, "PARTUUID=11112222-3333-4444-5555-666677778888\t/var/lib/homelab-os\text4") {
		t.Fatalf("fstab 输出格式异常:\n%s", out)
	}
}

func TestExecuteInstallWithMockRunner(t *testing.T) {
	inv := sampleInstallInventory()
	plan, err := BuildInstallPlan(InstallOptions{
		TargetDisk:  "/dev/disk/by-id/ata-TARGET-DISK",
		ConfirmWipe: "/dev/disk/by-id/ata-TARGET-DISK",
		DryRun:      false,
	}, inv)
	if err != nil {
		t.Fatalf("BuildInstallPlan 失败: %v", err)
	}

	var executed []string
	fstab, err := ExecuteInstall(context.Background(), plan, func(ctx context.Context, name string, args ...string) (string, string, error) {
		executed = append(executed, name+" "+strings.Join(args, " "))
		if name == "blkid" {
			last := args[len(args)-1]
			switch {
			case strings.HasSuffix(last, "-part1"):
				return "AAAA-1111\n", "", nil
			case strings.HasSuffix(last, "-part2"):
				return "22222222-2222-2222-2222-222222222222\n", "", nil
			case strings.HasSuffix(last, "-part3"):
				return "33333333-3333-3333-3333-333333333333\n", "", nil
			}
		}
		return "", "", nil
	})
	if err != nil {
		t.Fatalf("ExecuteInstall 失败: %v", err)
	}
	if len(executed) < 12 {
		t.Fatalf("预期执行分区/格式化/blkid 命令，实际仅 %d 条: %v", len(executed), executed)
	}
	if !strings.Contains(fstab, "UUID=33333333-3333-3333-3333-333333333333\t/var/lib/homelab-os\text4") {
		t.Fatalf("生成的 fstab 未包含 /var/lib/homelab-os UUID:\n%s", fstab)
	}
}
