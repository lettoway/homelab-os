package storage

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

func sampleInventory() *hardware.Inventory {
	return &hardware.Inventory{
		Disks: []hardware.DiskInfo{
			{Name: "sda", Path: "/dev/sda", Size: "128G", IsOSDisk: true},
			{Name: "nvme0n1", Path: "/dev/nvme0n1", Size: "512G", IsOSDisk: true},
			{Name: "sdb", Path: "/dev/sdb", Size: "4T", IsOSDisk: false},
			{Name: "sdc", Path: "/dev/sdc", Size: "4T", IsOSDisk: false},
			{Name: "sdd", Path: "/dev/sdd", Size: "4T", IsOSDisk: false},
		},
	}
}

func TestOSDiskAndPartitionProtectionAndMountGuards(t *testing.T) {
	inv := sampleInventory()
	zfs := NewZFSManager(osadapter.NewMockAdapter())

	// 1. 直接传入系统盘 /dev/sda 必须被 ErrOSDiskProtected 拦截
	_, err := zfs.Plan(PoolRequest{Name: "tank", Type: "zfs", Disks: []string{"/dev/sda"}}, inv)
	if !errors.Is(err, ErrOSDiskProtected) {
		t.Fatalf("系统盘 /dev/sda 应返回 ErrOSDiskProtected，实际: %v", err)
	}

	// 2. 传入系统盘分区 /dev/sda1 或 /dev/nvme0n1p1 同样必须被归一并拦截
	for _, part := range []string{"/dev/sda1", "/dev/nvme0n1p1", "/dev/nvme0n1p2"} {
		_, err := zfs.Plan(PoolRequest{Name: "tank", Type: "zfs", Disks: []string{part}}, inv)
		if !errors.Is(err, ErrOSDiskProtected) {
			t.Fatalf("系统盘分区 %s 应被归一拦截并返回 ErrOSDiskProtected，实际: %v", part, err)
		}
	}

	// 3. 未知设备被拦截
	if _, err := zfs.Plan(PoolRequest{Name: "tank", Type: "zfs", Disks: []string{"/dev/sdz"}}, inv); !errors.Is(err, ErrInvalidPoolSpec) {
		t.Fatalf("未知设备 /dev/sdz 应返回 ErrInvalidPoolSpec，实际: %v", err)
	}

	// 4. 危险挂载点与前缀绕过（/mnt/pools-evil）被拦截
	for _, badMP := range []string{"/", "/boot", "/boot/efi", "/var/lib/homelab-os", "/mnt/pools-evil", "/mnt/pools", "/etc/evil"} {
		_, err := zfs.Plan(PoolRequest{Name: "tank", Type: "zfs", Mountpoint: badMP, Disks: []string{"/dev/sdb"}}, inv)
		if !errors.Is(err, ErrInvalidPoolSpec) {
			t.Fatalf("非法挂载点 %q 应被拦截，实际: %v", badMP, err)
		}
	}

	// 5. Fail-closed 兜底：当 Inventory 为 nil 或磁盘列表为空时，拒绝所有物理块设备操作（严禁静默放行 /dev/sda1）
	if _, err := ValidateDiskSelection([]string{"/dev/sda1"}, nil); !errors.Is(err, ErrInvalidPoolSpec) {
		t.Fatalf("nil Inventory 应 fail-closed 返回 ErrInvalidPoolSpec，实际: %v", err)
	}
	if _, err := ValidateDiskSelection([]string{"/dev/sdb"}, &hardware.Inventory{Disks: []hardware.DiskInfo{}}); !errors.Is(err, ErrInvalidPoolSpec) {
		t.Fatalf("空磁盘清单应 fail-closed 返回 ErrInvalidPoolSpec，实际: %v", err)
	}
	// 正常数据盘在有效 Inventory 中放行
	if got, err := ValidateDiskSelection([]string{"/dev/sdb", "/dev/sdc"}, inv); err != nil || len(got) != 2 {
		t.Fatalf("合法数据盘应放行: got=%v err=%v", got, err)
	}

	// 5b. 防盘符漂移双重比对（WWN / by-id / PARTUUID，含无 WWN 虚拟盘场景）
	driftInv := &hardware.Inventory{
		Disks: []hardware.DiskInfo{
			{
				Name:        "sda",
				Path:        "/dev/sda",
				IsOSDisk:    true,
				WWN:         "0x5002538e40000001",
				ByIDPaths:   []string{"/dev/disk/by-id/scsi-0QEMU_OS_DISK", "/dev/disk/by-id/scsi-0QEMU_OS_DISK-part1"},
				PartUUIDs:   []string{"11111111-2222-3333-4444-555555555555"},
				Mountpoints: []string{"/"},
			},
			// 模拟盘符漂移但 WWN 与系统盘一致
			{Name: "sde", Path: "/dev/sde", IsOSDisk: false, WWN: "0x5002538e40000001"},
			// 模拟 QEMU/PVE 虚拟盘无 WWN，但 PARTUUID 与系统盘一致
			{Name: "sdf", Path: "/dev/sdf", IsOSDisk: false, WWN: "", PartUUIDs: []string{"11111111-2222-3333-4444-555555555555"}},
			// 独立合法虚拟数据盘（无 WWN，独立 by-id）
			{Name: "sdg", Path: "/dev/sdg", IsOSDisk: false, WWN: "", ByIDPaths: []string{"/dev/disk/by-id/scsi-0QEMU_DATA_DISK"}},
		},
	}
	if _, err := ValidateDiskSelection([]string{"/dev/disk/by-id/scsi-0QEMU_OS_DISK-part1"}, driftInv); !errors.Is(err, ErrOSDiskProtected) {
		t.Fatalf("通过系统盘 by-id 分区应被拦截，实际: %v", err)
	}
	if _, err := ValidateDiskSelection([]string{"/dev/sde"}, driftInv); !errors.Is(err, ErrOSDiskProtected) {
		t.Fatalf("WWN 重合的漂移盘应被拦截，实际: %v", err)
	}
	if _, err := ValidateDiskSelection([]string{"/dev/sdf"}, driftInv); !errors.Is(err, ErrOSDiskProtected) {
		t.Fatalf("无 WWN 但 PARTUUID 重合的虚拟盘应被拦截，实际: %v", err)
	}
	if got, err := ValidateDiskSelection([]string{"/dev/disk/by-id/scsi-0QEMU_DATA_DISK"}, driftInv); err != nil || len(got) != 1 {
		t.Fatalf("独立无 WWN 合法数据盘 by-id 应放行: got=%v err=%v", got, err)
	}

	// 6. 未传 confirm=true 必须返回 ErrConfirmationRequired
	if _, err := zfs.Create(context.Background(), PoolRequest{Name: "tank", Type: "zfs", Disks: []string{"/dev/sdb"}, Confirm: false}, inv); !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("缺少 confirm=true 应返回 ErrConfirmationRequired，实际: %v", err)
	}
	if err := zfs.Destroy(context.Background(), "tank", false); !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("Destroy 缺少 confirm=true 应返回 ErrConfirmationRequired，实际: %v", err)
	}
}

func TestZFSLayoutArgsAndToolUnavailable(t *testing.T) {
	inv := sampleInventory()
	mock := osadapter.NewMockAdapter()
	zfs := NewZFSManager(mock)

	// 1. single 模式绝不可将 "single" 传入 zpool create 命令行
	planSingle, err := zfs.Create(context.Background(), PoolRequest{
		Name:    "tank",
		Type:    "zfs",
		Layout:  "single",
		Disks:   []string{"/dev/sdb"},
		Confirm: true,
	}, inv)
	if err != nil {
		t.Fatalf("ZFS single Create 失败: %v", err)
	}
	if strings.Contains(planSingle.Commands[0], " single ") {
		t.Fatalf("single 模式严禁将 single 传入 zpool create: %s", planSingle.Commands[0])
	}
	cmds := mock.RecordedCommands()
	if len(cmds) != 1 || cmds[0].Name != "zpool" {
		t.Fatalf("预期记录 1 条 zpool 命令: %+v", cmds)
	}
	for _, arg := range cmds[0].Args {
		if arg == "single" {
			t.Fatalf("zpool create 实际参数中不应包含 single: %v", cmds[0].Args)
		}
	}

	// 2. mirror 少于 2 盘、raidz1 少于 3 盘必须拦截
	if _, err := zfs.Plan(PoolRequest{Name: "m1", Type: "zfs", Layout: "mirror", Disks: []string{"/dev/sdb"}}, inv); !errors.Is(err, ErrInvalidPoolSpec) {
		t.Fatalf("mirror 1 盘应被拦截，实际: %v", err)
	}
	if _, err := zfs.Plan(PoolRequest{Name: "r1", Type: "zfs", Layout: "raidz1", Disks: []string{"/dev/sdb", "/dev/sdc"}}, inv); !errors.Is(err, ErrInvalidPoolSpec) {
		t.Fatalf("raidz1 2 盘应被拦截，实际: %v", err)
	}
	// 合法 raidz1 3 盘放行并含 raidz1 关键字
	planRaid, err := zfs.Plan(PoolRequest{Name: "r1", Type: "zfs", Layout: "raidz1", Disks: []string{"/dev/sdb", "/dev/sdc", "/dev/sdd"}}, inv)
	if err != nil || !strings.Contains(planRaid.Commands[0], " raidz1 ") {
		t.Fatalf("合法 raidz1 3 盘规划异常: plan=%+v err=%v", planRaid, err)
	}

	// 3. zpool list 状态解析
	mock.InjectCommandResult("zpool", osadapter.CommandResult{Stdout: "tank\t3.62T\t120G\t3.50T\tONLINE\n"})
	pools, err := zfs.Status(context.Background())
	if err != nil || len(pools) != 1 || pools[0].Name != "tank" || pools[0].Health != "ONLINE" {
		t.Fatalf("zpool status 解析异常: pools=%+v err=%v", pools, err)
	}

	// 4. zpool 不存在时返回 ErrToolUnavailable
	mock.InjectCommandResult("zpool", osadapter.CommandResult{Err: exec.ErrNotFound})
	if _, err := zfs.Status(context.Background()); !errors.Is(err, ErrToolUnavailable) {
		t.Fatalf("zpool 缺失应返回 ErrToolUnavailable，实际: %v", err)
	}
}

func TestMergerFSEscapedUnitNameAndManagedMarker(t *testing.T) {
	inv := sampleInventory()
	mock := osadapter.NewMockAdapter()
	mfs := NewMergerFSManager("/etc/systemd/system", mock)

	// 1. 验证合规转义单元名：/mnt/pools/media -> mnt-pools-media.mount
	plan, err := mfs.Create(context.Background(), PoolRequest{
		Name:       "media",
		Type:       "mergerfs",
		Mountpoint: "/mnt/pools/media",
		Disks:      []string{"/dev/sdb", "/dev/sdc"},
		Confirm:    true,
	}, inv)
	if err != nil {
		t.Fatalf("MergerFS Create 失败: %v", err)
	}
	if plan.UnitName != "mnt-pools-media.mount" {
		t.Fatalf("预期单元名为 mnt-pools-media.mount，实际 %q", plan.UnitName)
	}
	data, err := mock.ReadFile("/etc/systemd/system/mnt-pools-media.mount")
	if err != nil || !strings.Contains(string(data), ManagedMountMarker) {
		t.Fatalf("生成的 .mount 文件必须包含 %q 标记: %q err=%v", ManagedMountMarker, string(data), err)
	}

	// 2. 放入一个不含托管标记的宿主机 .mount 文件，验证绝不会被 RemoveByMountpoint 误删
	_ = mock.WriteFileAtomic("/etc/systemd/system/mnt-pools-manual.mount", []byte("[Mount]\nWhere=/mnt/pools/manual\n"), 0o644)
	if err := mfs.RemoveByMountpoint(context.Background(), "/mnt/pools/manual", true); !errors.Is(err, ErrUnmanagedUnit) {
		t.Fatalf("非托管 .mount 单元应返回 ErrUnmanagedUnit，实际: %v", err)
	}
	if _, err := mock.ReadFile("/etc/systemd/system/mnt-pools-manual.mount"); err != nil {
		t.Fatalf("非托管 .mount 单元不应被删除")
	}

	// 3. 含托管标记的单元可安全移除
	if err := mfs.RemoveByMountpoint(context.Background(), "/mnt/pools/media", true); err != nil {
		t.Fatalf("移除托管 .mount 单元失败: %v", err)
	}
}

func TestShareManagedBlockCorruptGuardAndNFSValidation(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	origSMB := "[global]\n  workgroup = WORKGROUP\n\n[host_custom]\n  path = /srv/custom\n"
	_ = mock.WriteFileAtomic(DefaultSMBConfPath, []byte(origSMB), 0o644)

	mgr := NewShareManager(DefaultSMBConfPath, DefaultNFSExportsPath, mock)

	// 1. 正常 Apply 保留宿主机原配置并写入托管块与 NFS drop-in
	shares := []state.StorageShare{
		{Name: "media", Protocol: "smb", Path: "/mnt/pools/media", ReadOnly: false},
		{Name: "backup", Protocol: "nfs", Path: "/srv/homelab/backup", ReadOnly: true, AllowedCIDR: "192.168.1.0/24"},
	}
	if _, err := mgr.Apply(context.Background(), shares); err != nil {
		t.Fatalf("Share Apply 失败: %v", err)
	}
	afterSMB, _ := mock.ReadFile(DefaultSMBConfPath)
	if !strings.Contains(string(afterSMB), "[host_custom]") || !strings.Contains(string(afterSMB), SMBManagedBegin) || !strings.Contains(string(afterSMB), "[media]") {
		t.Fatalf("Apply 后 smb.conf 内容异常:\n%s", string(afterSMB))
	}
	nfsData, err := mock.ReadFile(DefaultNFSExportsPath)
	if err != nil || !strings.Contains(string(nfsData), "/srv/homelab/backup 192.168.1.0/24(ro,sync,no_subtree_check)") {
		t.Fatalf("NFS drop-in 内容异常: %q err=%v", string(nfsData), err)
	}

	// 2. Rollback 清除托管块并完整保留宿主机原有配置
	if err := mgr.Rollback(context.Background()); err != nil {
		t.Fatalf("Share Rollback 失败: %v", err)
	}
	rolledSMB, _ := mock.ReadFile(DefaultSMBConfPath)
	if !strings.Contains(string(rolledSMB), "[host_custom]") || strings.Contains(string(rolledSMB), SMBManagedBegin) {
		t.Fatalf("Rollback 后应保留原配置并移除托管块:\n%s", string(rolledSMB))
	}

	// 3. 半损坏标记（仅有 BEGIN 缺少 END）必须返回 ErrCorruptManagedBlock 且绝不覆盖原文件
	corruptSMB := origSMB + "\n" + SMBManagedBegin + "\n[broken]\n"
	_ = mock.WriteFileAtomic(DefaultSMBConfPath, []byte(corruptSMB), 0o644)
	if _, err := mgr.Apply(context.Background(), shares); !errors.Is(err, ErrCorruptManagedBlock) {
		t.Fatalf("半损坏标记应返回 ErrCorruptManagedBlock，实际: %v", err)
	}
	unchanged, _ := mock.ReadFile(DefaultSMBConfPath)
	if string(unchanged) != corruptSMB {
		t.Fatalf("检测到损坏标记时严禁覆盖原文件")
	}

	// 4. NFS 拒绝系统目录与非法 CIDR
	if _, err := ValidateShare(state.StorageShare{Name: "bad1", Protocol: "nfs", Path: "/etc"}); !errors.Is(err, ErrInvalidShareSpec) {
		t.Fatalf("NFS 共享 /etc 应被拦截，实际: %v", err)
	}
	if _, err := ValidateShare(state.StorageShare{Name: "bad2", Protocol: "nfs", Path: "/mnt/pools-evil/x"}); !errors.Is(err, ErrInvalidShareSpec) {
		t.Fatalf("NFS 共享 /mnt/pools-evil/x 应被拦截，实际: %v", err)
	}
	if _, err := ValidateShare(state.StorageShare{Name: "bad3", Protocol: "nfs", Path: "/mnt/pools/data", AllowedCIDR: "not-a-cidr"}); !errors.Is(err, ErrInvalidShareSpec) {
		t.Fatalf("非法 NFS CIDR 应被拦截，实际: %v", err)
	}
}
