package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	stdpath "path"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

const (
	// DefaultSystemdDir 是宿主机 systemd 单元目录。
	DefaultSystemdDir = "/etc/systemd/system"
	// ManagedMountMarker 是 Homelab OS 托管 MergerFS .mount 单元的唯一标识注释。
	// 回滚或移除时仅允许操作包含该标记的文件，绝不触碰宿主机非托管 .mount 单元。
	ManagedMountMarker = "# HOMELAB-OS MANAGED"
)

// MergerFSManager 通过合规转义命名的 systemd .mount 单元管理 MergerFS 存储池（不修改 /etc/fstab）。
type MergerFSManager struct {
	systemdDir string
	adapter    osadapter.OSAdapter
}

// NewMergerFSManager 创建 MergerFSManager 实例。
func NewMergerFSManager(systemdDir string, adapter osadapter.OSAdapter) *MergerFSManager {
	dir := strings.TrimSpace(systemdDir)
	if dir == "" {
		dir = DefaultSystemdDir
	}
	dir = stdpath.Clean(dir)
	return &MergerFSManager{
		systemdDir: dir,
		adapter:    adapter,
	}
}

// MountUnitName 按 systemd.mount(5) 命名规范将挂载点转为单元文件名：
// 例如 /mnt/pools/media -> mnt-pools-media.mount。
func MountUnitName(mountpoint string) (string, error) {
	clean, err := ValidateMountpoint(mountpoint)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimPrefix(clean, "/")
	escaped := strings.ReplaceAll(trimmed, "/", "-")
	return escaped + ".mount", nil
}

// Plan 执行门禁校验并生成合规 .mount 单元内容与拟执行命令。
func (m *MergerFSManager) Plan(req PoolRequest, inv *hardware.Inventory) (*PoolPlan, error) {
	mp, err := ResolvePoolMountpoint(req.Name, req.Mountpoint)
	if err != nil {
		return nil, err
	}
	disks, err := ValidateDiskSelection(req.Disks, inv)
	if err != nil {
		return nil, err
	}
	unitName, err := MountUnitName(mp)
	if err != nil {
		return nil, err
	}

	opts := "defaults,allow_other,use_ino,category.create=mfs"
	if req.ReadOnly {
		opts += ",ro"
	}

	content := fmt.Sprintf(
		"%s\n[Unit]\nDescription=Homelab OS MergerFS Pool (%s)\nAfter=local-fs.target\n\n[Mount]\nWhat=%s\nWhere=%s\nType=fuse.mergerfs\nOptions=%s\n\n[Install]\nWantedBy=multi-user.target\n",
		ManagedMountMarker,
		req.Name,
		strings.Join(disks, ":"),
		mp,
		opts,
	)

	unitPath := stdpath.Join(m.systemdDir, unitName)
	return &PoolPlan{
		Name:        req.Name,
		Type:        "mergerfs",
		Mountpoint:  mp,
		Disks:       disks,
		UnitName:    unitName,
		UnitPath:    unitPath,
		UnitContent: content,
		Commands: []string{
			"systemctl daemon-reload",
			"systemctl enable --now " + unitName,
		},
	}, nil
}

// Create 校验 confirm=true 后原子写入转义 .mount 单元并启用挂载。
func (m *MergerFSManager) Create(ctx context.Context, req PoolRequest, inv *hardware.Inventory) (*PoolPlan, error) {
	if !req.Confirm {
		return nil, ErrConfirmationRequired
	}
	plan, err := m.Plan(req, inv)
	if err != nil {
		return nil, err
	}

	if err := m.adapter.WriteFileAtomic(plan.UnitPath, []byte(plan.UnitContent), 0o644); err != nil {
		return nil, fmt.Errorf("原子写入 %s 失败: %w", plan.UnitPath, err)
	}
	if _, stderr, err := m.adapter.RunCommand(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, fmt.Errorf("执行 systemctl daemon-reload 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	if _, stderr, err := m.adapter.RunCommand(ctx, "systemctl", "enable", "--now", plan.UnitName); err != nil {
		return nil, fmt.Errorf("执行 systemctl enable --now %s 失败: %w (stderr: %s)", plan.UnitName, err, strings.TrimSpace(stderr))
	}
	return plan, nil
}

// Status 扫描 systemdDir 中带 # HOMELAB-OS MANAGED 标记的 .mount 单元。
func (m *MergerFSManager) Status(ctx context.Context) ([]PoolStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := m.adapter.ReadDir(m.systemdDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || m.adapter.IsDryRun() {
			return []PoolStatus{}, nil
		}
		return nil, fmt.Errorf("读取目录 %s 失败: %w", m.systemdDir, err)
	}

	out := make([]PoolStatus, 0)
	for _, name := range entries {
		if !strings.HasSuffix(name, ".mount") {
			continue
		}
		data, rErr := m.adapter.ReadFile(stdpath.Join(m.systemdDir, name))
		if rErr != nil || !strings.Contains(string(data), ManagedMountMarker) {
			continue
		}
		mp := extractINIValue(string(data), "Where=")
		poolName := stdpath.Base(mp)
		out = append(out, PoolStatus{
			Name:       poolName,
			Type:       "mergerfs",
			Mountpoint: mp,
			Health:     "MANAGED",
		})
	}
	return out, nil
}

// Destroy 按池名（默认挂载点 /mnt/pools/<name>）安全移除托管的 MergerFS .mount 单元。
func (m *MergerFSManager) Destroy(ctx context.Context, name string, confirm bool) error {
	mp, err := ResolvePoolMountpoint(name, "")
	if err != nil {
		return err
	}
	return m.RemoveByMountpoint(ctx, mp, confirm)
}

// RemoveByMountpoint 仅当目标 .mount 文件包含 # HOMELAB-OS MANAGED 标记时才允许禁用并删除。
func (m *MergerFSManager) RemoveByMountpoint(ctx context.Context, mountpoint string, confirm bool) error {
	if !confirm {
		return ErrConfirmationRequired
	}
	unitName, err := MountUnitName(mountpoint)
	if err != nil {
		return err
	}
	unitPath := stdpath.Join(m.systemdDir, unitName)

	data, err := m.adapter.ReadFile(unitPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("读取挂载单元 %s 失败: %w", unitPath, err)
	}
	if !strings.Contains(string(data), ManagedMountMarker) {
		return fmt.Errorf("%w: %s", ErrUnmanagedUnit, unitPath)
	}

	if _, stderr, err := m.adapter.RunCommand(ctx, "systemctl", "disable", "--now", unitName); err != nil {
		return fmt.Errorf("执行 systemctl disable --now %s 失败: %w (stderr: %s)", unitName, err, strings.TrimSpace(stderr))
	}
	if err := m.adapter.RemoveFile(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("移除托管挂载单元 %s 失败: %w", unitPath, err)
	}
	if _, stderr, err := m.adapter.RunCommand(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("执行 systemctl daemon-reload 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func extractINIValue(content, keyPrefix string) string {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, keyPrefix) {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, keyPrefix))
		}
	}
	return ""
}
