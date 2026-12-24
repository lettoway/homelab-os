package storage

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

// ZFSManager 封装 ZFS 存储池的干跑预览、创建、状态查询、导入与销毁（全链路走 OSAdapter）。
type ZFSManager struct {
	adapter osadapter.OSAdapter
}

// NewZFSManager 创建 ZFSManager 实例。
func NewZFSManager(adapter osadapter.OSAdapter) *ZFSManager {
	return &ZFSManager{adapter: adapter}
}

// Plan 执行全量门禁与 layout 校验，生成拟执行的 zpool create 命令（不修改系统）。
// 注意：当 layout 为 "" 或 "single" 时，绝不向 zpool create 传递 "single" 关键字。
func (m *ZFSManager) Plan(req PoolRequest, inv *hardware.Inventory) (*PoolPlan, error) {
	mp, err := ResolvePoolMountpoint(req.Name, req.Mountpoint)
	if err != nil {
		return nil, err
	}
	disks, err := ValidateDiskSelection(req.Disks, inv)
	if err != nil {
		return nil, err
	}
	layout, err := ValidateZFSLayout(req.Layout, len(disks))
	if err != nil {
		return nil, err
	}

	args := buildZPoolCreateArgs(req.Name, mp, layout, disks)
	return &PoolPlan{
		Name:       req.Name,
		Type:       "zfs",
		Mountpoint: mp,
		Disks:      disks,
		Layout:     layout,
		Commands:   []string{"zpool " + strings.Join(args, " ")},
	}, nil
}

func buildZPoolCreateArgs(name, mountpoint, layout string, disks []string) []string {
	args := []string{"create", "-m", mountpoint, name}
	// 防坑：仅 mirror / raidz1 时传入拓扑关键字，"" 或 "single" 绝不传 "single"
	if layout == "mirror" || layout == "raidz1" {
		args = append(args, layout)
	}
	args = append(args, disks...)
	return args
}

// Create 校验 confirm=true 与全部安全门禁后执行 zpool create。
func (m *ZFSManager) Create(ctx context.Context, req PoolRequest, inv *hardware.Inventory) (*PoolPlan, error) {
	if !req.Confirm {
		return nil, ErrConfirmationRequired
	}
	plan, err := m.Plan(req, inv)
	if err != nil {
		return nil, err
	}

	args := buildZPoolCreateArgs(plan.Name, plan.Mountpoint, plan.Layout, plan.Disks)
	if _, stderr, err := m.adapter.RunCommand(ctx, "zpool", args...); err != nil {
		return nil, wrapZPoolError("zpool create", err, stderr)
	}
	return plan, nil
}

// Status 调用 zpool list -H -o name,size,alloc,free,health 查询运行中的 ZFS 池状态。
func (m *ZFSManager) Status(ctx context.Context) ([]PoolStatus, error) {
	stdout, stderr, err := m.adapter.RunCommand(ctx, "zpool", "list", "-H", "-o", "name,size,alloc,free,health")
	if err != nil {
		return nil, wrapZPoolError("zpool list", err, stderr)
	}

	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" || (m.adapter.IsDryRun() && strings.HasPrefix(trimmed, "[DRY-RUN]")) {
		return []PoolStatus{}, nil
	}

	lines := strings.Split(trimmed, "\n")
	out := make([]PoolStatus, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		out = append(out, PoolStatus{
			Name:   fields[0],
			Type:   "zfs",
			Size:   fields[1],
			Alloc:  fields[2],
			Free:   fields[3],
			Health: fields[4],
		})
	}
	return out, nil
}

// Import 执行 zpool import <name>。
func (m *ZFSManager) Import(ctx context.Context, name string) error {
	if err := ValidatePoolName(name); err != nil {
		return err
	}
	if _, stderr, err := m.adapter.RunCommand(ctx, "zpool", "import", name); err != nil {
		return wrapZPoolError("zpool import", err, stderr)
	}
	return nil
}

// Destroy 校验 confirm=true 与池名后执行 zpool destroy <name>。
func (m *ZFSManager) Destroy(ctx context.Context, name string, confirm bool) error {
	if !confirm {
		return ErrConfirmationRequired
	}
	if err := ValidatePoolName(name); err != nil {
		return err
	}
	if _, stderr, err := m.adapter.RunCommand(ctx, "zpool", "destroy", name); err != nil {
		return wrapZPoolError("zpool destroy", err, stderr)
	}
	return nil
}

func wrapZPoolError(op string, err error, stderr string) error {
	if isToolNotFound(err, stderr) {
		return fmt.Errorf("%w: zpool 不可用（%s）: %v", ErrToolUnavailable, op, err)
	}
	return fmt.Errorf("执行 %s 失败: %w (stderr: %s)", op, err, strings.TrimSpace(stderr))
}

func isToolNotFound(err error, stderr string) bool {
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	lowErr := strings.ToLower(err.Error())
	lowStderr := strings.ToLower(stderr)
	return strings.Contains(lowErr, "executable file not found") ||
		strings.Contains(lowErr, "not found") ||
		strings.Contains(lowStderr, "command not found")
}
