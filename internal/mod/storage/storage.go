// Package storage 提供独立数据盘隔离门禁、ZFS/MergerFS 存储池抽象以及受控的 SMB/NFS 共享托管。
// 安全红线：
// 1. 严禁允许 is_os_disk=true 的系统盘或其分区进入任何存储池；
// 2. 所有文件写入与外部命令必须经由 osadapter.OSAdapter；
// 3. 所有 Linux 路径处理一律使用 POSIX path 包，严禁使用 path/filepath。
package storage

import (
	"context"
	"errors"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

var (
	// ErrOSDiskProtected 表示目标设备或其所属整盘为系统盘，严禁纳入数据池。
	ErrOSDiskProtected = errors.New("安全红线拦截: 目标设备为系统盘或其分区，严禁纳入存储池")
	// ErrConfirmationRequired 表示破坏性存储操作缺少 confirm=true 二次确认。
	ErrConfirmationRequired = errors.New("破坏性操作必须显式提供 confirm=true 二次确认")
	// ErrToolUnavailable 表示底层工具（如 zpool）在当前宿主机未安装或不可用。
	ErrToolUnavailable = errors.New("底层存储工具不可用或未安装")
	// ErrInvalidPoolSpec 表示存储池参数（名称、设备、挂载点或 layout）不合法。
	ErrInvalidPoolSpec = errors.New("非法存储池配置参数")
	// ErrInvalidShareSpec 表示共享配置参数（名称、路径、协议或 CIDR）不合法。
	ErrInvalidShareSpec = errors.New("非法文件共享配置参数")
	// ErrCorruptManagedBlock 表示托管配置文件中的 BEGIN/END 标记损坏或不配对，拒绝覆盖原文件。
	ErrCorruptManagedBlock = errors.New("托管配置块标记损坏或不配对，已拒绝覆盖原文件")
	// ErrUnmanagedUnit 表示目标 systemd .mount 单元不含 HOMELAB-OS 托管标记，禁止清理。
	ErrUnmanagedUnit = errors.New("目标挂载单元不含 HOMELAB-OS 托管标记，拒绝移除非托管文件")
)

// DiskCandidate 表示可供存储池评估的磁盘视图（包含系统盘标记与可入池状态）。
type DiskCandidate struct {
	hardware.DiskInfo
	Eligible bool   `json:"eligible"`
	Reason   string `json:"reason,omitempty"`
}

// PoolRequest 描述创建或干跑预览存储池的请求参数。
type PoolRequest struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"` // "zfs" | "mergerfs"
	Mountpoint string   `json:"mountpoint,omitempty"`
	Disks      []string `json:"disks"`
	Layout     string   `json:"layout,omitempty"` // ZFS: "" | "single" | "mirror" | "raidz1"
	ReadOnly   bool     `json:"readonly,omitempty"`
	Confirm    bool     `json:"confirm,omitempty"`
}

// PoolPlan 描述存储池变更的干跑预览计划。
type PoolPlan struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Mountpoint  string   `json:"mountpoint"`
	Disks       []string `json:"disks"`
	Layout      string   `json:"layout,omitempty"`
	UnitName    string   `json:"unit_name,omitempty"`
	UnitPath    string   `json:"unit_path,omitempty"`
	UnitContent string   `json:"unit_content,omitempty"`
	Commands    []string `json:"commands"`
}

// PoolStatus 描述运行中或已配置存储池的状态摘要。
type PoolStatus struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	Mountpoint string `json:"mountpoint,omitempty"`
	Size       string `json:"size,omitempty"`
	Alloc      string `json:"alloc,omitempty"`
	Free       string `json:"free,omitempty"`
	Health     string `json:"health"`
}

// SharePreview 描述 SMB 与 NFS 托管配置的干跑预览。
type SharePreview struct {
	SMBConfPath    string   `json:"smb_conf_path"`
	SMBContent     string   `json:"smb_content"`
	NFSExportsPath string   `json:"nfs_exports_path"`
	NFSContent     string   `json:"nfs_content"`
	Commands       []string `json:"commands"`
}

// PoolEngine 定义存储池引擎抽象契约。
type PoolEngine interface {
	Plan(req PoolRequest, inv *hardware.Inventory) (*PoolPlan, error)
	Create(ctx context.Context, req PoolRequest, inv *hardware.Inventory) (*PoolPlan, error)
	Status(ctx context.Context) ([]PoolStatus, error)
	Destroy(ctx context.Context, name string, confirm bool) error
}

// ShareEngine 定义 SMB/NFS 共享托管引擎契约。
type ShareEngine interface {
	Preview(ctx context.Context, shares []state.StorageShare) (*SharePreview, error)
	Apply(ctx context.Context, shares []state.StorageShare) (*SharePreview, error)
	Rollback(ctx context.Context) error
}

// Service 聚合 ZFS、MergerFS 与共享托管，供控制面 API 统一调用。
type Service struct {
	ZFS      *ZFSManager
	MergerFS *MergerFSManager
	Shares   *ShareManager
}

// NewService 创建默认存储聚合服务实例。
func NewService(adapter osadapter.OSAdapter) *Service {
	return &Service{
		ZFS:      NewZFSManager(adapter),
		MergerFS: NewMergerFSManager(DefaultSystemdDir, adapter),
		Shares:   NewShareManager(DefaultSMBConfPath, DefaultNFSExportsPath, adapter),
	}
}

// EvaluateDisks 根据硬件探测结果生成磁盘入池资格列表。
func EvaluateDisks(inv *hardware.Inventory) []DiskCandidate {
	if inv == nil || len(inv.Disks) == 0 {
		return []DiskCandidate{}
	}
	out := make([]DiskCandidate, 0, len(inv.Disks))
	for _, d := range inv.Disks {
		cand := DiskCandidate{
			DiskInfo: d,
			Eligible: !d.IsOSDisk,
		}
		if d.IsOSDisk {
			cand.Reason = "系统盘受保护，禁止纳入数据池"
		}
		out = append(out, cand)
	}
	return out
}

// PlanPool 按类型分派存储池干跑预检。
func (s *Service) PlanPool(req PoolRequest, inv *hardware.Inventory) (*PoolPlan, error) {
	switch strings.ToLower(strings.TrimSpace(req.Type)) {
	case "zfs":
		return s.ZFS.Plan(req, inv)
	case "mergerfs":
		return s.MergerFS.Plan(req, inv)
	default:
		return nil, ErrInvalidPoolSpec
	}
}

// CreatePool 按类型分派存储池创建。
func (s *Service) CreatePool(ctx context.Context, req PoolRequest, inv *hardware.Inventory) (*PoolPlan, error) {
	switch strings.ToLower(strings.TrimSpace(req.Type)) {
	case "zfs":
		return s.ZFS.Create(ctx, req, inv)
	case "mergerfs":
		return s.MergerFS.Create(ctx, req, inv)
	default:
		return nil, ErrInvalidPoolSpec
	}
}
