package pveimport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	stdpath "path"
	"path/filepath"
	"strings"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

const (
	DefaultMigrationCommandTimeout = 30 * time.Minute
	DefaultMinFreeMarginBytes      = 64 * 1024 * 1024 // 64 MiB 安全余量
)

var (
	ErrMigrationBlocked  = errors.New("安全红线拦截: PVE 迁移预检存在高危冲突，拒绝执行磁盘搬运")
	ErrTargetExists      = errors.New("安全拦截: 目标镜像文件已存在，禁止静默覆盖")
	ErrInsufficientSpace = errors.New("目标目录可用空间不足，拒绝执行磁盘搬运")
	ErrToolUnavailable   = errors.New("宿主机缺少必需的外部迁移工具")
)

// ExecRunnerFunc 抽象外部命令直调接口（生产使用 exec.CommandContext，禁用 sh -c）。
type ExecRunnerFunc func(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)

// LookPathFunc 抽象可执行文件检查函数（测试可注入模拟缺失）。
type LookPathFunc func(file string) (string, error)

// FreeSpaceFunc 抽象目标目录剩余空间探测函数。
type FreeSpaceFunc func(dir string) (uint64, error)

// DiskMigrator 执行 PVE 3 类存储后端（local / local-lvm / local-zfs / vzdump）的只读拉取与受控落盘。
// 严禁自动关停或删除源 PVE VM。
type DiskMigrator struct {
	runner         ExecRunnerFunc
	lookPath       LookPathFunc
	freeSpace      FreeSpaceFunc
	commandTimeout time.Duration
}

// NewDiskMigrator 创建默认配置的受控冷迁移执行器。
func NewDiskMigrator() *DiskMigrator {
	return &DiskMigrator{
		runner:         defaultExecDirect,
		lookPath:       exec.LookPath,
		freeSpace:      defaultFreeSpace,
		commandTimeout: DefaultMigrationCommandTimeout,
	}
}

// SetRunner 注入自定义命令执行器（用于单测）。
func (m *DiskMigrator) SetRunner(fn ExecRunnerFunc) {
	if fn != nil {
		m.runner = fn
	}
}

// SetLookPath 注入自定义工具查找函数（用于单测模拟缺依赖）。
func (m *DiskMigrator) SetLookPath(fn LookPathFunc) {
	if fn != nil {
		m.lookPath = fn
	}
}

// SetFreeSpace 注入自定义剩余空间探测函数（用于单测模拟空间不足）。
func (m *DiskMigrator) SetFreeSpace(fn FreeSpaceFunc) {
	if fn != nil {
		m.freeSpace = fn
	}
}

func defaultExecDirect(ctx context.Context, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// DiskMigrationRequest 描述一次只读拉取式冷迁移请求。
type DiskMigrationRequest struct {
	ConfRaw         string            `json:"conf"`
	TargetDir       string            `json:"target_dir"`
	SourceOverrides map[string]string `json:"source_overrides,omitempty"` // disk_key -> 本地源镜像/设备路径（可选）
	DryRun          bool              `json:"dry_run"`
	MinFreeBytes    uint64            `json:"min_free_bytes,omitempty"`
}

// DiskMigrationItemResult 记录单块磁盘的搬运规划或执行结果。
type DiskMigrationItemResult struct {
	DiskKey      string   `json:"disk_key"`
	Backend      string   `json:"backend"`
	SourcePath   string   `json:"source_path"`
	TargetPath   string   `json:"target_path"`
	TempPartPath string   `json:"temp_part_path"`
	SizeBytes    int64    `json:"size_bytes,omitempty"`
	SHA256       string   `json:"sha256,omitempty"`
	Commands     []string `json:"commands,omitempty"`
	DryRun       bool     `json:"dry_run"`
}

// DiskMigrationResult 是整机冷迁移规划/执行报告。
type DiskMigrationResult struct {
	Plan            *MigrationPlan            `json:"plan"`
	Items           []DiskMigrationItemResult `json:"items"`
	Blocked         bool                      `json:"blocked"`
	BlockingReasons []string                  `json:"blocking_reasons,omitempty"`
}

// ExecuteColdMigration 在执行磁盘搬运前强制复用 PlanMigration（含 mgmt_guard.go 冲突检查），
// 然后按存储后端（local / local-lvm / local-zfs / vzdump）执行只读导出与 .part -> SHA-256 -> rename 原子落盘。
func (m *DiskMigrator) ExecuteColdMigration(
	ctx context.Context,
	adapter osadapter.OSAdapter,
	req DiskMigrationRequest,
	inv *hardware.Inventory,
	availableBridges []string,
) (*DiskMigrationResult, error) {
	if strings.TrimSpace(req.TargetDir) == "" {
		return nil, errors.New("target_dir 不能为空")
	}

	// 1. 强制前置预检（复用 mgmt_guard.go，存在高危冲突直接阻断）
	plan, err := PlanMigration(ctx, adapter, req.ConfRaw, inv, availableBridges)
	if err != nil {
		return nil, err
	}
	res := &DiskMigrationResult{
		Plan:            plan,
		Blocked:         plan.Blocked,
		BlockingReasons: append([]string(nil), plan.BlockingReasons...),
	}
	if plan.Blocked {
		return res, fmt.Errorf("%w: %s", ErrMigrationBlocked, strings.Join(plan.BlockingReasons, "; "))
	}

	if !req.DryRun {
		if err := os.MkdirAll(req.TargetDir, 0o755); err != nil {
			return res, fmt.Errorf("创建目标目录 %s 失败: %w", req.TargetDir, err)
		}
	}

	minFree := req.MinFreeBytes
	if minFree == 0 {
		minFree = DefaultMinFreeMarginBytes
	}

	for _, d := range plan.Config.Disks {
		if d.IsCDROM {
			continue
		}
		backend := normalizeBackend(d.Storage)
		srcPath := resolveSourcePath(backend, d, req.SourceOverrides)
		targetPath := filepath.Join(req.TargetDir, d.Key+".qcow2")
		if backend == "local" && strings.HasSuffix(strings.ToLower(srcPath), ".raw") {
			targetPath = filepath.Join(req.TargetDir, d.Key+".raw")
		}
		partPath := targetPath + ".part"

		item := DiskMigrationItemResult{
			DiskKey:      d.Key,
			Backend:      backend,
			SourcePath:   srcPath,
			TargetPath:   targetPath,
			TempPartPath: partPath,
			DryRun:       req.DryRun,
		}

		// 禁止静默覆盖已有目标镜像
		if _, statErr := os.Stat(targetPath); statErr == nil {
			return res, fmt.Errorf("%w: %s", ErrTargetExists, targetPath)
		}

		switch backend {
		case "local":
			item.Commands = []string{fmt.Sprintf("copy-stream %s -> %s (sha256 + atomic rename)", srcPath, targetPath)}
			if !req.DryRun {
				if err := m.ensureSpace(req.TargetDir, srcPath, minFree); err != nil {
					return res, err
				}
				size, sum, err := copyWithPartAndSHA256(srcPath, partPath, targetPath)
				if err != nil {
					return res, err
				}
				item.SizeBytes = size
				item.SHA256 = sum
			}

		case "local-lvm", "local-zfs":
			args := []string{"convert", "-f", "raw", "-O", "qcow2", srcPath, partPath}
			item.Commands = []string{"qemu-img " + strings.Join(args, " ")}
			if !req.DryRun {
				if err := m.requireTools("qemu-img"); err != nil {
					return res, err
				}
				if err := m.ensureSpace(req.TargetDir, srcPath, minFree); err != nil {
					return res, err
				}
				size, sum, err := m.runConvertToPart(ctx, partPath, targetPath, "qemu-img", args...)
				if err != nil {
					return res, err
				}
				item.SizeBytes = size
				item.SHA256 = sum
			}

		case "vzdump":
			extractDir := filepath.Join(req.TargetDir, ".vma-extract-"+d.Key)
			item.Commands = []string{
				fmt.Sprintf("zstd -d -f %s -o %s.vma (if .zst)", srcPath, filepath.Join(extractDir, d.Key)),
				fmt.Sprintf("vma extract <vma> %s", extractDir),
				fmt.Sprintf("qemu-img convert -O qcow2 <extracted.raw> %s", partPath),
			}
			if !req.DryRun {
				needTools := []string{"vma", "qemu-img"}
				if strings.HasSuffix(strings.ToLower(srcPath), ".zst") {
					needTools = append([]string{"zstd"}, needTools...)
				}
				if err := m.requireTools(needTools...); err != nil {
					return res, err
				}
				if err := m.ensureSpace(req.TargetDir, srcPath, minFree); err != nil {
					return res, err
				}
				size, sum, err := m.runVzdumpExtractAndConvert(ctx, srcPath, extractDir, partPath, targetPath)
				if err != nil {
					return res, err
				}
				item.SizeBytes = size
				item.SHA256 = sum
			}
		}

		res.Items = append(res.Items, item)
	}

	return res, nil
}

func normalizeBackend(storage string) string {
	switch strings.ToLower(strings.TrimSpace(storage)) {
	case "local-lvm":
		return "local-lvm"
	case "local-zfs":
		return "local-zfs"
	case "vzdump":
		return "vzdump"
	default:
		return "local"
	}
}

func resolveSourcePath(backend string, d PVEDisk, overrides map[string]string) string {
	if overrides != nil {
		if ov := strings.TrimSpace(overrides[d.Key]); ov != "" {
			return ov
		}
	}
	switch backend {
	case "local-lvm":
		return stdpath.Join("/dev/pve", d.Volume)
	case "local-zfs":
		return stdpath.Join("/dev/zvol/rpool/data", d.Volume)
	case "vzdump":
		return stdpath.Join("/var/lib/vz/dump", d.Volume)
	default:
		return stdpath.Join("/var/lib/vz/images", d.Volume)
	}
}

func (m *DiskMigrator) requireTools(tools ...string) error {
	for _, t := range tools {
		if _, err := m.lookPath(t); err != nil {
			return fmt.Errorf("%w: 未找到命令 %q（请先安装对应软件包）", ErrToolUnavailable, t)
		}
	}
	return nil
}

func (m *DiskMigrator) ensureSpace(targetDir, srcPath string, minMargin uint64) error {
	freeBytes, err := m.freeSpace(targetDir)
	if err != nil {
		return fmt.Errorf("检查目标目录 %s 可用空间失败: %w", targetDir, err)
	}
	required := minMargin
	if st, statErr := os.Stat(srcPath); statErr == nil && st.Size() > 0 {
		required += uint64(st.Size())
	}
	if freeBytes < required {
		return fmt.Errorf("%w: 目标目录可用 %d 字节，至少需要 %d 字节", ErrInsufficientSpace, freeBytes, required)
	}
	return nil
}

func copyWithPartAndSHA256(srcPath, partPath, targetPath string) (int64, string, error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return 0, "", fmt.Errorf("打开源镜像 %s 失败: %w", srcPath, err)
	}
	defer in.Close()

	out, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, "", fmt.Errorf("创建临时文件 %s 失败: %w", partPath, err)
	}

	cleanupPart := func() {
		_ = os.Remove(partPath)
	}

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if err != nil {
		_ = out.Close()
		cleanupPart()
		return 0, "", fmt.Errorf("拷贝源镜像至 %s 失败: %w", partPath, err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		cleanupPart()
		return 0, "", fmt.Errorf("刷新临时文件 %s 失败: %w", partPath, err)
	}
	if err := out.Close(); err != nil {
		cleanupPart()
		return 0, "", fmt.Errorf("关闭临时文件 %s 失败: %w", partPath, err)
	}

	sum := hex.EncodeToString(h.Sum(nil))
	if err := os.Rename(partPath, targetPath); err != nil {
		cleanupPart()
		return 0, "", fmt.Errorf("原子替换目标镜像 %s 失败: %w", targetPath, err)
	}
	_ = osadapter.WriteFileAtomic(targetPath+".sha256", []byte(sum+"\n"), 0o644)
	return n, sum, nil
}

func (m *DiskMigrator) runConvertToPart(ctx context.Context, partPath, targetPath, bin string, args ...string) (int64, string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, m.commandTimeout)
	defer cancel()

	if _, stderr, err := m.runner(cmdCtx, bin, args...); err != nil {
		_ = os.Remove(partPath)
		return 0, "", fmt.Errorf("执行 %s 失败（已清理临时文件）: %w (stderr: %s)", bin, err, strings.TrimSpace(stderr))
	}

	size, sum, err := hashFile(partPath)
	if err != nil {
		_ = os.Remove(partPath)
		return 0, "", fmt.Errorf("校验临时镜像 %s SHA-256 失败: %w", partPath, err)
	}
	if err := os.Rename(partPath, targetPath); err != nil {
		_ = os.Remove(partPath)
		return 0, "", fmt.Errorf("原子替换目标镜像 %s 失败: %w", targetPath, err)
	}
	_ = osadapter.WriteFileAtomic(targetPath+".sha256", []byte(sum+"\n"), 0o644)
	return size, sum, nil
}

func (m *DiskMigrator) runVzdumpExtractAndConvert(ctx context.Context, srcPath, extractDir, partPath, targetPath string) (int64, string, error) {
	if err := os.MkdirAll(extractDir, 0o755); err != nil {
		return 0, "", err
	}
	defer os.RemoveAll(extractDir)

	vmaInput := srcPath
	if strings.HasSuffix(strings.ToLower(srcPath), ".zst") {
		vmaOut := filepath.Join(extractDir, "archive.vma")
		cmdCtx, cancel := context.WithTimeout(ctx, m.commandTimeout)
		_, stderr, err := m.runner(cmdCtx, "zstd", "-d", "-f", srcPath, "-o", vmaOut)
		cancel()
		if err != nil {
			_ = os.Remove(partPath)
			return 0, "", fmt.Errorf("解压 vzdump .zst 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
		}
		vmaInput = vmaOut
	}

	vmaDest := filepath.Join(extractDir, "unpacked")
	cmdCtx, cancel := context.WithTimeout(ctx, m.commandTimeout)
	_, stderr, err := m.runner(cmdCtx, "vma", "extract", vmaInput, vmaDest)
	cancel()
	if err != nil {
		_ = os.Remove(partPath)
		return 0, "", fmt.Errorf("执行 vma extract 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}

	rawDisk := filepath.Join(vmaDest, "disk-drive-scsi0.raw")
	if entries, rErr := os.ReadDir(vmaDest); rErr == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".raw") {
				rawDisk = filepath.Join(vmaDest, e.Name())
				break
			}
		}
	}

	return m.runConvertToPart(ctx, partPath, targetPath, "qemu-img", "convert", "-f", "raw", "-O", "qcow2", rawDisk, partPath)
}

func hashFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
