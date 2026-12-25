package osadapter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	stdpath "path"
	"strings"
	"time"
)

// AdapterMode 定义控制面执行器的显式运行模式。
type AdapterMode string

const (
	ModeDryRun AdapterMode = "dry-run"
	ModeReal   AdapterMode = "real"

	// DefaultRealCommandTimeout 是 RealAdapter 执行外部命令的默认超时保护。
	DefaultRealCommandTimeout = 30 * time.Second
)

// ParseAdapterMode 严格校验 --mode 启动参数（仅允许 dry-run 或 real，非法值直接返回错误，严禁静默回退）。
func ParseAdapterMode(raw string) (AdapterMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(ModeDryRun):
		return ModeDryRun, nil
	case string(ModeReal):
		return ModeReal, nil
	default:
		return "", fmt.Errorf("非法的 --mode 参数 %q（仅允许 dry-run 或 real）", raw)
	}
}

// CommandRunnerFunc 定义 RealAdapter 的底层命令执行函数（生产默认 exec.CommandContext，测试可注入假 runner）。
type CommandRunnerFunc func(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)

// RealAdapter 实现显式可控的宿主机真实执行器最小子集：
// - 所有命令通过 exec.CommandContext 直调，严禁 sh -c 拼接，并强制附加超时保护；
// - 文件写入与删除受控于允许路径白名单，保护非托管 systemd-networkd 文件不被误删。
type RealAdapter struct {
	logger            *slog.Logger
	cmdTimeout        time.Duration
	runner            CommandRunnerFunc
	allowedWriteRoots []string
}

var allowedRealCommands = map[string]struct{}{
	"lsblk":      {},
	"lspci":      {},
	"findmnt":    {},
	"ip":         {},
	"networkctl": {},
	"ethtool":    {},
	"virsh":      {},
	"docker":     {},
	"systemctl":  {},
	"zpool":      {},
	"exportfs":   {},
}

// NewRealAdapter 创建带安全护栏的 RealAdapter 实例。
func NewRealAdapter(logger *slog.Logger) *RealAdapter {
	if logger == nil {
		logger = slog.Default()
	}
	return &RealAdapter{
		logger:     logger,
		cmdTimeout: DefaultRealCommandTimeout,
		runner:     defaultExecRunner,
	}
}

// SetCommandRunner 允许单元测试注入假命令 runner（不触碰真实宿主机）。
func (r *RealAdapter) SetCommandRunner(fn CommandRunnerFunc) {
	if fn != nil {
		r.runner = fn
	}
}

// SetAllowedWriteRoots 允许单元测试将受控写入白名单重定向到临时目录。
func (r *RealAdapter) SetAllowedWriteRoots(roots []string) {
	r.allowedWriteRoots = roots
}

func defaultExecRunner(ctx context.Context, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func (r *RealAdapter) isPathWriteAllowed(p string) error {
	norm := stdpath.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	if strings.Contains(norm, "..") {
		return fmt.Errorf("RealAdapter 安全拦截: 路径 %q 包含路径穿越", p)
	}

	// 保护宿主机非托管 systemd-networkd 文件
	if strings.HasPrefix(norm, "/etc/systemd/network/") {
		base := stdpath.Base(norm)
		if !strings.HasPrefix(base, "50-homelab-") {
			return fmt.Errorf("RealAdapter 安全拦截: 拒绝修改非托管网络文件 %s（仅允许 50-homelab-*）", norm)
		}
		return nil
	}

	if len(r.allowedWriteRoots) > 0 {
		for _, root := range r.allowedWriteRoots {
			nr := stdpath.Clean(strings.ReplaceAll(strings.TrimSpace(root), "\\", "/"))
			if norm == nr || strings.HasPrefix(norm, nr+"/") {
				return nil
			}
		}
		return fmt.Errorf("RealAdapter 安全拦截: 路径 %s 超出允许写入根目录", norm)
	}

	// 生产默认允许的受控写入范围
	switch {
	case strings.HasPrefix(norm, "/var/lib/homelab-os/"),
		strings.HasPrefix(norm, "/etc/systemd/system/") && strings.HasSuffix(norm, ".mount"),
		norm == "/etc/samba/smb.conf",
		norm == "/etc/exports.d/50-homelab.exports":
		return nil
	default:
		return fmt.Errorf("RealAdapter 安全拦截: 路径 %s 不在受控写入白名单内", norm)
	}
}

// RunCommand 直调受控命令（禁用 shell），并强制附加超时保护。
func (r *RealAdapter) RunCommand(ctx context.Context, name string, args ...string) (string, string, error) {
	if _, ok := allowedRealCommands[name]; !ok {
		return "", "", fmt.Errorf("RealAdapter 安全拦截: 命令 %q 不在受控白名单内", name)
	}
	for _, a := range args {
		if strings.ContainsRune(a, '\x00') {
			return "", "", errors.New("RealAdapter 安全拦截: 命令参数包含非法空字符")
		}
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancel = context.WithTimeout(ctx, r.cmdTimeout)
		defer cancel()
	}

	r.logger.Info("real-adapter 执行受控命令",
		slog.String("command", name),
		slog.Any("args", args),
	)
	return r.runner(runCtx, name, args...)
}

// WriteFileAtomic 校验路径白名单后原子写入文件。
func (r *RealAdapter) WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := r.isPathWriteAllowed(path); err != nil {
		return err
	}
	return WriteFileAtomic(path, data, perm)
}

// ReadFile 读取文件。
func (r *RealAdapter) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// ReadDir 读取目录项名称列表。
func (r *RealAdapter) ReadDir(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

// ReadLink 读取符号链接目标。
func (r *RealAdapter) ReadLink(path string) (string, error) {
	return os.Readlink(path)
}

// Stat 返回文件元信息。
func (r *RealAdapter) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

// RemoveFile 校验路径白名单后删除受控文件（绝不删除非托管网络文件）。
func (r *RealAdapter) RemoveFile(path string) error {
	if err := r.isPathWriteAllowed(path); err != nil {
		return err
	}
	return os.Remove(path)
}

// CopySnapshot 校验目标路径白名单后原子拷贝文件。
func (r *RealAdapter) CopySnapshot(src, dst string) error {
	if err := r.isPathWriteAllowed(dst); err != nil {
		return err
	}
	return CopyFileAtomic(src, dst, 0o644)
}

// IsDryRun 在 RealAdapter 中始终返回 false。
func (r *RealAdapter) IsDryRun() bool {
	return false
}
