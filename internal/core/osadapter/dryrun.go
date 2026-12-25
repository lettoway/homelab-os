package osadapter

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// AuditEntry 表示 DryRunAdapter 拦截并记录的一条审计日志条目。
type AuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Summary   string    `json:"summary"`
}

// DryRunAdapter 是只读/模拟模式宿主机适配器。
// 所有宿主机写操作与命令执行都会被拦截，仅输出结构化审计日志与拟执行摘要，绝不修改真实宿主机。
type DryRunAdapter struct {
	logger  *slog.Logger
	mu      sync.Mutex
	entries []AuditEntry
}

// NewDryRunAdapter 创建 DryRunAdapter；若 logger 为 nil 则使用 slog.Default()。
func NewDryRunAdapter(logger *slog.Logger) *DryRunAdapter {
	if logger == nil {
		logger = slog.Default()
	}
	return &DryRunAdapter{
		logger: logger,
	}
}

func (d *DryRunAdapter) record(action, target, summary string) {
	entry := AuditEntry{
		Timestamp: time.Now().UTC(),
		Action:    action,
		Target:    target,
		Summary:   summary,
	}
	d.mu.Lock()
	d.entries = append(d.entries, entry)
	d.mu.Unlock()

	d.logger.Info("dry-run 拦截宿主机操作",
		slog.String("action", action),
		slog.String("target", target),
		slog.String("summary", summary),
	)
}

// AuditEntries 返回当前记录的所有审计条目副本。
func (d *DryRunAdapter) AuditEntries() []AuditEntry {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]AuditEntry, len(d.entries))
	copy(out, d.entries)
	return out
}

// isReadOnlyProbeCommand 判断是否为严格白名单内的只读硬件/网络探测命令。
// 严格执行白名单 + 子命令/参数校验并过滤 shell 元字符，严禁放行任何写操作、格式化、分区或状态变更命令。
func isReadOnlyProbeCommand(name string, args []string) bool {
	for _, a := range args {
		if strings.ContainsAny(a, ";|&`$><\r\n") {
			return false
		}
	}
	switch name {
	case "lsblk":
		return true
	case "lspci":
		for _, a := range args {
			if strings.HasPrefix(a, "-H") || strings.HasPrefix(a, "-A") {
				return false
			}
		}
		return true
	case "findmnt":
		for _, a := range args {
			if a == "--poll" || a == "-w" {
				return false
			}
		}
		return true
	case "ip":
		// 仅允许只读查询：ip [-o|-4|-6|-j|-br]... (addr|address|route|link) show [...]
		idx := 0
		for idx < len(args) && strings.HasPrefix(args[idx], "-") {
			switch args[idx] {
			case "-o", "-4", "-6", "-j", "-br", "-brief", "--json", "--oneline":
				idx++
			default:
				return false
			}
		}
		if idx+1 >= len(args) {
			return false
		}
		obj := args[idx]
		action := args[idx+1]
		if (obj == "addr" || obj == "address" || obj == "route" || obj == "link") && (action == "show" || action == "list") {
			return true
		}
		return false
	default:
		return false
	}
}

// RunCommand 拦截写操作与变更命令并输出拟执行摘要；对严格白名单内的只读探测命令（如 lsblk）允许真实执行。
func (d *DryRunAdapter) RunCommand(ctx context.Context, name string, args ...string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	cmdLine := strings.TrimSpace(name + " " + strings.Join(args, " "))
	if isReadOnlyProbeCommand(name, args) {
		d.record("run_readonly_command", name, fmt.Sprintf("[DRY-RUN] 只读放行探测命令: %s", cmdLine))
		cmd := exec.CommandContext(ctx, name, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	summary := fmt.Sprintf("[DRY-RUN] 拟执行命令: %s", cmdLine)
	d.record("run_command", name, summary)
	return summary, "", nil
}

// WriteFileAtomic 拦截文件写入并输出拟写入摘要。
func (d *DryRunAdapter) WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	summary := fmt.Sprintf("[DRY-RUN] 拟原子写入文件 %s (%d 字节, 权限 %#o)", path, len(data), perm)
	d.record("write_file_atomic", path, summary)
	return nil
}

// ReadFile 允许只读方式读取宿主机文件。
func (d *DryRunAdapter) ReadFile(path string) ([]byte, error) {
	d.record("read_file", path, fmt.Sprintf("[DRY-RUN] 只读读取文件 %s", path))
	return os.ReadFile(path)
}

// ReadDir 允许只读方式列出宿主机目录项名称。
func (d *DryRunAdapter) ReadDir(path string) ([]string, error) {
	d.record("read_dir", path, fmt.Sprintf("[DRY-RUN] 只读列出目录 %s", path))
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

// ReadLink 允许只读方式解析宿主机符号链接目标。
func (d *DryRunAdapter) ReadLink(path string) (string, error) {
	d.record("read_link", path, fmt.Sprintf("[DRY-RUN] 只读解析软链接 %s", path))
	return os.Readlink(path)
}

// Stat 允许只读方式获取宿主机文件元信息。
func (d *DryRunAdapter) Stat(path string) (os.FileInfo, error) {
	d.record("stat", path, fmt.Sprintf("[DRY-RUN] 只读获取元信息 %s", path))
	return os.Stat(path)
}

// RemoveFile 拦截文件删除并输出拟删除摘要。
func (d *DryRunAdapter) RemoveFile(path string) error {
	summary := fmt.Sprintf("[DRY-RUN] 拟删除文件 %s", path)
	d.record("remove_file", path, summary)
	return nil
}

// CopySnapshot 拦截快照拷贝并输出拟拷贝摘要。
func (d *DryRunAdapter) CopySnapshot(src, dst string) error {
	summary := fmt.Sprintf("[DRY-RUN] 拟拷贝快照 %s -> %s", src, dst)
	d.record("copy_snapshot", dst, summary)
	return nil
}

// IsDryRun 始终返回 true。
func (d *DryRunAdapter) IsDryRun() bool {
	return true
}
