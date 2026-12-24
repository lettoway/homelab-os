package osadapter

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	stdpath "path"
	"sort"
	"strings"
	"sync"
	"time"
)

// RecordedCommand 记录一次通过 MockAdapter 调用的命令。
type RecordedCommand struct {
	Name string
	Args []string
}

// CommandResult 定义 MockAdapter 对特定命令的预设返回结果。
type CommandResult struct {
	Stdout string
	Stderr string
	Err    error
}

// mockFileInfo 实现 os.FileInfo，用于 MockAdapter.Stat 返回内存节点信息。
type mockFileInfo struct {
	name    string
	size    int64
	mode    fs.FileMode
	modTime time.Time
	isDir   bool
}

func (fi mockFileInfo) Name() string       { return fi.name }
func (fi mockFileInfo) Size() int64        { return fi.size }
func (fi mockFileInfo) Mode() fs.FileMode  { return fi.mode }
func (fi mockFileInfo) ModTime() time.Time { return fi.modTime }
func (fi mockFileInfo) IsDir() bool        { return fi.isDir }
func (fi mockFileInfo) Sys() any           { return nil }

// MockAdapter 是纯内存文件系统与命令记录器，用于单元测试与无特权演练。
// 支持按路径或命令名注入模拟错误，并支持内存软链接映射表。
type MockAdapter struct {
	mu               sync.RWMutex
	files            map[string][]byte
	Symlinks         map[string]string
	dirs             map[string][]string
	recordedCommands []RecordedCommand
	commandResults   map[string]CommandResult
	writeErrors      map[string]error
	readErrors       map[string]error
	readDirErrors    map[string]error
	readLinkErrors   map[string]error
	removeErrors     map[string]error
	copyErrors       map[string]error
	dryRun           bool
}

// NewMockAdapter 创建并初始化一个 MockAdapter 实例。
func NewMockAdapter() *MockAdapter {
	return &MockAdapter{
		files:          make(map[string][]byte),
		Symlinks:       make(map[string]string),
		dirs:           make(map[string][]string),
		commandResults: make(map[string]CommandResult),
		writeErrors:    make(map[string]error),
		readErrors:     make(map[string]error),
		readDirErrors:  make(map[string]error),
		readLinkErrors: make(map[string]error),
		removeErrors:   make(map[string]error),
		copyErrors:     make(map[string]error),
	}
}

// normalizeMockPath 统一将路径转换为正斜杠形式，确保 Windows 与 Linux 测试中 /sys/... 路径行为一致。
func normalizeMockPath(p string) string {
	slash := strings.ReplaceAll(p, "\\", "/")
	return stdpath.Clean(slash)
}

// SetDryRun 设置 MockAdapter 的 DryRun 标记。
func (m *MockAdapter) SetDryRun(dryRun bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dryRun = dryRun
}

// SetSymlink 在内存软链接映射表中设置一条软链接。
func (m *MockAdapter) SetSymlink(linkPath, target string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Symlinks[normalizeMockPath(linkPath)] = target
}

// SetDir 显式设置某个目录的子项列表（即使目录为空也可标记其存在）。
func (m *MockAdapter) SetDir(dirPath string, entries []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]string, len(entries))
	copy(cp, entries)
	m.dirs[normalizeMockPath(dirPath)] = cp
}

// InjectCommandResult 为指定命令名注入预设返回值或错误。
func (m *MockAdapter) InjectCommandResult(name string, res CommandResult) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.commandResults[name] = res
}

// ClearCommandResult 清除指定命令名的注入结果。
func (m *MockAdapter) ClearCommandResult(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.commandResults, name)
}

// InjectWriteError 为指定路径注入写入错误。
func (m *MockAdapter) InjectWriteError(path string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writeErrors[normalizeMockPath(path)] = err
}

// InjectReadError 为指定路径注入读取错误。
func (m *MockAdapter) InjectReadError(path string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readErrors[normalizeMockPath(path)] = err
}

// InjectReadDirError 为指定目录注入读取错误。
func (m *MockAdapter) InjectReadDirError(path string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readDirErrors[normalizeMockPath(path)] = err
}

// InjectReadLinkError 为指定软链接路径注入读取错误。
func (m *MockAdapter) InjectReadLinkError(path string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readLinkErrors[normalizeMockPath(path)] = err
}

// InjectRemoveError 为指定路径注入删除错误。
func (m *MockAdapter) InjectRemoveError(path string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeErrors[normalizeMockPath(path)] = err
}

// InjectCopyError 为指定目标路径注入拷贝错误。
func (m *MockAdapter) InjectCopyError(dst string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.copyErrors[normalizeMockPath(dst)] = err
}

// RecordedCommands 返回已记录命令的副本。
func (m *MockAdapter) RecordedCommands() []RecordedCommand {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]RecordedCommand, len(m.recordedCommands))
	for i, cmd := range m.recordedCommands {
		argsCopy := make([]string, len(cmd.Args))
		copy(argsCopy, cmd.Args)
		out[i] = RecordedCommand{Name: cmd.Name, Args: argsCopy}
	}
	return out
}

// ResetRecordedCommands 清空命令记录。
func (m *MockAdapter) ResetRecordedCommands() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordedCommands = nil
}

// RunCommand 记录命令调用并返回注入的结果（若未注入则默认成功）。
func (m *MockAdapter) RunCommand(ctx context.Context, name string, args ...string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}

	m.mu.Lock()
	argsCopy := make([]string, len(args))
	copy(argsCopy, args)
	m.recordedCommands = append(m.recordedCommands, RecordedCommand{
		Name: name,
		Args: argsCopy,
	})
	res, ok := m.commandResults[name]
	m.mu.Unlock()

	if ok {
		return res.Stdout, res.Stderr, res.Err
	}
	return "", "", nil
}

// WriteFileAtomic 在内存文件系统中原子写入文件。
func (m *MockAdapter) WriteFileAtomic(path string, data []byte, _ os.FileMode) error {
	clean := normalizeMockPath(path)
	m.mu.Lock()
	defer m.mu.Unlock()

	if err, exists := m.writeErrors[clean]; exists && err != nil {
		return err
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	m.files[clean] = cp
	return nil
}

// ReadFile 从内存文件系统读取文件。
func (m *MockAdapter) ReadFile(path string) ([]byte, error) {
	clean := normalizeMockPath(path)
	m.mu.RLock()
	defer m.mu.RUnlock()

	if err, exists := m.readErrors[clean]; exists && err != nil {
		return nil, err
	}
	data, ok := m.files[clean]
	if !ok {
		return nil, fmt.Errorf("内存文件不存在 %s: %w", clean, os.ErrNotExist)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	return cp, nil
}

// ReadDir 返回内存文件系统中指定目录下的直接子项名称列表（已去重排序）。
func (m *MockAdapter) ReadDir(path string) ([]string, error) {
	clean := normalizeMockPath(path)
	m.mu.RLock()
	defer m.mu.RUnlock()

	if err, exists := m.readDirErrors[clean]; exists && err != nil {
		return nil, err
	}

	found := false
	entrySet := make(map[string]struct{})

	if explicit, ok := m.dirs[clean]; ok {
		found = true
		for _, name := range explicit {
			entrySet[name] = struct{}{}
		}
	}

	prefix := clean
	if prefix != "/" {
		prefix += "/"
	}

	collectFrom := func(k string) {
		if !strings.HasPrefix(k, prefix) || k == clean {
			return
		}
		rest := strings.TrimPrefix(k, prefix)
		if rest == "" {
			return
		}
		found = true
		seg := rest
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			seg = rest[:idx]
		}
		if seg != "" {
			entrySet[seg] = struct{}{}
		}
	}

	for k := range m.files {
		collectFrom(k)
	}
	for k := range m.Symlinks {
		collectFrom(k)
	}
	for k := range m.dirs {
		collectFrom(k)
	}

	if !found {
		return nil, fmt.Errorf("内存目录不存在 %s: %w", clean, os.ErrNotExist)
	}

	out := make([]string, 0, len(entrySet))
	for name := range entrySet {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// ReadLink 从内存软链接映射表读取链接目标。
func (m *MockAdapter) ReadLink(path string) (string, error) {
	clean := normalizeMockPath(path)
	m.mu.RLock()
	defer m.mu.RUnlock()

	if err, exists := m.readLinkErrors[clean]; exists && err != nil {
		return "", err
	}
	target, ok := m.Symlinks[clean]
	if !ok {
		return "", fmt.Errorf("内存软链接不存在 %s: %w", clean, os.ErrNotExist)
	}
	return target, nil
}

// Stat 返回内存文件系统节点的元信息。
func (m *MockAdapter) Stat(path string) (os.FileInfo, error) {
	clean := normalizeMockPath(path)
	m.mu.RLock()
	defer m.mu.RUnlock()

	if data, ok := m.files[clean]; ok {
		return mockFileInfo{
			name:    stdpath.Base(clean),
			size:    int64(len(data)),
			mode:    0o644,
			modTime: time.Now(),
		}, nil
	}
	if target, ok := m.Symlinks[clean]; ok {
		return mockFileInfo{
			name:    stdpath.Base(clean),
			size:    int64(len(target)),
			mode:    fs.ModeSymlink | 0o777,
			modTime: time.Now(),
		}, nil
	}
	if _, ok := m.dirs[clean]; ok {
		return mockFileInfo{
			name:    stdpath.Base(clean),
			mode:    fs.ModeDir | 0o755,
			modTime: time.Now(),
			isDir:   true,
		}, nil
	}

	prefix := clean
	if prefix != "/" {
		prefix += "/"
	}
	for k := range m.files {
		if strings.HasPrefix(k, prefix) {
			return mockFileInfo{name: stdpath.Base(clean), mode: fs.ModeDir | 0o755, modTime: time.Now(), isDir: true}, nil
		}
	}
	for k := range m.Symlinks {
		if strings.HasPrefix(k, prefix) {
			return mockFileInfo{name: stdpath.Base(clean), mode: fs.ModeDir | 0o755, modTime: time.Now(), isDir: true}, nil
		}
	}
	return nil, fmt.Errorf("内存路径不存在 %s: %w", clean, os.ErrNotExist)
}

// RemoveFile 从内存文件系统删除文件。
func (m *MockAdapter) RemoveFile(path string) error {
	clean := normalizeMockPath(path)
	m.mu.Lock()
	defer m.mu.Unlock()

	if err, exists := m.removeErrors[clean]; exists && err != nil {
		return err
	}
	if _, ok := m.files[clean]; !ok {
		return fmt.Errorf("内存文件不存在 %s: %w", clean, os.ErrNotExist)
	}
	delete(m.files, clean)
	return nil
}

// CopySnapshot 在内存文件系统中拷贝文件。
func (m *MockAdapter) CopySnapshot(src, dst string) error {
	cleanSrc := normalizeMockPath(src)
	cleanDst := normalizeMockPath(dst)

	m.mu.Lock()
	defer m.mu.Unlock()

	if err, exists := m.copyErrors[cleanDst]; exists && err != nil {
		return err
	}
	data, ok := m.files[cleanSrc]
	if !ok {
		return fmt.Errorf("源内存文件不存在 %s: %w", cleanSrc, os.ErrNotExist)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	m.files[cleanDst] = cp
	return nil
}

// IsDryRun 返回是否为 DryRun 模式。
func (m *MockAdapter) IsDryRun() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.dryRun
}
