package osadapter

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// OSAdapter 定义宿主机执行器抽象接口。
// 所有底层命令执行与系统文件写入必须经由该接口，严禁领域模块直接调用 os/exec 或 os.WriteFile 修改系统目录。
type OSAdapter interface {
	// RunCommand 执行宿主机命令并返回标准输出、标准错误及执行错误。
	RunCommand(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)
	// WriteFileAtomic 原子写入目标文件，保证写入过程不会破坏原文件。
	WriteFileAtomic(path string, data []byte, perm os.FileMode) error
	// ReadFile 读取目标文件内容。
	ReadFile(path string) ([]byte, error)
	// ReadDir 读取目录并返回目录项名称列表（仅返回名称，便于跨平台 Mock）。
	ReadDir(path string) ([]string, error)
	// ReadLink 读取符号链接的目标路径（用于解析 Linux sysfs 中的 device/driver 等软链接）。
	ReadLink(path string) (string, error)
	// Stat 返回目标路径的文件元信息。
	Stat(path string) (os.FileInfo, error)
	// RemoveFile 删除目标文件。
	RemoveFile(path string) error
	// CopySnapshot 将源文件原子拷贝到目标路径。
	CopySnapshot(src, dst string) error
	// IsDryRun 返回当前适配器是否处于模拟/只读模式。
	IsDryRun() bool
}

// WriteFileAtomic 跨平台原子写文件实现：
// 1. 在目标文件同目录创建临时文件；
// 2. 写入全部字节并调用 file.Sync()；
// 3. 检查 file.Close() 返回错误；
// 4. 调用 os.Rename 原子替换目标文件；
// 5. 在 Unix 平台下对父目录执行 fsync，Windows 平台跳过目录 fsync；
// 6. 替换前任意步骤失败时自动清理临时文件，不破坏原文件。
func WriteFileAtomic(path string, data []byte, perm os.FileMode) (retErr error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("创建父目录 %s 失败: %w", dir, err)
	}

	tmpFile, err := os.CreateTemp(dir, ".homelab-tmp-*")
	if err != nil {
		return fmt.Errorf("在目录 %s 创建临时文件失败: %w", dir, err)
	}
	tmpPath := tmpFile.Name()

	// 仅在尚未成功 Rename 前清理临时文件
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("写入临时文件 %s 失败: %w", tmpPath, err)
	}

	if perm != 0 {
		if err := tmpFile.Chmod(perm); err != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("设置临时文件权限失败: %w", err)
		}
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("刷新临时文件到磁盘失败: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("原子替换目标文件 %s 失败: %w", path, err)
	}
	cleanup = false

	if err := syncDir(dir); err != nil {
		return fmt.Errorf("同步父目录 %s 元数据失败: %w", dir, err)
	}
	return nil
}

// CopyFileAtomic 读取源文件并通过 WriteFileAtomic 原子写入到目标路径。
func CopyFileAtomic(src, dst string, perm os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("读取源文件 %s 失败: %w", src, err)
	}
	return WriteFileAtomic(dst, data, perm)
}
