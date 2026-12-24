//go:build unix

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// listenUnixSocket 在 Unix/Linux 平台上创建并监听指定路径的 Unix Domain Socket，权限锁定为 0660。
func listenUnixSocket(socketPath string) (net.Listener, func(), error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, nil, fmt.Errorf("创建 Unix Socket 目录 %s 失败: %w", dir, err)
	}
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("清理旧 Unix Socket %s 失败: %w", socketPath, err)
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, nil, fmt.Errorf("监听 Unix Socket %s 失败: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, nil, fmt.Errorf("设置 Unix Socket %s 权限 0660 失败: %w", socketPath, err)
	}

	cleanup := func() {
		_ = os.Remove(socketPath)
	}
	return ln, cleanup, nil
}
