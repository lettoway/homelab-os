//go:build windows

package osadapter

// syncDir 在 Windows 平台上跳过目录 fsync（Windows 不支持对目录句柄执行 FlushFileBuffers）。
func syncDir(_ string) error {
	return nil
}
