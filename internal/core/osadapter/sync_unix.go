//go:build unix

package osadapter

import "os"

// syncDir 在 Unix/Linux 平台上对父目录执行 fsync，确保持久化目录项重命名操作。
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
