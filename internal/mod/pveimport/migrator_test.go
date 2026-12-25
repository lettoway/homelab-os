package pveimport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

func TestColdMigrationLocalStreamCopySHA256AndNoOverwrite(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	srcImg := filepath.Join(srcDir, "vm-102-disk-0.qcow2")
	payload := []byte("MOCK-QCOW2-IMAGE-DATA-1234567890")
	if err := os.WriteFile(srcImg, payload, 0o644); err != nil {
		t.Fatalf("写入测试源镜像失败: %v", err)
	}
	wantSumBytes := sha256.Sum256(payload)
	wantSum := hex.EncodeToString(wantSumBytes[:])

	conf := "name: sample-local\ncores: 2\nmemory: 1024\nscsi0: local:102/vm-102-disk-0.qcow2\n"
	mig := NewDiskMigrator()
	mig.SetFreeSpace(func(string) (uint64, error) { return 10 * 1024 * 1024 * 1024, nil })

	res, err := mig.ExecuteColdMigration(context.Background(), osadapter.NewMockAdapter(), DiskMigrationRequest{
		ConfRaw:         conf,
		TargetDir:       dstDir,
		SourceOverrides: map[string]string{"scsi0": srcImg},
		DryRun:          false,
	}, nil, nil)
	if err != nil {
		t.Fatalf("local 后端搬运失败: %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].SHA256 != wantSum {
		t.Fatalf("SHA-256 校验结果不符合预期: %+v want=%s", res.Items, wantSum)
	}
	if _, err := os.Stat(res.Items[0].TargetPath + ".sha256"); err != nil {
		t.Fatalf("应生成 sidecar .sha256 文件: %v", err)
	}
	if _, err := os.Stat(res.Items[0].TempPartPath); !os.IsNotExist(err) {
		t.Fatalf("原子 rename 后不得残留 .part 文件")
	}

	// 再次执行必须拒绝静默覆盖已有目标镜像
	_, err = mig.ExecuteColdMigration(context.Background(), osadapter.NewMockAdapter(), DiskMigrationRequest{
		ConfRaw:         conf,
		TargetDir:       dstDir,
		SourceOverrides: map[string]string{"scsi0": srcImg},
		DryRun:          false,
	}, nil, nil)
	if !errors.Is(err, ErrTargetExists) {
		t.Fatalf("目标镜像已存在时应返回 ErrTargetExists，实际: %v", err)
	}
}

func TestColdMigrationLVMZFSAndVzdumpGuardsAndPartCleanup(t *testing.T) {
	dstDir := t.TempDir()
	lvmConf := "name: lvm-vm\ncores: 2\nmemory: 1024\nvirtio0: local-lvm:vm-102-disk-0\n"
	vzdumpConf := "name: vzdump-vm\ncores: 2\nmemory: 1024\nscsi0: vzdump:vzdump-qemu-102.vma.zst\n"

	// 1. 缺依赖（qemu-img / vma / zstd 缺失）返回明确 ErrToolUnavailable 而不崩溃
	migNoTool := NewDiskMigrator()
	migNoTool.SetLookPath(func(file string) (string, error) { return "", errors.New("not found") })
	migNoTool.SetFreeSpace(func(string) (uint64, error) { return 10 << 30, nil })

	if _, err := migNoTool.ExecuteColdMigration(context.Background(), osadapter.NewMockAdapter(), DiskMigrationRequest{
		ConfRaw:   lvmConf,
		TargetDir: dstDir,
		DryRun:    false,
	}, nil, nil); !errors.Is(err, ErrToolUnavailable) {
		t.Fatalf("缺少 qemu-img 应返回 ErrToolUnavailable，实际: %v", err)
	}
	if _, err := migNoTool.ExecuteColdMigration(context.Background(), osadapter.NewMockAdapter(), DiskMigrationRequest{
		ConfRaw:   vzdumpConf,
		TargetDir: dstDir,
		DryRun:    false,
	}, nil, nil); !errors.Is(err, ErrToolUnavailable) {
		t.Fatalf("缺少 zstd/vma/qemu-img 应返回 ErrToolUnavailable，实际: %v", err)
	}

	// 2. 目标空间不足返回 ErrInsufficientSpace
	migLowSpace := NewDiskMigrator()
	migLowSpace.SetLookPath(func(file string) (string, error) { return "/usr/bin/" + file, nil })
	migLowSpace.SetFreeSpace(func(string) (uint64, error) { return 1024, nil })
	if _, err := migLowSpace.ExecuteColdMigration(context.Background(), osadapter.NewMockAdapter(), DiskMigrationRequest{
		ConfRaw:   lvmConf,
		TargetDir: dstDir,
		DryRun:    false,
	}, nil, nil); !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("空间不足应返回 ErrInsufficientSpace，实际: %v", err)
	}

	// 3. qemu-img 失败时自动清理 .part 临时文件
	migFail := NewDiskMigrator()
	migFail.SetLookPath(func(file string) (string, error) { return "/usr/bin/" + file, nil })
	migFail.SetFreeSpace(func(string) (uint64, error) { return 10 << 30, nil })
	var capturedPart string
	migFail.SetRunner(func(ctx context.Context, name string, args ...string) (string, string, error) {
		capturedPart = args[len(args)-1]
		_ = os.WriteFile(capturedPart, []byte("partial-data"), 0o644)
		return "", "simulated io error", errors.New("exit status 1")
	})
	if _, err := migFail.ExecuteColdMigration(context.Background(), osadapter.NewMockAdapter(), DiskMigrationRequest{
		ConfRaw:   lvmConf,
		TargetDir: dstDir,
		DryRun:    false,
	}, nil, nil); err == nil {
		t.Fatalf("预期 qemu-img 失败返回错误")
	}
	if capturedPart == "" {
		t.Fatalf("未记录临时 .part 路径")
	}
	if _, err := os.Stat(capturedPart); !os.IsNotExist(err) {
		t.Fatalf("转换失败后必须自动清理 .part 文件: %s", capturedPart)
	}

	// 4. hostpci0 冲突阻断（复用 mgmt_guard.go fail-closed）
	conflictConf := "name: blocked-vm\ncores: 2\nmemory: 1024\nhostpci0: 0000:06:12.0\nvirtio0: local-lvm:vm-102-disk-0\n"
	res, err := migNoTool.ExecuteColdMigration(context.Background(), osadapter.NewMockAdapter(), DiskMigrationRequest{
		ConfRaw:   conflictConf,
		TargetDir: dstDir,
		DryRun:    true,
	}, nil, nil)
	if !errors.Is(err, ErrMigrationBlocked) || res == nil || !res.Blocked {
		t.Fatalf("存在管理口冲突时必须返回 ErrMigrationBlocked，实际 res=%+v err=%v", res, err)
	}
	if !strings.Contains(strings.Join(res.BlockingReasons, " "), "安全红线拦截") {
		t.Fatalf("缺少阻断原因: %+v", res.BlockingReasons)
	}
}
