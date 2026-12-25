package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

func execDirectRunner(ctx context.Context, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func main() {
	var (
		targetDisk  = flag.String("target-disk", "", "目标安装磁盘（必填，如 /dev/sdb 或 /dev/disk/by-id/...）")
		confirmWipe = flag.String("confirm-wipe", "", "真实安装二次确认（非 --dry-run 时必须与 --target-disk 完全一致）")
		dryRun      = flag.Bool("dry-run", true, "默认开启预览模式（仅输出分区布局、拟执行命令与 fstab，不修改磁盘）")
		efiMiB      = flag.Int("efi-mib", DefaultEFISizeMiB, "EFI 分区大小（MiB，默认 512）")
		rootGiB     = flag.Int("root-gib", DefaultRootSizeGiB, "可写根分区大小（GiB，默认 20，剩余空间全部分配给 /var/lib/homelab-os）")
		jsonOutput  = flag.Bool("json", false, "以 JSON 格式输出安装计划")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	probeAdapter := osadapter.NewDryRunAdapter(logger)
	ctx := context.Background()

	inv, err := ProbeInventoryForInstall(ctx, probeAdapter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 探测宿主机磁盘失败: %v\n", err)
		os.Exit(1)
	}

	plan, err := BuildInstallPlan(InstallOptions{
		TargetDisk:  *targetDisk,
		ConfirmWipe: *confirmWipe,
		DryRun:      *dryRun,
		EFISizeMiB:  *efiMiB,
		RootSizeGiB: *rootGiB,
	}, inv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 安装预检未通过: %v\n", err)
		os.Exit(1)
	}

	fstab, err := ExecuteInstall(ctx, plan, execDirectRunner)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 执行安装失败: %v\n", err)
		os.Exit(1)
	}

	if *jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"plan":  plan,
			"fstab": fstab,
		})
		return
	}

	modeLabel := "DRY-RUN 预览"
	if !plan.DryRun {
		modeLabel = "REAL 真实执行完成"
	}
	fmt.Printf("=== Homelab OS 最小化安装器（方案 A · %s）===\n", modeLabel)
	fmt.Printf("目标磁盘: %s (基础盘: %s)\n", plan.TargetDisk, plan.BaseDisk)
	fmt.Println("\n[GPT 分区规划]")
	for _, p := range plan.Partitions {
		fmt.Printf("  #%d %-14s %-5s %8s -> %-8s 挂载: %s\n", p.Index, p.Label, p.Filesystem, p.Start, p.End, p.Mountpoint)
	}
	fmt.Println("\n[拟执行/已执行命令清单（exec.CommandContext 直调，无 sh -c）]")
	for _, c := range plan.Commands {
		fmt.Printf("  %s %v\n", c.Name, c.Args)
	}
	fmt.Println("\n[生成的 /etc/fstab（UUID/PARTUUID）]")
	fmt.Print(fstab)
}
