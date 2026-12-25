package osadapter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFileAtomic(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "nested", "state.yaml")

	if err := WriteFileAtomic(target, []byte("revision: 1\n"), 0o644); err != nil {
		t.Fatalf("首次原子写入失败: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读取目标文件失败: %v", err)
	}
	if string(got) != "revision: 1\n" {
		t.Fatalf("写入内容不匹配: got=%q", string(got))
	}

	// 覆盖写入，验证原子替换且不残留临时文件
	if err := WriteFileAtomic(target, []byte("revision: 2\n"), 0o644); err != nil {
		t.Fatalf("覆盖原子写入失败: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil {
		t.Fatalf("读取覆盖后的目标文件失败: %v", err)
	}
	if string(got) != "revision: 2\n" {
		t.Fatalf("覆盖内容不匹配: got=%q", string(got))
	}

	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatalf("读取父目录失败: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".homelab-tmp-") {
			t.Fatalf("检测到未清理的临时文件: %s", entry.Name())
		}
	}
}

func TestMockAdapter(t *testing.T) {
	m := NewMockAdapter()

	if err := m.WriteFileAtomic("/etc/homelab/test.conf", []byte("hello"), 0o644); err != nil {
		t.Fatalf("MockAdapter 写入失败: %v", err)
	}
	data, err := m.ReadFile("/etc/homelab/test.conf")
	if err != nil || string(data) != "hello" {
		t.Fatalf("MockAdapter 读取异常: data=%q err=%v", string(data), err)
	}
	if err := m.CopySnapshot("/etc/homelab/test.conf", "/etc/homelab/test.bak"); err != nil {
		t.Fatalf("MockAdapter 拷贝失败: %v", err)
	}

	// 注入写错误
	wantWriteErr := errors.New("模拟磁盘满")
	m.InjectWriteError("/etc/homelab/fail.conf", wantWriteErr)
	if err := m.WriteFileAtomic("/etc/homelab/fail.conf", []byte("x"), 0o644); !errors.Is(err, wantWriteErr) {
		t.Fatalf("预期注入写错误 %v，实际 %v", wantWriteErr, err)
	}

	// 注入命令错误并校验命令记录
	wantCmdErr := errors.New("exit status 1")
	m.InjectCommandResult("ip", CommandResult{Stderr: "RTNETLINK answers: Operation not permitted", Err: wantCmdErr})
	_, stderr, err := m.RunCommand(context.Background(), "ip", "link", "show")
	if !errors.Is(err, wantCmdErr) {
		t.Fatalf("预期注入命令错误 %v，实际 %v", wantCmdErr, err)
	}
	if stderr == "" {
		t.Fatalf("预期返回注入的 stderr")
	}
	cmds := m.RecordedCommands()
	if len(cmds) != 1 || cmds[0].Name != "ip" || len(cmds[0].Args) != 2 {
		t.Fatalf("命令记录异常: %+v", cmds)
	}

	// 验证 ReadDir / ReadLink / Stat
	m.SetSymlink("/sys/class/net/enp1s0/device", "../../../0000:01:00.0")
	m.SetSymlink("/sys/class/net/enp1s0/device/driver", "../../../../bus/pci/drivers/igc")
	_ = m.WriteFileAtomic("/sys/class/net/enp1s0/address", []byte("52:54:00:12:34:01\n"), 0o644)

	entries, err := m.ReadDir("/sys/class/net")
	if err != nil || len(entries) != 1 || entries[0] != "enp1s0" {
		t.Fatalf("MockAdapter ReadDir 异常: entries=%v err=%v", entries, err)
	}
	target, err := m.ReadLink("/sys/class/net/enp1s0/device")
	if err != nil || target != "../../../0000:01:00.0" {
		t.Fatalf("MockAdapter ReadLink 异常: target=%q err=%v", target, err)
	}
	fi, err := m.Stat("/sys/class/net/enp1s0/address")
	if err != nil || fi.IsDir() || fi.Size() == 0 {
		t.Fatalf("MockAdapter Stat 异常: fi=%v err=%v", fi, err)
	}
}

func TestDryRunAdapter(t *testing.T) {
	d := NewDryRunAdapter(nil)
	if !d.IsDryRun() {
		t.Fatalf("DryRunAdapter.IsDryRun() 必须返回 true")
	}

	nonExistent := filepath.Join(t.TempDir(), "should-not-be-created.txt")
	if err := d.WriteFileAtomic(nonExistent, []byte("test"), 0o644); err != nil {
		t.Fatalf("DryRunAdapter 写拦截不应报错: %v", err)
	}
	if _, err := os.Stat(nonExistent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("DryRunAdapter 不得创建真实宿主机文件")
	}

	stdout, _, err := d.RunCommand(context.Background(), "nft", "-f", "/etc/nftables.conf")
	if err != nil {
		t.Fatalf("DryRunAdapter 命令拦截不应报错: %v", err)
	}
	if !strings.Contains(stdout, "[DRY-RUN]") {
		t.Fatalf("预期输出包含 [DRY-RUN] 摘要，实际: %q", stdout)
	}
	if len(d.AuditEntries()) < 2 {
		t.Fatalf("预期至少记录 2 条审计条目，实际 %d", len(d.AuditEntries()))
	}

	// 验证只读白名单仅放行严格受限的只读探测命令，严禁放行写/格式化/分区/越权子命令
	if !isReadOnlyProbeCommand("lsblk", []string{"-J", "-o", "NAME,PATH"}) {
		t.Fatalf("lsblk 应属于只读探测白名单")
	}
	if !isReadOnlyProbeCommand("ip", []string{"-o", "-4", "addr", "show"}) {
		t.Fatalf("ip -o -4 addr show 应属于只读探测白名单")
	}
	if !isReadOnlyProbeCommand("ip", []string{"route", "show", "default"}) {
		t.Fatalf("ip route show default 应属于只读探测白名单")
	}
	if !isReadOnlyProbeCommand("lspci", []string{"-D", "-nn"}) {
		t.Fatalf("lspci -D -nn 应属于只读探测白名单")
	}
	if !isReadOnlyProbeCommand("findmnt", []string{"-J", "-o", "TARGET,SOURCE"}) {
		t.Fatalf("findmnt -J 应属于只读探测白名单")
	}
	// 越权与写命令拦截
	blockedCases := []struct {
		name string
		args []string
	}{
		{"ip", []string{"addr", "add", "192.168.1.1/24", "dev", "eth0"}},
		{"ip", []string{"link", "set", "eth0", "down"}},
		{"ip", []string{"route", "del", "default"}},
		{"lsblk", []string{"-J;rm -rf /"}},
		{"mkfs.ext4", []string{"/dev/sdb"}},
		{"parted", []string{"/dev/sdb", "mklabel", "gpt"}},
		{"zpool", []string{"destroy", "tank"}},
		{"nft", []string{"flush", "ruleset"}},
		{"systemctl", []string{"stop", "homelabd"}},
		{"virsh", []string{"destroy", "openwrt"}},
	}
	for _, tc := range blockedCases {
		if isReadOnlyProbeCommand(tc.name, tc.args) {
			t.Fatalf("越权/写命令 %s %v 不得通过只读探测白名单", tc.name, tc.args)
		}
	}
}

func TestParseAdapterModeAndRealAdapterGuards(t *testing.T) {
	if m, err := ParseAdapterMode("dry-run"); err != nil || m != ModeDryRun {
		t.Fatalf("dry-run 解析失败: m=%q err=%v", m, err)
	}
	if m, err := ParseAdapterMode("real"); err != nil || m != ModeReal {
		t.Fatalf("real 解析失败: m=%q err=%v", m, err)
	}
	for _, bad := range []string{"", "prod", "REAL_FORCE", "invalid"} {
		if _, err := ParseAdapterMode(bad); err == nil {
			t.Fatalf("非法 --mode %q 必须返回错误，严禁静默回退", bad)
		}
	}

	real := NewRealAdapter(nil)
	if real.IsDryRun() {
		t.Fatalf("RealAdapter.IsDryRun() 必须返回 false")
	}

	// 1. 禁止通过 sh -c 或非白名单命令执行
	if _, _, err := real.RunCommand(context.Background(), "sh", "-c", "echo pwn"); err == nil {
		t.Fatalf("RealAdapter 必须拦截 sh 命令")
	}
	if _, _, err := real.RunCommand(context.Background(), "rm", "-rf", "/"); err == nil {
		t.Fatalf("RealAdapter 必须拦截非白名单命令 rm")
	}

	// 2. 禁止写入/删除宿主机非托管 systemd-networkd 文件
	if err := real.WriteFileAtomic("/etc/systemd/network/10-host-manual.network", []byte("x"), 0o644); err == nil {
		t.Fatalf("RealAdapter 必须拦截写入非托管网络文件")
	}
	if err := real.RemoveFile("/etc/systemd/network/10-host-manual.network"); err == nil {
		t.Fatalf("RealAdapter 必须拦截删除非托管网络文件")
	}

	// 3. 受控临时目录 + 假 runner 验证正常原子写与命令直调
	tmp := t.TempDir()
	real.SetAllowedWriteRoots([]string{tmp})
	var ranName string
	real.SetCommandRunner(func(_ context.Context, name string, _ ...string) (string, string, error) {
		ranName = name
		return "ok", "", nil
	})
	if err := real.WriteFileAtomic(filepath.Join(tmp, "50-homelab-test.network"), []byte("[Match]\n"), 0o644); err != nil {
		t.Fatalf("受控目录原子写入失败: %v", err)
	}
	if out, _, err := real.RunCommand(context.Background(), "networkctl", "reload"); err != nil || out != "ok" || ranName != "networkctl" {
		t.Fatalf("受控命令调用异常: out=%q ran=%q err=%v", out, ranName, err)
	}
}
