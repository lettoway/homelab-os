package openwrtbuilder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

func TestDockerHostPrecheckAndCgroupArgs(t *testing.T) {
	root := t.TempDir()
	host := NewDockerBuildHost(root)
	host.SetLookPath(func(file string) (string, error) { return "/usr/bin/docker", nil })
	host.SetHostStatsFunc(func(string) (float64, float64, int, error) { return 80.5, 16.0, 8, nil })
	host.SetRunner(func(ctx context.Context, name string, args ...string) (string, string, error) {
		if len(args) >= 1 && args[0] == "info" {
			return "26.1.5\n", "", nil
		}
		if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
			return "sha256:abc\n", "", nil
		}
		return "", "", nil
	})

	pre := host.Precheck(context.Background(), false)
	if !pre.Passed || !pre.DockerAvailable || !pre.BuilderImageReady || pre.RecommendedJobs != 8 || pre.BuilderUID != 1000 {
		t.Fatalf("宿主预检结果不符合预期: %+v", pre)
	}

	args := host.BuildDockerRunArgs("test-ctn", DefaultBuilderImageName, "echo hello", 4, 8)
	joined := strings.Join(args, " ")
	for _, must := range []string{"--cpus=4", "--memory=8g", "--blkio-weight=200", root + ":" + DefaultContainerWorkDir} {
		if !strings.Contains(joined, must) {
			t.Fatalf("docker run 参数缺少 %q: %s", must, joined)
		}
	}
	df := GenerateBuilderDockerfile("", "", 1000, 1000)
	if strings.Contains(df, "python3-distutils") || !strings.Contains(df, "FROM ubuntu:24.04") {
		t.Fatalf("Dockerfile 应基于 ubuntu:24.04 且剔除 python3-distutils:\n%s", df)
	}
}

func TestWhitelistRedlineProtectionAndInitScript(t *testing.T) {
	wl := DefaultWhitelistConfig()
	if len(wl.RedlineLocked) != 12 || wl.ActiveTheme != DefaultActiveThemePackage {
		t.Fatalf("默认白名单异常: redline=%d theme=%s", len(wl.RedlineLocked), wl.ActiveTheme)
	}

	// 试图移除第一层红线包必须报错并列出违规包名
	_, err := ValidateAndApplyWhitelistUpdate(wl, WhitelistUpdateRequest{
		RedlineLocked: []string{"base-files"},
	})
	if !errors.Is(err, ErrProtectedPackageRemoval) || !strings.Contains(err.Error(), "tailscale") {
		t.Fatalf("移除红线包必须返回 ErrProtectedPackageRemoval 并列出包名，实际: %v", err)
	}

	// 99-homelab-init：@dropbear[0]、空格分隔 DNS、不硬编码现网 IP、密码脱敏 <REDACTED>
	script, _, err := BuildFirstBootInitScript(FirstBootInitConfig{
		LanIP:               "192.168.10.2",
		Netmask:             "255.255.255.0",
		Gateway:             "192.168.10.1",
		DNS:                 "223.5.5.5 119.29.29.29",
		DisableLanDHCP:      true,
		InitialRootPassword: "PlainPassword!999",
	}, true)
	if err != nil {
		t.Fatalf("BuildFirstBootInitScript 失败: %v", err)
	}
	if strings.Contains(script, "PlainPassword!999") || !strings.Contains(script, "<REDACTED>") {
		t.Fatalf("预览脚本未正确脱敏密码:\n%s", script)
	}
	if !strings.Contains(script, "dropbear.@dropbear[0].PasswordAuth='on'") || !strings.Contains(script, "uci -q delete dropbear.@dropbear[0].Interface") {
		t.Fatalf("缺少 @dropbear[0] 基线指令:\n%s", script)
	}
	if _, _, err := BuildFirstBootInitScript(FirstBootInitConfig{DNS: "223.5.5.5 bad-ip"}, true); err == nil {
		t.Fatalf("非法 DNS 应返回校验错误")
	}
}

func TestCleanDLCacheAndSelfHealAndKernelBuiltinDiff(t *testing.T) {
	dlDir := t.TempDir()
	smallFile := filepath.Join(dlDir, "corrupt-part.tar.xz")
	normalFile := filepath.Join(dlDir, "linux-6.12.tar.xz")
	subDir := filepath.Join(dlDir, "subdir")
	_ = os.MkdirAll(subDir, 0o755)
	subSmall := filepath.Join(subDir, "nested-small.tmp")

	_ = os.WriteFile(smallFile, []byte("tiny"), 0o644)
	_ = os.WriteFile(normalFile, make([]byte, 2048), 0o644)
	_ = os.WriteFile(subSmall, []byte("keep"), 0o644)

	matched, _, err := CleanDLCacheTopLevelSmallFiles(dlDir, false)
	if err != nil || len(matched) != 1 || matched[0] != "corrupt-part.tar.xz" {
		t.Fatalf("dl/ 清理应仅删除顶层 <1KB 文件，实际 matched=%v err=%v", matched, err)
	}
	if _, err := os.Stat(normalFile); err != nil {
		t.Fatalf("正常 >=1KB 缓存包不得被删除")
	}
	if _, err := os.Stat(subSmall); err != nil {
		t.Fatalf("子目录内文件不得被删除（严格 -maxdepth 1）")
	}

	// 三轮自愈：错误指纹重复熔断 & 核心白名单包不取消勾选
	seen := make(map[string]struct{})
	d1 := DecideSelfHeal(1, "ERROR: package/feeds/packages/tailscale failed to build", seen, StaticProtectedCorePackages)
	if !d1.ShouldRetry || d1.OffendingPackage != "tailscale" {
		t.Fatalf("第 1 轮红线包失败应尝试更新 feed 重试而非剔除: %+v", d1)
	}
	dDup := DecideSelfHeal(2, "ERROR: package/feeds/packages/tailscale failed to build", seen, StaticProtectedCorePackages)
	if dDup.ShouldRetry {
		t.Fatalf("重复错误指纹必须立即熔断: %+v", dDup)
	}

	// 两级 Diff：.manifest 不含 kmod-virtio-* 但 .config 含 x86_64 + 内核内置符号时不得误报 Blocked
	manifest := "base-files - 1\ngrub2 - 1\npartx-utils - 1\ne2fsprogs - 1\nkmod-e1000e - 1\nkmod-igb - 1\nkmod-r8169 - 1\ntailscale - 1\nkmod-tun - 1\n"
	dotCfg := "CONFIG_TARGET_x86_64=y\nCONFIG_VIRTIO_SUPPORT=y\n"
	kcfg := "CONFIG_VIRTIO_BLK=y\nCONFIG_VIRTIO_NET=y\nCONFIG_SCSI_VIRTIO=y\nCONFIG_CRYPTO_AES_NI_INTEL=y\n"
	initOK, _, _ := BuildFirstBootInitScript(FirstBootInitConfig{DisableLanDHCP: true}, true)

	rep := EvaluatePostBuild(
		&LiveRouterBaseline{PackageManager: "opkg", FirewallFramework: "fw3/iptables", KernelVersion: "5.15.100"},
		manifest, dotCfg, kcfg, initOK, HardRedlinePackages, FirstBootInitConfig{DisableLanDHCP: true},
		"squashfs-combined-efi.img.gz", "/tmp/openwrt-x86-64-generic-squashfs-combined-efi.img.gz",
		16*1024*1024, 64*1024*1024, "abc123",
	)
	if rep.Level == DiffLevelBlocked {
		t.Fatalf("x86/64 内核内置驱动已满足时不得误报 Blocked: %+v", rep.HardBlockedViolations)
	}
	if len(rep.KernelBuiltinSatisfied) < 3 {
		t.Fatalf("应识别出内置 virtio 驱动，实际: %v", rep.KernelBuiltinSatisfied)
	}
	md := RenderSanitizedMarkdownReport(rep)
	if !strings.Contains(md, "Homelab OS OpenWrt") {
		t.Fatalf("Markdown 报告格式异常:\n%s", md)
	}
}

func TestRingLogCapacityJSONLRotationAndRedaction(t *testing.T) {
	logsDir := t.TempDir()
	// 预先放置一个 10 天前的过期日志，验证自动轮转清理
	oldLog := filepath.Join(logsDir, "openwrt-builder-2020-01-01.jsonl")
	_ = os.WriteFile(oldLog, []byte("old\n"), 0o600)

	ring := NewRingLogBuffer(logsDir, 5000)
	if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
		t.Fatalf("超过 7 天的旧 JSONL 日志应被自动清理")
	}

	for i := 0; i < 5100; i++ {
		ring.Append("INFO", "compile", "job-1", fmt.Sprintf("step=%d Authorization: Bearer secret-%d password=pw-%d", i, i, i))
	}
	if ring.Count() != 5000 {
		t.Fatalf("环形缓冲应保持 5000 行上限，实际 %d", ring.Count())
	}
	tail := ring.Tail(200)
	if len(tail) != 200 {
		t.Fatalf("Tail(200) 应返回 200 条，实际 %d", len(tail))
	}
	if strings.Contains(tail[len(tail)-1].Message, "secret-5099") || strings.Contains(tail[len(tail)-1].Message, "pw-5099") {
		t.Fatalf("日志写入前未脱敏: %s", tail[len(tail)-1].Message)
	}
}

type mockSSHSess struct {
	fp            string
	cmdResponses  map[string]string
	fileBytes     []byte
	cleanedRemote bool
}

func (m *mockSSHSess) HostKeyFingerprint() string { return m.fp }
func (m *mockSSHSess) Close() error               { return nil }
func (m *mockSSHSess) RunCommand(_ context.Context, cmd string) (string, string, error) {
	if strings.HasPrefix(cmd, "rm -f ") {
		m.cleanedRemote = true
		return "", "", nil
	}
	for k, v := range m.cmdResponses {
		if strings.Contains(cmd, k) {
			return v, "", nil
		}
	}
	return "", "", nil
}
func (m *mockSSHSess) ReadRemoteFile(_ context.Context, _ string, _ int64) ([]byte, error) {
	return m.fileBytes, nil
}

func TestLiveRouterProbeBackupAndHostKeyGuard(t *testing.T) {
	// 1. 默认 port=22 & username=root，越界 port 报错
	norm, err := ValidateAndNormalizeLiveSSHRequest(LiveSSHRequest{Host: "192.168.5.3"})
	if err != nil || norm.Port != 22 || norm.Username != "root" {
		t.Fatalf("SSH 默认参数补齐失败: %+v err=%v", norm, err)
	}
	if _, err := ValidateAndNormalizeLiveSSHRequest(LiveSSHRequest{Host: "192.168.5.3", Port: 70000}); err == nil {
		t.Fatalf("越界端口 70000 必须报错")
	}

	// 2. dry-run 零外连
	dialCalled := false
	resDry, err := ProbeLiveRouter(context.Background(), LiveSSHRequest{Host: "192.168.5.3", Secret: "top-secret"}, true, func(context.Context, LiveSSHRequest, []byte) (SSHSession, error) {
		dialCalled = true
		return nil, nil
	})
	if err != nil || dialCalled || !resDry.DryRun {
		t.Fatalf("dry-run 下绝不允许发起 SSH 外连: dialCalled=%v err=%v", dialCalled, err)
	}

	// 3. 主机指纹不匹配在握手阶段返回 HostKeyMismatchError
	_, err = ProbeLiveRouter(context.Background(), LiveSSHRequest{
		Host:              "192.168.5.3",
		Secret:            "top-secret",
		ExpectedHostKeyFP: "SHA256:expected",
	}, false, func(context.Context, LiveSSHRequest, []byte) (SSHSession, error) {
		return nil, &HostKeyMismatchError{Expected: "SHA256:expected", Actual: "SHA256:actual-real"}
	})
	var fpErr *HostKeyMismatchError
	if !errors.As(err, &fpErr) || fpErr.Actual != "SHA256:actual-real" {
		t.Fatalf("指纹不匹配应返回 HostKeyMismatchError 及实际指纹，实际: %v", err)
	}

	// 4. 备份检查 /etc/sysupgrade.conf（含 /etc/config/frpc & /etc/config/frps）、SHA-256 与远端 rm -f 清理
	backupData := []byte("MOCK-SYSUPGRADE-TAR-GZ-CONTENT")
	wantSum := sha256.Sum256(backupData)
	sess := &mockSSHSess{
		fp: "SHA256:ok-fp",
		cmdResponses: map[string]string{
			"cat /etc/sysupgrade.conf": "/etc/openclash/\n/etc/tailscale/\n/etc/frp/\n",
			"sysupgrade -b":            "",
		},
		fileBytes: backupData,
	}
	bkDir := t.TempDir()
	bkRes, err := BackupLiveRouter(context.Background(), LiveSSHRequest{Host: "192.168.5.3", Secret: "pw"}, bkDir, false, func(context.Context, LiveSSHRequest, []byte) (SSHSession, error) {
		return sess, nil
	})
	if err != nil {
		t.Fatalf("BackupLiveRouter 失败: %v", err)
	}
	if !sess.cleanedRemote {
		t.Fatalf("备份完成后必须执行远端 rm -f 清理临时文件")
	}
	if bkRes.SHA256 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("备份 SHA-256 校验不匹配: got=%s", bkRes.SHA256)
	}
	if len(bkRes.Warnings) == 0 || !strings.Contains(bkRes.Warnings[0], "/etc/config/frpc") || !strings.Contains(bkRes.Warnings[0], "/etc/config/frps") {
		t.Fatalf("缺失 /etc/config/frpc 与 /etc/config/frps 必须写入 warnings: %v", bkRes.Warnings)
	}
	if _, err := os.Stat(bkRes.BackupFilePath + ".sha256"); err != nil {
		t.Fatalf("应生成备份 sidecar .sha256: %v", err)
	}
	_ = time.Now()
}

func TestArchiveBuildArtifactsSidecarParsingAndStageTimings(t *testing.T) {
	// 1. ParseSHA256Sidecar：同时兼容纯 64 位 hex 与 GNU sha256sum 标准格式，拒绝空/非法内容
	validHex := strings.Repeat("a", 64)
	gotBare, err := ParseSHA256Sidecar(validHex + "\n")
	if err != nil || gotBare != validHex {
		t.Fatalf("纯 64 位 hex 解析失败: got=%q err=%v", gotBare, err)
	}
	gotGNU, err := ParseSHA256Sidecar(strings.ToUpper(validHex) + "  openwrt-x86-64-generic-squashfs-combined.img.gz\n")
	if err != nil || gotGNU != validHex {
		t.Fatalf("GNU sha256sum 格式解析失败: got=%q err=%v", gotGNU, err)
	}
	for _, bad := range []string{"", "   \n", "not-a-hex", strings.Repeat("z", 64) + "  file.img.gz"} {
		if _, err := ParseSHA256Sidecar(bad); err == nil {
			t.Fatalf("非法 sidecar 内容 %q 应返回错误", bad)
		}
	}

	// 2. 模拟 real 模式编译完成：src/bin/targets/x86/64/ 自动归档、生成 SHA256SUMS 与 *.sha256、记录 5 阶段真实耗时并持久化 history.json（剥离密码）
	root := t.TempDir()
	svc := NewService(root, osadapter.ModeReal)
	svc.Host().SetLookPath(func(string) (string, error) { return "/usr/bin/docker", nil })
	svc.Host().SetHostStatsFunc(func(string) (float64, float64, int, error) { return 80.0, 16.0, 8, nil })

	imgBytes := []byte("MOCK-SEABIOS-IMAGE-GZ-PAYLOAD")
	imgSum := sha256.Sum256(imgBytes)
	imgHex := hex.EncodeToString(imgSum[:])
	manBytes := []byte("base-files - 1\ntailscale - 1.76\n")
	manSum := sha256.Sum256(manBytes)
	manHex := hex.EncodeToString(manSum[:])

	svc.Host().SetRunner(func(ctx context.Context, name string, args ...string) (string, string, error) {
		if len(args) >= 1 && args[0] == "info" {
			return "26.1.5\n", "", nil
		}
		if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
			return "sha256:builder\n", "", nil
		}
		// 模拟容器编译产出写入 src/bin/targets/x86/64/
		targetDir := filepath.Join(root, "src", "bin", "targets", "x86", "64")
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return "", "", err
		}
		_ = os.WriteFile(filepath.Join(targetDir, "openwrt-x86-64-generic-squashfs-combined.img.gz"), imgBytes, 0o644)
		_ = os.WriteFile(filepath.Join(targetDir, "openwrt-x86-64-generic.manifest"), manBytes, 0o644)
		now := time.Now().UTC().Unix()
		stdout := fmt.Sprintf("__HOMELAB_STAGE__:prepare:%d\n__HOMELAB_STAGE__:feeds:%d\n__HOMELAB_STAGE__:compile:%d\n__HOMELAB_STAGE__:package:%d\n",
			now-12, now-9, now-3, now)
		return stdout, "", nil
	})

	job, async, err := svc.StartBuild(context.Background(), BuildRequest{
		RepoURL:    "https://github.com/coolsnowwolf/lede.git",
		Branch:     "master",
		TargetArch: "x86/64",
		BootTarget: "seabios",
		CPUCores:   2,
		MemoryGiB:  4,
		InitConfig: FirstBootInitConfig{
			LanIP:               "192.168.199.1",
			DisableLanDHCP:      true,
			InitialRootPassword: "SecretStageTiming!999",
		},
	})
	if err != nil || !async {
		t.Fatalf("real 模式启动构建失败: async=%v err=%v", async, err)
	}

	// 等待异步编译完成
	deadline := time.Now().Add(5 * time.Second)
	var doneJob *BuildJobRecord
	for time.Now().Before(deadline) {
		st := svc.Status(context.Background())
		if st.ActiveJob == nil && st.LatestJob != nil && st.LatestJob.ID == job.ID && st.LatestJob.Status == "SUCCEEDED" {
			doneJob = st.LatestJob
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if doneJob == nil {
		t.Fatalf("等待异步构建完成超时")
	}

	// 验证自动归档文件、SHA256SUMS、GNU 格式 .sha256 sidecar 与 Artifacts 回填
	artDir := filepath.Join(root, "artifacts", job.ID)
	sumsRaw, err := os.ReadFile(filepath.Join(artDir, "SHA256SUMS"))
	if err != nil {
		t.Fatalf("缺少自动生成的 SHA256SUMS: %v", err)
	}
	if !strings.Contains(string(sumsRaw), imgHex+"  openwrt-x86-64-generic-squashfs-combined.img.gz") ||
		!strings.Contains(string(sumsRaw), manHex+"  openwrt-x86-64-generic.manifest") {
		t.Fatalf("SHA256SUMS 内容不符合预期:\n%s", string(sumsRaw))
	}
	sidecarRaw, err := os.ReadFile(filepath.Join(artDir, "openwrt-x86-64-generic-squashfs-combined.img.gz.sha256"))
	if err != nil || strings.TrimSpace(string(sidecarRaw)) != imgHex+"  openwrt-x86-64-generic-squashfs-combined.img.gz" {
		t.Fatalf("sidecar 格式应为 GNU sha256sum 标准格式: err=%v raw=%q", err, string(sidecarRaw))
	}
	if len(doneJob.Artifacts) != 2 {
		t.Fatalf("应回填 2 条 ArtifactRecord，实际 %d: %+v", len(doneJob.Artifacts), doneJob.Artifacts)
	}
	for _, a := range doneJob.Artifacts {
		if a.VerifyStatus != "MATCH" || a.ExpectedSHA256 == "" || a.ActualSHA256 != a.ExpectedSHA256 {
			t.Fatalf("产物校验字段未正确回填: %+v", a)
		}
		if strings.HasSuffix(a.Name, ".img.gz") && !a.Importable {
			t.Fatalf(".img.gz 产物应标记 importable=true: %+v", a)
		}
		if strings.HasSuffix(a.Name, ".manifest") && a.Importable {
			t.Fatalf(".manifest 产物应标记 importable=false: %+v", a)
		}
	}

	// 验证 GNU 格式 sidecar 能直接通过 VerifyBuilderArtifactForImport
	imp, err := svc.VerifyBuilderArtifactForImport(BuilderImportRequest{
		Source:         "builder",
		BuilderJobID:   job.ID,
		ArtifactName:   "openwrt-x86-64-generic-squashfs-combined.img.gz",
		ExpectedSHA256: imgHex,
		BIOSMode:       "seabios",
		ExpectedFormat: "img.gz",
	})
	if err != nil || imp.Status != "READY_FOR_DEPLOY" || !imp.VerifiedMatch {
		t.Fatalf("GNU 格式 sidecar 导入校验应通过，实际 imp=%+v err=%v", imp, err)
	}

	// 验证 5 阶段 started_at / finished_at / duration_sec (>=1) 已持久化至 history.json 且不含明文密码
	histRaw, err := os.ReadFile(filepath.Join(root, "profiles", "history.json"))
	if err != nil {
		t.Fatalf("读取 history.json 失败: %v", err)
	}
	if strings.Contains(string(histRaw), "SecretStageTiming!999") {
		t.Fatalf("history.json 严禁包含明文密码")
	}
	var hist []BuildJobRecord
	if err := json.Unmarshal(histRaw, &hist); err != nil || len(hist) == 0 {
		t.Fatalf("反序列化 history.json 失败: err=%v", err)
	}
	for _, st := range hist[0].Stages {
		if st.Status != "done" || st.StartedAt == "" || st.FinishedAt == "" || st.DurationSec < 1 {
			t.Fatalf("阶段 %s 未记录完整起止时间与非 0 耗时: %+v", st.Name, st)
		}
	}
}
