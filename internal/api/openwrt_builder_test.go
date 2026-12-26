package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/openwrtbuilder"
)

func newBuilderTestServer(t *testing.T, mode osadapter.AdapterMode) (*Server, *openwrtbuilder.Service, string) {
	t.Helper()
	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}
	mock := osadapter.NewMockAdapter()
	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        mock,
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}
	builderRoot := filepath.Join(stateDir, "openwrt-builder")
	svc := openwrtbuilder.NewService(builderRoot, mode)
	srv := NewServerWithOptions(ServerOptions{
		TxManager:      mgr,
		Adapter:        mock,
		AdapterMode:    mode,
		DryRun:         mode == osadapter.ModeDryRun,
		OpenWrtBuilder: svc,
	})
	return srv, svc, builderRoot
}

func TestOpenWrtBuilderParamValidationAndDryRunFlow(t *testing.T) {
	srv, _, builderRoot := newBuilderTestServer(t, osadapter.ModeDryRun)
	h := srv.Handler()

	// 1. 非法 repo_url / '-' 开头 branch & target_arch 返回 400
	for _, body := range []string{
		`{"repo_url":"file:///etc/passwd","branch":"master","target_arch":"x86/64"}`,
		`{"repo_url":"https://github.com/openwrt/openwrt.git","branch":"-evil","target_arch":"x86/64"}`,
		`{"repo_url":"https://github.com/openwrt/openwrt.git","branch":"master","target_arch":"-x86"}`,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/build", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法入参 %s 应返回 400，实际 %d: %s", body, rec.Code, rec.Body.String())
		}
	}

	// 2. PUT /whitelist 试图移除红线核心包返回 400
	recWL := httptest.NewRecorder()
	h.ServeHTTP(recWL, httptest.NewRequest(http.MethodPut, "/api/v1/openwrt/builder/whitelist", strings.NewReader(`{"redline_locked":["base-files"],"user_locked":[]}`)))
	if recWL.Code != http.StatusBadRequest {
		t.Fatalf("移除红线包应返回 400，实际 %d: %s", recWL.Code, recWL.Body.String())
	}

	// 3. dry-run /build 返回 200 OK，并确认历史文件已剥离 initial_root_password
	recBld := httptest.NewRecorder()
	buildReq := `{"repo_url":"https://github.com/coolsnowwolf/lede.git","branch":"master","target_arch":"x86/64","boot_target":"uefi","init_config":{"lan_ip":"192.168.10.2","dns":"223.5.5.5","disable_lan_dhcp":true,"initial_root_password":"MustNotPersist!123"}}`
	h.ServeHTTP(recBld, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/build", strings.NewReader(buildReq)))
	if recBld.Code != http.StatusOK {
		t.Fatalf("dry-run /build 应返回 200，实际 %d: %s", recBld.Code, recBld.Body.String())
	}
	var job openwrtbuilder.BuildJobRecord
	_ = json.Unmarshal(recBld.Body.Bytes(), &job)
	histRaw, err := os.ReadFile(filepath.Join(builderRoot, "profiles", "history.json"))
	if err != nil || strings.Contains(string(histRaw), "MustNotPersist!123") {
		t.Fatalf("历史记录落盘前必须剥离 initial_root_password: err=%v raw=%s", err, string(histRaw))
	}

	// 4. /logs 历史快照返回 is_snapshot=true，未知 job_id 返回 404
	recLog := httptest.NewRecorder()
	h.ServeHTTP(recLog, httptest.NewRequest(http.MethodGet, "/api/v1/openwrt/builder/logs?job_id="+job.ID+"&tail=200", nil))
	if recLog.Code != http.StatusOK || !strings.Contains(recLog.Body.String(), `"is_snapshot":true`) {
		t.Fatalf("历史日志查询异常: code=%d body=%s", recLog.Code, recLog.Body.String())
	}
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/api/v1/openwrt/builder/logs?job_id=nonexistent-id", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("未知 job_id 查日志应返回 404，实际 %d", rec404.Code)
	}

	// 5. /cancel 未知 job_id 返回 404，已终态任务幂等返回 200
	recC404 := httptest.NewRecorder()
	h.ServeHTTP(recC404, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/cancel", strings.NewReader(`{"job_id":"no-such-job"}`)))
	if recC404.Code != http.StatusNotFound {
		t.Fatalf("未知 job_id 取消应返回 404，实际 %d", recC404.Code)
	}
	recC200 := httptest.NewRecorder()
	h.ServeHTTP(recC200, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/cancel", strings.NewReader(`{"job_id":"`+job.ID+`"}`)))
	if recC200.Code != http.StatusOK {
		t.Fatalf("已终态任务取消应幂等返回 200，实际 %d", recC200.Code)
	}

	// 6. 离线基线导入 /baseline/import
	recBase := httptest.NewRecorder()
	h.ServeHTTP(recBase, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/baseline/import", strings.NewReader(`{"format":"manifest","content":"base-files - 1\ntailscale - 1.76\n"}`)))
	if recBase.Code != http.StatusOK || !strings.Contains(recBase.Body.String(), `"package_count":2`) {
		t.Fatalf("离线基线导入失败: %d %s", recBase.Code, recBase.Body.String())
	}
}

func TestOpenWrtBuilderRealModeStatusCodesAndGuards(t *testing.T) {
	srv, svc, _ := newBuilderTestServer(t, osadapter.ModeReal)
	h := srv.Handler()

	// 1. 缺 docker 返回 503 + docker_available: false
	svc.Host().SetLookPath(func(string) (string, error) { return "", errors.New("not found") })
	rec503 := httptest.NewRecorder()
	h.ServeHTTP(rec503, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/build", strings.NewReader(`{"boot_target":"uefi"}`)))
	if rec503.Code != http.StatusServiceUnavailable || !strings.Contains(rec503.Body.String(), `"docker_available":false`) {
		t.Fatalf("缺 docker 应返回 503 且 docker_available=false，实际 %d: %s", rec503.Code, rec503.Body.String())
	}

	// 2. 高负载（CPU>75%）未传 confirm_high_load 返回 400
	svc.Host().SetLookPath(func(string) (string, error) { return "/usr/bin/docker", nil })
	svc.Host().SetHostStatsFunc(func(string) (float64, float64, int, error) { return 80, 16, 4, nil })
	blockCh := make(chan struct{})
	svc.Host().SetRunner(func(ctx context.Context, name string, args ...string) (string, string, error) {
		if len(args) > 0 && (args[0] == "info" || args[0] == "image") {
			return "ok\n", "", nil
		}
		if len(args) > 0 && args[0] == "run" {
			select {
			case <-blockCh:
				return "done", "", nil
			case <-ctx.Done():
				return "", "", ctx.Err()
			}
		}
		return "", "", nil
	})

	recHigh := httptest.NewRecorder()
	h.ServeHTTP(recHigh, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/build", strings.NewReader(`{"cpu_cores":4,"memory_gib":4,"boot_target":"uefi"}`)))
	if recHigh.Code != http.StatusBadRequest {
		t.Fatalf("高负载未确认应返回 400，实际 %d: %s", recHigh.Code, recHigh.Body.String())
	}

	// 3. 确认高负载后 real 模式异步受理返回 202 Accepted
	rec202 := httptest.NewRecorder()
	h.ServeHTTP(rec202, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/build", strings.NewReader(`{"cpu_cores":4,"memory_gib":4,"boot_target":"uefi","confirm_high_load":true}`)))
	if rec202.Code != http.StatusAccepted {
		t.Fatalf("real 模式 /build 应返回 202，实际 %d: %s", rec202.Code, rec202.Body.String())
	}

	// 4. 队列占用期间并发 /build 与 /cache/clean 均返回 409 Conflict
	rec409Build := httptest.NewRecorder()
	h.ServeHTTP(rec409Build, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/build", strings.NewReader(`{"cpu_cores":1,"memory_gib":2,"boot_target":"uefi"}`)))
	if rec409Build.Code != http.StatusConflict {
		t.Fatalf("并发 /build 应返回 409，实际 %d", rec409Build.Code)
	}
	rec409Clean := httptest.NewRecorder()
	h.ServeHTTP(rec409Clean, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/cache/clean", strings.NewReader(`{"dry_run":false,"confirm_top_level_only":true}`)))
	if rec409Clean.Code != http.StatusConflict {
		t.Fatalf("运行中触发 /cache/clean 应返回 409，实际 %d", rec409Clean.Code)
	}

	// 释放并等待任务结束，验证未传 confirm_top_level_only 返回 400
	close(blockCh)
	time.Sleep(50 * time.Millisecond)
	recClean400 := httptest.NewRecorder()
	h.ServeHTTP(recClean400, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/cache/clean", strings.NewReader(`{"dry_run":false,"confirm_top_level_only":false}`)))
	if recClean400.Code != http.StatusBadRequest {
		t.Fatalf("real 模式清理未确认应返回 400，实际 %d: %s", recClean400.Code, recClean400.Body.String())
	}

	// 5. /live/probe 主机指纹不匹配返回 403
	svc.SetSSHDialer(func(context.Context, openwrtbuilder.LiveSSHRequest, []byte) (openwrtbuilder.SSHSession, error) {
		return nil, &openwrtbuilder.HostKeyMismatchError{Expected: "SHA256:exp", Actual: "SHA256:got"}
	})
	recFP := httptest.NewRecorder()
	h.ServeHTTP(recFP, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/live/probe", strings.NewReader(`{"host":"192.168.5.3","secret":"pw","expected_host_key_fp":"SHA256:exp"}`)))
	if recFP.Code != http.StatusForbidden || !strings.Contains(recFP.Body.String(), "SHA256:got") {
		t.Fatalf("SSH 指纹不匹配应返回 403 并附实际指纹，实际 %d: %s", recFP.Code, recFP.Body.String())
	}
}

func TestBuilderImportBridgeAndSwapGate(t *testing.T) {
	srv, svc, builderRoot := newBuilderTestServer(t, osadapter.ModeReal)
	h := srv.Handler()

	jobDir := filepath.Join(builderRoot, "artifacts", "job-100")
	_ = os.MkdirAll(jobDir, 0o755)
	imgBytes := []byte("FAKE-OPENWRT-IMG-GZ-PAYLOAD")
	sum := sha256.Sum256(imgBytes)
	sumHex := hex.EncodeToString(sum[:])
	imgPath := filepath.Join(jobDir, "openwrt-x86-64-generic-squashfs-combined-efi.img.gz")
	_ = os.WriteFile(imgPath, imgBytes, 0o644)
	_ = os.WriteFile(imgPath+".sha256", []byte(sumHex+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(jobDir, "openwrt.manifest"), []byte("base-files - 1\n"), 0o644)

	// 1. 路径穿越返回 403
	recEsc := httptest.NewRecorder()
	h.ServeHTTP(recEsc, httptest.NewRequest(http.MethodPost, "/api/v1/compute/openwrt/import", strings.NewReader(`{"source":"builder","builder_job_id":"job-100","artifact_name":"../secret.img.gz","expected_sha256":"`+sumHex+`"}`)))
	if recEsc.Code != http.StatusForbidden {
		t.Fatalf("路径穿越应返回 403，实际 %d", recEsc.Code)
	}

	// 2. 拒绝导入 .manifest 返回 400
	recMan := httptest.NewRecorder()
	h.ServeHTTP(recMan, httptest.NewRequest(http.MethodPost, "/api/v1/compute/openwrt/import", strings.NewReader(`{"source":"builder","builder_job_id":"job-100","artifact_name":"openwrt.manifest","expected_sha256":"`+sumHex+`"}`)))
	if recMan.Code != http.StatusBadRequest {
		t.Fatalf("导入 .manifest 应返回 400，实际 %d", recMan.Code)
	}

	// 3. 哈希不符返回 400
	recBadHash := httptest.NewRecorder()
	h.ServeHTTP(recBadHash, httptest.NewRequest(http.MethodPost, "/api/v1/compute/openwrt/import", strings.NewReader(`{"source":"builder","builder_job_id":"job-100","artifact_name":"openwrt-x86-64-generic-squashfs-combined-efi.img.gz","expected_sha256":"000000"}`)))
	if recBadHash.Code != http.StatusBadRequest {
		t.Fatalf("哈希不符应返回 400，实际 %d", recBadHash.Code)
	}

	// 4. 正常导入返回 200 READY_FOR_DEPLOY
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, httptest.NewRequest(http.MethodPost, "/api/v1/compute/openwrt/import", strings.NewReader(`{"source":"builder","builder_job_id":"job-100","artifact_name":"openwrt-x86-64-generic-squashfs-combined-efi.img.gz","expected_sha256":"`+sumHex+`","bios_mode":"ovmf","expected_format":"img.gz"}`)))
	if recOK.Code != http.StatusOK || !strings.Contains(recOK.Body.String(), `"status":"READY_FOR_DEPLOY"`) {
		t.Fatalf("正常 builder->import 应返回 200 READY_FOR_DEPLOY，实际 %d: %s", recOK.Code, recOK.Body.String())
	}
	var impResp openwrtbuilder.BuilderImportVerifiedResult
	_ = json.Unmarshal(recOK.Body.Bytes(), &impResp)

	// 5. /swap 门禁：Blocked -> 403；Warning 未确认 -> 409；探针失败自动回滚
	svc.SetLatestReport(&openwrtbuilder.FirmwareDiffReport{Level: openwrtbuilder.DiffLevelBlocked, HardBlockedViolations: []string{"缺失 tailscale"}})
	recBlk := httptest.NewRecorder()
	h.ServeHTTP(recBlk, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/swap", strings.NewReader(`{"vm_name":"openwrt","import_id":"`+impResp.ImportID+`"}`)))
	if recBlk.Code != http.StatusForbidden {
		t.Fatalf("Blocked 门禁换盘应返回 403，实际 %d", recBlk.Code)
	}

	svc.SetLatestReport(&openwrtbuilder.FirmwareDiffReport{Level: openwrtbuilder.DiffLevelWarning, Summary: "缺少业务包"})
	recWarn := httptest.NewRecorder()
	h.ServeHTTP(recWarn, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/swap", strings.NewReader(`{"vm_name":"openwrt","import_id":"`+impResp.ImportID+`","acknowledge_warnings":false}`)))
	if recWarn.Code != http.StatusConflict {
		t.Fatalf("Warning 未确认换盘应返回 409，实际 %d", recWarn.Code)
	}

	// 非 qcow2 磁盘备份 + 探针失败自动回滚
	rawDisk := filepath.Join(t.TempDir(), "openwrt.img")
	_ = os.WriteFile(rawDisk, []byte("ORIG-OPENWRT-IMAGE"), 0o644)
	svc.SetVMDiskPathFunc(func(string) string { return rawDisk })
	svc.SetSwapProbe(func(context.Context, string) error { return errors.New("gateway unreachable") })
	recRb := httptest.NewRecorder()
	h.ServeHTTP(recRb, httptest.NewRequest(http.MethodPost, "/api/v1/openwrt/builder/swap", strings.NewReader(`{"vm_name":"openwrt","import_id":"`+impResp.ImportID+`","acknowledge_warnings":true}`)))
	if recRb.Code != http.StatusBadGateway || !strings.Contains(recRb.Body.String(), `"rolled_back":true`) {
		t.Fatalf("探针失败应触发自动回滚并返回 502，实际 %d: %s", recRb.Code, recRb.Body.String())
	}

	// 6. sidecar 兼容校验：GNU sha256sum 格式返回 200；空文件或非法 hex 返回 400
	if err := os.WriteFile(imgPath+".sha256", []byte(sumHex+"  openwrt-x86-64-generic-squashfs-combined-efi.img.gz\n"), 0o644); err != nil {
		t.Fatalf("写入 GNU sidecar 失败: %v", err)
	}
	recGNU := httptest.NewRecorder()
	h.ServeHTTP(recGNU, httptest.NewRequest(http.MethodPost, "/api/v1/compute/openwrt/import", strings.NewReader(`{"source":"builder","builder_job_id":"job-100","artifact_name":"openwrt-x86-64-generic-squashfs-combined-efi.img.gz","expected_sha256":"`+sumHex+`","bios_mode":"ovmf","expected_format":"img.gz"}`)))
	if recGNU.Code != http.StatusOK || !strings.Contains(recGNU.Body.String(), `"status":"READY_FOR_DEPLOY"`) {
		t.Fatalf("GNU 格式 sidecar 应返回 200 READY_FOR_DEPLOY，实际 %d: %s", recGNU.Code, recGNU.Body.String())
	}

	for _, badSidecar := range []string{"", "invalid-short-hash  file.img.gz\n"} {
		_ = os.WriteFile(imgPath+".sha256", []byte(badSidecar), 0o644)
		recBad := httptest.NewRecorder()
		h.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/v1/compute/openwrt/import", strings.NewReader(`{"source":"builder","builder_job_id":"job-100","artifact_name":"openwrt-x86-64-generic-squashfs-combined-efi.img.gz","expected_sha256":"`+sumHex+`","bios_mode":"ovmf","expected_format":"img.gz"}`)))
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("非法 sidecar %q 应返回 400，实际 %d: %s", badSidecar, recBad.Code, recBad.Body.String())
		}
	}
}
