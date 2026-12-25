package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/network"
)

func TestBearerAuthMiddleware(t *testing.T) {
	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	mock := osadapter.NewMockAdapter()
	mock.InjectCommandResult("lsblk", osadapter.CommandResult{Stdout: `{"blockdevices":[]}`})

	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        mock,
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	srv := NewServerWithOptions(ServerOptions{
		TxManager: mgr,
		Adapter:   mock,
		DryRun:    true,
		AuthToken: "super-secret-token",
	})
	handler := srv.Handler()

	// 1. GET /healthz 与 GET / 免鉴权
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz 应免鉴权返回 200，实际 %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Homelab OS") {
		t.Fatalf("GET / 应免鉴权返回内嵌 HTML 页面，实际 status=%d", rec.Code)
	}

	// 2. 无 Token 访问 /api/v1/* 返回 401
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/hardware/inventory", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("无 Token 应返回 401，实际 %d", rec.Code)
	}

	// 3. 错误 Token 返回 401
	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/hardware/inventory", nil)
	reqBad.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBad)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("错误 Token 应返回 401，实际 %d", rec.Code)
	}

	// 4. 正确 Token 返回 200
	reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/hardware/inventory", nil)
	reqOK.Header.Set("Authorization", "Bearer super-secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("正确 Token 应返回 200，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Compose 日志越界 tail 返回 400
	reqBadTail := httptest.NewRequest(http.MethodGet, "/api/v1/compute/compose/demo/logs?tail=9999", nil)
	reqBadTail.Header.Set("Authorization", "Bearer super-secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBadTail)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tail 越界应返回 400，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Phase 2 路由：/api/v1/network/preview、/api/v1/network/blink (400)、/api/v1/compute/orchestrator/status
	reqPrev := httptest.NewRequest(http.MethodGet, "/api/v1/network/preview", nil)
	reqPrev.Header.Set("Authorization", "Bearer super-secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqPrev)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "50-homelab-br-lan.netdev") {
		t.Fatalf("/api/v1/network/preview 返回异常: status=%d body=%s", rec.Code, rec.Body.String())
	}

	reqBadBlink := httptest.NewRequest(http.MethodPost, "/api/v1/network/blink", strings.NewReader(`{"iface":"enp2s0","duration_sec":31}`))
	reqBadBlink.Header.Set("Authorization", "Bearer super-secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBadBlink)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("blink 超出 30s 应返回 400，实际 %d: %s", rec.Code, rec.Body.String())
	}

	reqOrch := httptest.NewRequest(http.MethodGet, "/api/v1/compute/orchestrator/status", nil)
	reqOrch.Header.Set("Authorization", "Bearer super-secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqOrch)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"phase":"IDLE"`) {
		t.Fatalf("/api/v1/compute/orchestrator/status 返回异常: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 7. Phase 4 存储路由鉴权（无 Token 401，带 Token 200）
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/storage/pools", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("无 Token 访问 /api/v1/storage/pools 应返回 401，实际 %d", rec.Code)
	}

	reqPools := httptest.NewRequest(http.MethodGet, "/api/v1/storage/pools", nil)
	reqPools.Header.Set("Authorization", "Bearer super-secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqPools)
	if rec.Code != http.StatusOK {
		t.Fatalf("带 Token 访问 /api/v1/storage/pools 应返回 200，实际 %d: %s", rec.Code, rec.Body.String())
	}

	reqSharesPrev := httptest.NewRequest(http.MethodGet, "/api/v1/storage/shares/preview", nil)
	reqSharesPrev.Header.Set("Authorization", "Bearer super-secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqSharesPrev)
	if rec.Code != http.StatusOK {
		t.Fatalf("带 Token 访问 /api/v1/storage/shares/preview 应返回 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
}

func TestStorageWriteEndpointsBlockedInSafeMode(t *testing.T) {
	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewMockAdapter(),
		ConfirmTimeout: 5 * time.Second,
		SafeMode:       true,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	srv := NewServerWithOptions(ServerOptions{
		TxManager: mgr,
		Adapter:   osadapter.NewMockAdapter(),
		DryRun:    true,
	})
	handler := srv.Handler()

	cases := []struct {
		path string
		body string
	}{
		{"/api/v1/storage/pools/create", `{"name":"tank","type":"zfs","disks":["/dev/sdb"],"confirm":true}`},
		{"/api/v1/storage/pools/tank/destroy", `{"type":"zfs","confirm":true}`},
		{"/api/v1/storage/shares/apply", `{"shares":[]}`},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("safe-mode 下 %s 应返回 503，实际 %d: %s", tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestHealthProbeGracefulDegradation(t *testing.T) {
	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	// 模拟 libvirt (virsh) 与 lsblk 同时不可用，验证 /api/v1/health/probe 返回 200 且标记 degraded（绝不 500）
	mock := osadapter.NewMockAdapter()
	mock.InjectCommandResult("virsh", osadapter.CommandResult{Err: state.ErrInvalidTxState})
	mock.InjectCommandResult("lsblk", osadapter.CommandResult{Err: state.ErrInvalidTxState})

	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        mock,
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	srv := NewServerWithOptions(ServerOptions{
		TxManager: mgr,
		Adapter:   mock,
		DryRun:    false,
	})

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health/probe", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("子依赖失败时 /api/v1/health/probe 必须优雅降级返回 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"status":"degraded"`) || !strings.Contains(body, `"libvirt_openwrt"`) || !strings.Contains(body, `"commit_confirm"`) {
		t.Fatalf("/api/v1/health/probe 返回结构异常: %s", body)
	}
}

func TestValidateListenSecurity(t *testing.T) {
	// 回环地址允许无 Token
	for _, addr := range []string{"127.0.0.1:8080", "localhost:18080", "[::1]:8080"} {
		if err := ValidateListenSecurity(addr, ""); err != nil {
			t.Fatalf("回环地址 %q 不应被拦截: %v", addr, err)
		}
	}

	// 非回环地址无 Token 必须拒绝
	for _, addr := range []string{"0.0.0.0:8080", ":8080", "[::]:8080", "192.168.1.10:8080"} {
		if err := ValidateListenSecurity(addr, ""); err == nil {
			t.Fatalf("非回环地址 %q 且无 Token 必须被拦截", addr)
		}
		if err := ValidateListenSecurity(addr, "valid-token"); err != nil {
			t.Fatalf("非回环地址 %q 配置 Token 后应允许启动: %v", addr, err)
		}
	}
}

func TestPVEPlanEndpointAndPathGuard(t *testing.T) {
	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}
	mock := osadapter.NewMockAdapter()
	_ = mock.WriteFileAtomic("/sys/class/net/br-lan/bridge/stp_state", []byte("0\n"), 0o644)

	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        mock,
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}
	srv := NewServerWithOptions(ServerOptions{
		TxManager:   mgr,
		Adapter:     mock,
		AdapterMode: osadapter.ModeDryRun,
		DryRun:      true,
	})
	handler := srv.Handler()

	// 1. 直接提交 .conf 原文（SeaBIOS + 保留 MAC + 缺失 vmbr0 告警）
	rawBody := `{"conf":"name: openwrt-sample\ncores: 2\nmemory: 1024\nmachine: q35\nbios: seabios\nboot: order=virtio0\nvirtio0: local-lvm:vm-101-disk-0,discard=on\nnet0: virtio=BC:24:11:AA:BB:CC,bridge=vmbr0\nserial0: socket\n"}`
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/compute/pve/plan", strings.NewReader(rawBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("正常 PVE conf 解析应返回 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `bc:24:11:aa:bb:cc`) || !strings.Contains(body, `"missing_bridges":["vmbr0"]`) || !strings.Contains(body, `"blocked":false`) {
		t.Fatalf("PVE 迁移计划返回内容不符合预期: %s", body)
	}

	// 2. 路径穿越或非白名单目录必须返回 400
	for _, badPath := range []string{"/etc/shadow", "/etc/pve/qemu-server/../../etc/passwd", "/etc/pve/qemu-server/sub/101.conf"} {
		recBad := httptest.NewRecorder()
		reqBody := `{"conf_path":"` + badPath + `"}`
		handler.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/v1/compute/pve/plan", strings.NewReader(reqBody)))
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("非法 conf_path %q 应返回 400，实际 %d: %s", badPath, recBad.Code, recBad.Body.String())
		}
	}

	// 3. hostpci0 缺乏探测信息时触发 fail-closed blocked=true
	conflictBody := `{"conf":"name: passthrough-vm\ncores: 2\nmemory: 1024\nhostpci0: 01:00.0\n"}`
	recBlk := httptest.NewRecorder()
	handler.ServeHTTP(recBlk, httptest.NewRequest(http.MethodPost, "/api/v1/compute/pve/plan", strings.NewReader(conflictBody)))
	if recBlk.Code != http.StatusOK {
		t.Fatalf("冲突预检应返回 200 及 blocked=true 报告，实际 %d: %s", recBlk.Code, recBlk.Body.String())
	}
	if !strings.Contains(recBlk.Body.String(), `"blocked":true`) {
		t.Fatalf("缺少管理口/IOMMU 探测数据时 hostpci0 必须 fail-closed 阻断: %s", recBlk.Body.String())
	}
}

func TestHealthProbeAdapterModeAndRealModeOSDiskGuard(t *testing.T) {
	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	// 构造受控 RealAdapter（注入假命令 runner，绝不触碰宿主机）
	realAdapter := osadapter.NewRealAdapter(nil)
	realAdapter.SetAllowedWriteRoots([]string{stateDir})
	realAdapter.SetCommandRunner(func(ctx context.Context, name string, args ...string) (string, string, error) {
		if name == "lsblk" {
			return `{"blockdevices":[{"name":"sda","path":"/dev/sda","size":34359738368,"model":"QEMU_HD","children":[{"name":"sda1","path":"/dev/sda1","mountpoints":["/"]}]}]}`, "", nil
		}
		return "", "", nil
	})

	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        realAdapter,
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	srv := NewServerWithOptions(ServerOptions{
		TxManager:   mgr,
		Adapter:     realAdapter,
		AdapterMode: osadapter.ModeReal,
		DryRun:      false,
	})
	handler := srv.Handler()

	// 1. /api/v1/health/probe 必须暴露 adapter_mode="real"
	recProbe := httptest.NewRecorder()
	handler.ServeHTTP(recProbe, httptest.NewRequest(http.MethodGet, "/api/v1/health/probe", nil))
	if recProbe.Code != http.StatusOK {
		t.Fatalf("health/probe 应返回 200，实际 %d: %s", recProbe.Code, recProbe.Body.String())
	}
	if !strings.Contains(recProbe.Body.String(), `"adapter_mode":"real"`) {
		t.Fatalf("health/probe 必须暴露 adapter_mode=real，实际: %s", recProbe.Body.String())
	}

	// 2. 即使在 --mode=real 下，对 OS 盘分区建池仍必须返回 403 拦截
	recOS := httptest.NewRecorder()
	reqOS := httptest.NewRequest(http.MethodPost, "/api/v1/storage/pools/create", strings.NewReader(`{"name":"badpool","type":"zfs","disks":["/dev/sda1"],"confirm":true}`))
	handler.ServeHTTP(recOS, reqOS)
	if recOS.Code != http.StatusForbidden {
		t.Fatalf("real 模式下对 OS 盘建池必须返回 403，实际 %d: %s", recOS.Code, recOS.Body.String())
	}
}

func TestRealModeTxApplyUsesNetworkApplyHookWithoutFalseRollback(t *testing.T) {
	stateDir := t.TempDir()
	netDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	unmanagedPath := filepath.Join(netDir, "99-host-unmanaged.network")
	if err := os.WriteFile(unmanagedPath, []byte("# UNMANAGED-KEEP"), 0o644); err != nil {
		t.Fatalf("写入非托管网络文件失败: %v", err)
	}

	realAdapter := osadapter.NewRealAdapter(nil)
	realAdapter.SetAllowedWriteRoots([]string{stateDir, netDir})
	var reloadCount int
	realAdapter.SetCommandRunner(func(ctx context.Context, name string, args ...string) (string, string, error) {
		if name == "networkctl" && len(args) == 1 && args[0] == "reload" {
			reloadCount++
			return "", "", nil
		}
		return "", "", nil
	})

	netMgr := network.NewNetworkdManager(netDir, realAdapter)
	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        realAdapter,
		ConfirmTimeout: 30 * time.Second,
		ApplyHook: func(ctx context.Context, _ osadapter.OSAdapter, candidate *state.State) error {
			_, applyErr := netMgr.ApplyManagedFiles(ctx, candidate)
			return applyErr
		},
		RollbackHook: func(ctx context.Context, _ osadapter.OSAdapter, previous *state.State) error {
			return netMgr.RollbackManagedFiles(ctx, previous)
		},
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	srv := NewServerWithOptions(ServerOptions{
		TxManager:   mgr,
		Adapter:     realAdapter,
		AdapterMode: osadapter.ModeReal,
		DryRun:      false,
	})
	handler := srv.Handler()

	// 1. 提交候选配置，确认 real 模式下走受控 ApplyHook 成功进入 PENDING_CONFIRM（绝不因 homelab-apply 触发误回滚）
	candidateBody := `{"schema_version":"v1","revision":2,"mode":"single_nic_side","network":{"ports":[{"name":"ens19","mac":"52:54:00:aa:bb:cc","role":"LAN_BRIDGE"}]}}`
	recApply := httptest.NewRecorder()
	handler.ServeHTTP(recApply, httptest.NewRequest(http.MethodPost, "/api/v1/tx/apply", strings.NewReader(candidateBody)))
	if recApply.Code != http.StatusAccepted {
		t.Fatalf("real 模式 /api/v1/tx/apply 应返回 202，实际 %d: %s", recApply.Code, recApply.Body.String())
	}
	var applyResp struct {
		TxID  string `json:"tx_id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(recApply.Body.Bytes(), &applyResp); err != nil {
		t.Fatalf("解析 apply 响应失败: %v", err)
	}
	if applyResp.State != string(state.TxStatePendingConfirm) || applyResp.TxID == "" {
		t.Fatalf("预期进入 PENDING_CONFIRM，实际: %+v", applyResp)
	}
	if _, err := os.Stat(filepath.Join(netDir, "50-homelab-ens19.network")); err != nil {
		t.Fatalf("ApplyHook 应生成 50-homelab-ens19.network: %v", err)
	}

	// 2. 手动触发回滚，确认 50-homelab-ens19.network 被清理且非托管文件完好保留
	recRb := httptest.NewRecorder()
	handler.ServeHTTP(recRb, httptest.NewRequest(http.MethodPost, "/api/v1/tx/"+applyResp.TxID+"/rollback", nil))
	if recRb.Code != http.StatusOK {
		t.Fatalf("rollback 应返回 200，实际 %d: %s", recRb.Code, recRb.Body.String())
	}
	if _, err := os.Stat(filepath.Join(netDir, "50-homelab-ens19.network")); !os.IsNotExist(err) {
		t.Fatalf("回滚后应移除新增的 50-homelab-ens19.network，实际 err=%v", err)
	}
	if data, err := os.ReadFile(unmanagedPath); err != nil || string(data) != "# UNMANAGED-KEEP" {
		t.Fatalf("非托管网络文件必须完好保留，实际 err=%v data=%q", err, string(data))
	}
	if reloadCount < 2 {
		t.Fatalf("Apply 与 Rollback 应各触发一次 networkctl reload，实际 %d 次", reloadCount)
	}
}
