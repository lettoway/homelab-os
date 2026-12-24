package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
)

func sampleState() *state.State {
	return &state.State{
		SchemaVersion: "v1",
		Revision:      1,
		UpdatedAt:     "2026-01-01T00:00:00Z",
		Mode:          state.ModeDualNICRouter,
		Network: state.NetworkSpec{
			Ports: []state.PortSpec{
				{Name: "eth0", MAC: "52:54:00:11:22:01", Role: state.PortRoleWAN},
				{Name: "eth1", MAC: "52:54:00:11:22:02", Role: state.PortRoleLANBridge},
			},
		},
	}
}

func TestAPIEndpointsAndConflict(t *testing.T) {
	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewDryRunAdapter(nil),
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	srv := NewServer(mgr, true)
	handler := srv.Handler()

	// 1. GET /healthz
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz 状态码异常: %d", rec.Code)
	}
	var hz healthzResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil {
		t.Fatalf("解析 /healthz 失败: %v", err)
	}
	if !hz.DryRun || hz.SafeMode || hz.Revision != 1 || hz.TxState != state.TxStateIdle {
		t.Fatalf("/healthz 返回字段异常: %+v", hz)
	}

	// 2. GET /api/v1/state
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/state 状态码异常: %d", rec.Code)
	}

	// 3. POST /api/v1/tx/apply
	body, _ := json.Marshal(sampleState())
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/tx/apply", bytes.NewReader(body)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/v1/tx/apply 预期 202，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var applyResp applyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &applyResp); err != nil {
		t.Fatalf("解析 apply 响应失败: %v", err)
	}
	if applyResp.TxID == "" || applyResp.CandidateRevision != 2 {
		t.Fatalf("apply 响应异常: %+v", applyResp)
	}

	// 4. 活跃事务存在时再次 POST /api/v1/tx/apply 应返回 409 Conflict
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/tx/apply", bytes.NewReader(body)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("并发 apply 预期 409 Conflict，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 5. POST /api/v1/tx/{tx_id}/confirm
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/tx/"+applyResp.TxID+"/confirm", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST confirm 预期 200，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 6. 再次 apply 后测试主动 rollback
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/tx/apply", bytes.NewReader(body)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("第二次 apply 预期 202，实际 %d", rec.Code)
	}
	var applyResp2 applyResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &applyResp2)

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/tx/"+applyResp2.TxID+"/rollback", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST rollback 预期 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
}

func TestAPISafeModeRejectsApply(t *testing.T) {
	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewDryRunAdapter(nil),
		ConfirmTimeout: 5 * time.Second,
		SafeMode:       true,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	srv := NewServer(mgr, true)
	handler := srv.Handler()

	body, _ := json.Marshal(sampleState())
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/tx/apply", bytes.NewReader(body)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("safe-mode 下 apply 预期 503，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 只读接口与 /healthz 保持可用
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("safe-mode 下 /healthz 应保持 200，实际 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("safe-mode 下 /api/v1/state 应保持 200，实际 %d", rec.Code)
	}
}
