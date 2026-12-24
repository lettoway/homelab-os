package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
)

func seedRescueState(t *testing.T, stateDir string) *state.Store {
	t.Helper()
	store := state.NewStore(stateDir)
	cfg := &state.State{
		SchemaVersion: "v1",
		Revision:      1,
		UpdatedAt:     "2026-01-01T00:00:00Z",
		Mode:          state.ModeMultiNICRouter,
		Network: state.NetworkSpec{
			Ports: []state.PortSpec{
				{Name: "enp1s0", MAC: "52:54:00:00:00:01", PCIAddr: "0000:01:00.0", Role: state.PortRoleWAN},
				{Name: "enp2s0", MAC: "52:54:00:00:00:02", PCIAddr: "0000:02:00.0", Role: state.PortRoleLANBridge},
				{Name: "enp3s0", MAC: "52:54:00:00:00:03", PCIAddr: "0000:03:00.0", Role: state.PortRoleMgmtRescue},
			},
		},
		Hardware: state.HardwareSpec{
			PassthroughDevices: []string{"0000:05:00.0"},
		},
	}
	if err := store.SaveState(cfg); err != nil {
		t.Fatalf("写入初始状态失败: %v", err)
	}
	return store
}

func TestRescueOfflineRollbackSnapshot(t *testing.T) {
	stateDir := t.TempDir()
	store := seedRescueState(t, stateDir)

	// 模拟产生快照并写入新版本与未清理的 active_tx.json
	snapDir, err := store.CreateSnapshot("tx-rescue-1", 1)
	if err != nil {
		t.Fatalf("创建快照失败: %v", err)
	}
	cfg, _, _ := store.LoadState()
	cfg.Revision = 2
	cfg.Hardware.PassthroughDevices = []string{"0000:06:00.0"}
	if err := store.SaveState(cfg); err != nil {
		t.Fatalf("写入新版本失败: %v", err)
	}
	_ = store.WriteActiveTx(&state.ActiveTx{
		TxID:              "tx-rescue-1",
		State:             state.TxStatePendingConfirm,
		SnapshotDir:       snapDir,
		PreviousRevision:  1,
		CandidateRevision: 2,
		StartedAt:         time.Now().UTC(),
		ConfirmDeadline:   time.Now().UTC().Add(time.Minute),
	})

	var buf bytes.Buffer
	runner := NewRescueRunner(stateDir, "/etc/systemd/network", "/nonexistent/homelabd.sock", osadapter.NewMockAdapter(), &buf)
	if err := runner.ExecuteAction(context.Background(), "rollback-snapshot"); err != nil {
		t.Fatalf("离线回滚失败: %v", err)
	}

	restored, _, err := store.LoadState()
	if err != nil {
		t.Fatalf("加载恢复后的状态失败: %v", err)
	}
	if restored.Revision != 1 || restored.Hardware.PassthroughDevices[0] != "0000:05:00.0" {
		t.Fatalf("离线快照恢复结果异常: %+v", restored)
	}
	if _, err := os.Stat(store.ActiveTxPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("离线回滚后应清理 active_tx.json")
	}
}

func TestRescueResetNetworkOnlyManagedPrefix(t *testing.T) {
	stateDir := t.TempDir()
	mock := osadapter.NewMockAdapter()
	_ = mock.WriteFileAtomic("/etc/systemd/network/10-host-manual.network", []byte("keep-me"), 0o644)
	_ = mock.WriteFileAtomic("/etc/systemd/network/50-homelab-br-lan.netdev", []byte("remove-me"), 0o644)
	_ = mock.WriteFileAtomic("/etc/systemd/network/50-homelab-enp2s0.network", []byte("remove-me-2"), 0o644)

	var buf bytes.Buffer
	runner := NewRescueRunner(stateDir, "/etc/systemd/network", "/nonexistent/homelabd.sock", mock, &buf)
	if err := runner.ExecuteAction(context.Background(), "reset-network"); err != nil {
		t.Fatalf("reset-network 失败: %v", err)
	}

	entries, err := mock.ReadDir("/etc/systemd/network")
	if err != nil {
		t.Fatalf("ReadDir 失败: %v", err)
	}
	if len(entries) != 1 || entries[0] != "10-host-manual.network" {
		t.Fatalf("reset-network 必须仅删除 50-homelab-* 文件，实际剩余: %v", entries)
	}
}

func TestRescueClearPassthroughAtomicAndChecksum(t *testing.T) {
	stateDir := t.TempDir()
	store := seedRescueState(t, stateDir)

	var buf bytes.Buffer
	runner := NewRescueRunner(stateDir, "/etc/systemd/network", "/nonexistent/homelabd.sock", osadapter.NewMockAdapter(), &buf)
	if err := runner.ExecuteAction(context.Background(), "clear-passthrough"); err != nil {
		t.Fatalf("clear-passthrough 失败: %v", err)
	}

	// 验证 state.yaml 与 state.yaml.sha256 均已原子更新，且 revision 递增、直通清单置空
	updated, _, err := store.LoadState()
	if err != nil {
		t.Fatalf("校验并加载更新后的状态失败: %v", err)
	}
	if updated.Revision != 2 || len(updated.Hardware.PassthroughDevices) != 0 {
		t.Fatalf("clear-passthrough 结果异常: revision=%d passthrough=%v", updated.Revision, updated.Hardware.PassthroughDevices)
	}
}

func TestRescueStatusOfflineFallback(t *testing.T) {
	stateDir := t.TempDir()
	seedRescueState(t, stateDir)

	var buf bytes.Buffer
	runner := NewRescueRunner(stateDir, "/etc/systemd/network", "/nonexistent/homelabd.sock", osadapter.NewMockAdapter(), &buf)
	if err := runner.ExecuteAction(context.Background(), "status"); err != nil {
		t.Fatalf("离线 status 失败: %v", err)
	}
	if !strings.Contains(buf.String(), "离线救援模式") {
		t.Fatalf("预期输出包含离线救援模式提示，实际: %s", buf.String())
	}
}
