package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"gopkg.in/yaml.v3"
)

func validMultiNICState() *State {
	return &State{
		SchemaVersion: "v1",
		Revision:      1,
		UpdatedAt:     "2026-01-01T00:00:00Z",
		Mode:          ModeMultiNICRouter,
		Network: NetworkSpec{
			Ports: []PortSpec{
				{Name: "enp1s0", MAC: "52:54:00:00:00:01", PCIAddr: "0000:01:00.0", Role: PortRoleWAN},
				{Name: "enp2s0", MAC: "52:54:00:00:00:02", PCIAddr: "0000:02:00.0", Role: PortRoleLANBridge},
				{Name: "enp3s0", MAC: "52:54:00:00:00:03", PCIAddr: "0000:03:00.0", Role: PortRoleMgmtRescue},
				{Name: "enp4s0", MAC: "52:54:00:00:00:04", PCIAddr: "0000:04:00.0", Role: PortRoleUnassigned},
			},
		},
		Hardware: HardwareSpec{
			PassthroughDevices: []string{"0000:05:00.0"},
		},
	}
}

func writeSeedFile(t *testing.T, dir, name string, cfg *State) string {
	t.Helper()
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("序列化种子配置失败: %v", err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("写入种子文件失败: %v", err)
	}
	return path
}

func TestSeedInitialization(t *testing.T) {
	stateDir := t.TempDir()
	seedDir := t.TempDir()

	seed1 := validMultiNICState()
	seed1Path := writeSeedFile(t, seedDir, "seed1.yaml", seed1)

	store := NewStore(stateDir)
	seeded, err := store.InitFromSeed(seed1Path)
	if err != nil {
		t.Fatalf("首次种子初始化失败: %v", err)
	}
	if !seeded {
		t.Fatalf("首次初始化应返回 seeded=true")
	}

	// 验证 state.yaml 与 state.yaml.sha256 均已生成且可读
	loaded, _, err := store.LoadState()
	if err != nil {
		t.Fatalf("加载初始化后的状态失败: %v", err)
	}
	if loaded.Revision != 1 || loaded.Mode != ModeMultiNICRouter {
		t.Fatalf("加载内容不符合预期: %+v", loaded)
	}

	// 再次传入不同的种子配置，应直接忽略
	seed2 := validMultiNICState()
	seed2.Mode = ModeSingleNICSide
	seed2.Revision = 99
	seed2Path := writeSeedFile(t, seedDir, "seed2.yaml", seed2)

	seededAgain, err := store.InitFromSeed(seed2Path)
	if err != nil {
		t.Fatalf("已有 state.yaml 时不应报错: %v", err)
	}
	if seededAgain {
		t.Fatalf("已有 state.yaml 时应忽略 seed 并返回 seeded=false")
	}

	loadedAfter, _, err := store.LoadState()
	if err != nil {
		t.Fatalf("再次加载状态失败: %v", err)
	}
	if loadedAfter.Revision != 1 || loadedAfter.Mode != ModeMultiNICRouter {
		t.Fatalf("已有 state.yaml 不应被 seed2 覆盖: %+v", loadedAfter)
	}
}

func TestValidateSchemaAndPrecheck(t *testing.T) {
	// 1. 三种合法模式
	single := &State{
		SchemaVersion: "v1",
		Revision:      1,
		Mode:          ModeSingleNICSide,
		Network: NetworkSpec{
			Ports: []PortSpec{
				{Name: "eth0", MAC: "52:54:00:aa:bb:01", Role: PortRoleLANBridge},
			},
		},
	}
	if err := Validate(single); err != nil {
		t.Fatalf("single_nic_side 合法配置被误拦: %v", err)
	}

	dual := &State{
		SchemaVersion: "v1",
		Revision:      1,
		Mode:          ModeDualNICRouter,
		Network: NetworkSpec{
			Ports: []PortSpec{
				{Name: "eth0", MAC: "52:54:00:aa:bb:01", Role: PortRoleWAN},
				{Name: "eth1", MAC: "52:54:00:aa:bb:02", Role: PortRoleLANBridge},
			},
		},
	}
	if err := Validate(dual); err != nil {
		t.Fatalf("dual_nic_router 合法配置被误拦: %v", err)
	}

	if err := Validate(validMultiNICState()); err != nil {
		t.Fatalf("multi_nic_router 合法配置被误拦: %v", err)
	}

	// 2. 冲突 MAC（忽略大小写）
	dupMAC := validMultiNICState()
	dupMAC.Network.Ports[1].MAC = "52:54:00:00:00:01"
	dupMAC.Network.Ports[0].MAC = "52:54:00:00:00:01"
	dupMAC.Network.Ports[1].MAC = "52:54:00:00:00:01"
	dupMAC.Network.Ports[0].MAC = "52:54:00:00:00:01"
	dupMAC.Network.Ports[1].MAC = "52:54:00:00:00:01"
	// 使用大小写差异测试
	dupMAC.Network.Ports[0].MAC = "aa:bb:cc:dd:ee:01"
	dupMAC.Network.Ports[1].MAC = "AA:BB:CC:DD:EE:01"
	if err := Validate(dupMAC); err == nil {
		t.Fatalf("重复 MAC（忽略大小写）应被拦截")
	}

	// 3. 重复 pci_addr（忽略大小写）
	dupPCI := validMultiNICState()
	dupPCI.Network.Ports[0].PCIAddr = "0000:01:00.a"
	dupPCI.Network.Ports[1].PCIAddr = "0000:01:00.A"
	if err := Validate(dupPCI); err == nil {
		t.Fatalf("重复 pci_addr（忽略大小写）应被拦截")
	}

	// 4. dual_nic_router 缺失 WAN / LAN_BRIDGE
	dualNoWAN := dual.Clone()
	dualNoWAN.Network.Ports[0].Role = PortRoleUnassigned
	if err := Validate(dualNoWAN); err == nil {
		t.Fatalf("dual_nic_router 缺失 WAN 应被拦截")
	}
	dualNoLAN := dual.Clone()
	dualNoLAN.Network.Ports[1].Role = PortRoleUnassigned
	if err := Validate(dualNoLAN); err == nil {
		t.Fatalf("dual_nic_router 缺失 LAN_BRIDGE 应被拦截")
	}

	// 5. multi_nic_router 缺失 MGMT_RESCUE
	multiNoMgmt := validMultiNICState()
	multiNoMgmt.Network.Ports[2].Role = PortRoleUnassigned
	if err := Validate(multiNoMgmt); err == nil {
		t.Fatalf("multi_nic_router 缺失 MGMT_RESCUE 应被拦截")
	}

	// 6. 红线：MGMT_RESCUE 的 pci_addr（含大小写差异）出现在 passthrough_devices 中
	mgmtConflict := validMultiNICState()
	mgmtConflict.Network.Ports[2].PCIAddr = "0000:0a:00.0"
	mgmtConflict.Hardware.PassthroughDevices = []string{"0000:0A:00.0"}
	if err := Validate(mgmtConflict); err == nil {
		t.Fatalf("MGMT_RESCUE 端口 PCIe 地址加入 passthrough_devices 应被拦截")
	}

	// 7. 非法 mode 与非法 role
	badMode := validMultiNICState()
	badMode.Mode = "unknown_mode"
	if err := Validate(badMode); err == nil {
		t.Fatalf("非法 mode 应被拦截")
	}

	badRole := validMultiNICState()
	badRole.Network.Ports[3].Role = "INVALID_ROLE"
	if err := Validate(badRole); err == nil {
		t.Fatalf("非法 role 应被拦截")
	}

	// 8. 可选 CIDR 校验（rescue_cidr / lan_fallback_ip）
	goodCIDR := validMultiNICState()
	goodCIDR.Network.RescueCIDR = "192.168.99.1/24"
	goodCIDR.Network.LANFallbackIP = "10.0.0.254/24"
	if err := Validate(goodCIDR); err != nil {
		t.Fatalf("合法 IPv4 CIDR 被误拦: %v", err)
	}

	badCIDRs := []string{
		"not-a-cidr",
		"192.168.99.0/24",   // 纯网络地址
		"192.168.99.255/24", // 广播地址
		"fe80::1/64",        // IPv6
		"192.168.99.1/31",   // 掩码超 30
		"192.168.99.1/32",   // 掩码超 30
		"192.168.99.1/0",    // 掩码小于 1
	}
	for _, raw := range badCIDRs {
		c := validMultiNICState()
		c.Network.RescueCIDR = raw
		if err := Validate(c); err == nil {
			t.Fatalf("非法 rescue_cidr %q 应被拦截", raw)
		}
		c2 := validMultiNICState()
		c2.Network.LANFallbackIP = raw
		if err := Validate(c2); err == nil {
			t.Fatalf("非法 lan_fallback_ip %q 应被拦截", raw)
		}
	}
}

func TestSidecarSHA256TamperDetection(t *testing.T) {
	stateDir := t.TempDir()
	store := NewStore(stateDir)
	if err := store.SaveState(validMultiNICState()); err != nil {
		t.Fatalf("保存初始状态失败: %v", err)
	}

	// 篡改 state.yaml 任意一字节
	raw, err := os.ReadFile(store.StatePath())
	if err != nil {
		t.Fatalf("读取 state.yaml 失败: %v", err)
	}
	raw[len(raw)-1] ^= 0x01
	if err := os.WriteFile(store.StatePath(), raw, 0o644); err != nil {
		t.Fatalf("写入篡改字节失败: %v", err)
	}

	if _, _, err := store.LoadState(); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("预期返回 ErrChecksumMismatch，实际: %v", err)
	}

	// 删除校验文件应返回 ErrChecksumMissing
	if err := os.Remove(store.ChecksumPath()); err != nil {
		t.Fatalf("删除校验文件失败: %v", err)
	}
	if _, _, err := store.LoadState(); !errors.Is(err, ErrChecksumMissing) {
		t.Fatalf("预期返回 ErrChecksumMissing，实际: %v", err)
	}
}

func TestTxLifecycleCommit(t *testing.T) {
	stateDir := t.TempDir()
	store := NewStore(stateDir)
	if err := store.SaveState(validMultiNICState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	mock := osadapter.NewMockAdapter()
	mgr, err := NewTxManager(TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        mock,
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	candidate := validMultiNICState()
	candidate.Hardware.PassthroughDevices = []string{"0000:06:00.0"}

	tx, err := mgr.Apply(context.Background(), candidate)
	if err != nil {
		t.Fatalf("Apply 失败: %v", err)
	}
	if tx.State != TxStatePendingConfirm || tx.PreviousRevision != 1 || tx.CandidateRevision != 2 {
		t.Fatalf("Apply 返回事务状态异常: %+v", tx)
	}

	// 验证 active_tx.json 存在
	if _, err := os.Stat(store.ActiveTxPath()); err != nil {
		t.Fatalf("PENDING_CONFIRM 阶段 active_tx.json 必须存在: %v", err)
	}

	// 验证快照目录与 meta.json 已留存
	metaPath := filepath.Join(tx.SnapshotDir, SnapshotMetaFile)
	if _, err := os.Stat(metaPath); err != nil {
		t.Fatalf("快照完成标记 meta.json 缺失: %v", err)
	}

	// Confirm 提交
	if err := mgr.Confirm(tx.TxID); err != nil {
		t.Fatalf("Confirm 失败: %v", err)
	}

	// 验证 active_tx.json 已删除，且 revision 递增为 2
	if _, err := os.Stat(store.ActiveTxPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Confirm 后 active_tx.json 应已删除，实际 err=%v", err)
	}
	cur, err := mgr.CurrentState()
	if err != nil {
		t.Fatalf("加载提交后的状态失败: %v", err)
	}
	if cur.Revision != 2 || len(cur.Hardware.PassthroughDevices) != 1 || cur.Hardware.PassthroughDevices[0] != "0000:06:00.0" {
		t.Fatalf("提交后的状态不符合预期: %+v", cur)
	}
}

func TestTxTimeoutAutoRollback(t *testing.T) {
	stateDir := t.TempDir()
	store := NewStore(stateDir)
	if err := store.SaveState(validMultiNICState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	rollbackCalled := make(chan int, 1)
	mgr, err := NewTxManager(TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewMockAdapter(),
		ConfirmTimeout: 200 * time.Millisecond,
		RollbackHook: func(_ context.Context, _ osadapter.OSAdapter, prev *State) error {
			rollbackCalled <- prev.Revision
			return nil
		},
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	candidate := validMultiNICState()
	candidate.Hardware.PassthroughDevices = []string{"0000:07:00.0"}
	if _, err := mgr.Apply(context.Background(), candidate); err != nil {
		t.Fatalf("Apply 失败: %v", err)
	}

	// 不调用 Confirm，等待超时自动回滚
	select {
	case rev := <-rollbackCalled:
		if rev != 1 {
			t.Fatalf("预期回滚回调收到 revision=1，实际 %d", rev)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("等待超时自动回滚超时")
	}

	// 等待状态机清理完毕
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if mgr.Status().TxState == TxStateIdle {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, err := os.Stat(store.ActiveTxPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("超时自动回滚后 active_tx.json 应已清理")
	}
	cur, err := mgr.CurrentState()
	if err != nil {
		t.Fatalf("加载回滚后的状态失败: %v", err)
	}
	if cur.Revision != 1 || cur.Hardware.PassthroughDevices[0] != "0000:05:00.0" {
		t.Fatalf("状态未精确恢复到 previous_revision: %+v", cur)
	}
}

func TestTxApplyFailureImmediateRollback(t *testing.T) {
	stateDir := t.TempDir()
	store := NewStore(stateDir)
	if err := store.SaveState(validMultiNICState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	mock := osadapter.NewMockAdapter()
	injectedErr := errors.New("模拟命令执行返回非零退出码")
	mock.InjectCommandResult("homelab-apply", osadapter.CommandResult{Err: injectedErr})

	var rolledBack bool
	mgr, err := NewTxManager(TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        mock,
		ConfirmTimeout: 5 * time.Second,
		RollbackHook: func(_ context.Context, _ osadapter.OSAdapter, _ *State) error {
			rolledBack = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	candidate := validMultiNICState()
	candidate.Hardware.PassthroughDevices = []string{"0000:08:00.0"}
	if _, err := mgr.Apply(context.Background(), candidate); err == nil {
		t.Fatalf("注入命令错误后 Apply 必须失败")
	}
	if !rolledBack {
		t.Fatalf("Apply 失败后必须触发回滚回调")
	}
	if _, err := os.Stat(store.ActiveTxPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("即时回滚后 active_tx.json 应已清理")
	}
	cur, err := mgr.CurrentState()
	if err != nil {
		t.Fatalf("读取回滚后状态失败: %v", err)
	}
	if cur.Revision != 1 {
		t.Fatalf("即时回滚后 revision 应恢复为 1，实际 %d", cur.Revision)
	}

	// 清除错误注入并验证锁已正常释放，后续 Apply 可正常执行
	mock.ClearCommandResult("homelab-apply")
	tx, err := mgr.Apply(context.Background(), candidate)
	if err != nil {
		t.Fatalf("回滚后锁未释放，导致新 Apply 失败: %v", err)
	}
	if err := mgr.Confirm(tx.TxID); err != nil {
		t.Fatalf("后续 Confirm 失败: %v", err)
	}
}

func TestTxRestartRecoveryFromDirtyTx(t *testing.T) {
	stateDir := t.TempDir()
	store := NewStore(stateDir)
	if err := store.SaveState(validMultiNICState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	// 旧实例执行 Apply 进入 PENDING_CONFIRM（使用长超时模拟进程未及确认即崩溃重启）
	oldMgr, err := NewTxManager(TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewMockAdapter(),
		ConfirmTimeout: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("创建旧 TxManager 失败: %v", err)
	}

	candidate := validMultiNICState()
	candidate.Hardware.PassthroughDevices = []string{"0000:09:00.0"}
	if _, err := oldMgr.Apply(context.Background(), candidate); err != nil {
		t.Fatalf("旧实例 Apply 失败: %v", err)
	}

	// 丢弃旧实例，不调用 Confirm，直接新建 TxManager 模拟服务重启
	newMgr, err := NewTxManager(TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewMockAdapter(),
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("重启创建新 TxManager 失败: %v", err)
	}

	if newMgr.IsSafeMode() {
		t.Fatalf("快照完整时自动回滚成功，不应进入 safe-mode")
	}
	if _, err := os.Stat(store.ActiveTxPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("重启自动回滚后应已清理 active_tx.json")
	}
	cur, err := newMgr.CurrentState()
	if err != nil {
		t.Fatalf("重启恢复后加载 state.yaml 失败: %v", err)
	}
	if cur.Revision != 1 || cur.Hardware.PassthroughDevices[0] != "0000:05:00.0" {
		t.Fatalf("重启后未恢复到旧版快照: %+v", cur)
	}
	// 验证跨重启回滚已原子写入 last_tx_event.json，且二次重启保持幂等
	ev, err := store.ReadLastTxEvent()
	if err != nil || ev.Action != "STARTUP_ROLLBACK" || ev.ResultRevision != 1 {
		t.Fatalf("预期记录 STARTUP_ROLLBACK 审计日志: ev=%+v err=%v", ev, err)
	}
	idempotentMgr, err := NewTxManager(TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewMockAdapter(),
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil || idempotentMgr.IsSafeMode() {
		t.Fatalf("二次重启应保持幂等且不进入 safe-mode: err=%v", err)
	}
}

func TestTxRestartCorruptSnapshotEntersSafeMode(t *testing.T) {
	stateDir := t.TempDir()
	store := NewStore(stateDir)
	if err := store.SaveState(validMultiNICState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	oldMgr, err := NewTxManager(TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewMockAdapter(),
		ConfirmTimeout: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("创建旧 TxManager 失败: %v", err)
	}
	tx, err := oldMgr.Apply(context.Background(), validMultiNICState())
	if err != nil {
		t.Fatalf("Apply 失败: %v", err)
	}

	// 人为删除快照完成标记 meta.json，模拟不完整快照
	if err := os.Remove(filepath.Join(tx.SnapshotDir, SnapshotMetaFile)); err != nil {
		t.Fatalf("删除 meta.json 失败: %v", err)
	}

	newMgr, err := NewTxManager(TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewMockAdapter(),
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("重启创建新 TxManager 失败: %v", err)
	}

	if !newMgr.IsSafeMode() {
		t.Fatalf("快照缺失 meta.json 时必须自动切入 safe-mode")
	}
	if _, err := os.Stat(store.ActiveTxPath()); err != nil {
		t.Fatalf("自动回滚失败时必须保留 active_tx.json: %v", err)
	}
	if _, err := newMgr.Apply(context.Background(), validMultiNICState()); !errors.Is(err, ErrSafeMode) {
		t.Fatalf("safe-mode 下应拒绝新 Apply 并返回 ErrSafeMode，实际: %v", err)
	}
}

func TestTxConcurrentApplyConflict(t *testing.T) {
	stateDir := t.TempDir()
	store := NewStore(stateDir)
	if err := store.SaveState(validMultiNICState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	mgr, err := NewTxManager(TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        osadapter.NewMockAdapter(),
		ConfirmTimeout: 5 * time.Second,
		ApplyHook: func(_ context.Context, _ osadapter.OSAdapter, _ *State) error {
			close(started)
			<-release
			return nil
		},
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	var tx1 *ActiveTx
	var err1 error
	go func() {
		defer wg.Done()
		tx1, err1 = mgr.Apply(context.Background(), validMultiNICState())
	}()

	// 等待第一个事务进入 APPLYING
	<-started

	// 并发发起第二个 Apply，必须立即被拒绝并返回 ErrTxConflict
	if _, err2 := mgr.Apply(context.Background(), validMultiNICState()); !errors.Is(err2, ErrTxConflict) {
		t.Fatalf("并发第二个 Apply 预期返回 ErrTxConflict，实际: %v", err2)
	}

	close(release)
	wg.Wait()
	if err1 != nil || tx1 == nil {
		t.Fatalf("第一个 Apply 应成功: err=%v", err1)
	}

	// 处于 PENDING_CONFIRM 时发起第三个 Apply 也必须返回 ErrTxConflict
	if _, err3 := mgr.Apply(context.Background(), validMultiNICState()); !errors.Is(err3, ErrTxConflict) {
		t.Fatalf("PENDING_CONFIRM 期间新 Apply 预期返回 ErrTxConflict，实际: %v", err3)
	}

	if err := mgr.Confirm(tx1.TxID); err != nil {
		t.Fatalf("清理 Confirm 失败: %v", err)
	}
}

func TestTxConfirmTimeoutRaceSafety(t *testing.T) {
	// 反复在临近超时边界调用 Confirm，验证绝不会出现“Confirm 成功却随后被误回滚”
	for i := 0; i < 10; i++ {
		stateDir := t.TempDir()
		store := NewStore(stateDir)
		if err := store.SaveState(validMultiNICState()); err != nil {
			t.Fatalf("round %d: 初始化状态失败: %v", i, err)
		}

		timeout := 40 * time.Millisecond
		mgr, err := NewTxManager(TxManagerConfig{
			StateDir:       stateDir,
			Adapter:        osadapter.NewMockAdapter(),
			ConfirmTimeout: timeout,
		})
		if err != nil {
			t.Fatalf("round %d: 创建 TxManager 失败: %v", i, err)
		}

		tx, err := mgr.Apply(context.Background(), validMultiNICState())
		if err != nil {
			t.Fatalf("round %d: Apply 失败: %v", i, err)
		}

		// 在临近超时边界尝试 Confirm
		time.Sleep(35 * time.Millisecond)
		confirmErr := mgr.Confirm(tx.TxID)

		// 等待超过超时时间，确保后台定时器 goroutine 已彻底执行完毕
		time.Sleep(80 * time.Millisecond)

		cur, err := mgr.CurrentState()
		if err != nil {
			t.Fatalf("round %d: 加载状态失败: %v", i, err)
		}

		if confirmErr == nil {
			// 若 Confirm 成功，revision 必须稳定保持在 2，绝不可被误回滚回 1
			if cur.Revision != 2 {
				t.Fatalf("round %d: 竞态缺陷！Confirm 返回成功，但 revision 被误回滚为 %d", i, cur.Revision)
			}
		} else {
			// 若超时抢先回滚，Confirm 应返回 ErrTxNotFound 且 revision 为 1
			if !errors.Is(confirmErr, ErrTxNotFound) {
				t.Fatalf("round %d: 预期超时后 Confirm 返回 ErrTxNotFound，实际 %v", i, confirmErr)
			}
			if cur.Revision != 1 {
				t.Fatalf("round %d: 超时回滚后 revision 应为 1，实际 %d", i, cur.Revision)
			}
		}

		if _, err := os.Stat(store.ActiveTxPath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("round %d: 最终 active_tx.json 应已清理", i)
		}
	}
}
