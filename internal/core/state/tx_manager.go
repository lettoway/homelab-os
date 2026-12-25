package state

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

// TxState 表示事务状态机的当前阶段或终态。
type TxState string

const (
	TxStateIdle           TxState = "IDLE"
	TxStatePrechecking    TxState = "PRECHECKING"
	TxStateSnapshotting   TxState = "SNAPSHOTTING"
	TxStateApplying       TxState = "APPLYING"
	TxStatePendingConfirm TxState = "PENDING_CONFIRM"
	TxStateRollingBack    TxState = "ROLLING_BACK"
	TxStateCommitted      TxState = "COMMITTED"
	TxStateRolledBack     TxState = "ROLLED_BACK"
)

// DefaultConfirmTimeout 默认的 Commit-Confirm 超时时间（120 秒）。
const DefaultConfirmTimeout = 120 * time.Second

var (
	// ErrTxConflict 表示已有活跃事务正在执行或等待确认。
	ErrTxConflict = errors.New("已有活跃变更事务，拒绝并发 apply")
	// ErrTxNotFound 表示请求的事务 ID 不存在或与当前活跃事务不匹配。
	ErrTxNotFound = errors.New("未找到匹配的活跃事务")
	// ErrInvalidTxState 表示当前事务状态不允许执行该操作。
	ErrInvalidTxState = errors.New("当前事务状态不允许该操作")
	// ErrSafeMode 表示服务处于安全模式，拒绝新的 apply 请求。
	ErrSafeMode = errors.New("当前处于安全模式（safe-mode），拒绝新的 apply 请求")
)

// ActiveTx 是持久化到 <state-dir>/active_tx.json 的事务记录。
type ActiveTx struct {
	TxID              string    `json:"tx_id"`
	State             TxState   `json:"state"`
	SnapshotDir       string    `json:"snapshot_dir"`
	PreviousRevision  int       `json:"previous_revision"`
	CandidateRevision int       `json:"candidate_revision"`
	StartedAt         time.Time `json:"started_at"`
	ConfirmDeadline   time.Time `json:"confirm_deadline"`
}

// Clone 返回 ActiveTx 的浅拷贝。
func (t *ActiveTx) Clone() *ActiveTx {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

// ApplyFunc 是 APPLYING 阶段调用宿主机适配器的执行钩子。
type ApplyFunc func(ctx context.Context, adapter osadapter.OSAdapter, candidate *State) error

// RollbackFunc 是回滚阶段调用宿主机适配器的恢复钩子。
type RollbackFunc func(ctx context.Context, adapter osadapter.OSAdapter, previous *State) error

// TxManagerConfig 配置 TxManager 实例。
type TxManagerConfig struct {
	StateDir       string
	Adapter        osadapter.OSAdapter
	ConfirmTimeout time.Duration
	SafeMode       bool
	Logger         *slog.Logger
	ApplyHook      ApplyFunc
	RollbackHook   RollbackFunc
}

// StatusSnapshot 返回当前事务管理器的运行状态摘要，供 /healthz 与 /api/v1/state 使用。
type StatusSnapshot struct {
	TxState        TxState        `json:"tx_state"`
	LastOutcome    TxState        `json:"last_outcome,omitempty"`
	LastTxEvent    *TxEventRecord `json:"last_tx_event,omitempty"`
	ActiveTx       *ActiveTx      `json:"active_tx,omitempty"`
	Revision       int            `json:"revision"`
	DryRun         bool           `json:"dry_run"`
	SafeMode       bool           `json:"safe_mode"`
	SafeModeReason string         `json:"safe_mode_reason,omitempty"`
}

// TxManager 实现带全局互斥锁的持久化 Commit-Confirm 事务状态机。
type TxManager struct {
	mu             sync.Mutex
	store          *Store
	adapter        osadapter.OSAdapter
	confirmTimeout time.Duration
	logger         *slog.Logger
	applyHook      ApplyFunc
	rollbackHook   RollbackFunc

	currentState   TxState
	lastOutcome    TxState
	activeTx       *ActiveTx
	cancelTimer    context.CancelFunc
	safeMode       bool
	forcedSafeMode bool
	safeModeReason string
}

// NewTxManager 创建并初始化 TxManager。
// 初始化时自动检测 <state-dir>/active_tx.json：
// - 若存在且快照完整 -> 自动回滚恢复旧版 state.yaml 与校验文件、打印告警日志并清理 active_tx.json；
// - 若回滚失败或快照 meta.json 缺失 -> 保留 active_tx.json 并自动切入 safe-mode。
func NewTxManager(cfg TxManagerConfig) (*TxManager, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("stateDir 不能为空")
	}
	if cfg.Adapter == nil {
		cfg.Adapter = osadapter.NewDryRunAdapter(cfg.Logger)
	}
	if cfg.ConfirmTimeout <= 0 {
		cfg.ConfirmTimeout = DefaultConfirmTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	m := &TxManager{
		store:          NewStore(cfg.StateDir),
		adapter:        cfg.Adapter,
		confirmTimeout: cfg.ConfirmTimeout,
		logger:         cfg.Logger,
		applyHook:      cfg.ApplyHook,
		rollbackHook:   cfg.RollbackHook,
		currentState:   TxStateIdle,
		safeMode:       cfg.SafeMode,
		forcedSafeMode: cfg.SafeMode,
	}
	if cfg.SafeMode {
		m.safeModeReason = "由启动参数 --safe-mode 强制启用"
	}

	// 启动恢复：检查是否存在未确认/中断的脏事务
	m.recoverOnStartup()
	return m, nil
}

func (m *TxManager) recoverOnStartup() {
	tx, err := m.store.ReadActiveTx()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		// active_tx.json 存在但损坏，切入 safe-mode 并保留现场
		m.enterSafeMode(fmt.Sprintf("检测到损坏的 active_tx.json，自动切入安全模式: %v", err))
		return
	}

	m.logger.Warn("启动时检测到未完成的脏事务，开始自动回滚恢复",
		slog.String("tx_id", tx.TxID),
		slog.String("tx_state", string(tx.State)),
		slog.String("snapshot_dir", tx.SnapshotDir),
	)

	restored, err := m.store.RestoreSnapshot(tx.SnapshotDir)
	if err != nil {
		// 快照不完整（如缺少 meta.json）或恢复失败：保留 active_tx.json 并切入 safe-mode
		m.activeTx = tx
		m.enterSafeMode(fmt.Sprintf("脏事务 %s 自动回滚失败，保留 active_tx.json 并切入安全模式: %v", tx.TxID, err))
		return
	}

	if m.rollbackHook != nil {
		if hookErr := m.rollbackHook(context.Background(), m.adapter, restored.Clone()); hookErr != nil {
			m.activeTx = tx
			m.enterSafeMode(fmt.Sprintf("脏事务 %s 回滚钩子执行失败，保留 active_tx.json 并切入安全模式: %v", tx.TxID, hookErr))
			return
		}
	}

	if err := m.store.RemoveActiveTx(); err != nil {
		m.activeTx = tx
		m.enterSafeMode(fmt.Sprintf("脏事务 %s 清理 active_tx.json 失败: %v", tx.TxID, err))
		return
	}

	m.lastOutcome = TxStateRolledBack
	m.currentState = TxStateIdle
	m.activeTx = nil
	_ = m.store.WriteLastTxEvent(&TxEventRecord{
		TxID:             tx.TxID,
		Action:           "STARTUP_ROLLBACK",
		Reason:           "启动时检测到未确认或异常重启残留事务，已自动幂等回滚",
		PreviousRevision: tx.CandidateRevision,
		ResultRevision:   restored.Revision,
		TriggeredBy:      "homelabd",
		Timestamp:        time.Now().UTC(),
	})
	m.logger.Warn("脏事务自动回滚完成，已恢复至变更前版本并清理 active_tx.json",
		slog.String("tx_id", tx.TxID),
		slog.Int("restored_revision", restored.Revision),
	)
}

func (m *TxManager) enterSafeMode(reason string) {
	m.safeMode = true
	m.safeModeReason = reason
	m.logger.Error(reason)
}

// Store 返回底层 Store 引用。
func (m *TxManager) Store() *Store {
	return m.store
}

// IsSafeMode 返回当前是否处于安全模式。
func (m *TxManager) IsSafeMode() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.safeMode
}

// CurrentState 加载并返回当前 state.yaml 的最新内容。
func (m *TxManager) CurrentState() (*State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, _, err := m.store.LoadState()
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

// Status 返回当前状态机与服务摘要。
func (m *TxManager) Status() StatusSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	rev := 0
	if cfg, _, err := m.store.LoadState(); err == nil && cfg != nil {
		rev = cfg.Revision
	}
	var lastEv *TxEventRecord
	if ev, err := m.store.ReadLastTxEvent(); err == nil {
		lastEv = ev
	}
	return StatusSnapshot{
		TxState:        m.currentState,
		LastOutcome:    m.lastOutcome,
		LastTxEvent:    lastEv,
		ActiveTx:       m.activeTx.Clone(),
		Revision:       rev,
		DryRun:         m.adapter.IsDryRun(),
		SafeMode:       m.safeMode,
		SafeModeReason: m.safeModeReason,
	}
}

// Apply 提交候选配置，依次经历 PRECHECKING -> SNAPSHOTTING -> APPLYING -> PENDING_CONFIRM。
func (m *TxManager) Apply(ctx context.Context, candidate *State) (*ActiveTx, error) {
	m.mu.Lock()
	if m.safeMode {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrSafeMode, m.safeModeReason)
	}
	if m.currentState != TxStateIdle || m.activeTx != nil {
		m.mu.Unlock()
		return nil, ErrTxConflict
	}

	// 1. PRECHECKING：独占事务槽位并执行校验，不写任何文件
	m.currentState = TxStatePrechecking

	if candidate == nil {
		m.currentState = TxStateIdle
		m.mu.Unlock()
		return nil, errors.New("候选配置不能为空")
	}

	currentCfg, _, err := m.store.LoadState()
	if err != nil {
		m.currentState = TxStateIdle
		m.mu.Unlock()
		return nil, fmt.Errorf("加载当前状态失败: %w", err)
	}

	candidateCopy := candidate.Clone()
	candidateCopy.Revision = currentCfg.Revision + 1
	candidateCopy.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	if err := Validate(candidateCopy); err != nil {
		m.currentState = TxStateIdle
		m.mu.Unlock()
		return nil, fmt.Errorf("预检失败: %w", err)
	}

	// 2. SNAPSHOTTING：先创建完整快照（含 meta.json），之后才允许写入 active_tx.json
	m.currentState = TxStateSnapshotting
	txID := generateTxID()
	snapDir, err := m.store.CreateSnapshot(txID, currentCfg.Revision)
	if err != nil {
		m.currentState = TxStateIdle
		m.mu.Unlock()
		return nil, fmt.Errorf("创建快照失败: %w", err)
	}

	now := time.Now().UTC()
	tx := &ActiveTx{
		TxID:              txID,
		State:             TxStateApplying,
		SnapshotDir:       snapDir,
		PreviousRevision:  currentCfg.Revision,
		CandidateRevision: candidateCopy.Revision,
		StartedAt:         now,
		ConfirmDeadline:   now.Add(m.confirmTimeout),
	}

	// 快照完整完成后，原子写入 active_tx.json
	if err := m.store.WriteActiveTx(tx); err != nil {
		m.currentState = TxStateIdle
		m.mu.Unlock()
		return nil, fmt.Errorf("写入 active_tx.json 失败: %w", err)
	}

	// 3. APPLYING：写入候选 state.yaml 与 sidecar sha256，并调用宿主机执行钩子
	m.currentState = TxStateApplying
	m.activeTx = tx

	if err := m.store.SaveState(candidateCopy); err != nil {
		rbErr := m.rollbackLocked(ctx, "写入候选状态失败")
		m.mu.Unlock()
		if rbErr != nil {
			return nil, fmt.Errorf("写入候选状态失败: %w；且自动回滚失败: %v", err, rbErr)
		}
		return nil, fmt.Errorf("写入候选状态失败（已自动回滚）: %w", err)
	}

	// 释放锁执行外部/适配器钩子前，状态仍为 APPLYING，可拦截一切并发 Apply/Confirm
	applyHook := m.applyHook
	m.mu.Unlock()

	var hookErr error
	if applyHook != nil {
		hookErr = applyHook(ctx, m.adapter, candidateCopy.Clone())
	} else {
		// Phase 0 默认无破坏性操作：在 dry-run 或默认模式下记录一次审计摘要
		_, _, hookErr = m.adapter.RunCommand(ctx, "homelab-apply", "--revision", fmt.Sprintf("%d", candidateCopy.Revision))
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if hookErr != nil {
		rbErr := m.rollbackLocked(ctx, fmt.Sprintf("apply 执行失败: %v", hookErr))
		if rbErr != nil {
			return nil, fmt.Errorf("apply 执行失败: %w；且自动回滚失败: %v", hookErr, rbErr)
		}
		return nil, fmt.Errorf("apply 执行失败（已自动回滚）: %w", hookErr)
	}

	// 4. PENDING_CONFIRM：更新 active_tx.json 并启动超时自动回滚定时器
	tx.State = TxStatePendingConfirm
	tx.ConfirmDeadline = time.Now().UTC().Add(m.confirmTimeout)
	if err := m.store.WriteActiveTx(tx); err != nil {
		rbErr := m.rollbackLocked(ctx, "更新 active_tx.json 为 PENDING_CONFIRM 失败")
		if rbErr != nil {
			return nil, fmt.Errorf("更新 active_tx.json 失败: %w；且自动回滚失败: %v", err, rbErr)
		}
		return nil, fmt.Errorf("更新 active_tx.json 失败（已自动回滚）: %w", err)
	}

	m.currentState = TxStatePendingConfirm
	timerCtx, cancel := context.WithCancel(context.Background())
	m.cancelTimer = cancel

	go m.waitConfirmTimeout(timerCtx, tx.TxID, m.confirmTimeout)

	return tx.Clone(), nil
}

// waitConfirmTimeout 在后台等待 Confirm 超时；与 Confirm/Rollback 共享同一把互斥锁 m.mu，防止竞态误回滚。
func (m *TxManager) waitConfirmTimeout(timerCtx context.Context, txID string, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-timerCtx.Done():
		return
	case <-timer.C:
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// 双重检查：若在获取锁前已被 Confirm 或 Rollback 取消，绝不触发误回滚
	if timerCtx.Err() != nil {
		return
	}
	if m.activeTx == nil || m.activeTx.TxID != txID || m.currentState != TxStatePendingConfirm {
		return
	}

	m.logger.Warn("事务确认超时，触发自动回滚",
		slog.String("tx_id", txID),
		slog.Duration("timeout", timeout),
	)
	_ = m.rollbackLocked(context.Background(), "confirm timeout")
}

// Confirm 确认当前 PENDING_CONFIRM 事务，停止超时定时器、保留候选版本并清理 active_tx.json。
func (m *TxManager) Confirm(txID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.activeTx == nil || m.activeTx.TxID != txID {
		return ErrTxNotFound
	}
	if m.currentState != TxStatePendingConfirm {
		return fmt.Errorf("%w: 当前状态为 %s", ErrInvalidTxState, m.currentState)
	}

	// 先取消超时定时器，确保即便定时器刚触发，其在拿到锁后也会因 ctx 已取消而放弃回滚
	if m.cancelTimer != nil {
		m.cancelTimer()
		m.cancelTimer = nil
	}

	if err := m.store.RemoveActiveTx(); err != nil {
		return fmt.Errorf("提交确认时清理 active_tx.json 失败: %w", err)
	}

	committedTx := m.activeTx.Clone()
	m.activeTx = nil
	m.lastOutcome = TxStateCommitted
	m.currentState = TxStateIdle
	_ = m.store.WriteLastTxEvent(&TxEventRecord{
		TxID:             committedTx.TxID,
		Action:           "COMMITTED",
		Reason:           "客户端确认提交",
		PreviousRevision: committedTx.PreviousRevision,
		ResultRevision:   committedTx.CandidateRevision,
		TriggeredBy:      "homelabd",
		Timestamp:        time.Now().UTC(),
	})

	m.logger.Info("事务已确认提交", slog.String("tx_id", txID))
	return nil
}

// Rollback 主动取消当前事务并立即回滚。安全模式下也允许对残留事务执行手动回滚。
func (m *TxManager) Rollback(ctx context.Context, txID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.activeTx == nil {
		// 兼容安全模式下仅磁盘存在 active_tx.json 的场景
		if diskTx, err := m.store.ReadActiveTx(); err == nil && diskTx != nil && diskTx.TxID == txID {
			m.activeTx = diskTx
		} else {
			return ErrTxNotFound
		}
	}
	if m.activeTx.TxID != txID {
		return ErrTxNotFound
	}
	if !m.safeMode && m.currentState != TxStatePendingConfirm {
		return fmt.Errorf("%w: 当前状态为 %s", ErrInvalidTxState, m.currentState)
	}

	if m.cancelTimer != nil {
		m.cancelTimer()
		m.cancelTimer = nil
	}

	if err := m.rollbackLocked(ctx, "manual rollback"); err != nil {
		return err
	}

	// 若之前是因为脏事务恢复失败自动进入 safeMode，人工回滚成功后解除自动安全模式
	if m.safeMode && !m.forcedSafeMode {
		m.safeMode = false
		m.safeModeReason = ""
	}
	return nil
}

// rollbackLocked 必须在持有 m.mu 锁的前提下调用。
func (m *TxManager) rollbackLocked(ctx context.Context, reason string) error {
	tx := m.activeTx
	if tx == nil {
		m.currentState = TxStateIdle
		return nil
	}

	m.currentState = TxStateRollingBack
	tx.State = TxStateRollingBack
	_ = m.store.WriteActiveTx(tx)

	restored, err := m.store.RestoreSnapshot(tx.SnapshotDir)
	if err != nil {
		m.enterSafeMode(fmt.Sprintf("事务 %s 回滚恢复快照失败（原因: %s）: %v", tx.TxID, reason, err))
		return err
	}

	if m.rollbackHook != nil {
		if hookErr := m.rollbackHook(ctx, m.adapter, restored.Clone()); hookErr != nil {
			m.enterSafeMode(fmt.Sprintf("事务 %s 回滚钩子失败（原因: %s）: %v", tx.TxID, reason, hookErr))
			return hookErr
		}
	}

	if err := m.store.RemoveActiveTx(); err != nil {
		m.enterSafeMode(fmt.Sprintf("事务 %s 回滚后清理 active_tx.json 失败: %v", tx.TxID, err))
		return err
	}

	m.activeTx = nil
	m.cancelTimer = nil
	m.lastOutcome = TxStateRolledBack
	m.currentState = TxStateIdle
	_ = m.store.WriteLastTxEvent(&TxEventRecord{
		TxID:             tx.TxID,
		Action:           "ROLLED_BACK",
		Reason:           reason,
		PreviousRevision: tx.CandidateRevision,
		ResultRevision:   restored.Revision,
		TriggeredBy:      "homelabd",
		Timestamp:        time.Now().UTC(),
	})

	m.logger.Info("事务已回滚",
		slog.String("tx_id", tx.TxID),
		slog.String("reason", reason),
		slog.Int("restored_revision", restored.Revision),
	)
	return nil
}

func generateTxID() string {
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("tx-%d-%s", time.Now().UTC().UnixNano(), hex.EncodeToString(buf[:]))
}
