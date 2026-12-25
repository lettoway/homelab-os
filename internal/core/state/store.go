package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"gopkg.in/yaml.v3"
)

const (
	StateFileName       = "state.yaml"
	ChecksumFileName    = "state.yaml.sha256"
	ActiveTxFileName    = "active_tx.json"
	LastTxEventFileName = "last_tx_event.json"
	SnapshotsDirName    = "snapshots"
	SnapshotMetaFile    = "meta.json"
)

// TxEventRecord 记录最近一次 Commit-Confirm 提交或回滚的持久化审计摘要（由 homelabd 与 rescue-tui 共用）。
type TxEventRecord struct {
	TxID             string    `json:"tx_id"`
	Action           string    `json:"action"` // "COMMITTED" | "ROLLED_BACK" | "STARTUP_ROLLBACK" | "OFFLINE_ROLLBACK"
	Reason           string    `json:"reason,omitempty"`
	PreviousRevision int       `json:"previous_revision"`
	ResultRevision   int       `json:"result_revision"`
	TriggeredBy      string    `json:"triggered_by"` // "homelabd" | "rescue-tui"
	Timestamp        time.Time `json:"timestamp"`
}

var (
	// ErrChecksumMissing 表示 state.yaml.sha256 校验文件缺失。
	ErrChecksumMissing = errors.New("缺少 state.yaml.sha256 校验文件")
	// ErrChecksumMismatch 表示 state.yaml 原始字节的 SHA-256 与校验文件不匹配。
	ErrChecksumMismatch = errors.New("state.yaml SHA-256 校验失败，文件可能已被篡改或损坏")
	// ErrSnapshotIncomplete 表示快照目录缺少完成标记 meta.json 或快照损坏。
	ErrSnapshotIncomplete = errors.New("快照不完整或缺少 meta.json 完成标记")
)

// SnapshotMeta 记录快照目录的元数据及完成标记。
type SnapshotMeta struct {
	TxID             string    `json:"tx_id"`
	PreviousRevision int       `json:"previous_revision"`
	SHA256           string    `json:"sha256"`
	CreatedAt        time.Time `json:"created_at"`
	Complete         bool      `json:"complete"`
}

// Store 负责管理 --state-dir 内的声明式状态文件、Sidecar SHA-256、快照与 active_tx.json。
// 所有落盘操作均通过 osadapter.WriteFileAtomic 保证原子性。
type Store struct {
	stateDir string
}

// NewStore 创建基于指定状态根目录的 Store。
func NewStore(stateDir string) *Store {
	return &Store{
		stateDir: filepath.Clean(stateDir),
	}
}

// StateDir 返回状态根目录路径。
func (s *Store) StateDir() string {
	return s.stateDir
}

// StatePath 返回 state.yaml 的完整路径。
func (s *Store) StatePath() string {
	return filepath.Join(s.stateDir, StateFileName)
}

// ChecksumPath 返回 state.yaml.sha256 的完整路径。
func (s *Store) ChecksumPath() string {
	return filepath.Join(s.stateDir, ChecksumFileName)
}

// ActiveTxPath 返回 active_tx.json 的完整路径。
func (s *Store) ActiveTxPath() string {
	return filepath.Join(s.stateDir, ActiveTxFileName)
}

// LastTxEventPath 返回 last_tx_event.json 的完整路径。
func (s *Store) LastTxEventPath() string {
	return filepath.Join(s.stateDir, LastTxEventFileName)
}

// WriteLastTxEvent 原子写入最近一次 Commit-Confirm/回滚记录，供 homelabd、Web UI 与 rescue-tui 共用。
func (s *Store) WriteLastTxEvent(rec *TxEventRecord) error {
	if rec == nil {
		return nil
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 last_tx_event.json 失败: %w", err)
	}
	return osadapter.WriteFileAtomic(s.LastTxEventPath(), append(data, '\n'), 0o644)
}

// ReadLastTxEvent 读取最近一次 Commit-Confirm/回滚记录；文件不存在时返回 (nil, os.ErrNotExist)。
func (s *Store) ReadLastTxEvent() (*TxEventRecord, error) {
	data, err := os.ReadFile(s.LastTxEventPath())
	if err != nil {
		return nil, err
	}
	var rec TxEventRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("解析 last_tx_event.json 失败: %w", err)
	}
	return &rec, nil
}

// SnapshotDir 返回指定事务 ID 对应的快照目录路径。
func (s *Store) SnapshotDir(txID string) string {
	return filepath.Join(s.stateDir, SnapshotsDirName, txID)
}

// ComputeSHA256 计算原始字节的十六进制 SHA-256 摘要。
func ComputeSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// InitFromSeed 根据真相源优先级初始化状态文件：
// - 若 <state-dir>/state.yaml 已存在，直接忽略 seedPath 并返回 (false, nil)；
// - 若 <state-dir>/state.yaml 不存在，读取 seedPath，校验通过后原子写入 state.yaml 与 state.yaml.sha256。
func (s *Store) InitFromSeed(seedPath string) (bool, error) {
	if _, err := os.Stat(s.StatePath()); err == nil {
		// state.yaml 已存在，直接忽略 --seed-config
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("检查 %s 失败: %w", s.StatePath(), err)
	}

	if strings.TrimSpace(seedPath) == "" {
		return false, fmt.Errorf("%s 不存在且未提供 --seed-config", s.StatePath())
	}

	raw, err := os.ReadFile(seedPath)
	if err != nil {
		return false, fmt.Errorf("读取种子配置 %s 失败: %w", seedPath, err)
	}

	var cfg State
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return false, fmt.Errorf("解析种子配置 %s 失败: %w", seedPath, err)
	}
	if err := Validate(&cfg); err != nil {
		return false, fmt.Errorf("种子配置 %s 校验失败: %w", seedPath, err)
	}

	if err := s.SaveState(&cfg); err != nil {
		return false, fmt.Errorf("写入初始状态配置失败: %w", err)
	}
	return true, nil
}

// SaveState 将 State 序列化为 YAML 并原子写入 state.yaml，随后计算原始字节 SHA-256 并原子写入 state.yaml.sha256。
func (s *Store) SaveState(cfg *State) error {
	if err := Validate(cfg); err != nil {
		return fmt.Errorf("拒绝保存非法配置: %w", err)
	}
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("序列化 state.yaml 失败: %w", err)
	}
	return s.SaveStateRaw(raw, ComputeSHA256(raw))
}

// SaveStateRaw 校验原始字节与预期 SHA-256 后，原子写入 state.yaml 与 state.yaml.sha256。
func (s *Store) SaveStateRaw(raw []byte, expectedHex string) error {
	expected := strings.ToLower(strings.TrimSpace(expectedHex))
	actual := ComputeSHA256(raw)
	if actual != expected {
		return fmt.Errorf("%w: 预期 %s，实际 %s", ErrChecksumMismatch, expected, actual)
	}

	if err := osadapter.WriteFileAtomic(s.StatePath(), raw, 0o644); err != nil {
		return fmt.Errorf("原子写入 %s 失败: %w", s.StatePath(), err)
	}
	if err := osadapter.WriteFileAtomic(s.ChecksumPath(), []byte(actual+"\n"), 0o644); err != nil {
		return fmt.Errorf("原子写入 %s 失败: %w", s.ChecksumPath(), err)
	}
	return nil
}

// LoadState 读取 state.yaml，校验 Sidecar SHA-256 并解析结构体。
func (s *Store) LoadState() (*State, []byte, error) {
	raw, err := os.ReadFile(s.StatePath())
	if err != nil {
		return nil, nil, fmt.Errorf("读取 %s 失败: %w", s.StatePath(), err)
	}
	shaBytes, err := os.ReadFile(s.ChecksumPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: %s", ErrChecksumMissing, s.ChecksumPath())
		}
		return nil, nil, fmt.Errorf("读取校验文件 %s 失败: %w", s.ChecksumPath(), err)
	}

	expected := strings.ToLower(strings.TrimSpace(string(shaBytes)))
	actual := ComputeSHA256(raw)
	if expected == "" || actual != expected {
		return nil, nil, fmt.Errorf("%w: 校验文件=%s 实际=%s", ErrChecksumMismatch, expected, actual)
	}

	var cfg State
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, nil, fmt.Errorf("解析 %s 失败: %w", s.StatePath(), err)
	}
	return &cfg, raw, nil
}

// CreateSnapshot 在 <state-dir>/snapshots/<tx_id>/ 中创建变更前快照。
// 严格遵守写入顺序：先写入 state.yaml 与 state.yaml.sha256，最后写入 meta.json 作为完成标记。
func (s *Store) CreateSnapshot(txID string, prevRevision int) (string, error) {
	_, raw, err := s.LoadState()
	if err != nil {
		return "", fmt.Errorf("创建快照前加载当前状态失败: %w", err)
	}
	shaHex := ComputeSHA256(raw)

	snapDir := s.SnapshotDir(txID)
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		return "", fmt.Errorf("创建快照目录 %s 失败: %w", snapDir, err)
	}

	snapStatePath := filepath.Join(snapDir, StateFileName)
	snapShaPath := filepath.Join(snapDir, ChecksumFileName)
	snapMetaPath := filepath.Join(snapDir, SnapshotMetaFile)

	if err := osadapter.WriteFileAtomic(snapStatePath, raw, 0o644); err != nil {
		return "", fmt.Errorf("写入快照 state.yaml 失败: %w", err)
	}
	if err := osadapter.WriteFileAtomic(snapShaPath, []byte(shaHex+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("写入快照 state.yaml.sha256 失败: %w", err)
	}

	meta := SnapshotMeta{
		TxID:             txID,
		PreviousRevision: prevRevision,
		SHA256:           shaHex,
		CreatedAt:        time.Now().UTC(),
		Complete:         true,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return "", fmt.Errorf("序列化快照 meta.json 失败: %w", err)
	}
	// 最后写入 meta.json 作为快照完整提交标记
	if err := osadapter.WriteFileAtomic(snapMetaPath, append(metaBytes, '\n'), 0o644); err != nil {
		return "", fmt.Errorf("写入快照 meta.json 失败: %w", err)
	}

	return snapDir, nil
}

// RestoreSnapshot 从指定快照目录验证 meta.json 与 SHA-256 后，原子恢复 state.yaml 与 state.yaml.sha256。
func (s *Store) RestoreSnapshot(snapshotDir string) (*State, error) {
	metaPath := filepath.Join(snapshotDir, SnapshotMetaFile)
	metaBytes, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, fmt.Errorf("%w: 读取 %s 失败: %v", ErrSnapshotIncomplete, metaPath, err)
	}

	var meta SnapshotMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil || !meta.Complete {
		return nil, fmt.Errorf("%w: %s 无效或未标记完成", ErrSnapshotIncomplete, metaPath)
	}

	snapStatePath := filepath.Join(snapshotDir, StateFileName)
	snapShaPath := filepath.Join(snapshotDir, ChecksumFileName)

	raw, err := os.ReadFile(snapStatePath)
	if err != nil {
		return nil, fmt.Errorf("%w: 读取快照 state.yaml 失败: %v", ErrSnapshotIncomplete, err)
	}
	shaBytes, err := os.ReadFile(snapShaPath)
	if err != nil {
		return nil, fmt.Errorf("%w: 读取快照 state.yaml.sha256 失败: %v", ErrSnapshotIncomplete, err)
	}

	expected := strings.ToLower(strings.TrimSpace(string(shaBytes)))
	actual := ComputeSHA256(raw)
	if expected == "" || actual != expected || (meta.SHA256 != "" && strings.ToLower(meta.SHA256) != actual) {
		return nil, fmt.Errorf("%w: 快照 SHA-256 不一致", ErrChecksumMismatch)
	}

	var restored State
	if err := yaml.Unmarshal(raw, &restored); err != nil {
		return nil, fmt.Errorf("解析快照 state.yaml 失败: %w", err)
	}

	if err := s.SaveStateRaw(raw, actual); err != nil {
		return nil, fmt.Errorf("回写快照状态文件失败: %w", err)
	}
	return &restored, nil
}

// WriteActiveTx 原子写入 active_tx.json。
func (s *Store) WriteActiveTx(tx *ActiveTx) error {
	data, err := json.MarshalIndent(tx, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 active_tx.json 失败: %w", err)
	}
	return osadapter.WriteFileAtomic(s.ActiveTxPath(), append(data, '\n'), 0o644)
}

// ReadActiveTx 读取 active_tx.json；不存在时返回 os.ErrNotExist。
func (s *Store) ReadActiveTx() (*ActiveTx, error) {
	data, err := os.ReadFile(s.ActiveTxPath())
	if err != nil {
		return nil, err
	}
	var tx ActiveTx
	if err := json.Unmarshal(data, &tx); err != nil {
		return nil, fmt.Errorf("解析 active_tx.json 失败: %w", err)
	}
	return &tx, nil
}

// RemoveActiveTx 删除 active_tx.json（不存在时视为成功）。
func (s *Store) RemoveActiveTx() error {
	if err := os.Remove(s.ActiveTxPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("删除 active_tx.json 失败: %w", err)
	}
	return nil
}
