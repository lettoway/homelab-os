package openwrtbuilder

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultRingLogCapacity = 5000
	DefaultLogTailLimit    = 200
	LogRetentionDays       = 7
)

// LogEntry 表示单条脱敏后的结构化编译日志。
type LogEntry struct {
	Timestamp string `json:"ts"`
	Level     string `json:"level"` // INFO | WARN | ERROR | OK
	Stage     string `json:"stage,omitempty"`
	JobID     string `json:"job_id,omitempty"`
	Message   string `json:"message"`
}

// RingLogBuffer 提供固定 5,000 行容量、并发安全的脱敏环形日志缓冲与 7 天 JSONL 轮转落盘（权限 0600）。
type RingLogBuffer struct {
	mu          sync.Mutex
	capacity    int
	items       []LogEntry
	head        int
	count       int
	totalWrites uint64
	logsDir     string
	enableDisk  bool
	nowFn       func() time.Time
}

// NewRingLogBuffer 创建默认 5,000 行容量的脱敏环形日志缓冲区。
func NewRingLogBuffer(logsDir string, capacity int) *RingLogBuffer {
	if capacity <= 0 {
		capacity = DefaultRingLogCapacity
	}
	b := &RingLogBuffer{
		capacity:   capacity,
		items:      make([]LogEntry, capacity),
		logsDir:    strings.TrimSpace(logsDir),
		enableDisk: strings.TrimSpace(logsDir) != "",
		nowFn:      func() time.Time { return time.Now().UTC() },
	}
	if b.enableDisk {
		_ = os.MkdirAll(b.logsDir, 0o700)
		b.PruneExpiredFiles()
	}
	return b
}

// Append 脱敏并追加一条日志至环形缓冲，同时按天写入 0600 权限的 JSONL 文件。
func (b *RingLogBuffer) Append(level, stage, jobID, message string) LogEntry {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.nowFn().UTC()
	entry := LogEntry{
		Timestamp: now.Format(time.RFC3339),
		Level:     strings.ToUpper(strings.TrimSpace(level)),
		Stage:     strings.TrimSpace(stage),
		JobID:     strings.TrimSpace(jobID),
		Message:   SanitizeText(message),
	}
	if entry.Level == "" {
		entry.Level = "INFO"
	}

	writeIdx := (b.head + b.count) % b.capacity
	if b.count == b.capacity {
		b.items[b.head] = entry
		b.head = (b.head + 1) % b.capacity
	} else {
		b.items[writeIdx] = entry
		b.count++
	}
	b.totalWrites++

	if b.enableDisk {
		b.appendJSONLLocked(now, entry)
	}
	return entry
}

func (b *RingLogBuffer) appendJSONLLocked(now time.Time, entry LogEntry) {
	if err := os.MkdirAll(b.logsDir, 0o700); err != nil {
		return
	}
	fileName := fmt.Sprintf("openwrt-builder-%s.jsonl", now.Format("2006-01-02"))
	fullPath := filepath.Join(b.logsDir, fileName)
	f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = os.Chmod(fullPath, 0o600)
	if line, mErr := json.Marshal(entry); mErr == nil {
		_, _ = f.Write(append(line, '\n'))
	}
}

// PruneExpiredFiles 清理 logsDir 中超过 7 天的历史 JSONL 轮转日志。
func (b *RingLogBuffer) PruneExpiredFiles() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enableDisk {
		return
	}
	entries, err := os.ReadDir(b.logsDir)
	if err != nil {
		return
	}
	cutoff := b.nowFn().UTC().AddDate(0, 0, -LogRetentionDays)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "openwrt-builder-") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		datePart := strings.TrimSuffix(strings.TrimPrefix(name, "openwrt-builder-"), ".jsonl")
		ts, pErr := time.Parse("2006-01-02", datePart)
		if pErr == nil && ts.Before(cutoff) {
			_ = os.Remove(filepath.Join(b.logsDir, name))
		}
	}
}

// Tail 返回最近 limit 条脱敏日志（默认 200，上限 5000）。
func (b *RingLogBuffer) Tail(limit int) []LogEntry {
	b.mu.Lock()
	defer b.mu.Unlock()

	if limit <= 0 {
		limit = DefaultLogTailLimit
	}
	if limit > b.capacity {
		limit = b.capacity
	}
	n := b.count
	if n > limit {
		n = limit
	}
	out := make([]LogEntry, 0, n)
	start := b.count - n
	for i := start; i < b.count; i++ {
		out = append(out, b.items[(b.head+i)%b.capacity])
	}
	return out
}

// Count 返回当前环形缓冲中的条目数。
func (b *RingLogBuffer) Count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.count
}

// SaveJobSnapshot 将指定 jobID 的脱敏日志快照写入 logs/job-<id>.jsonl（权限 0600），供历史日志查看。
func (b *RingLogBuffer) SaveJobSnapshot(jobID string, entries []LogEntry) error {
	if !b.enableDisk || strings.TrimSpace(jobID) == "" {
		return nil
	}
	safeID := sanitizeIDToken(jobID)
	if err := os.MkdirAll(b.logsDir, 0o700); err != nil {
		return err
	}
	fullPath := filepath.Join(b.logsDir, "job-"+safeID+".jsonl")
	var sb strings.Builder
	for _, e := range entries {
		e.Message = SanitizeText(e.Message)
		if raw, err := json.Marshal(e); err == nil {
			sb.Write(raw)
			sb.WriteByte('\n')
		}
	}
	return os.WriteFile(fullPath, []byte(sb.String()), 0o600)
}

// LoadJobSnapshot 读取指定历史任务的脱敏日志快照，按 tail 上限截断返回。
func (b *RingLogBuffer) LoadJobSnapshot(jobID string, tail int) ([]LogEntry, bool) {
	if !b.enableDisk || strings.TrimSpace(jobID) == "" {
		return nil, false
	}
	if tail <= 0 {
		tail = DefaultLogTailLimit
	}
	if tail > b.capacity {
		tail = b.capacity
	}
	safeID := sanitizeIDToken(jobID)
	fullPath := filepath.Join(b.logsDir, "job-"+safeID+".jsonl")
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, false
	}
	var list []LogEntry
	for _, line := range strings.Split(toLF(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e LogEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			e.Message = SanitizeText(e.Message)
			list = append(list, e)
		}
	}
	if len(list) > tail {
		list = list[len(list)-tail:]
	}
	return list, true
}

func sanitizeIDToken(id string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(id) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sortUniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		low := strings.ToLower(t)
		if _, ok := seen[low]; !ok {
			seen[low] = struct{}{}
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i]) < strings.ToLower(out[j])
	})
	return out
}
