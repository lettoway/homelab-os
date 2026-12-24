package network

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

const (
	DefaultBlinkDurationSec = 10
	MinBlinkDurationSec     = 1
	MaxBlinkDurationSec     = 30
)

var (
	// ErrInvalidBlinkIface 表示网口名不符合安全正则（防命令注入）。
	ErrInvalidBlinkIface = errors.New("非法网卡名称（仅允许 ^[a-zA-Z0-9._:-]{1,32}$）")
	// ErrInvalidBlinkDuration 表示闪烁时长超出 1..30 秒范围。
	ErrInvalidBlinkDuration = errors.New("闪烁时长超出允许范围（1..30 秒）")
	// ErrBlinkBusy 表示同一网卡正在执行闪烁定位，拒绝并发触发。
	ErrBlinkBusy = errors.New("该网卡正在执行物理闪烁定位，请稍后再试")
)

var ifaceNameRegex = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,32}$`)

// Blinker 负责按网口互斥控制 ethtool -p 物理指示灯闪烁。
type Blinker struct {
	adapter  osadapter.OSAdapter
	mu       sync.Mutex
	inFlight map[string]struct{}
}

// NewBlinker 创建 Blinker 实例。
func NewBlinker(adapter osadapter.OSAdapter) *Blinker {
	return &Blinker{
		adapter:  adapter,
		inFlight: make(map[string]struct{}),
	}
}

// BlinkNIC 通过 ethtool -p <iface> <durationSec> 闪烁指定物理网口指示灯。
// - durationSec == 0 时默认 10 秒，合法范围 1..30 秒；
// - 同一网口并发调用时立即返回 ErrBlinkBusy；
// - 退出时通过 defer 释放该网口占用。
func (b *Blinker) BlinkNIC(ctx context.Context, iface string, durationSec int) error {
	trimmed := strings.TrimSpace(iface)
	if !ifaceNameRegex.MatchString(trimmed) {
		return fmt.Errorf("%w: %q", ErrInvalidBlinkIface, iface)
	}

	if durationSec == 0 {
		durationSec = DefaultBlinkDurationSec
	}
	if durationSec < MinBlinkDurationSec || durationSec > MaxBlinkDurationSec {
		return fmt.Errorf("%w: 当前值 %d", ErrInvalidBlinkDuration, durationSec)
	}

	b.mu.Lock()
	if _, busy := b.inFlight[trimmed]; busy {
		b.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrBlinkBusy, trimmed)
	}
	b.inFlight[trimmed] = struct{}{}
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.inFlight, trimmed)
		b.mu.Unlock()
	}()

	timeoutCtx, cancel := context.WithTimeout(ctx, time.Duration(durationSec+2)*time.Second)
	defer cancel()

	if _, stderr, err := b.adapter.RunCommand(timeoutCtx, "ethtool", "-p", trimmed, strconv.Itoa(durationSec)); err != nil {
		return fmt.Errorf("执行 ethtool -p %s %d 失败: %w (stderr: %s)", trimmed, durationSec, err, strings.TrimSpace(stderr))
	}
	return nil
}
