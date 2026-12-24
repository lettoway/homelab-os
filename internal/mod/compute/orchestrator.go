package compute

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/network"
)

// OrchestratorPhase 表示启动编排器的当前阶段。
type OrchestratorPhase string

const (
	PhaseIdle            OrchestratorPhase = "IDLE"
	PhaseCheckingBridge  OrchestratorPhase = "CHECKING_BRIDGE"
	PhaseStartingOpenWrt OrchestratorPhase = "STARTING_OPENWRT"
	PhaseWaitingGateway  OrchestratorPhase = "WAITING_GATEWAY"
	PhaseStartingCompose OrchestratorPhase = "STARTING_COMPOSE"
	PhaseReady           OrchestratorPhase = "READY"
	PhaseDegraded        OrchestratorPhase = "DEGRADED"
)

// OrchestratorStepResult 记录单个编排步骤的执行结果。
type OrchestratorStepResult struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok" | "skipped" | "failed"
	Detail string `json:"detail,omitempty"`
}

// OrchestratorStatus 是启动编排器的只读状态快照。
type OrchestratorStatus struct {
	Phase     OrchestratorPhase        `json:"phase"`
	Degraded  bool                     `json:"degraded"`
	Warning   string                   `json:"warning,omitempty"`
	LastRunAt time.Time                `json:"last_run_at,omitempty"`
	Steps     []OrchestratorStepResult `json:"steps"`
}

// BootOrchestratorConfig 配置轻量开机启动编排器。
type BootOrchestratorConfig struct {
	BridgeName     string
	BridgeProber   network.BridgeProber
	GatewayProber  network.GatewayProber
	OpenWrt        OpenWrtEngine
	Compose        ComposeEngine
	GatewayTimeout time.Duration
	PollInterval   time.Duration
	Logger         *slog.Logger
}

// BootOrchestrator 按阶段顺序编排：br-lan -> OpenWrt -> 网关探针 -> Compose 项目。
// 若网关持续不可达，记录明确的 degraded 告警态，不崩溃、不阻塞控制面。
type BootOrchestrator struct {
	bridgeName     string
	bridgeProber   network.BridgeProber
	gatewayProber  network.GatewayProber
	openwrt        OpenWrtEngine
	compose        ComposeEngine
	gatewayTimeout time.Duration
	pollInterval   time.Duration
	logger         *slog.Logger

	mu     sync.RWMutex
	status OrchestratorStatus
}

// NewBootOrchestrator 创建启动编排器实例。
func NewBootOrchestrator(cfg BootOrchestratorConfig) *BootOrchestrator {
	if cfg.BridgeName == "" {
		cfg.BridgeName = network.DefaultLANBridge
	}
	if cfg.GatewayTimeout <= 0 {
		cfg.GatewayTimeout = 30 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 1 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	return &BootOrchestrator{
		bridgeName:     cfg.BridgeName,
		bridgeProber:   cfg.BridgeProber,
		gatewayProber:  cfg.GatewayProber,
		openwrt:        cfg.OpenWrt,
		compose:        cfg.Compose,
		gatewayTimeout: cfg.GatewayTimeout,
		pollInterval:   cfg.PollInterval,
		logger:         cfg.Logger,
		status: OrchestratorStatus{
			Phase: PhaseIdle,
			Steps: []OrchestratorStepResult{},
		},
	}
}

// Status 返回当前启动编排状态的只读副本。
func (o *BootOrchestrator) Status() OrchestratorStatus {
	o.mu.RLock()
	defer o.mu.RUnlock()
	cp := o.status
	cp.Steps = make([]OrchestratorStepResult, len(o.status.Steps))
	copy(cp.Steps, o.status.Steps)
	return cp
}

func (o *BootOrchestrator) setPhase(phase OrchestratorPhase) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.status.Phase = phase
}

func (o *BootOrchestrator) appendStep(step OrchestratorStepResult) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.status.Steps = append(o.status.Steps, step)
}

func (o *BootOrchestrator) markDegraded(warning string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.status.Phase = PhaseDegraded
	o.status.Degraded = true
	o.status.Warning = warning
	o.status.LastRunAt = time.Now().UTC()
}

// Run 按既定阶段执行一次完整的开机启动编排，并返回最终状态快照。
func (o *BootOrchestrator) Run(ctx context.Context, cfg *state.State) OrchestratorStatus {
	o.mu.Lock()
	o.status = OrchestratorStatus{
		Phase:     PhaseCheckingBridge,
		Degraded:  false,
		Warning:   "",
		LastRunAt: time.Now().UTC(),
		Steps:     []OrchestratorStepResult{},
	}
	o.mu.Unlock()

	if cfg == nil {
		o.appendStep(OrchestratorStepResult{Name: "load_state", Status: "failed", Detail: "配置为空"})
		o.markDegraded("声明式配置为空，无法执行启动编排")
		return o.Status()
	}

	// 阶段 1：校验 br-lan 就绪
	if o.bridgeProber != nil {
		if err := o.bridgeProber.CheckBridgeReady(ctx, o.bridgeName); err != nil {
			msg := fmt.Sprintf("核心网桥 %s 未就绪: %v", o.bridgeName, err)
			o.appendStep(OrchestratorStepResult{Name: "bridge_ready", Status: "failed", Detail: msg})
			o.markDegraded(msg)
			o.logger.Warn("启动编排进入降级告警态", slog.String("reason", msg))
			return o.Status()
		}
	}
	o.appendStep(OrchestratorStepResult{Name: "bridge_ready", Status: "ok", Detail: o.bridgeName})

	// 阶段 2：若声明启用了 OpenWrt，启动软路由 VM
	o.setPhase(PhaseStartingOpenWrt)
	if cfg.Compute.OpenWrt.Enabled && o.openwrt != nil {
		if err := o.openwrt.Start(ctx); err != nil {
			msg := fmt.Sprintf("启动 OpenWrt 失败: %v", err)
			o.appendStep(OrchestratorStepResult{Name: "openwrt_start", Status: "failed", Detail: msg})
			o.markDegraded(msg)
			o.logger.Warn("启动编排进入降级告警态", slog.String("reason", msg))
			return o.Status()
		}
		o.appendStep(OrchestratorStepResult{Name: "openwrt_start", Status: "ok"})
	} else {
		o.appendStep(OrchestratorStepResult{Name: "openwrt_start", Status: "skipped", Detail: "openwrt 未启用"})
	}

	// 阶段 3：轮询网关连通性探针
	o.setPhase(PhaseWaitingGateway)
	if o.gatewayProber != nil {
		if err := o.waitForGateway(ctx); err != nil {
			msg := fmt.Sprintf("网关连通性探测超时（%s）: %v，已跳过 Compose 启动", o.gatewayTimeout, err)
			o.appendStep(OrchestratorStepResult{Name: "gateway_probe", Status: "failed", Detail: msg})
			o.markDegraded(msg)
			o.logger.Warn("启动编排断网告警", slog.String("warning", msg))
			return o.Status()
		}
	}
	o.appendStep(OrchestratorStepResult{Name: "gateway_probe", Status: "ok"})

	// 阶段 4：网关就绪后，按顺序启动声明的 Compose 项目
	o.setPhase(PhaseStartingCompose)
	if o.compose != nil {
		for _, proj := range cfg.Compute.ComposeProjects {
			if err := o.compose.Up(ctx, proj.Name); err != nil {
				msg := fmt.Sprintf("启动 Compose 项目 %s 失败: %v", proj.Name, err)
				o.appendStep(OrchestratorStepResult{Name: "compose:" + proj.Name, Status: "failed", Detail: msg})
				o.markDegraded(msg)
				o.logger.Warn("Compose 启动失败，进入降级告警态", slog.String("project", proj.Name), slog.Any("error", err))
				return o.Status()
			}
			o.appendStep(OrchestratorStepResult{Name: "compose:" + proj.Name, Status: "ok"})
		}
	}

	o.mu.Lock()
	o.status.Phase = PhaseReady
	o.status.Degraded = false
	o.status.Warning = ""
	o.status.LastRunAt = time.Now().UTC()
	o.mu.Unlock()
	return o.Status()
}

func (o *BootOrchestrator) waitForGateway(ctx context.Context) error {
	deadline := time.Now().Add(o.gatewayTimeout)
	var lastErr error

	for {
		if err := o.gatewayProber.CheckGateway(ctx); err == nil {
			return nil
		} else {
			lastErr = err
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return lastErr
		}

		wait := o.pollInterval
		if wait > remaining {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
