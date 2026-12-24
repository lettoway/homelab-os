package network

import (
	"context"
	"fmt"
	stdpath "path"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

// BridgeProber 定义宿主机网桥就绪探针接口（便于编排器与单测注入）。
type BridgeProber interface {
	CheckBridgeReady(ctx context.Context, bridgeName string) error
}

// GatewayProber 定义网关连通性探针接口（便于编排器与单测注入）。
type GatewayProber interface {
	CheckGateway(ctx context.Context) error
}

// BridgeProbeFunc 是函数式 BridgeProber 适配器。
type BridgeProbeFunc func(ctx context.Context, bridgeName string) error

// CheckBridgeReady 调用底层函数。
func (f BridgeProbeFunc) CheckBridgeReady(ctx context.Context, bridgeName string) error {
	return f(ctx, bridgeName)
}

// GatewayProbeFunc 是函数式 GatewayProber 适配器。
type GatewayProbeFunc func(ctx context.Context) error

// CheckGateway 调用底层函数。
func (f GatewayProbeFunc) CheckGateway(ctx context.Context) error {
	return f(ctx)
}

// AdapterBridgeProber 通过 OSAdapter 检查 /sys/class/net/<bridge>/operstate。
type AdapterBridgeProber struct {
	adapter osadapter.OSAdapter
}

// NewAdapterBridgeProber 创建基于 OSAdapter 的默认网桥探针。
func NewAdapterBridgeProber(adapter osadapter.OSAdapter) *AdapterBridgeProber {
	return &AdapterBridgeProber{adapter: adapter}
}

// CheckBridgeReady 检查指定网桥是否存在且处于非 down 状态（dry-run 模式下视为就绪）。
func (p *AdapterBridgeProber) CheckBridgeReady(ctx context.Context, bridgeName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.adapter == nil || p.adapter.IsDryRun() {
		return nil
	}
	data, err := p.adapter.ReadFile(stdpath.Join("/sys/class/net", bridgeName, "operstate"))
	if err != nil {
		return fmt.Errorf("网桥 %s 尚未就绪: %w", bridgeName, err)
	}
	if strings.EqualFold(strings.TrimSpace(string(data)), "down") {
		return fmt.Errorf("网桥 %s 当前状态为 down", bridgeName)
	}
	return nil
}

// AdapterGatewayProber 通过 OSAdapter 执行默认路由/连通性探测（dry-run 模式下视为就绪）。
type AdapterGatewayProber struct {
	adapter osadapter.OSAdapter
}

// NewAdapterGatewayProber 创建基于 OSAdapter 的默认网关探针。
func NewAdapterGatewayProber(adapter osadapter.OSAdapter) *AdapterGatewayProber {
	return &AdapterGatewayProber{adapter: adapter}
}

// CheckGateway 通过 ip route show default 探测默认网关是否就绪。
func (p *AdapterGatewayProber) CheckGateway(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.adapter == nil || p.adapter.IsDryRun() {
		return nil
	}
	stdout, stderr, err := p.adapter.RunCommand(ctx, "ip", "route", "show", "default")
	if err != nil {
		return fmt.Errorf("查询默认网关失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	if strings.TrimSpace(stdout) == "" {
		return fmt.Errorf("尚未检测到默认网关路由")
	}
	return nil
}
