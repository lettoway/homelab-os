package compute

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/network"
)

func TestBootOrchestratorSuccessSequence(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	ow := NewOpenWrtManager("/var/lib/homelab-os", mock)
	cp := NewComposeManager("/var/lib/homelab-os", mock)

	var gwAttempts int32
	orch := NewBootOrchestrator(BootOrchestratorConfig{
		BridgeProber: network.BridgeProbeFunc(func(_ context.Context, bridge string) error {
			if bridge != "br-lan" {
				t.Fatalf("预期检查 br-lan，实际 %s", bridge)
			}
			return nil
		}),
		GatewayProber: network.GatewayProbeFunc(func(_ context.Context) error {
			// 模拟第二次轮询才连通网关
			if atomic.AddInt32(&gwAttempts, 1) < 2 {
				return errors.New("gateway not ready yet")
			}
			return nil
		}),
		OpenWrt:        ow,
		Compose:        cp,
		GatewayTimeout: 500 * time.Millisecond,
		PollInterval:   20 * time.Millisecond,
	})

	cfg := &state.State{
		SchemaVersion: "v1",
		Revision:      1,
		Mode:          state.ModeDualNICRouter,
		Compute: state.ComputeSpec{
			OpenWrt: OpenWrtSpecForTest(true),
			ComposeProjects: []state.ComposeProject{
				{Name: "media"},
				{Name: "monitor"},
			},
		},
	}

	st := orch.Run(context.Background(), cfg)
	if st.Phase != PhaseReady || st.Degraded {
		t.Fatalf("编排预期成功进入 READY，实际: %+v", st)
	}

	// 验证执行顺序：先 virsh start openwrt，后依次拉起 media 与 monitor
	cmds := mock.RecordedCommands()
	if len(cmds) != 3 {
		t.Fatalf("预期记录 3 条命令（virsh + 2x docker compose），实际 %d: %+v", len(cmds), cmds)
	}
	if cmds[0].Name != "virsh" || cmds[1].Name != "docker" || cmds[2].Name != "docker" {
		t.Fatalf("命令顺序异常: %+v", cmds)
	}
	if cmds[1].Args[4] != "media" || cmds[2].Args[4] != "monitor" {
		t.Fatalf("Compose 启动顺序异常: %+v", cmds)
	}
}

func TestBootOrchestratorGatewayTimeoutDegraded(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	ow := NewOpenWrtManager("/var/lib/homelab-os", mock)
	cp := NewComposeManager("/var/lib/homelab-os", mock)

	orch := NewBootOrchestrator(BootOrchestratorConfig{
		BridgeProber: network.BridgeProbeFunc(func(_ context.Context, _ string) error {
			return nil
		}),
		GatewayProber: network.GatewayProbeFunc(func(_ context.Context) error {
			return errors.New("network unreachable")
		}),
		OpenWrt:        ow,
		Compose:        cp,
		GatewayTimeout: 80 * time.Millisecond,
		PollInterval:   20 * time.Millisecond,
	})

	cfg := &state.State{
		SchemaVersion: "v1",
		Revision:      1,
		Mode:          state.ModeDualNICRouter,
		Compute: state.ComputeSpec{
			OpenWrt: OpenWrtSpecForTest(true),
			ComposeProjects: []state.ComposeProject{
				{Name: "media"},
			},
		},
	}

	st := orch.Run(context.Background(), cfg)
	if st.Phase != PhaseDegraded || !st.Degraded || st.Warning == "" {
		t.Fatalf("网关超时应进入 DEGRADED 告警态，实际: %+v", st)
	}

	// 网关超时后必须跳过 Compose 启动，仅应执行过 virsh start
	cmds := mock.RecordedCommands()
	if len(cmds) != 1 || cmds[0].Name != "virsh" {
		t.Fatalf("网关超时后应跳过 Compose 启动，实际记录命令: %+v", cmds)
	}
}

func OpenWrtSpecForTest(enabled bool) state.OpenWrtSpec {
	return state.OpenWrtSpec{Enabled: enabled}
}
