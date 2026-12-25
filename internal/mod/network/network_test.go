package network

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
)

func findRendered(files []RenderedFile, name string) (RenderedFile, bool) {
	for _, f := range files {
		if f.Name == name {
			return f, true
		}
	}
	return RenderedFile{}, false
}

func TestCompileNetworkdThreeTopologies(t *testing.T) {
	// 1. single_nic_side：br-lan + DHCP=yes，不强制绑死 OpenWrt 网关
	single := &state.State{
		SchemaVersion: "v1",
		Revision:      1,
		Mode:          state.ModeSingleNICSide,
		Network: state.NetworkSpec{
			Ports: []state.PortSpec{
				{Name: "enp1s0", MAC: "52:54:00:00:00:01", Role: state.PortRoleLANBridge},
			},
		},
	}
	files1, err := CompileNetworkd(single)
	if err != nil {
		t.Fatalf("single_nic_side 编译失败: %v", err)
	}
	for _, f := range files1 {
		if !strings.HasPrefix(f.Name, ManagedFilePrefix) {
			t.Fatalf("文件名未带 50-homelab- 前缀: %s", f.Name)
		}
	}
	lanNet, ok := findRendered(files1, "50-homelab-br-lan.network")
	if !ok || !strings.Contains(lanNet.Content, "DHCP=yes") {
		t.Fatalf("single_nic_side br-lan 应启用 DHCP=yes: %+v", lanNet)
	}

	// 2. dual_nic_router：lan_fallback_ip + WAN 未直通自动降级 br-wan
	dual := &state.State{
		SchemaVersion: "v1",
		Revision:      1,
		Mode:          state.ModeDualNICRouter,
		Network: state.NetworkSpec{
			LANFallbackIP: "192.168.100.254/24",
			Ports: []state.PortSpec{
				{Name: "enp1s0", MAC: "52:54:00:00:00:01", PCIAddr: "0000:01:00.0", Role: state.PortRoleWAN},
				{Name: "enp2s0", MAC: "52:54:00:00:00:02", PCIAddr: "0000:02:00.0", Role: state.PortRoleLANBridge},
			},
		},
	}
	files2, err := CompileNetworkd(dual)
	if err != nil {
		t.Fatalf("dual_nic_router 编译失败: %v", err)
	}
	lanNet2, ok := findRendered(files2, "50-homelab-br-lan.network")
	if !ok || !strings.Contains(lanNet2.Content, "Address=192.168.100.254/24") {
		t.Fatalf("dual_nic_router br-lan 应包含 lan_fallback_ip: %q", lanNet2.Content)
	}
	if _, ok := findRendered(files2, "50-homelab-br-wan.netdev"); !ok {
		t.Fatalf("dual_nic_router WAN 未直通时应生成 50-homelab-br-wan.netdev")
	}
	wanPort, ok := findRendered(files2, "50-homelab-enp1s0.network")
	if !ok || !strings.Contains(wanPort.Content, "Bridge=br-wan") {
		t.Fatalf("dual_nic_router WAN 未直通时应绑定 br-wan: %q", wanPort.Content)
	}

	// 3. multi_nic_router：默认 192.168.99.1/24 + DHCPServer=yes + EmitRouter=no + EmitDNS=no
	multi := &state.State{
		SchemaVersion: "v1",
		Revision:      1,
		Mode:          state.ModeMultiNICRouter,
		Network: state.NetworkSpec{
			Ports: []state.PortSpec{
				{Name: "enp1s0", MAC: "52:54:00:00:00:01", PCIAddr: "0000:01:00.0", Role: state.PortRoleWAN},
				{Name: "enp2s0", MAC: "52:54:00:00:00:02", PCIAddr: "0000:02:00.0", Role: state.PortRoleLANBridge},
				{Name: "enp3s0", MAC: "52:54:00:00:00:03", PCIAddr: "0000:03:00.0", Role: state.PortRoleMgmtRescue},
			},
		},
		Hardware: state.HardwareSpec{
			PassthroughDevices: []string{"0000:01:00.0"}, // WAN 已直通，不应生成 br-wan
		},
	}
	files3, err := CompileNetworkd(multi)
	if err != nil {
		t.Fatalf("multi_nic_router 编译失败: %v", err)
	}
	if _, ok := findRendered(files3, "50-homelab-br-wan.netdev"); ok {
		t.Fatalf("WAN 已直通时不应生成 br-wan.netdev")
	}
	mgmtFile, ok := findRendered(files3, "50-homelab-enp3s0.network")
	if !ok {
		t.Fatalf("multi_nic_router 缺少 MGMT_RESCUE 文件")
	}
	for _, want := range []string{"Address=192.168.99.1/24", "DHCPServer=yes", "EmitRouter=no", "EmitDNS=no"} {
		if !strings.Contains(mgmtFile.Content, want) {
			t.Fatalf("MGMT_RESCUE 文件缺少 %q:\n%s", want, mgmtFile.Content)
		}
	}
	if strings.Contains(mgmtFile.Content, "Bridge=") {
		t.Fatalf("MGMT_RESCUE 严禁加入任何网桥:\n%s", mgmtFile.Content)
	}

	// 自定义 rescue_cidr
	multi.Network.RescueCIDR = "10.99.0.1/24"
	files3Custom, err := CompileNetworkd(multi)
	if err != nil {
		t.Fatalf("自定义 rescue_cidr 编译失败: %v", err)
	}
	mgmtCustom, _ := findRendered(files3Custom, "50-homelab-enp3s0.network")
	if !strings.Contains(mgmtCustom.Content, "Address=10.99.0.1/24") {
		t.Fatalf("自定义 rescue_cidr 未生效:\n%s", mgmtCustom.Content)
	}
}

func TestManagedPrefixApplyAndRollbackBoundary(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	// 预先放入宿主机非托管文件与旧的托管文件
	_ = mock.WriteFileAtomic("/etc/systemd/network/10-host-manual.network", []byte("[Match]\nName=eth9\n"), 0o644)
	_ = mock.WriteFileAtomic("/etc/systemd/network/50-homelab-old-stale.network", []byte("stale"), 0o644)

	mgr := NewNetworkdManager("/etc/systemd/network", mock)
	cfg := &state.State{
		SchemaVersion: "v1",
		Revision:      1,
		Mode:          state.ModeSingleNICSide,
		Network: state.NetworkSpec{
			Ports: []state.PortSpec{
				{Name: "enp1s0", MAC: "52:54:00:00:00:01", Role: state.PortRoleLANBridge},
			},
		},
	}

	prev, err := mgr.ApplyManagedFiles(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ApplyManagedFiles 失败: %v", err)
	}
	if len(prev.Delete) != 1 || prev.Delete[0] != "50-homelab-old-stale.network" {
		t.Fatalf("预期清理旧托管文件，实际 Delete=%v", prev.Delete)
	}
	// 非托管文件必须完好无损
	hostData, err := mock.ReadFile("/etc/systemd/network/10-host-manual.network")
	if err != nil || string(hostData) != "[Match]\nName=eth9\n" {
		t.Fatalf("非托管文件被破坏: %q err=%v", string(hostData), err)
	}

	// 执行无 previous 的彻底回滚清理，仅应删除 50-homelab-* 文件
	if err := mgr.RollbackManagedFiles(context.Background(), nil); err != nil {
		t.Fatalf("RollbackManagedFiles(nil) 失败: %v", err)
	}
	entries, err := mock.ReadDir("/etc/systemd/network")
	if err != nil {
		t.Fatalf("ReadDir 失败: %v", err)
	}
	if len(entries) != 1 || entries[0] != "10-host-manual.network" {
		t.Fatalf("回滚后应仅保留宿主机非托管文件，实际剩余: %v", entries)
	}
}

func TestBlinkLimitsAndConcurrentConflict(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	blinker := NewBlinker(mock)

	// 1. 非法时长（31s / -1s）与非法网卡名拦截
	if err := blinker.BlinkNIC(context.Background(), "enp2s0", 31); !errors.Is(err, ErrInvalidBlinkDuration) {
		t.Fatalf("31s 应返回 ErrInvalidBlinkDuration，实际: %v", err)
	}
	if err := blinker.BlinkNIC(context.Background(), "enp2s0;rm -rf /", 5); !errors.Is(err, ErrInvalidBlinkIface) {
		t.Fatalf("注入网卡名应返回 ErrInvalidBlinkIface，实际: %v", err)
	}

	// 2. duration=0 默认 10s
	if err := blinker.BlinkNIC(context.Background(), "enp2s0", 0); err != nil {
		t.Fatalf("默认时长 Blink 失败: %v", err)
	}
	cmds := mock.RecordedCommands()
	if len(cmds) != 1 || cmds[0].Name != "ethtool" || len(cmds[0].Args) != 3 || cmds[0].Args[2] != "10" {
		t.Fatalf("预期记录 ethtool -p enp2s0 10，实际: %+v", cmds)
	}

	// 3. 并发冲突测试：使用自定义阻塞 adapter 验证同一网口并发返回 ErrBlinkBusy，释放后可再调用
	blocking := &blockingBlinkAdapter{
		MockAdapter: osadapter.NewMockAdapter(),
		started:     make(chan struct{}),
		release:     make(chan struct{}),
	}
	b2 := NewBlinker(blocking)

	var wg sync.WaitGroup
	wg.Add(1)
	var err1 error
	go func() {
		defer wg.Done()
		err1 = b2.BlinkNIC(context.Background(), "enp2s0", 5)
	}()

	<-blocking.started
	if err2 := b2.BlinkNIC(context.Background(), "enp2s0", 5); !errors.Is(err2, ErrBlinkBusy) {
		t.Fatalf("同一网口并发调用应返回 ErrBlinkBusy，实际: %v", err2)
	}

	close(blocking.release)
	wg.Wait()
	if err1 != nil {
		t.Fatalf("首次 Blink 应成功: %v", err1)
	}

	// 释放后再次调用应成功
	blocking.block = false
	if err3 := b2.BlinkNIC(context.Background(), "enp2s0", 3); err3 != nil {
		t.Fatalf("释放后再次 Blink 失败: %v", err3)
	}
}

type blockingBlinkAdapter struct {
	*osadapter.MockAdapter
	started chan struct{}
	release chan struct{}
	once    sync.Once
	block   bool
}

func (b *blockingBlinkAdapter) RunCommand(ctx context.Context, name string, args ...string) (string, string, error) {
	b.once.Do(func() {
		b.block = true
		close(b.started)
	})
	if b.block {
		select {
		case <-b.release:
		case <-time.After(3 * time.Second):
		}
	}
	return b.MockAdapter.RunCommand(ctx, name, args...)
}

func TestValidateIOMMUPassthroughCrossCheck(t *testing.T) {
	baseCfg := func(passthrough string) *state.State {
		return &state.State{
			SchemaVersion: "v1",
			Revision:      1,
			Mode:          state.ModeMultiNICRouter,
			Network: state.NetworkSpec{
				Ports: []state.PortSpec{
					{Name: "enp1s0", MAC: "52:54:00:00:00:01", PCIAddr: "0000:01:00.0", Role: state.PortRoleWAN},
					{Name: "enp2s0", MAC: "52:54:00:00:00:02", PCIAddr: "0000:02:00.0", Role: state.PortRoleLANBridge},
					{Name: "enp3s0", MAC: "52:54:00:00:00:03", PCIAddr: "0000:03:00.0", Role: state.PortRoleMgmtRescue},
				},
			},
			Hardware: state.HardwareSpec{
				PassthroughDevices: []string{passthrough},
			},
		}
	}

	inv := &hardware.Inventory{
		IOMMUEnabled: true,
		IOMMUGroups: []hardware.IOMMUGroup{
			{
				ID: 10,
				Devices: []hardware.IOMMUDevice{
					{PCIAddr: "0000:01:00.0"},
					{PCIAddr: "0000:03:00.0"}, // 与 MGMT_RESCUE 同组
				},
			},
			{
				ID: 11,
				Devices: []hardware.IOMMUDevice{
					{PCIAddr: "0000:04:00.0"},
					{PCIAddr: "0000:05:00.0"}, // 与系统盘同组
				},
			},
			{
				ID: 12,
				Devices: []hardware.IOMMUDevice{
					{PCIAddr: "0000:06:00.0"}, // 独立安全分组
				},
			},
		},
		Disks: []hardware.DiskInfo{
			{Name: "nvme0n1", PCIAddr: "0000:05:00.0", IsOSDisk: true},
		},
	}

	// 1. 与 MGMT_RESCUE 同组必须拦截
	if err := ValidateIOMMUPassthrough(baseCfg("0000:01:00.0"), inv); err == nil || !strings.Contains(err.Error(), "MGMT_RESCUE") {
		t.Fatalf("与 MGMT_RESCUE 同组直通应被拦截，实际: %v", err)
	}

	// 2. 与 is_os_disk=true 磁盘同组必须拦截
	if err := ValidateIOMMUPassthrough(baseCfg("0000:04:00.0"), inv); err == nil || !strings.Contains(err.Error(), "系统盘") {
		t.Fatalf("与系统盘同组直通应被拦截，实际: %v", err)
	}

	// 3. 独立分组应放行
	if err := ValidateIOMMUPassthrough(baseCfg("0000:06:00.0"), inv); err != nil {
		t.Fatalf("独立 IOMMU 分组应放行，实际: %v", err)
	}

	// 4. 无 IOMMU 环境不报错
	if err := ValidateIOMMUPassthrough(baseCfg("0000:01:00.0"), &hardware.Inventory{IOMMUEnabled: false}); err != nil {
		t.Fatalf("IOMMU 未开启时应跳过分组冲突校验，实际: %v", err)
	}
}

func TestValidatePassthroughAgainstManagementFailClosed(t *testing.T) {
	// 1. 探测信息缺失时 fail-closed 拦截
	emptyMock := osadapter.NewMockAdapter()
	if err := ValidatePassthroughAgainstManagement(context.Background(), emptyMock, []string{"0000:02:00.0"}, nil); !errors.Is(err, ErrMgmtInterfaceProtected) {
		t.Fatalf("探测信息缺失时应 fail-closed 返回 ErrMgmtInterfaceProtected，实际: %v", err)
	}

	// 2. 模拟宿主机默认路由在 br-lan，br-lan 物理成员为 enp2s0 (0000:02:00.0)
	mock := osadapter.NewMockAdapter()
	_ = mock.WriteFileAtomic("/proc/net/route", []byte("Iface\tDestination\tGateway\n"+"br-lan\t00000000\t0105A8C0\n"), 0o644)
	mock.InjectCommandResult("ip", osadapter.CommandResult{
		Stdout: "2: br-lan    inet 192.168.5.11/24 brd 192.168.5.255 scope global br-lan\n",
	})
	mock.SetDir("/sys/class/net/br-lan/brif", []string{"enp2s0"})
	mock.SetSymlink("/sys/class/net/enp2s0/device", "../../../0000:02:00.0")
	mock.SetSymlink("/sys/class/net/enp1s0/device", "../../../0000:01:00.0")

	inv := &hardware.Inventory{
		IOMMUEnabled: true,
		IOMMUGroups: []hardware.IOMMUGroup{
			{ID: 1, Devices: []hardware.IOMMUDevice{{PCIAddr: "0000:02:00.0"}, {PCIAddr: "0000:02:00.1"}}},
			{ID: 2, Devices: []hardware.IOMMUDevice{{PCIAddr: "0000:01:00.0"}}},
		},
	}

	// 2a. 直接直通管理网桥成员 enp2s0 -> 拦截
	if err := ValidatePassthroughAgainstManagement(context.Background(), mock, []string{"0000:02:00.0"}, inv); !errors.Is(err, ErrMgmtInterfaceProtected) {
		t.Fatalf("直通管理网桥成员应被拦截，实际: %v", err)
	}
	// 2b. 直通与管理网口同 IOMMU 分组的设备 0000:02:00.1 -> 拦截
	if err := ValidatePassthroughAgainstManagement(context.Background(), mock, []string{"0000:02:00.1"}, inv); !errors.Is(err, ErrMgmtInterfaceProtected) {
		t.Fatalf("直通与管理网口同组设备应被拦截，实际: %v", err)
	}
	// 2c. 直通独立分组的非管理口 0000:01:00.0 -> 放行
	if err := ValidatePassthroughAgainstManagement(context.Background(), mock, []string{"0000:01:00.0"}, inv); err != nil {
		t.Fatalf("直通独立非管理口应放行，实际: %v", err)
	}
}
