package network

import (
	"context"
	"errors"
	"fmt"
	"os"
	stdpath "path"
	"sort"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
)

// NetworkdManager 负责将声明式 state.yaml 编译为 50-homelab-* 托管文件并经由 OSAdapter 应用或回滚。
type NetworkdManager struct {
	networkDir string
	adapter    osadapter.OSAdapter
}

// NewNetworkdManager 创建 NetworkdManager；若 networkDir 为空则默认使用 /etc/systemd/network。
func NewNetworkdManager(networkDir string, adapter osadapter.OSAdapter) *NetworkdManager {
	dir := strings.TrimSpace(networkDir)
	if dir == "" {
		dir = DefaultNetworkdDir
	}
	dir = strings.ReplaceAll(strings.TrimRight(dir, "/\\"), "\\", "/")
	return &NetworkdManager{
		networkDir: dir,
		adapter:    adapter,
	}
}

// NetworkDir 返回当前托管的 systemd-networkd 目录路径。
func (m *NetworkdManager) NetworkDir() string {
	return m.networkDir
}

// CompileNetworkd 是纯函数，根据声明式 State 编译出所有带 50-homelab- 前缀的 systemd-networkd 单元文件。
func CompileNetworkd(cfg *state.State) ([]RenderedFile, error) {
	if err := state.Validate(cfg); err != nil {
		return nil, fmt.Errorf("网络配置编译预检失败: %w", err)
	}

	passthroughSet := make(map[string]struct{}, len(cfg.Hardware.PassthroughDevices))
	for _, dev := range cfg.Hardware.PassthroughDevices {
		norm := strings.ToLower(strings.TrimSpace(dev))
		if norm != "" {
			passthroughSet[norm] = struct{}{}
		}
	}

	files := make([]RenderedFile, 0, len(cfg.Network.Ports)+4)

	// 1. 所有模式均构建核心网桥 br-lan
	files = append(files, RenderedFile{
		Name:    ManagedFilePrefix + DefaultLANBridge + ".netdev",
		Content: "[NetDev]\nName=" + DefaultLANBridge + "\nKind=bridge\n",
	})

	var lanNetContent strings.Builder
	lanNetContent.WriteString("[Match]\nName=" + DefaultLANBridge + "\n\n[Network]\nDHCP=yes\n")
	// dual_nic_router / multi_nic_router 模式下，若配置了 lan_fallback_ip，附加静态保底地址
	if cfg.Mode != state.ModeSingleNICSide && strings.TrimSpace(cfg.Network.LANFallbackIP) != "" {
		lanNetContent.WriteString("Address=" + strings.TrimSpace(cfg.Network.LANFallbackIP) + "\n")
	}
	files = append(files, RenderedFile{
		Name:    ManagedFilePrefix + DefaultLANBridge + ".network",
		Content: lanNetContent.String(),
	})

	// 2. 遍历物理网口按角色生成绑定文件
	needWANBridge := false
	rescueCIDR := strings.TrimSpace(cfg.Network.RescueCIDR)
	if rescueCIDR == "" {
		rescueCIDR = state.DefaultRescueCIDR
	}

	for _, port := range cfg.Network.Ports {
		switch port.Role {
		case state.PortRoleLANBridge:
			files = append(files, RenderedFile{
				Name: ManagedFilePrefix + port.Name + ".network",
				Content: fmt.Sprintf(
					"[Match]\nName=%s\nMACAddress=%s\n\n[Network]\nBridge=%s\n",
					port.Name, port.MAC, DefaultLANBridge,
				),
			})

		case state.PortRoleWAN:
			if cfg.Mode == state.ModeSingleNICSide {
				continue
			}
			normPCI := strings.ToLower(strings.TrimSpace(port.PCIAddr))
			_, isPassthrough := passthroughSet[normPCI]
			if normPCI == "" || !isPassthrough {
				needWANBridge = true
				files = append(files, RenderedFile{
					Name: ManagedFilePrefix + port.Name + ".network",
					Content: fmt.Sprintf(
						"[Match]\nName=%s\nMACAddress=%s\n\n[Network]\nBridge=%s\n",
						port.Name, port.MAC, DefaultWANBridge,
					),
				})
			}

		case state.PortRoleMgmtRescue:
			// MGMT_RESCUE 独立保底管理口：绝不加入 br-lan/br-wan；
			// 启用内置 DHCPServer=yes，同时显式 EmitRouter=no 与 EmitDNS=no，防止劫持运维笔记本默认路由。
			files = append(files, RenderedFile{
				Name: ManagedFilePrefix + port.Name + ".network",
				Content: fmt.Sprintf(
					"[Match]\nName=%s\nMACAddress=%s\n\n[Network]\nAddress=%s\nDHCPServer=yes\nConfigureWithoutCarrier=yes\n\n[DHCPServer]\nPoolOffset=100\nPoolSize=50\nEmitRouter=no\nEmitDNS=no\n",
					port.Name, port.MAC, rescueCIDR,
				),
			})
		}
	}

	// 3. 若 WAN 未直通，生成降级网桥 br-wan
	if needWANBridge {
		files = append(files,
			RenderedFile{
				Name:    ManagedFilePrefix + DefaultWANBridge + ".netdev",
				Content: "[NetDev]\nName=" + DefaultWANBridge + "\nKind=bridge\n",
			},
			RenderedFile{
				Name:    ManagedFilePrefix + DefaultWANBridge + ".network",
				Content: "[Match]\nName=" + DefaultWANBridge + "\n\n[Network]\nConfigureWithoutCarrier=yes\n",
			},
		)
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].Name < files[j].Name
	})
	return files, nil
}

// listManagedFiles 仅列出目标目录下以 50-homelab- 开头的托管文件名。
func (m *NetworkdManager) listManagedFiles() ([]string, error) {
	entries, err := m.adapter.ReadDir(m.networkDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, nil
		}
		if m.adapter.IsDryRun() {
			return []string{}, nil
		}
		return nil, fmt.Errorf("读取目录 %s 失败: %w", m.networkDir, err)
	}

	var managed []string
	for _, name := range entries {
		if strings.HasPrefix(name, ManagedFilePrefix) {
			managed = append(managed, name)
		}
	}
	sort.Strings(managed)
	return managed, nil
}

// Preview 对比目标目录现有 50-homelab-* 文件，返回新增、覆盖、删除清单与拟执行命令。
func (m *NetworkdManager) Preview(ctx context.Context, cfg *state.State) (*PreviewResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	files, err := CompileNetworkd(cfg)
	if err != nil {
		return nil, err
	}

	existingList, err := m.listManagedFiles()
	if err != nil {
		return nil, err
	}
	existingSet := make(map[string]struct{}, len(existingList))
	for _, name := range existingList {
		existingSet[name] = struct{}{}
	}

	desiredSet := make(map[string]struct{}, len(files))
	var createList, updateList, deleteList []string
	for _, f := range files {
		desiredSet[f.Name] = struct{}{}
		if _, exists := existingSet[f.Name]; exists {
			updateList = append(updateList, f.Name)
		} else {
			createList = append(createList, f.Name)
		}
	}
	for _, name := range existingList {
		if _, keep := desiredSet[name]; !keep {
			deleteList = append(deleteList, name)
		}
	}

	return &PreviewResult{
		NetworkDir: m.networkDir,
		Create:     nonNilSlice(createList),
		Update:     nonNilSlice(updateList),
		Delete:     nonNilSlice(deleteList),
		Files:      files,
		Commands:   []string{"networkctl reload"},
	}, nil
}

// ApplyManagedFiles 原子写入新生成的 50-homelab-* 文件，清理不再需要的旧托管文件，并执行 networkctl reload。
func (m *NetworkdManager) ApplyManagedFiles(ctx context.Context, cfg *state.State) (*PreviewResult, error) {
	preview, err := m.Preview(ctx, cfg)
	if err != nil {
		return nil, err
	}

	for _, f := range preview.Files {
		if !strings.HasPrefix(f.Name, ManagedFilePrefix) {
			return nil, fmt.Errorf("安全红线拦截: 拒绝写入非托管前缀文件 %s", f.Name)
		}
		target := stdpath.Join(m.networkDir, f.Name)
		if err := m.adapter.WriteFileAtomic(target, []byte(f.Content), 0o644); err != nil {
			return nil, fmt.Errorf("原子写入托管网络文件 %s 失败: %w", target, err)
		}
	}

	for _, stale := range preview.Delete {
		if !strings.HasPrefix(stale, ManagedFilePrefix) {
			continue
		}
		target := stdpath.Join(m.networkDir, stale)
		if err := m.adapter.RemoveFile(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("清理旧托管网络文件 %s 失败: %w", target, err)
		}
	}

	if _, stderr, err := m.adapter.RunCommand(ctx, "networkctl", "reload"); err != nil {
		return nil, fmt.Errorf("执行 networkctl reload 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	return preview, nil
}

// RollbackManagedFiles 仅恢复或清理带 50-homelab- 前缀的托管文件，绝不触碰宿主机非托管文件，随后执行 networkctl reload。
// 当 previous != nil 时恢复旧版声明式网络配置；当 previous == nil 时清空全部 50-homelab-* 托管文件。
func (m *NetworkdManager) RollbackManagedFiles(ctx context.Context, previous *state.State) error {
	if previous != nil {
		_, err := m.ApplyManagedFiles(ctx, previous)
		return err
	}

	managed, err := m.listManagedFiles()
	if err != nil {
		return err
	}
	for _, name := range managed {
		if !strings.HasPrefix(name, ManagedFilePrefix) {
			continue
		}
		target := stdpath.Join(m.networkDir, name)
		if err := m.adapter.RemoveFile(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("清理托管网络文件 %s 失败: %w", target, err)
		}
	}

	if _, stderr, err := m.adapter.RunCommand(ctx, "networkctl", "reload"); err != nil {
		return fmt.Errorf("回滚后执行 networkctl reload 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
