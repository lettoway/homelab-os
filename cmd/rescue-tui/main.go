package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/network"
)

// RescueRunner 封装 rescue-tui 的在线优先与离线兜底救援逻辑。
type RescueRunner struct {
	stateDir   string
	networkDir string
	socketPath string
	store      *state.Store
	adapter    osadapter.OSAdapter
	out        io.Writer
}

// NewRescueRunner 创建 RescueRunner 实例。
func NewRescueRunner(stateDir, networkDir, socketPath string, adapter osadapter.OSAdapter, out io.Writer) *RescueRunner {
	if out == nil {
		out = os.Stdout
	}
	if adapter == nil {
		adapter = osadapter.NewDryRunAdapter(slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	return &RescueRunner{
		stateDir:   stateDir,
		networkDir: networkDir,
		socketPath: socketPath,
		store:      state.NewStore(stateDir),
		adapter:    adapter,
		out:        out,
	}
}

// ExecuteAction 执行指定的非交互救援动作。
func (r *RescueRunner) ExecuteAction(ctx context.Context, action string) error {
	switch strings.TrimSpace(strings.ToLower(action)) {
	case "status":
		return r.ActionStatus(ctx)
	case "rollback-snapshot":
		return r.ActionRollbackSnapshot(ctx)
	case "reset-network":
		return r.ActionResetNetwork(ctx)
	case "clear-passthrough":
		return r.ActionClearPassthrough()
	case "safe-reset":
		return r.ActionSafeReset(ctx)
	default:
		return fmt.Errorf("未知的 --action 参数 %q（支持: status | rollback-snapshot | reset-network | clear-passthrough | safe-reset）", action)
	}
}

// ActionStatus 优先通过 Unix Socket 获取在线健康状态，不可达时切换至离线模式展示本地状态摘要。
func (r *RescueRunner) ActionStatus(ctx context.Context) error {
	if client, err := newOnlineClient(r.socketPath); err == nil {
		if hz, hErr := client.FetchHealthz(ctx); hErr == nil {
			fmt.Fprintf(r.out, "[在线模式] 已连接 %s\n", r.socketPath)
			fmt.Fprintf(r.out, "healthz: %s\n", strings.TrimSpace(hz))
			return nil
		}
	}

	fmt.Fprintln(r.out, "homelabd 在线通道不可达，进入离线救援模式")
	fmt.Fprintf(r.out, "state_dir: %s\nnetwork_dir: %s\n", r.stateDir, r.networkDir)

	cfg, _, err := r.store.LoadState()
	if err != nil {
		fmt.Fprintf(r.out, "state.yaml 状态: 不可用 (%v)\n", err)
	} else {
		fmt.Fprintf(r.out, "state.yaml 状态: 完整 (mode=%s, revision=%d, passthrough=%d)\n",
			cfg.Mode, cfg.Revision, len(cfg.Hardware.PassthroughDevices))
	}

	if tx, txErr := r.store.ReadActiveTx(); txErr == nil && tx != nil {
		fmt.Fprintf(r.out, "active_tx.json: 存在残留事务 (tx_id=%s, state=%s)\n", tx.TxID, tx.State)
	} else {
		fmt.Fprintln(r.out, "active_tx.json: 无活跃事务")
	}
	if ev, evErr := r.store.ReadLastTxEvent(); evErr == nil && ev != nil {
		fmt.Fprintf(r.out, "最近事务记录: action=%s tx_id=%s rev=%d triggered_by=%s (%s)\n",
			ev.Action, ev.TxID, ev.ResultRevision, ev.TriggeredBy, ev.Reason)
	}
	return nil
}

// ActionRollbackSnapshot 优先尝试在线回滚活跃事务；不可达时离线恢复最近一个带完整 meta.json 的快照并清理 active_tx.json。
func (r *RescueRunner) ActionRollbackSnapshot(ctx context.Context) error {
	if tx, err := r.store.ReadActiveTx(); err == nil && tx != nil {
		if client, cErr := newOnlineClient(r.socketPath); cErr == nil {
			if rbErr := client.RollbackActiveTx(ctx, tx.TxID); rbErr == nil {
				fmt.Fprintf(r.out, "[在线模式] 已通过 Unix Socket 回滚活跃事务 %s\n", tx.TxID)
				return nil
			}
		}
	}

	fmt.Fprintln(r.out, "进入离线救援模式：查找最近完整快照执行紧急回滚")
	latestDir, meta, err := r.findLatestCompleteSnapshot()
	if err != nil {
		return err
	}

	restored, err := r.store.RestoreSnapshot(latestDir)
	if err != nil {
		return fmt.Errorf("恢复快照 %s 失败: %w", latestDir, err)
	}
	if err := r.store.RemoveActiveTx(); err != nil {
		return fmt.Errorf("清理 active_tx.json 失败: %w", err)
	}
	_ = r.store.WriteLastTxEvent(&state.TxEventRecord{
		TxID:             meta.TxID,
		Action:           "OFFLINE_ROLLBACK",
		Reason:           "通过 rescue-tui 离线恢复最近完整快照",
		PreviousRevision: meta.PreviousRevision,
		ResultRevision:   restored.Revision,
		TriggeredBy:      "rescue-tui",
		Timestamp:        time.Now().UTC(),
	})

	fmt.Fprintf(r.out, "离线快照回滚成功: tx_id=%s restored_revision=%d\n", meta.TxID, restored.Revision)
	return nil
}

func (r *RescueRunner) findLatestCompleteSnapshot() (string, *state.SnapshotMeta, error) {
	snapsRoot := filepath.Join(r.stateDir, state.SnapshotsDirName)
	entries, err := os.ReadDir(snapsRoot)
	if err != nil {
		return "", nil, fmt.Errorf("读取快照目录 %s 失败: %w", snapsRoot, err)
	}

	var (
		bestDir  string
		bestMeta *state.SnapshotMeta
	)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(snapsRoot, entry.Name())
		metaBytes, err := os.ReadFile(filepath.Join(dir, state.SnapshotMetaFile))
		if err != nil {
			continue
		}
		var meta state.SnapshotMeta
		if err := json.Unmarshal(metaBytes, &meta); err != nil || !meta.Complete {
			continue
		}
		if bestMeta == nil || meta.CreatedAt.After(bestMeta.CreatedAt) {
			metaCopy := meta
			bestMeta = &metaCopy
			bestDir = dir
		}
	}

	if bestMeta == nil {
		return "", nil, errors.New("未找到任何带完整 meta.json 标记的可用快照")
	}
	return bestDir, bestMeta, nil
}

// ActionResetNetwork 仅删除 --network-dir 下所有 50-homelab-* 托管文件（保留宿主机其他文件）并尝试 networkctl reload。
func (r *RescueRunner) ActionResetNetwork(ctx context.Context) error {
	netMgr := network.NewNetworkdManager(r.networkDir, r.adapter)
	if err := netMgr.RollbackManagedFiles(ctx, nil); err != nil {
		return fmt.Errorf("重置托管网络配置失败: %w", err)
	}
	fmt.Fprintf(r.out, "已清理 %s 下所有 %s* 托管文件并触发 networkctl reload\n", r.networkDir, network.ManagedFilePrefix)
	return nil
}

// ActionClearPassthrough 将 state.yaml 中的 hardware.passthrough_devices 置空、revision+1、更新 updated_at 并原子写回。
func (r *RescueRunner) ActionClearPassthrough() error {
	cfg, _, err := r.store.LoadState()
	if err != nil {
		return fmt.Errorf("加载 state.yaml 失败: %w", err)
	}
	cfg.Hardware.PassthroughDevices = []string{}
	cfg.Revision++
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	if err := r.store.SaveState(cfg); err != nil {
		return fmt.Errorf("原子写回 state.yaml 失败: %w", err)
	}
	fmt.Fprintf(r.out, "已清空 hardware.passthrough_devices，最新 revision=%d\n", cfg.Revision)
	return nil
}

// ActionSafeReset 顺序执行 clear-passthrough + reset-network。
func (r *RescueRunner) ActionSafeReset(ctx context.Context) error {
	if err := r.ActionClearPassthrough(); err != nil {
		return err
	}
	return r.ActionResetNetwork(ctx)
}

// RunInteractive 运行纯文本编号交互菜单（仅依赖标准库）。
func (r *RescueRunner) RunInteractive(ctx context.Context, in io.Reader) error {
	scanner := bufio.NewScanner(in)
	for {
		fmt.Fprintln(r.out, "\n=== Homelab OS TTY1 救援菜单 ===")
		fmt.Fprintln(r.out, "1) 查看状态 (status)")
		fmt.Fprintln(r.out, "2) 回滚至最近完整快照 (rollback-snapshot)")
		fmt.Fprintln(r.out, "3) 清理 50-homelab-* 托管网络文件 (reset-network)")
		fmt.Fprintln(r.out, "4) 清空 PCIe 直通清单 (clear-passthrough)")
		fmt.Fprintln(r.out, "5) 安全一键重置 (safe-reset)")
		fmt.Fprintln(r.out, "0) 退出")
		fmt.Fprint(r.out, "请选择操作编号: ")

		if !scanner.Scan() {
			return scanner.Err()
		}
		choice := strings.TrimSpace(scanner.Text())
		var err error
		switch choice {
		case "0", "q", "quit":
			fmt.Fprintln(r.out, "已退出救援菜单。")
			return nil
		case "1":
			err = r.ActionStatus(ctx)
		case "2":
			err = r.ActionRollbackSnapshot(ctx)
		case "3":
			err = r.ActionResetNetwork(ctx)
		case "4":
			err = r.ActionClearPassthrough()
		case "5":
			err = r.ActionSafeReset(ctx)
		default:
			fmt.Fprintf(r.out, "无效选项: %s\n", choice)
			continue
		}
		if err != nil {
			fmt.Fprintf(r.out, "[错误] %v\n", err)
		}
	}
}

// buildRescueAdapter 按显式 --mode 参数构造执行器（对齐 homelabd：默认 dry-run，非法值直接报错）。
func buildRescueAdapter(modeFlag string, logger *slog.Logger) (osadapter.OSAdapter, osadapter.AdapterMode, error) {
	mode, err := osadapter.ParseAdapterMode(modeFlag)
	if err != nil {
		return nil, "", err
	}
	if mode == osadapter.ModeReal {
		return osadapter.NewRealAdapter(logger), mode, nil
	}
	return osadapter.NewDryRunAdapter(logger), mode, nil
}

func main() {
	var (
		stateDir   = flag.String("state-dir", "/var/lib/homelab-os", "运行时状态根目录")
		networkDir = flag.String("network-dir", network.DefaultNetworkdDir, "systemd-networkd 配置目录")
		unixSocket = flag.String("unix-socket", "/run/homelab-os/homelabd.sock", "homelabd 本机 Unix Socket 路径")
		modeFlag   = flag.String("mode", "dry-run", "宿主机执行器运行模式：dry-run（默认安全模式）或 real（显式真执行模式）")
		action     = flag.String("action", "", "非交互救援动作: status | rollback-snapshot | reset-network | clear-passthrough | safe-reset")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	adapter, _, err := buildRescueAdapter(*modeFlag, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "启动参数 --mode 非法: %v\n", err)
		os.Exit(1)
	}
	runner := NewRescueRunner(*stateDir, *networkDir, *unixSocket, adapter, os.Stdout)

	ctx := context.Background()
	if strings.TrimSpace(*action) != "" {
		if err := runner.ExecuteAction(ctx, *action); err != nil {
			fmt.Fprintf(os.Stderr, "执行救援动作失败: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := runner.RunInteractive(ctx, os.Stdin); err != nil {
		fmt.Fprintf(os.Stderr, "交互菜单异常退出: %v\n", err)
		os.Exit(1)
	}
}
