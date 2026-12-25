package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lettoway/homelab-os/internal/api"
	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/network"
)

func main() {
	var (
		listenAddr = flag.String("listen", "127.0.0.1:8080", "HTTP 控制面监听地址（默认仅监听本机回环）")
		unixSocket = flag.String("unix-socket", "", "可选本机 Unix Domain Socket 监听路径（仅 Linux/Unix 支持，权限 0660）")
		authToken  = flag.String("auth-token", "", "可选 Bearer Token（监听非回环 HTTP 地址时必填）")
		modeFlag   = flag.String("mode", "dry-run", "宿主机执行器运行模式：dry-run（默认安全模式）或 real（显式真执行模式）")
		dryRun     = flag.Bool("dry-run", false, "兼容开关：启用只读/模拟模式（不可与 --mode=real 同时使用）")
		stateDir   = flag.String("state-dir", "/var/lib/homelab-os", "运行时状态根目录")
		seedConfig = flag.String("seed-config", "", "首次启动种子配置路径（仅当 state.yaml 不存在时生效）")
		safeMode   = flag.Bool("safe-mode", false, "强制安全模式启动（仅开放只读查询、手动回滚与 /healthz）")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	// 0a. 严格校验 --mode 参数（非法值直接报错退出，严禁静默回退）
	adapterMode, err := osadapter.ParseAdapterMode(*modeFlag)
	if err != nil {
		logger.Error("启动参数 --mode 非法", slog.Any("error", err))
		os.Exit(1)
	}
	if *dryRun && adapterMode == osadapter.ModeReal {
		logger.Error("启动参数冲突：不能同时传入 --dry-run 与 --mode=real")
		os.Exit(1)
	}
	effectiveDryRun := *dryRun || adapterMode == osadapter.ModeDryRun

	// 0. 启动安全护栏：非回环 HTTP 监听且无 --auth-token 时直接拒绝启动
	listenTrimmed := strings.TrimSpace(*listenAddr)
	unixTrimmed := strings.TrimSpace(*unixSocket)
	if listenTrimmed == "" && unixTrimmed == "" {
		logger.Error("启动参数错误：--listen 与 --unix-socket 不能同时为空")
		os.Exit(1)
	}
	if listenTrimmed != "" {
		if err := api.ValidateListenSecurity(listenTrimmed, *authToken); err != nil {
			logger.Error("HTTP 监听安全校验未通过", slog.Any("error", err))
			os.Exit(1)
		}
	}

	// 1. 初始化状态存储并根据真相源优先级处理 --seed-config
	store := state.NewStore(*stateDir)
	seeded, err := store.InitFromSeed(*seedConfig)
	if err != nil {
		logger.Error("初始化状态目录失败", slog.String("state_dir", *stateDir), slog.Any("error", err))
		os.Exit(1)
	}
	if seeded {
		logger.Info("已从种子配置初始化 state.yaml 与校验文件",
			slog.String("seed_config", *seedConfig),
			slog.String("state_path", store.StatePath()),
		)
	}

	// 2. 按显式 --mode 参数构造执行器（默认 dry-run；仅显式 --mode=real 时启用 RealAdapter）
	var adapter osadapter.OSAdapter
	if adapterMode == osadapter.ModeReal {
		logger.Warn("已显式启用 --mode=real 真实宿主机执行模式（所有安全护栏继续强制生效）")
		adapter = osadapter.NewRealAdapter(logger)
	} else {
		adapter = osadapter.NewDryRunAdapter(logger)
	}

	// 3. 初始化事务状态机（自动检测并幂等回滚重启前的脏事务，含 50-homelab-* 网络配置快照）
	netMgr := network.NewNetworkdManager(network.DefaultNetworkdDir, adapter)
	txMgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       *stateDir,
		Adapter:        adapter,
		ConfirmTimeout: state.DefaultConfirmTimeout,
		SafeMode:       *safeMode,
		Logger:         logger,
		ApplyHook: func(ctx context.Context, _ osadapter.OSAdapter, candidate *state.State) error {
			_, applyErr := netMgr.ApplyManagedFiles(ctx, candidate)
			return applyErr
		},
		RollbackHook: func(ctx context.Context, _ osadapter.OSAdapter, previous *state.State) error {
			return netMgr.RollbackManagedFiles(ctx, previous)
		},
	})
	if err != nil {
		logger.Error("初始化 TxManager 失败", slog.Any("error", err))
		os.Exit(1)
	}

	// 校验当前状态可读且 SHA-256 完整（非安全模式下若损坏直接拒绝启动）
	if _, err := txMgr.CurrentState(); err != nil {
		if !txMgr.IsSafeMode() {
			logger.Error("启动校验 state.yaml 失败", slog.Any("error", err))
			os.Exit(1)
		}
		logger.Warn("安全模式下跳过严格状态校验", slog.Any("error", err))
	}

	// 4. 装配控制面 API 与监听器（HTTP + 可选 Unix Socket）
	apiServer := api.NewServerWithOptions(api.ServerOptions{
		TxManager:   txMgr,
		Adapter:     adapter,
		AdapterMode: adapterMode,
		DryRun:      effectiveDryRun,
		AuthToken:   *authToken,
	})

	var (
		servers  []*http.Server
		cleanups []func()
	)
	errCh := make(chan error, 2)

	if listenTrimmed != "" {
		tcpLn, lnErr := net.Listen("tcp", listenTrimmed)
		if lnErr != nil {
			logger.Error("监听 HTTP 地址失败", slog.String("listen", listenTrimmed), slog.Any("error", lnErr))
			os.Exit(1)
		}
		httpSrv := &http.Server{
			Handler:           apiServer.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		servers = append(servers, httpSrv)
		go func() {
			logger.Info("homelabd HTTP 控制面已启动",
				slog.String("listen", listenTrimmed),
				slog.String("state_dir", *stateDir),
				slog.Bool("dry_run", *dryRun),
				slog.Bool("safe_mode", txMgr.IsSafeMode()),
				slog.Bool("auth_enabled", strings.TrimSpace(*authToken) != ""),
			)
			if serveErr := httpSrv.Serve(tcpLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- serveErr
			}
		}()
	}

	if unixTrimmed != "" {
		unixLn, cleanup, uErr := listenUnixSocket(unixTrimmed)
		if uErr != nil {
			logger.Error("初始化 Unix Socket 失败", slog.String("unix_socket", unixTrimmed), slog.Any("error", uErr))
			os.Exit(1)
		}
		cleanups = append(cleanups, cleanup)
		unixSrv := &http.Server{
			Handler:           apiServer.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		servers = append(servers, unixSrv)
		go func() {
			logger.Info("homelabd Unix Socket 控制面已启动", slog.String("unix_socket", unixTrimmed))
			if serveErr := unixSrv.Serve(unixLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- serveErr
			}
		}()
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case <-sigCtx.Done():
		logger.Info("收到退出信号，开始优雅关闭 homelabd")
	case serveErr := <-errCh:
		logger.Error("控制面服务异常退出", slog.Any("error", serveErr))
		for _, fn := range cleanups {
			fn()
		}
		os.Exit(1)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("优雅关闭服务失败", slog.Any("error", err))
		}
	}
	for _, fn := range cleanups {
		fn()
	}
	logger.Info("homelabd 已优雅退出")
}
