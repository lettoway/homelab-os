package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	stdpath "path"
	"strconv"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/compute"
	"github.com/lettoway/homelab-os/internal/mod/hardware"
	"github.com/lettoway/homelab-os/internal/mod/network"
	"github.com/lettoway/homelab-os/internal/mod/openwrtbuilder"
	"github.com/lettoway/homelab-os/internal/mod/pveimport"
	"github.com/lettoway/homelab-os/internal/mod/storage"
)

// ServerOptions 配置控制面 HTTP Server 的全部依赖与安全参数。
type ServerOptions struct {
	TxManager    *state.TxManager
	Adapter      osadapter.OSAdapter
	AdapterMode  osadapter.AdapterMode
	DryRun       bool
	AuthToken    string
	Prober       hardware.Prober
	OpenWrt      compute.OpenWrtEngine
	Compose      compute.ComposeEngine
	Network      network.Manager
	Orchestrator   *compute.BootOrchestrator
	Storage        *storage.Service
	OpenWrtBuilder *openwrtbuilder.Service
}

// Server 封装控制面 HTTP REST API 处理器与内嵌控制台。
type Server struct {
	txManager      *state.TxManager
	adapter        osadapter.OSAdapter
	adapterMode    osadapter.AdapterMode
	dryRun         bool
	authToken      string
	prober         hardware.Prober
	openwrt        compute.OpenWrtEngine
	compose        compute.ComposeEngine
	network        network.Manager
	orchestrator   *compute.BootOrchestrator
	storage        *storage.Service
	openwrtBuilder *openwrtbuilder.Service
	mux            *http.ServeMux
}

// NewServer 保持 Phase 0 签名兼容，创建默认配置的 API Server。
func NewServer(txManager *state.TxManager, dryRun bool) *Server {
	return NewServerWithOptions(ServerOptions{
		TxManager: txManager,
		DryRun:    dryRun,
	})
}

// NewServerWithOptions 使用完整选项创建控制面 API Server。
func NewServerWithOptions(opts ServerOptions) *Server {
	adapter := opts.Adapter
	if adapter == nil {
		adapter = osadapter.NewDryRunAdapter(nil)
	}
	stateDir := ""
	if opts.TxManager != nil && opts.TxManager.Store() != nil {
		stateDir = opts.TxManager.Store().StateDir()
	}
	prober := opts.Prober
	if prober == nil {
		prober = hardware.NewSysfsProber()
	}
	ow := opts.OpenWrt
	if ow == nil {
		ow = compute.NewOpenWrtManager(stateDir, adapter)
	}
	cp := opts.Compose
	if cp == nil {
		cp = compute.NewComposeManager(stateDir, adapter)
	}
	netMgr := opts.Network
	if netMgr == nil {
		netMgr = network.NewService(network.DefaultNetworkdDir, adapter)
	}
	orch := opts.Orchestrator
	if orch == nil {
		orch = compute.NewBootOrchestrator(compute.BootOrchestratorConfig{
			BridgeProber:  network.NewAdapterBridgeProber(adapter),
			GatewayProber: network.NewAdapterGatewayProber(adapter),
			OpenWrt:       ow,
			Compose:       cp,
		})
	}
	stor := opts.Storage
	if stor == nil {
		stor = storage.NewService(adapter)
	}

	adapterMode := opts.AdapterMode
	if adapterMode == "" {
		if opts.DryRun || adapter.IsDryRun() {
			adapterMode = osadapter.ModeDryRun
		} else {
			adapterMode = osadapter.ModeReal
		}
	}

	owBuilder := opts.OpenWrtBuilder
	if owBuilder == nil {
		builderRoot := "/var/lib/homelab-os/openwrt-builder"
		if stateDir != "" {
			builderRoot = stdpath.Join(strings.ReplaceAll(strings.TrimRight(stateDir, "/\\"), "\\", "/"), "openwrt-builder")
		}
		owBuilder = openwrtbuilder.NewService(builderRoot, adapterMode)
	}

	s := &Server{
		txManager:      opts.TxManager,
		adapter:        adapter,
		adapterMode:    adapterMode,
		dryRun:         opts.DryRun,
		authToken:      strings.TrimSpace(opts.AuthToken),
		prober:         prober,
		openwrt:        ow,
		compose:        cp,
		network:        netMgr,
		orchestrator:   orch,
		storage:        stor,
		openwrtBuilder: owBuilder,
		mux:            http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// ValidateListenSecurity 校验 HTTP 监听地址与 --auth-token 的安全组合：
// 若监听地址为非回环地址（空 host、0.0.0.0、:: 或其他非 loopback IP/主机名）且未配置 authToken，返回错误拒绝启动。
func ValidateListenSecurity(listenAddr, authToken string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return fmt.Errorf("非法的 --listen 地址 %q: %w", listenAddr, err)
	}
	if isLoopbackHost(host) {
		return nil
	}
	if strings.TrimSpace(authToken) == "" {
		return fmt.Errorf("安全红线拦截: --listen=%q 为非回环监听地址，必须配置 --auth-token 后才允许启动", listenAddr)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Handler 返回挂载了 Bearer Token 鉴权中间件的路由处理器。
func (s *Server) Handler() http.Handler {
	return s.authMiddleware(s.mux)
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// GET /healthz 与 GET /（内嵌 HTML 控制台）始终免鉴权
		if r.Method == http.MethodGet && (r.URL.Path == "/healthz" || r.URL.Path == "/") {
			next.ServeHTTP(w, r)
			return
		}

		// 若配置了 authToken，则所有 /api/v1/* 请求必须通过 Bearer 鉴权（常量时间比较防时序攻击）
		if s.authToken != "" && strings.HasPrefix(r.URL.Path, "/api/v1/") {
			authHeader := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(authHeader, prefix) {
				writeError(w, http.StatusUnauthorized, "缺少或格式错误的 Authorization Bearer Token")
				return
			}
			gotToken := strings.TrimPrefix(authHeader, prefix)
			if subtle.ConstantTimeCompare([]byte(gotToken), []byte(s.authToken)) != 1 {
				writeError(w, http.StatusUnauthorized, "无效的 Bearer Token")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	// 静态控制台与健康检查（免鉴权）
	s.mux.HandleFunc("GET /{$}", s.handleIndexUI)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)

	// Phase 0：状态与事务管理
	s.mux.HandleFunc("GET /api/v1/state", s.handleGetState)
	s.mux.HandleFunc("POST /api/v1/tx/apply", s.handleTxApply)
	s.mux.HandleFunc("POST /api/v1/tx/{tx_id}/confirm", s.handleTxConfirm)
	s.mux.HandleFunc("POST /api/v1/tx/{tx_id}/rollback", s.handleTxRollback)

	// Phase 1：硬件只读探测
	s.mux.HandleFunc("GET /api/v1/hardware/inventory", s.handleHardwareInventory)
	s.mux.HandleFunc("GET /api/v1/hardware/nics", s.handleHardwareNICs)
	s.mux.HandleFunc("GET /api/v1/hardware/iommu", s.handleHardwareIOMMU)
	s.mux.HandleFunc("GET /api/v1/hardware/disks", s.handleHardwareDisks)

	// Phase 1：OpenWrt KVM 引擎
	s.mux.HandleFunc("POST /api/v1/compute/openwrt/import", s.handleOpenWrtImport)
	s.mux.HandleFunc("POST /api/v1/compute/openwrt/deploy", s.handleOpenWrtDeploy)
	s.mux.HandleFunc("POST /api/v1/compute/openwrt/start", s.handleOpenWrtStart)
	s.mux.HandleFunc("POST /api/v1/compute/openwrt/stop", s.handleOpenWrtStop)
	s.mux.HandleFunc("GET /api/v1/compute/openwrt/status", s.handleOpenWrtStatus)

	// Phase 1：Docker Compose 引擎
	s.mux.HandleFunc("GET /api/v1/compute/compose", s.handleComposeList)
	s.mux.HandleFunc("POST /api/v1/compute/compose/{project}/deploy", s.handleComposeDeploy)
	s.mux.HandleFunc("POST /api/v1/compute/compose/{project}/down", s.handleComposeDown)
	s.mux.HandleFunc("GET /api/v1/compute/compose/{project}/status", s.handleComposeStatus)
	s.mux.HandleFunc("GET /api/v1/compute/compose/{project}/logs", s.handleComposeLogs)

	// Phase 2：systemd-networkd 编译预览/应用、Blink 物理定位与启动编排状态
	s.mux.HandleFunc("GET /api/v1/network/preview", s.handleNetworkPreview)
	s.mux.HandleFunc("POST /api/v1/network/apply", s.handleNetworkApply)
	s.mux.HandleFunc("POST /api/v1/network/blink", s.handleNetworkBlink)
	s.mux.HandleFunc("GET /api/v1/compute/orchestrator/status", s.handleOrchestratorStatus)

	// Phase 4：存储池抽象、磁盘入池门禁与 SMB/NFS 共享托管
	s.mux.HandleFunc("GET /api/v1/storage/disks", s.handleStorageDisks)
	s.mux.HandleFunc("GET /api/v1/storage/pools", s.handleStoragePools)
	s.mux.HandleFunc("POST /api/v1/storage/pools/plan", s.handleStoragePoolPlan)
	s.mux.HandleFunc("POST /api/v1/storage/pools/create", s.handleStoragePoolCreate)
	s.mux.HandleFunc("POST /api/v1/storage/pools/{name}/destroy", s.handleStoragePoolDestroy)
	s.mux.HandleFunc("GET /api/v1/storage/shares/preview", s.handleStorageSharesPreview)
	s.mux.HandleFunc("POST /api/v1/storage/shares/apply", s.handleStorageSharesApply)

	// alpha.2：统一只读健康探测 API（供 Web UI 与 rescue-tui 共用，子依赖不可用时优雅降级不返回 500）
	s.mux.HandleFunc("GET /api/v1/health/probe", s.handleHealthProbe)

	// alpha.3：PVE 虚拟机配置只读迁移解析与预检（严禁修改源 VM）
	s.mux.HandleFunc("POST /api/v1/compute/pve/plan", s.handlePVEPlan)

	// beta.1：一键导出脱敏诊断包（Go 原生 tar.gz，受鉴权与回环/Unix Socket 边界保护）
	s.mux.HandleFunc("GET /api/v1/diagnostics/bundle", s.handleDiagnosticsBundle)

	// beta.2：OpenWrt 编译闭环与两级换盘门禁 API
	s.registerOpenWrtBuilderRoutes()
}

type healthzResponse struct {
	Status         string        `json:"status"`
	DryRun         bool          `json:"dry_run"`
	SafeMode       bool          `json:"safe_mode"`
	SafeModeReason string        `json:"safe_mode_reason,omitempty"`
	Revision       int           `json:"revision"`
	TxState        state.TxState `json:"tx_state"`
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	st := s.txManager.Status()
	status := "ok"
	if st.SafeMode {
		status = "degraded_safe_mode"
	}
	writeJSON(w, http.StatusOK, healthzResponse{
		Status:         status,
		DryRun:         s.dryRun || st.DryRun,
		SafeMode:       st.SafeMode,
		SafeModeReason: st.SafeModeReason,
		Revision:       st.Revision,
		TxState:        st.TxState,
	})
}

type stateResponse struct {
	State          *state.State    `json:"state"`
	TxState        state.TxState   `json:"tx_state"`
	ActiveTx       *state.ActiveTx `json:"active_tx,omitempty"`
	SafeMode       bool            `json:"safe_mode"`
	SafeModeReason string          `json:"safe_mode_reason,omitempty"`
}

func (s *Server) handleGetState(w http.ResponseWriter, _ *http.Request) {
	cfg, err := s.txManager.CurrentState()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取当前状态失败: "+err.Error())
		return
	}
	st := s.txManager.Status()
	writeJSON(w, http.StatusOK, stateResponse{
		State:          cfg,
		TxState:        st.TxState,
		ActiveTx:       st.ActiveTx,
		SafeMode:       st.SafeMode,
		SafeModeReason: st.SafeModeReason,
	})
}

type applyResponse struct {
	TxID              string        `json:"tx_id"`
	State             state.TxState `json:"state"`
	PreviousRevision  int           `json:"previous_revision"`
	CandidateRevision int           `json:"candidate_revision"`
	ConfirmDeadline   string        `json:"confirm_deadline"`
}

func (s *Server) handleTxApply(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var candidate state.State
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&candidate); err != nil {
		writeError(w, http.StatusBadRequest, "解析候选配置 JSON 失败: "+err.Error())
		return
	}

	tx, err := s.txManager.Apply(r.Context(), &candidate)
	if err != nil {
		switch {
		case errors.Is(err, state.ErrTxConflict):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, state.ErrSafeMode):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}

	writeJSON(w, http.StatusAccepted, applyResponse{
		TxID:              tx.TxID,
		State:             tx.State,
		PreviousRevision:  tx.PreviousRevision,
		CandidateRevision: tx.CandidateRevision,
		ConfirmDeadline:   tx.ConfirmDeadline.Format("2006-01-02T15:04:05Z07:00"),
	})
}

type txActionResponse struct {
	TxID    string        `json:"tx_id"`
	Outcome state.TxState `json:"outcome"`
}

func (s *Server) handleTxConfirm(w http.ResponseWriter, r *http.Request) {
	txID := strings.TrimSpace(r.PathValue("tx_id"))
	if txID == "" {
		writeError(w, http.StatusBadRequest, "缺少 tx_id 路径参数")
		return
	}

	if err := s.txManager.Confirm(txID); err != nil {
		switch {
		case errors.Is(err, state.ErrTxNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, state.ErrInvalidTxState):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, txActionResponse{
		TxID:    txID,
		Outcome: state.TxStateCommitted,
	})
}

func (s *Server) handleTxRollback(w http.ResponseWriter, r *http.Request) {
	txID := strings.TrimSpace(r.PathValue("tx_id"))
	if txID == "" {
		writeError(w, http.StatusBadRequest, "缺少 tx_id 路径参数")
		return
	}

	if err := s.txManager.Rollback(r.Context(), txID); err != nil {
		switch {
		case errors.Is(err, state.ErrTxNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, state.ErrInvalidTxState):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, txActionResponse{
		TxID:    txID,
		Outcome: state.TxStateRolledBack,
	})
}

// --- 硬件只读接口 ---

func (s *Server) handleHardwareInventory(w http.ResponseWriter, r *http.Request) {
	inv, err := s.prober.Probe(r.Context(), s.adapter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "硬件探测失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, inv)
}

func (s *Server) handleHardwareNICs(w http.ResponseWriter, r *http.Request) {
	nics, err := s.prober.ProbeNICs(r.Context(), s.adapter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "网卡探测失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nics": nics})
}

func (s *Server) handleHardwareIOMMU(w http.ResponseWriter, r *http.Request) {
	enabled, groups, err := s.prober.ProbeIOMMU(r.Context(), s.adapter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "IOMMU 探测失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"iommu_enabled": enabled,
		"iommu_groups":  groups,
	})
}

func (s *Server) handleHardwareDisks(w http.ResponseWriter, r *http.Request) {
	disks, err := s.prober.ProbeDisks(r.Context(), s.adapter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "磁盘探测失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"disks": disks})
}

// --- OpenWrt KVM 接口 ---

type openWrtImportRequest struct {
	SourcePath     string `json:"source_path"`
	Source         string `json:"source,omitempty"`
	BuilderJobID   string `json:"builder_job_id,omitempty"`
	ArtifactName   string `json:"artifact_name,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	BIOSMode       string `json:"bios_mode,omitempty"`
	ExpectedFormat string `json:"expected_format,omitempty"`
}

func (s *Server) handleOpenWrtImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBuilderBodyBytes)
	defer r.Body.Close()
	var req openWrtImportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "解析导入请求失败: "+err.Error())
		return
	}

	// beta.2: builder -> import 受控引用（4 道安全护栏，仅停在 READY_FOR_DEPLOY，不自动 deploy）
	if strings.EqualFold(strings.TrimSpace(req.Source), "builder") {
		res, err := s.openwrtBuilder.VerifyBuilderArtifactForImport(openwrtbuilder.BuilderImportRequest{
			Source:         "builder",
			BuilderJobID:   req.BuilderJobID,
			ArtifactName:   req.ArtifactName,
			ExpectedSHA256: req.ExpectedSHA256,
			BIOSMode:       req.BIOSMode,
			ExpectedFormat: req.ExpectedFormat,
		})
		if err != nil {
			if errors.Is(err, openwrtbuilder.ErrArtifactPathEscape) {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}

	res, err := s.openwrt.ImportFirmware(r.Context(), req.SourcePath)
	if err != nil {
		if errors.Is(err, compute.ErrInvalidFirmwarePath) || errors.Is(err, compute.ErrFirmwareSizeExceeded) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOpenWrtDeploy(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var spec compute.OpenWrtVMSpec
	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
		writeError(w, http.StatusBadRequest, "解析 OpenWrt 部署规格失败: "+err.Error())
		return
	}
	_ = compute.EnsureOpenWrtVMSpecDefaults(&spec)
	if spec.Mode == "" && s.txManager != nil {
		if cur, err := s.txManager.CurrentState(); err == nil && cur != nil {
			spec.Mode = cur.Mode
		}
	}
	// 管理网口防误切保护：若配置了 WAN PCIe 直通，前置校验宿主机管理网口与 IOMMU 分组冲突（fail-closed）
	if strings.TrimSpace(spec.WANPCIAddr) != "" {
		inv, _ := s.prober.Probe(r.Context(), s.adapter)
		if err := network.ValidatePassthroughAgainstManagement(r.Context(), s.adapter, []string{spec.WANPCIAddr}, inv); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	st, err := s.openwrt.Deploy(r.Context(), spec)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleOpenWrtStart(w http.ResponseWriter, r *http.Request) {
	if err := s.openwrt.Start(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"action": "start", "status": "ok"})
}

type openWrtStopRequest struct {
	Force bool `json:"force"`
}

func (s *Server) handleOpenWrtStop(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var req openWrtStopRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "解析停止请求失败: "+err.Error())
		return
	}
	if err := s.openwrt.Stop(r.Context(), req.Force); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": "stop", "force": req.Force, "status": "ok"})
}

func (s *Server) handleOpenWrtStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.openwrt.Status(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// --- Docker Compose 接口 ---

func (s *Server) handleComposeList(w http.ResponseWriter, r *http.Request) {
	projects, err := s.compose.ListProjects(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": projects})
}

type composeDeployRequest struct {
	ComposeYAML string `json:"compose_yaml"`
	Env         string `json:"env,omitempty"`
}

func (s *Server) handleComposeDeploy(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	project := strings.TrimSpace(r.PathValue("project"))
	var req composeDeployRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "解析 Compose 部署请求失败: "+err.Error())
		return
	}

	if err := s.compose.Deploy(r.Context(), project, req.ComposeYAML, req.Env); err != nil {
		if errors.Is(err, compute.ErrInvalidProjectName) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"project": project, "status": "deployed"})
}

func (s *Server) handleComposeDown(w http.ResponseWriter, r *http.Request) {
	project := strings.TrimSpace(r.PathValue("project"))
	if err := s.compose.Down(r.Context(), project); err != nil {
		if errors.Is(err, compute.ErrInvalidProjectName) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"project": project, "status": "down"})
}

func (s *Server) handleComposeStatus(w http.ResponseWriter, r *http.Request) {
	project := strings.TrimSpace(r.PathValue("project"))
	st, err := s.compose.Status(r.Context(), project)
	if err != nil {
		if errors.Is(err, compute.ErrInvalidProjectName) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleComposeLogs(w http.ResponseWriter, r *http.Request) {
	project := strings.TrimSpace(r.PathValue("project"))
	tail := compute.DefaultLogTail
	if rawTail := strings.TrimSpace(r.URL.Query().Get("tail")); rawTail != "" {
		parsed, err := strconv.Atoi(rawTail)
		if err != nil {
			writeError(w, http.StatusBadRequest, "tail 必须为整数")
			return
		}
		tail = parsed
	}

	logs, err := s.compose.Logs(r.Context(), project, tail)
	if err != nil {
		if errors.Is(err, compute.ErrInvalidProjectName) || errors.Is(err, compute.ErrInvalidTail) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project": project,
		"tail":    tail,
		"logs":    logs,
	})
}

// --- Phase 2：网络与启动编排接口 ---

func (s *Server) handleNetworkPreview(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.txManager.CurrentState()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取当前状态失败: "+err.Error())
		return
	}
	preview, err := s.network.Preview(r.Context(), cfg)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *Server) handleNetworkApply(w http.ResponseWriter, r *http.Request) {
	if s.txManager != nil && s.txManager.IsSafeMode() {
		writeError(w, http.StatusServiceUnavailable, state.ErrSafeMode.Error())
		return
	}
	cfg, err := s.txManager.CurrentState()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取当前状态失败: "+err.Error())
		return
	}
	if inv, probeErr := s.prober.Probe(r.Context(), s.adapter); probeErr == nil {
		if err := network.ValidateIOMMUPassthrough(cfg, inv); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	res, err := s.network.ApplyManagedFiles(r.Context(), cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type networkBlinkRequest struct {
	Iface       string `json:"iface"`
	DurationSec int    `json:"duration_sec"`
}

func (s *Server) handleNetworkBlink(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var req networkBlinkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "解析 blink 请求失败: "+err.Error())
		return
	}
	if err := s.network.BlinkNIC(r.Context(), req.Iface, req.DurationSec); err != nil {
		switch {
		case errors.Is(err, network.ErrInvalidBlinkIface), errors.Is(err, network.ErrInvalidBlinkDuration):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, network.ErrBlinkBusy):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	dur := req.DurationSec
	if dur == 0 {
		dur = network.DefaultBlinkDurationSec
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"iface":        req.Iface,
		"duration_sec": dur,
		"status":       "ok",
	})
}

func (s *Server) handleOrchestratorStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.orchestrator.Status())
}

// --- Phase 4：存储池与共享托管接口 ---

func (s *Server) handleStorageDisks(w http.ResponseWriter, r *http.Request) {
	inv, err := s.prober.Probe(r.Context(), s.adapter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "探测磁盘失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"disks": storage.EvaluateDisks(inv),
	})
}

func (s *Server) handleStoragePools(w http.ResponseWriter, r *http.Request) {
	var configured []state.StoragePool
	if s.txManager != nil {
		if cur, err := s.txManager.CurrentState(); err == nil && cur != nil {
			configured = cur.Storage.Pools
		}
	}
	if configured == nil {
		configured = []state.StoragePool{}
	}

	zfsPools, zfsErr := s.storage.ZFS.Status(r.Context())
	if zfsErr != nil {
		zfsPools = []storage.PoolStatus{}
	}
	mfsPools, mfsErr := s.storage.MergerFS.Status(r.Context())
	if mfsErr != nil {
		mfsPools = []storage.PoolStatus{}
	}

	active := make([]storage.PoolStatus, 0, len(zfsPools)+len(mfsPools))
	active = append(active, zfsPools...)
	active = append(active, mfsPools...)

	resp := map[string]any{
		"configured_pools": configured,
		"active_pools":     active,
	}
	if errors.Is(zfsErr, storage.ErrToolUnavailable) {
		resp["zfs_available"] = false
	} else {
		resp["zfs_available"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStoragePoolPlan(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var req storage.PoolRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "解析存储池规划请求失败: "+err.Error())
		return
	}
	inv, _ := s.prober.Probe(r.Context(), s.adapter)
	plan, err := s.storage.PlanPool(req, inv)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleStoragePoolCreate(w http.ResponseWriter, r *http.Request) {
	if s.txManager != nil && s.txManager.IsSafeMode() {
		writeError(w, http.StatusServiceUnavailable, state.ErrSafeMode.Error())
		return
	}
	defer r.Body.Close()
	var req storage.PoolRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "解析创建存储池请求失败: "+err.Error())
		return
	}
	inv, _ := s.prober.Probe(r.Context(), s.adapter)
	plan, err := s.storage.CreatePool(r.Context(), req, inv)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

type storageDestroyRequest struct {
	Type    string `json:"type"`
	Confirm bool   `json:"confirm"`
}

func (s *Server) handleStoragePoolDestroy(w http.ResponseWriter, r *http.Request) {
	if s.txManager != nil && s.txManager.IsSafeMode() {
		writeError(w, http.StatusServiceUnavailable, state.ErrSafeMode.Error())
		return
	}
	defer r.Body.Close()
	name := strings.TrimSpace(r.PathValue("name"))
	var req storageDestroyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "解析销毁存储池请求失败: "+err.Error())
		return
	}

	poolType := strings.ToLower(strings.TrimSpace(req.Type))
	if poolType == "" {
		poolType = "zfs"
	}

	var err error
	switch poolType {
	case "zfs":
		err = s.storage.ZFS.Destroy(r.Context(), name, req.Confirm)
	case "mergerfs":
		err = s.storage.MergerFS.Destroy(r.Context(), name, req.Confirm)
	default:
		err = storage.ErrInvalidPoolSpec
	}
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"name":   name,
		"type":   poolType,
		"status": "destroyed",
	})
}

func (s *Server) handleStorageSharesPreview(w http.ResponseWriter, r *http.Request) {
	var shares []state.StorageShare
	if s.txManager != nil {
		if cur, err := s.txManager.CurrentState(); err == nil && cur != nil {
			shares = cur.Storage.Shares
		}
	}
	prev, err := s.storage.Shares.Preview(r.Context(), shares)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, prev)
}

type storageSharesApplyRequest struct {
	Shares []state.StorageShare `json:"shares"`
}

func (s *Server) handleStorageSharesApply(w http.ResponseWriter, r *http.Request) {
	if s.txManager != nil && s.txManager.IsSafeMode() {
		writeError(w, http.StatusServiceUnavailable, state.ErrSafeMode.Error())
		return
	}
	defer r.Body.Close()
	var req storageSharesApplyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "解析共享应用请求失败: "+err.Error())
		return
	}
	shares := req.Shares
	if shares == nil && s.txManager != nil {
		if cur, err := s.txManager.CurrentState(); err == nil && cur != nil {
			shares = cur.Storage.Shares
		}
	}

	prev, err := s.storage.Shares.Apply(r.Context(), shares)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, prev)
}

func (s *Server) buildHealthProbePayload(ctx context.Context) map[string]any {
	overall := "ok"

	// 1. libvirt & OpenWrt VM 存活状态
	owProbe := map[string]any{"status": "ok"}
	if owSt, err := s.openwrt.Status(ctx); err != nil {
		overall = "degraded"
		owProbe["status"] = "degraded"
		owProbe["error"] = err.Error()
	} else {
		owProbe["vm_name"] = owSt.Name
		owProbe["vm_state"] = owSt.State
		owProbe["dry_run"] = owSt.DryRun
	}

	// 2. 核心网桥 br-lan 连通性
	bridgeProbe := map[string]any{"bridge": network.DefaultLANBridge, "status": "ok"}
	if err := network.NewAdapterBridgeProber(s.adapter).CheckBridgeReady(ctx, network.DefaultLANBridge); err != nil {
		overall = "degraded"
		bridgeProbe["status"] = "degraded"
		bridgeProbe["error"] = err.Error()
	}

	// 3. lsblk 磁盘探测状态
	diskProbe := map[string]any{"status": "ok"}
	if disks, err := s.prober.ProbeDisks(ctx, s.adapter); err != nil {
		overall = "degraded"
		diskProbe["status"] = "degraded"
		diskProbe["error"] = err.Error()
	} else {
		osCount := 0
		for _, d := range disks {
			if d.IsOSDisk {
				osCount++
			}
		}
		diskProbe["disk_count"] = len(disks)
		diskProbe["os_disk_count"] = osCount
	}

	// 4. Commit-Confirm 与最近回滚记录
	txProbe := map[string]any{"tx_state": state.TxStateIdle}
	if s.txManager != nil {
		st := s.txManager.Status()
		txProbe["tx_state"] = st.TxState
		txProbe["revision"] = st.Revision
		txProbe["safe_mode"] = st.SafeMode
		if st.ActiveTx != nil {
			txProbe["active_tx"] = st.ActiveTx
		}
		if st.LastTxEvent != nil {
			txProbe["last_tx_event"] = st.LastTxEvent
		}
		if st.SafeMode {
			overall = "degraded"
		}
	}

	// 5. 宿主机管理网口防误切保护摘要
	mgmtProbe := map[string]any{"status": "ok"}
	if snap, err := network.ProbeActiveManagementInterfaces(ctx, s.adapter); err != nil {
		mgmtProbe["status"] = "degraded"
		mgmtProbe["error"] = err.Error()
	} else {
		mgmtProbe["protected_ifaces"] = snap.ProtectedIfaces
		mgmtProbe["protected_pcis"] = snap.ProtectedPCIs
	}

	return map[string]any{
		"status":           overall,
		"adapter_mode":     string(s.adapterMode),
		"libvirt_openwrt":  owProbe,
		"network_bridge":   bridgeProbe,
		"storage_disks":    diskProbe,
		"commit_confirm":   txProbe,
		"management_guard": mgmtProbe,
	}
}

func (s *Server) handleHealthProbe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildHealthProbePayload(r.Context()))
}

type pvePlanRequest struct {
	Conf     string `json:"conf"`
	ConfPath string `json:"conf_path"`
}

func validatePVEConfPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("conf_path 不能为空")
	}
	if strings.ContainsAny(p, "\x00\r\n\\") || strings.Contains(p, "..") {
		return "", fmt.Errorf("非法的 PVE 配置路径 %q: 包含禁止字符或路径穿越", p)
	}
	clean := stdpath.Clean(p)
	const allowedDir = "/etc/pve/qemu-server/"
	if !strings.HasPrefix(clean, allowedDir) || !strings.HasSuffix(clean, ".conf") {
		return "", fmt.Errorf("安全拦截: conf_path 必须位于 %s 目录下且以 .conf 结尾（收到 %q）", allowedDir, clean)
	}
	rel := strings.TrimPrefix(clean, allowedDir)
	if rel == "" || strings.Contains(rel, "/") {
		return "", fmt.Errorf("安全拦截: conf_path 不允许包含子目录（收到 %q）", clean)
	}
	return clean, nil
}

func (s *Server) detectAvailableBridges() []string {
	entries, err := s.adapter.ReadDir("/sys/class/net")
	if err != nil {
		return nil
	}
	var bridges []string
	for _, name := range entries {
		if _, err := s.adapter.Stat(stdpath.Join("/sys/class/net", name, "bridge")); err == nil {
			bridges = append(bridges, name)
		}
	}
	return bridges
}

func (s *Server) handlePVEPlan(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req pvePlanRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 256*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "解析 PVE 迁移计划请求失败: "+err.Error())
		return
	}

	rawConf := req.Conf
	if strings.TrimSpace(rawConf) == "" {
		if strings.TrimSpace(req.ConfPath) == "" {
			writeError(w, http.StatusBadRequest, "必须提供 conf 原文或白名单内的 conf_path")
			return
		}
		cleanPath, err := validatePVEConfPath(req.ConfPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		data, err := s.adapter.ReadFile(cleanPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, "读取 PVE 配置文件失败: "+err.Error())
			return
		}
		rawConf = string(data)
	}

	inv, _ := s.prober.Probe(r.Context(), s.adapter)
	bridges := s.detectAvailableBridges()

	plan, err := pveimport.PlanMigration(r.Context(), s.adapter, rawConf, inv, bridges)
	if err != nil {
		writeError(w, http.StatusBadRequest, "解析或规划 PVE 配置失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func writeStorageError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, storage.ErrOSDiskProtected):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, storage.ErrConfirmationRequired),
		errors.Is(err, storage.ErrInvalidPoolSpec),
		errors.Is(err, storage.ErrInvalidShareSpec):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, storage.ErrToolUnavailable):
		writeError(w, http.StatusNotImplemented, err.Error())
	case errors.Is(err, storage.ErrCorruptManagedBlock),
		errors.Is(err, storage.ErrUnmanagedUnit):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, statusCode int, msg string) {
	writeJSON(w, statusCode, map[string]string{
		"error": msg,
	})
}
