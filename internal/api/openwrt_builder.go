package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/state"
	"github.com/lettoway/homelab-os/internal/mod/openwrtbuilder"
)

const (
	maxBuilderBodyBytes  = 1 << 20 // 1 MiB 默认请求体上限
	maxBaselineBodyBytes = 4 << 20 // 4 MiB 离线基线文本上限
)

func (s *Server) registerOpenWrtBuilderRoutes() {
	s.mux.HandleFunc("GET /api/v1/openwrt/builder/precheck", s.handleBuilderPrecheck)
	s.mux.HandleFunc("POST /api/v1/openwrt/builder/live/probe", s.handleBuilderLiveProbe)
	s.mux.HandleFunc("POST /api/v1/openwrt/builder/live/backup", s.handleBuilderLiveBackup)
	s.mux.HandleFunc("POST /api/v1/openwrt/builder/baseline/import", s.handleBuilderBaselineImport)
	s.mux.HandleFunc("GET /api/v1/openwrt/builder/whitelist", s.handleBuilderGetWhitelist)
	s.mux.HandleFunc("PUT /api/v1/openwrt/builder/whitelist", s.handleBuilderPutWhitelist)
	s.mux.HandleFunc("POST /api/v1/openwrt/builder/preview-init", s.handleBuilderPreviewInit)
	s.mux.HandleFunc("POST /api/v1/openwrt/builder/preview-config", s.handleBuilderPreviewConfig)
	s.mux.HandleFunc("POST /api/v1/openwrt/builder/build", s.handleBuilderBuild)
	s.mux.HandleFunc("POST /api/v1/openwrt/builder/cancel", s.handleBuilderCancel)
	s.mux.HandleFunc("GET /api/v1/openwrt/builder/status", s.handleBuilderStatus)
	s.mux.HandleFunc("GET /api/v1/openwrt/builder/logs", s.handleBuilderLogs)
	s.mux.HandleFunc("GET /api/v1/openwrt/builder/history", s.handleBuilderHistory)
	s.mux.HandleFunc("POST /api/v1/openwrt/builder/cache/clean", s.handleBuilderCacheClean)
	s.mux.HandleFunc("GET /api/v1/openwrt/builder/report/markdown", s.handleBuilderReportMarkdown)
	s.mux.HandleFunc("POST /api/v1/openwrt/builder/swap", s.handleBuilderSwap)
}

func decodeLimitedJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any, allowEmpty bool) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return nil
}

func (s *Server) handleBuilderPrecheck(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.openwrtBuilder.Precheck(r.Context()))
}

func (s *Server) handleBuilderLiveProbe(w http.ResponseWriter, r *http.Request) {
	var req openwrtbuilder.LiveSSHRequest
	if err := decodeLimitedJSON(w, r, maxBuilderBodyBytes, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "解析现网探测请求失败: "+err.Error())
		return
	}
	res, err := s.openwrtBuilder.ProbeLive(r.Context(), req)
	if err != nil {
		var fpErr *openwrtbuilder.HostKeyMismatchError
		if errors.As(err, &fpErr) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":                fpErr.Error(),
				"host_key_fingerprint": fpErr.Actual,
			})
			return
		}
		writeError(w, http.StatusBadRequest, openwrtbuilder.SanitizeText(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBuilderLiveBackup(w http.ResponseWriter, r *http.Request) {
	if s.txManager != nil && s.txManager.IsSafeMode() {
		writeError(w, http.StatusServiceUnavailable, state.ErrSafeMode.Error())
		return
	}
	var req openwrtbuilder.LiveSSHRequest
	if err := decodeLimitedJSON(w, r, maxBuilderBodyBytes, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "解析现网备份请求失败: "+err.Error())
		return
	}
	res, err := s.openwrtBuilder.BackupLive(r.Context(), req)
	if err != nil {
		var fpErr *openwrtbuilder.HostKeyMismatchError
		if errors.As(err, &fpErr) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":                fpErr.Error(),
				"host_key_fingerprint": fpErr.Actual,
			})
			return
		}
		writeError(w, http.StatusBadRequest, openwrtbuilder.SanitizeText(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type baselineImportRequest struct {
	Format  string `json:"format"`
	Content string `json:"content"`
}

func (s *Server) handleBuilderBaselineImport(w http.ResponseWriter, r *http.Request) {
	var req baselineImportRequest
	if err := decodeLimitedJSON(w, r, maxBaselineBodyBytes, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "解析离线基线请求失败: "+err.Error())
		return
	}
	base, err := s.openwrtBuilder.ImportBaseline(req.Format, req.Content)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"baseline":      base,
		"package_count": len(base.InstalledPackages),
	})
}

func (s *Server) handleBuilderGetWhitelist(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.openwrtBuilder.GetWhitelist())
}

func (s *Server) handleBuilderPutWhitelist(w http.ResponseWriter, r *http.Request) {
	if s.txManager != nil && s.txManager.IsSafeMode() {
		writeError(w, http.StatusServiceUnavailable, state.ErrSafeMode.Error())
		return
	}
	var req openwrtbuilder.WhitelistUpdateRequest
	if err := decodeLimitedJSON(w, r, maxBuilderBodyBytes, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "解析白名单更新请求失败: "+err.Error())
		return
	}
	updated, err := s.openwrtBuilder.UpdateWhitelist(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleBuilderPreviewInit(w http.ResponseWriter, r *http.Request) {
	var req openwrtbuilder.FirstBootInitConfig
	if err := decodeLimitedJSON(w, r, maxBuilderBodyBytes, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "解析初始化脚本请求失败: "+err.Error())
		return
	}
	res, err := s.openwrtBuilder.PreviewInit(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBuilderPreviewConfig(w http.ResponseWriter, r *http.Request) {
	var req openwrtbuilder.PreviewConfigRequest
	if err := decodeLimitedJSON(w, r, maxBuilderBodyBytes, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "解析 .config 预览请求失败: "+err.Error())
		return
	}
	cfgPreview, rep, err := s.openwrtBuilder.PreviewConfig(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config_preview": cfgPreview,
		"diff_report":    rep,
	})
}

func (s *Server) handleBuilderBuild(w http.ResponseWriter, r *http.Request) {
	if s.txManager != nil && s.txManager.IsSafeMode() {
		writeError(w, http.StatusServiceUnavailable, state.ErrSafeMode.Error())
		return
	}
	var req openwrtbuilder.BuildRequest
	if err := decodeLimitedJSON(w, r, maxBuilderBodyBytes, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "解析编译请求失败: "+err.Error())
		return
	}
	job, asyncAccepted, err := s.openwrtBuilder.StartBuild(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, openwrtbuilder.ErrQueueBusy):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, openwrtbuilder.ErrDockerUnavailable):
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error":            err.Error(),
				"docker_available": false,
			})
		default:
			writeError(w, http.StatusBadRequest, openwrtbuilder.SanitizeText(err.Error()))
		}
		return
	}
	code := http.StatusOK
	if asyncAccepted {
		code = http.StatusAccepted
	}
	writeJSON(w, code, job)
}

type builderCancelRequest struct {
	JobID string `json:"job_id,omitempty"`
}

func (s *Server) handleBuilderCancel(w http.ResponseWriter, r *http.Request) {
	var req builderCancelRequest
	if err := decodeLimitedJSON(w, r, maxBuilderBodyBytes, &req, true); err != nil {
		writeError(w, http.StatusBadRequest, "解析取消请求失败: "+err.Error())
		return
	}
	job, err := s.openwrtBuilder.CancelBuild(r.Context(), req.JobID)
	if err != nil {
		if errors.Is(err, openwrtbuilder.ErrJobNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleBuilderStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.openwrtBuilder.Status(r.Context()))
}

func (s *Server) handleBuilderLogs(w http.ResponseWriter, r *http.Request) {
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	tail := openwrtbuilder.DefaultLogTailLimit
	if rawTail := strings.TrimSpace(r.URL.Query().Get("tail")); rawTail != "" {
		if n, err := strconv.Atoi(rawTail); err == nil && n > 0 {
			tail = n
		}
	}
	entries, isSnapshot, err := s.openwrtBuilder.GetLogs(jobID, tail)
	if err != nil {
		if errors.Is(err, openwrtbuilder.ErrJobNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job_id":      jobID,
		"is_snapshot": isSnapshot,
		"entries":     entries,
	})
}

func (s *Server) handleBuilderHistory(w http.ResponseWriter, r *http.Request) {
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 10
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": s.openwrtBuilder.History(statusFilter, limit),
	})
}

func (s *Server) handleBuilderCacheClean(w http.ResponseWriter, r *http.Request) {
	if s.txManager != nil && s.txManager.IsSafeMode() {
		writeError(w, http.StatusServiceUnavailable, state.ErrSafeMode.Error())
		return
	}
	var req openwrtbuilder.CacheCleanRequest
	if err := decodeLimitedJSON(w, r, maxBuilderBodyBytes, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "解析缓存清理请求失败: "+err.Error())
		return
	}
	res, err := s.openwrtBuilder.CleanCache(req)
	if err != nil {
		if errors.Is(err, openwrtbuilder.ErrQueueBusy) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, openwrtbuilder.ErrCacheCleanUnconfirmed) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBuilderReportMarkdown(w http.ResponseWriter, _ *http.Request) {
	md := s.openwrtBuilder.ExportMarkdownReport()
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="openwrt-diff-report.md"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(md))
}

func (s *Server) handleBuilderSwap(w http.ResponseWriter, r *http.Request) {
	if s.txManager != nil && s.txManager.IsSafeMode() {
		writeError(w, http.StatusServiceUnavailable, state.ErrSafeMode.Error())
		return
	}
	var req openwrtbuilder.SwapRequest
	if err := decodeLimitedJSON(w, r, maxBuilderBodyBytes, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "解析换盘请求失败: "+err.Error())
		return
	}
	res, err := s.openwrtBuilder.ExecuteSwap(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, openwrtbuilder.ErrSwapBlocked):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, openwrtbuilder.ErrSwapWarningUnacked):
			writeError(w, http.StatusConflict, err.Error())
		default:
			if res != nil && res.RolledBack {
				writeJSON(w, http.StatusBadGateway, map[string]any{
					"error":  err.Error(),
					"result": res,
				})
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}
