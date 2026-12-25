package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	stdpath "path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lettoway/homelab-os/internal/mod/network"
)

const (
	maxDiagnosticLogLines   = 200
	maxDiagnosticTotalBytes = 2 * 1024 * 1024 // 2 MiB 未压缩总上限
)

var (
	rePrivateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reAuthHeader      = regexp.MustCompile(`(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)[^\s"'\r\n]+`)
	reBearerInline    = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}`)
	reJSONSecret      = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|token|auth_token|access_token|secret|api_key|apikey|private_key)"\s*:\s*")[^"]*(")`)
	reKVSecret        = regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|auth_token|access_token|secret|api_key|apikey|private_key)(\s*[:=]\s*)([^\s"',;\r\n]+)`)
)

// SanitizeDiagnosticText 自动脱敏密码、令牌、API Key、Authorization 头与私钥块。
func SanitizeDiagnosticText(input string) string {
	out := rePrivateKeyBlock.ReplaceAllString(input, "[REDACTED_PRIVATE_KEY]")
	out = reAuthHeader.ReplaceAllString(out, "${1}[REDACTED]")
	out = reBearerInline.ReplaceAllString(out, "${1}[REDACTED]")
	out = reJSONSecret.ReplaceAllString(out, "${1}[REDACTED]${2}")
	out = reKVSecret.ReplaceAllString(out, "${1}${2}[REDACTED]")
	return out
}

func truncateTailLines(text string, maxLines int) string {
	if maxLines <= 0 {
		return ""
	}
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n")
}

// buildSanitizedDiagnosticsTarGz 使用 Go 原生 archive/tar + compress/gzip 构造脱敏诊断包（禁用 sh -c）。
func (s *Server) buildSanitizedDiagnosticsTarGz(ctx context.Context) ([]byte, error) {
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)

	now := time.Now().UTC()
	writtenTotal := 0

	addFile := func(name string, raw []byte) error {
		sanitized := []byte(SanitizeDiagnosticText(string(raw)))
		if writtenTotal+len(sanitized) > maxDiagnosticTotalBytes {
			remain := maxDiagnosticTotalBytes - writtenTotal
			if remain <= 0 {
				return nil
			}
			sanitized = append(sanitized[:remain], []byte("\n...[TRUNCATED_BY_SIZE_LIMIT]\n")...)
		}
		writtenTotal += len(sanitized)
		hdr := &tar.Header{
			Name:    name,
			Mode:    0o644,
			Size:    int64(len(sanitized)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(sanitized)
		return err
	}

	// 1. health/probe 快照
	probePayload := s.buildHealthProbePayload(ctx)
	probeJSON, err := json.MarshalIndent(probePayload, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("序列化 health/probe 失败: %w", err)
	}
	if err := addFile("health-probe.json", append(probeJSON, '\n')); err != nil {
		return nil, err
	}

	// 2. last_tx_event.json（若存在）
	if s.txManager != nil {
		st := s.txManager.Status()
		if st.LastTxEvent != nil {
			evJSON, mErr := json.MarshalIndent(st.LastTxEvent, "", "  ")
			if mErr == nil {
				if err := addFile("last_tx_event.json", append(evJSON, '\n')); err != nil {
					return nil, err
				}
			}
		} else {
			if err := addFile("last_tx_event.json", []byte("{}\n")); err != nil {
				return nil, err
			}
		}
	}

	// 3. 托管的 50-homelab-* 网络配置文件
	if entries, rErr := s.adapter.ReadDir(network.DefaultNetworkdDir); rErr == nil {
		sort.Strings(entries)
		for _, name := range entries {
			if !strings.HasPrefix(name, network.ManagedFilePrefix) {
				continue
			}
			content, fErr := s.adapter.ReadFile(stdpath.Join(network.DefaultNetworkdDir, name))
			if fErr != nil {
				continue
			}
			if err := addFile(stdpath.Join("network", name), content); err != nil {
				return nil, err
			}
		}
	}

	// 4. 最近日志摘要（最多 200 行，严格脱敏，失败优雅降级）
	logContent := s.collectRecentLogSummary()
	if err := addFile("logs/recent.txt", []byte(logContent)); err != nil {
		return nil, err
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *Server) collectRecentLogSummary() string {
	candidates := []string{
		"/var/log/homelabd.log",
		"/tmp/homelabd-real.log",
	}
	for _, p := range candidates {
		if data, err := s.adapter.ReadFile(p); err == nil && len(data) > 0 {
			return truncateTailLines(string(data), maxDiagnosticLogLines) + "\n"
		}
	}
	return "# no local homelabd log file available (dry-run or journald-only environment)\n"
}

func (s *Server) handleDiagnosticsBundle(w http.ResponseWriter, r *http.Request) {
	payload, err := s.buildSanitizedDiagnosticsTarGz(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成脱敏诊断包失败: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="homelab-diagnostics.tar.gz"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}
