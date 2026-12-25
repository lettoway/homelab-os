package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
)

func TestSanitizeDiagnosticText(t *testing.T) {
	raw := strings.Join([]string{
		"Authorization: Bearer super-secret-jwt-token-999",
		`{"api_key": "sk-live-123456", "password": "MyPassword!123", "status": "ok"}`,
		"token=plain_secret_abc passwd=rootpass",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretkeydata\n-----END RSA PRIVATE KEY-----",
		"normal_field=br-lan",
	}, "\n")

	out := SanitizeDiagnosticText(raw)
	for _, secret := range []string{"super-secret-jwt-token-999", "sk-live-123456", "MyPassword!123", "plain_secret_abc", "rootpass", "MIIEowIBAAKCAQEAsecretkeydata"} {
		if strings.Contains(out, secret) {
			t.Fatalf("脱敏失败，仍残留敏感字段 %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "normal_field=br-lan") || !strings.Contains(out, "[REDACTED_PRIVATE_KEY]") {
		t.Fatalf("脱敏后应保留正常字段并包含私钥占位符:\n%s", out)
	}
}

func TestDiagnosticsBundleEndpointTarGzAndLineLimit(t *testing.T) {
	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	if err := store.SaveState(sampleState()); err != nil {
		t.Fatalf("初始化状态失败: %v", err)
	}

	mock := osadapter.NewMockAdapter()
	_ = mock.WriteFileAtomic("/etc/systemd/network/50-homelab-br-lan.netdev", []byte("[NetDev]\nName=br-lan\nKind=bridge\n"), 0o644)
	_ = mock.WriteFileAtomic("/etc/systemd/network/99-unmanaged.network", []byte("# should-not-be-bundled"), 0o644)

	// 写入 260 行含敏感信息的模拟日志，验证截断至 200 行并脱敏
	var logBuilder strings.Builder
	for i := 1; i <= 260; i++ {
		fmt.Fprintf(&logBuilder, "line=%d Authorization: Bearer secret-%d password=pw-%d\n", i, i, i)
	}
	_ = mock.WriteFileAtomic("/var/log/homelabd.log", []byte(logBuilder.String()), 0o644)

	mgr, err := state.NewTxManager(state.TxManagerConfig{
		StateDir:       stateDir,
		Adapter:        mock,
		ConfirmTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("创建 TxManager 失败: %v", err)
	}

	srv := NewServerWithOptions(ServerOptions{
		TxManager:   mgr,
		Adapter:     mock,
		AdapterMode: osadapter.ModeDryRun,
		DryRun:      true,
		AuthToken:   "diag-secret",
	})

	// 1. 未带 Token 返回 401
	recUnauth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/api/v1/diagnostics/bundle", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("未授权访问诊断包应返回 401，实际 %d", recUnauth.Code)
	}

	// 2. 带有效 Token 返回 200 tar.gz
	req := httptest.NewRequest(http.MethodGet, "/api/v1/diagnostics/bundle", nil)
	req.Header.Set("Authorization", "Bearer diag-secret")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("下载诊断包失败，期望 200，实际 %d: %s", rec.Code, rec.Body.String())
	}

	gzr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("解析 gzip 失败: %v", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	files := make(map[string]string)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("读取 tar 条目失败: %v", err)
		}
		body, _ := io.ReadAll(tr)
		files[hdr.Name] = string(body)
	}

	for _, mustExist := range []string{"health-probe.json", "last_tx_event.json", "network/50-homelab-br-lan.netdev", "logs/recent.txt"} {
		if _, ok := files[mustExist]; !ok {
			t.Fatalf("诊断包缺少必需文件 %q，实际包含: %v", mustExist, files)
		}
	}
	if _, leaked := files["network/99-unmanaged.network"]; leaked {
		t.Fatalf("诊断包不应打包非托管网络文件")
	}
	recentLog := files["logs/recent.txt"]
	if strings.Contains(recentLog, "secret-260") || strings.Contains(recentLog, "pw-260") {
		t.Fatalf("诊断包日志未脱敏:\n%s", recentLog)
	}
	lineCount := len(strings.Split(strings.TrimRight(recentLog, "\n"), "\n"))
	if lineCount > maxDiagnosticLogLines {
		t.Fatalf("诊断包日志超过 200 行上限，实际 %d 行", lineCount)
	}
}
