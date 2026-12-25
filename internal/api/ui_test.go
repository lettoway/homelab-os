package api

import (
	"bytes"
	"strings"
	"testing"
)

func TestEmbeddedUISecurityAndStructure(t *testing.T) {
	// 1. 强制 LF 换行符（禁止 CRLF）
	if bytes.Contains(embeddedIndexHTML, []byte{'\r'}) {
		t.Fatalf("internal/api/web/index.html 必须使用 LF 换行符，检测到 CR (\\r)")
	}

	html := string(embeddedIndexHTML)

	// 2. 禁止外部 CDN / http(s) 资源引用
	for _, forbiddenAttr := range []string{`href="http://`, `href="https://`, `src="http://`, `src="https://`, `href='http://`, `href='https://`, `src='http://`, `src='https://`} {
		if strings.Contains(html, forbiddenAttr) {
			t.Fatalf("内嵌 UI 严禁引用外部资源: 发现 %q", forbiddenAttr)
		}
	}

	// 3. 严格防 XSS 与存储安全红线
	forbiddenAPIs := []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"localStorage",
		"eval(",
		"onclick=",
	}
	for _, bad := range forbiddenAPIs {
		if strings.Contains(html, bad) {
			t.Fatalf("内嵌 UI 触发安全红线，禁止包含 %q", bad)
		}
	}

	// 4. 必需安全机制与 4 个 Tab 结构校验
	requiredTokens := []string{
		"sessionStorage",
		"textContent",
		"encodeURIComponent",
		"PENDING_CONFIRM",
		`id="tab-overview"`,
		`id="tab-network"`,
		`id="tab-compute"`,
		`id="tab-storage"`,
		"/api/v1/network/preview",
		"/api/v1/network/apply",
		"/api/v1/network/blink",
		"/api/v1/storage/disks",
		"/api/v1/storage/pools/plan",
		"/api/v1/storage/pools/create",
		"/api/v1/storage/shares/preview",
		"/api/v1/storage/shares/apply",
		"/api/v1/compute/openwrt/import",
		"/api/v1/compute/orchestrator/status",
		"/api/v1/health/probe",
		"/api/v1/diagnostics/bundle",
		"/api/v1/compute/pve/plan",
	}
	for _, req := range requiredTokens {
		if !strings.Contains(html, req) {
			t.Fatalf("内嵌 UI 缺少必需结构或安全实现: %q", req)
		}
	}
}
