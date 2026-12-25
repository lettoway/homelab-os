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

	// 3. 严格防 XSS 与禁止原生 alert/confirm（允许 localStorage 仅用于主题记忆，严禁 Token 写入 localStorage）
	forbiddenAPIs := []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"eval(",
		"onclick=",
		"window.confirm(",
		"window.alert(",
		"localStorage.setItem(TOKEN_KEY",
	}
	for _, bad := range forbiddenAPIs {
		if strings.Contains(html, bad) {
			t.Fatalf("内嵌 UI 触发安全红线，禁止包含 %q", bad)
		}
	}

	// 4. 必需安全机制、4 个 Tab、Zinc/Slate 主题、5 阶段条、暗色日志终端、二次确认弹窗与历史表校验
	requiredTokens := []string{
		"sessionStorage",
		"textContent",
		"encodeURIComponent",
		"PENDING_CONFIRM",
		`id="tab-overview"`,
		`id="tab-network"`,
		`id="tab-storage"`,
		`id="tab-compute"`,
		`id="themeToggleBtn"`,
		`id="badgeAdapterMode"`,
		`class="stage-bar"`,
		`class="log-terminal"`,
		`role="dialog"`,
		`aria-modal="true"`,
		`id="historyTableBox"`,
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
		"/api/v1/openwrt/builder/precheck",
		"/api/v1/openwrt/builder/whitelist",
		"/api/v1/openwrt/builder/preview-init",
		"/api/v1/openwrt/builder/preview-config",
		"/api/v1/openwrt/builder/build",
		"/api/v1/openwrt/builder/cache/clean",
		"/api/v1/openwrt/builder/report/markdown",
		"/api/v1/openwrt/builder/swap",
	}
	for _, req := range requiredTokens {
		if !strings.Contains(html, req) {
			t.Fatalf("内嵌 UI 缺少必需结构或安全实现: %q", req)
		}
	}
}
