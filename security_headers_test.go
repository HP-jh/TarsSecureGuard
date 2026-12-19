// v4.6.4 安全头纵深防御 + 版本漂移修复测试
package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// TestV464VersionBumped 版本号必须已升至 5.5.83
func TestV464VersionBumped(t *testing.T) {
	if version != "5.5.99" {
		t.Fatalf("version expected 5.5.84, got %s", version)
	}
}

// TestV464SecurityHeaders setSecurityHeaders 必须输出 CSP 与 Permissions-Policy
func TestV464SecurityHeaders(t *testing.T) {
	w := httptest.NewRecorder()
	setSecurityHeaders(w, httptest.NewRequest("GET", "/", nil))
	h := w.Header()

	csp := h.Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("缺少 Content-Security-Policy 响应头")
	}
	// 关键指令逐一断言：外联封堵 / 插件禁用 / 基础地址锁定 / 嵌套框架禁止
	for _, want := range []string{
		"default-src 'self'",
		"object-src 'none'",
		"base-uri 'self'",
		"frame-ancestors 'none'",
		"form-action 'self'",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP 缺少指令 %q，实际值: %s", want, csp)
		}
	}
	// connect-src 只放行自身与本机回环，不得出现任意外部 https 通配
	if strings.Contains(csp, "https://*") || strings.Contains(csp, "connect-src *") {
		t.Errorf("CSP connect-src 不得放行外部通配: %s", csp)
	}

	pp := h.Get("Permissions-Policy")
	if pp == "" {
		t.Fatal("缺少 Permissions-Policy 响应头")
	}
	for _, want := range []string{"camera=()", "microphone=()", "geolocation=()"} {
		if !strings.Contains(pp, want) {
			t.Errorf("Permissions-Policy 缺少 %q，实际值: %s", want, pp)
		}
	}

	// 既有三件套不回退
	for _, k := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if h.Get(k) == "" {
			t.Errorf("既有安全响应头 %s 丢失", k)
		}
	}
}
