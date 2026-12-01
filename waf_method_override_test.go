package main

// waf_method_override_test.go —— v5.5.17：方法覆盖头"出现即拒"的行为契约。
//
// 与路径覆盖头（X-Original-URL 一族）同族，但更隐蔽：路径没变，方法变了。
// 下游只要认这种头，一个 POST 就能实际执行 DELETE/PUT——按方法做的鉴权、
// 审计、限流全部错位，而访问日志里仍写着 POST。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWafMethodOverrideHeadersRejected(t *testing.T) {
	for _, h := range wafMethodOverrideHeaders {
		r := wafReqWith(map[string]string{h: "DELETE"})
		got := wafScanHeaders(r)
		if !strings.Contains(got, "方法覆盖头") || !strings.Contains(got, h) {
			t.Errorf("%s 应被拒绝，实际 %q", h, got)
		}
		// 空值也算出现：框架可能把"空"当成"用原方法"，这类头本身就不该出现在本网关
		r = wafReqWith(map[string]string{h: ""})
		if got := wafScanHeaders(r); !strings.Contains(got, "方法覆盖头") {
			t.Errorf("%s 空值也应拒绝，实际 %q", h, got)
		}
	}
}

// 多个同族头同时出现时，报第一个即可（不做全量枚举，省得日志刷屏）。
func TestWafMethodOverrideFirstHit(t *testing.T) {
	r := wafReqWith(map[string]string{"X-HTTP-Method-Override": "PUT", "X-Method-Override": "PATCH"})
	if got := wafScanHeaders(r); !strings.Contains(got, "方法覆盖头") {
		t.Fatalf("应报方法覆盖头，实际 %q", got)
	}
}

// 正常人不会发这些头：普通 GET/POST/PUT/DELETE 与常见浏览器头必须零误伤。
func TestWafNormalRequestsUnaffected(t *testing.T) {
	base := map[string]string{
		"User-Agent":      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36",
		"Referer":         "http://tauri.localhost:18889/",
		"Origin":          "http://tauri.localhost:18889",
		"X-Forwarded-For": "127.0.0.1",
		"Content-Type":    "application/json",
		"Accept":          "application/json",
	}
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
		r := httptest.NewRequest(m, "http://tauri.localhost:18889/api/health", nil)
		for k, v := range base {
			r.Header.Set(k, v)
		}
		if got := wafScanHeaders(r); got != "" {
			t.Errorf("%s 正常请求被误伤：%q", m, got)
		}
	}
}
