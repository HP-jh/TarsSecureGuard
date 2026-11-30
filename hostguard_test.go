package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHostGuardAllowlist：白名单只认回环名字 + 本网关端口。
func TestHostGuardAllowlist(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:18889":       true,
		"localhost:18889":       true,
		"LOCALHOST:18889":       true,
		"[::1]:18889":           true,
		"127.0.0.1":             true,
		"tauri.localhost":       true,
		"tauri.localhost:18889": true,
		// 以下全部应拒：DNS 重绑定/虚拟主机混淆/端口错配
		"evil.example:18889":           false,
		"evil.example":                 false,
		"127.0.0.1:12345":              false,
		"localhost.evil.example:18889": false,
		"[::1]:1":                      false,
		"":                             false,
		"127.0.0.1:18889\r\nX-Evil: 1": false,
	}
	for host, want := range cases {
		if got := hostAllowed(host); got != want {
			t.Fatalf("hostAllowed(%q)=%v want=%v", host, got, want)
		}
	}
}

// TestHostGuardBlocksRebinding：模拟审计 PoC——Host 指向攻击者域名、连接确实打到本机。
func TestHostGuardBlocksRebinding(t *testing.T) {
	h := hostGuardMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	// 攻击请求：Host=evil.example:18889
	req := httptest.NewRequest(http.MethodPost, "/api/onboarding/apikey", strings.NewReader(`{"key":"x"}`))
	req.Host = "evil.example:18889"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("重绑定 Host 未被拒：%d", rec.Code)
	}
	// 正常请求：同端口回环
	req2 := httptest.NewRequest(http.MethodGet, "/health", nil)
	req2.Host = "127.0.0.1:18889"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("合法回环 Host 被误拦：%d", rec2.Code)
	}
}

// TestOnboardingWriteHygiene：onboarding 写接口只接受无 Origin 或受信 Origin，
// 且 apikey 必须是 application/json（text/plain 属于 CORS 简单请求，必须堵）。
func TestOnboardingWriteHygiene(t *testing.T) {
	// Origin：攻击者域名拒绝，本机同源放行，无 Origin（本机 CLI）放行
	req := httptest.NewRequest(http.MethodPost, "/api/onboarding/apikey", nil)
	req.Header.Set("Origin", "http://evil.example:18889")
	if onboardingWriteOriginOK(req) {
		t.Fatal("攻击者 Origin 未被拒")
	}
	req.Header.Set("Origin", "http://127.0.0.1:18889")
	if !onboardingWriteOriginOK(req) {
		t.Fatal("本机同源 Origin 被误拒")
	}
	req.Header.Del("Origin")
	if !onboardingWriteOriginOK(req) {
		t.Fatal("无 Origin（本机 CLI）应放行")
	}
	// Content-Type
	req.Header.Set("Content-Type", "text/plain")
	if onboardingJSONBody(req) {
		t.Fatal("text/plain 被当成 JSON 接受")
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if !onboardingJSONBody(req) {
		t.Fatal("application/json 带 charset 被误拒")
	}
}
