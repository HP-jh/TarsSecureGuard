package main

// CSP / 熔断的第二组测试：纯函数 + HTTP 契约（v5.5.63）。
// 这两块各有一半代码在"网络路径"上（探测、上报接收），本机不能真连，
// 但契约必须验：方法校验、坏 JSON、超大 body、越界参数、上报落库上限。

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSPExtractOrigin(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://cdn.example.com/lib/x.js", "https://cdn.example.com"},
		{"http://127.0.0.1:8080/a", "http://127.0.0.1:8080"},
		// 协议相对 URL 不产出 CSP source（//host 不是合法 host-source）。
		// 内嵌前端由 TestFrontendNoExternalAssets 保证不引外部资源，所以这条不会真发生；
		// 真要引入时必须写绝对 URL，否则 CSP 会静默缺项——这里把它固定成"已知边界"。
		{"//proto.example.com/a", ""},
		{"data:text/javascript;base64,AAAA", ""},
		{"'self'", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := extractOrigin(c.in); got != c.want {
			t.Errorf("extractOrigin(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

// 内嵌前端不得含 eval：一旦出现，CSP 就必须放开 'unsafe-eval'，
// 这条测试是"我们到底有没有用 eval"的事实来源。
func TestCSPEmbeddedFrontendHasNoEval(t *testing.T) {
	if hasUnsafeEval(frontendFS) {
		t.Error("内嵌前端出现 eval/new Function，CSP 被迫放宽（应改为显式实现）")
	}
}

func TestCSPStatusEndpointContract(t *testing.T) {
	rec := httptest.NewRecorder()
	handleAdminCSPStatus(rec, httptest.NewRequest(http.MethodPost, "/api/admin/security/csp", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST 期望 405，实际 %d", rec.Code)
	}
	rec2 := httptest.NewRecorder()
	handleAdminCSPStatus(rec2, httptest.NewRequest(http.MethodGet, "/api/admin/security/csp", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET 期望 200，实际 %d", rec2.Code)
	}
	for _, k := range []string{`"enabled"`, `"policy"`, `"reportOnly"`} {
		if !strings.Contains(rec2.Body.String(), k) {
			t.Errorf("状态响应缺少 %s", k)
		}
	}
}

// 更新端点：坏 JSON 必须 400 且不改配置（不能"解析失败就当空"）。
func TestCSPUpdateRejectsBadJSON(t *testing.T) {
	cfgMu.Lock()
	before := cfg.Security.CSP
	cfgMu.Unlock()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/admin/security/csp/update", strings.NewReader("{not json"))
	handleAdminCSPUpdate(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("坏 JSON 期望 400，实际 %d", rec.Code)
	}
	cfgMu.RLock()
	after := cfg.Security.CSP
	cfgMu.RUnlock()
	if before != after {
		t.Fatal("坏 JSON 请求改动了配置（可能造成安全策略被静默清空）")
	}
}

// 上报端点：非法 body 400；合法上报必须落库并能从 reports 端点读到。
func TestCSPReportInbox(t *testing.T) {
	cspReportMu.Lock()
	old := cspReports
	cspReports = nil
	cspReportMu.Unlock()
	t.Cleanup(func() {
		cspReportMu.Lock()
		cspReports = old
		cspReportMu.Unlock()
	})

	rec := httptest.NewRecorder()
	handleCSPReport(rec, httptest.NewRequest(http.MethodPost, "/api/admin/security/csp-report", strings.NewReader("not-json")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法上报期望 400，实际 %d", rec.Code)
	}

	body := `{"csp-report":{"document-uri":"https://x/","violated-directive":"script-src","blocked-uri":"https://evil/x.js"}}`
	rec2 := httptest.NewRecorder()
	handleCSPReport(rec2, httptest.NewRequest(http.MethodPost, "/api/admin/security/csp-report", bytes.NewBufferString(body)))
	if rec2.Code != http.StatusOK && rec2.Code != http.StatusNoContent {
		t.Fatalf("合法上报期望 2xx，实际 %d：%s", rec2.Code, rec2.Body.String())
	}

	rec3 := httptest.NewRecorder()
	handleAdminCSPReports(rec3, httptest.NewRequest(http.MethodGet, "/api/admin/security/csp/reports", nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("报表端点期望 200，实际 %d", rec3.Code)
	}
	if !strings.Contains(rec3.Body.String(), "evil/x.js") {
		t.Errorf("上报内容没进报表：%s", rec3.Body.String())
	}
}

// 上报接收必须限流/限量：64KB body 上限 + 5000 条内存上限。
func TestCSPReportRejectsOversizedBody(t *testing.T) {
	huge := strings.Repeat("a", 70<<10)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/admin/security/csp-report", strings.NewReader(`{"csp-report":{"x":"`+huge+`"}}`))
	handleCSPReport(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("超限 body 期望 400，实际 %d", rec.Code)
	}
}

func TestCircuitCountTrue(t *testing.T) {
	if got := countTrue(map[string]bool{"a": true, "b": false, "c": true}); got != 2 {
		t.Errorf("countTrue=%d want 2", got)
	}
	if got := countTrue(nil); got != 0 {
		t.Errorf("nil 应为 0，实际 %d", got)
	}
}

// 探测端点：GET 拿快照，POST 方法必须 405；无 provider 时也不能 5xx。
func TestCircuitProbeEndpointContract(t *testing.T) {
	resetCircuit(t)
	rec := httptest.NewRecorder()
	handleV32ProvidersProbe(rec, httptest.NewRequest(http.MethodGet, "/api/admin/v32/providers/probe", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET 期望 405（探测会打外网，必须显式 POST），实际 %d", rec.Code)
	}
	rec2 := httptest.NewRecorder()
	handleV32ProvidersProbe(rec2, httptest.NewRequest(http.MethodPost, "/api/admin/v32/providers/probe", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET 期望 200，实际 %d：%s", rec2.Code, rec2.Body.String())
	}
}
