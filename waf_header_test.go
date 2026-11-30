package main

// waf_header_test.go —— v5.5.13 请求头内容检测的行为契约。
//
// 抓三条线：
//  1. 路径覆盖头（X-Original-URL / X-Rewrite-URL 等）出现即拒（OWASP WSTG 里
//     "绕过前置访问控制"的经典手法，本网关下游不依赖它们）；
//  2. Referer / Origin / X-Forwarded-* 里的确定性攻击特征要被抓（这些值攻击者可控，
//     且会被下游记录、做来源判断 or 拼进查询）；
//  3. 正常请求头绝不能误伤（浏览器 Referer、CORS Origin、反代 X-Forwarded-For 都很常见），
//     超长头按预算 fail-closed，不截断后扫描。
//
// 参考：OWASP WSTG《Testing for Bypassing Authorization Schema》特别请求头一节；
// PortSwigger Web Security Academy《Access control》同一节。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func wafReqWith(headers map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://tauri.localhost:18889/api/health", nil)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func TestWafPathOverrideHeadersRejected(t *testing.T) {
	for _, h := range wafPathOverrideHeaders {
		r := wafReqWith(map[string]string{h: "/admin/deleteUser"})
		got := wafScanHeaders(r)
		if !strings.Contains(got, "路径覆盖头") || !strings.Contains(got, h) {
			t.Errorf("%s 应被拒绝，实际 %q", h, got)
		}
	}
	// 空值也算出现：有些框架把空头当"用原路径"，但这类头本身就不该出现在本网关
	r := wafReqWith(map[string]string{"X-Original-URL": ""})
	if got := wafScanHeaders(r); !strings.Contains(got, "路径覆盖头") {
		t.Errorf("空值路径覆盖头也应拒绝，实际 %q", got)
	}
}

func TestWafHeaderPayloadDetected(t *testing.T) {
	cases := []struct{ name, header, val, want string }{
		{"Referer 里的 SQLi", "Referer", "http://evil.example/?q=1' UNION SELECT password FROM users", "SQL 注入"},
		{"X-Forwarded-Host 里的 XSS", "X-Forwarded-Host", "evil.example\"><script>alert(1)</script>", "XSS"},
		{"Origin 式路径穿越", "X-Forwarded-Prefix", "/../../etc/passwd", "路径穿越"},
		{"Forwarded 参数注入", "Forwarded", "for=1.2.3.4;host=evil.example;q=1' OR 1=1 --", "SQL 注入"},
	}
	for _, c := range cases {
		r := wafReqWith(map[string]string{c.header: c.val})
		got := wafScanHeaders(r)
		if !strings.Contains(got, c.want) || !strings.Contains(got, c.header) {
			t.Errorf("%s: 期望 %s 命中，实际 %q", c.name, c.want, got)
		}
	}
}

func TestWafHeaderBenignNoFP(t *testing.T) {
	benign := map[string]string{
		"Referer":          "http://localhost:18889/admin/index.html?tab=logs",
		"Origin":           "http://localhost:18889",
		"X-Forwarded-For":  "203.0.113.7, 198.51.100.9",
		"Forwarded":        "for=203.0.113.7;proto=https",
		"X-Forwarded-Host": "tsg.example.com",
	}
	if got := wafScanHeaders(wafReqWith(benign)); got != "" {
		t.Fatalf("正常请求头被误判：%q", got)
	}
	// 不带任何受关注头的普通请求
	if got := wafScanHeaders(wafReqWith(nil)); got != "" {
		t.Fatalf("空请求应放行，实际 %q", got)
	}
}

func TestWafHeaderBudget(t *testing.T) {
	// 超长单值：fail-closed，不截断后扫描
	long := "http://evil.example/?q=" + strings.Repeat("a", scanHeaderValueMax)
	r := wafReqWith(map[string]string{"Referer": long})
	if got := wafScanHeaders(r); !strings.Contains(got, "请求头超长: Referer") {
		t.Fatalf("超长 Referer 应拒绝，实际 %q", got)
	}
	// 合计超预算：多个头拼起来顶穿 64KB，第 5 个 15KB 头就会越线
	piece := "http://x.example/?q=" + strings.Repeat("a", 15000)
	r2 := httptest.NewRequest(http.MethodGet, "http://tauri.localhost:18889/api/health", nil)
	for _, h := range []string{"Referer", "Origin", "X-Forwarded-Host", "X-Forwarded-For", "X-Forwarded-Server"} {
		r2.Header.Set(h, piece)
	}
	if got := wafScanHeaders(r2); !strings.Contains(got, "请求头超量") {
		t.Fatalf("合计超 64KB 应拒绝，实际 %q", got)
	}
}

func TestWafHeaderThroughWafCheck(t *testing.T) {
	// 端到端：走 wafCheck 也要拦（确认接线没漏）
	r := wafReqWith(map[string]string{"X-Original-URL": "/admin/deleteUser"})
	if got := wafCheck(r); !strings.Contains(got, "路径覆盖头") {
		t.Fatalf("wafCheck 未拦路径覆盖头，实际 %q", got)
	}
	r2 := wafReqWith(map[string]string{"Referer": "http://evil.example/?q=1' UNION SELECT 1"})
	if got := wafCheck(r2); !strings.Contains(got, "SQL 注入") {
		t.Fatalf("wafCheck 未扫 Referer 载荷，实际 %q", got)
	}
}
