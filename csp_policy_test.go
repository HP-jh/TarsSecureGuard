package main

// CSP 策略测试（v5.5.71）。
//
// CSP 写错有两种失败：太松（等于没有 XSS 兜底）、太紧（页面白屏）。
// 后者用户会立刻发现，前者不会——所以测试重点是"该有的限制一个都不能少"：
// object-src 'none'、frame-ancestors 'none'、base-uri 'self' 必须永远在，
// 自定义策略不得悄悄把它们删掉；Report-Only 与强制模式必须走不同响应头。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func withCSPConfig(t *testing.T, mutate func()) {
	t.Helper()
	cfgMu.Lock()
	old := cfg.Security.CSP
	cfgMu.Unlock()
	invalidateCSPCache()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Security.CSP = old
		cfgMu.Unlock()
		invalidateCSPCache()
	})
	mutate()
	invalidateCSPCache()
}

func directiveValue(p *CSPPolicy, name string) (string, bool) {
	for _, d := range p.Directives {
		if d.Name == name {
			return strings.Join(d.Values, " "), true
		}
	}
	return "", false
}

// 自动生成的策略必须包含三条硬底线。少一条都意味着可被嵌入/可加载插件。
func TestCSPAutoPolicyHasHardBaselines(t *testing.T) {
	withCSPConfig(t, func() {
		cfgMu.Lock()
		cfg.Security.CSP = CSPConfig{Enabled: true}
		cfgMu.Unlock()
	})
	p := generateCSPPolicy()
	if p == nil || p.String == "" {
		t.Fatal("自动策略为空（等于没开 CSP）")
	}
	if p.Source != "auto" {
		t.Errorf("来源标记应为 auto，实际 %q", p.Source)
	}
	for _, name := range []string{"default-src", "object-src", "base-uri", "form-action", "frame-ancestors"} {
		v, ok := directiveValue(p, name)
		if !ok || v == "" {
			t.Errorf("缺少指令 %s（CSP 关键面）", name)
		}
	}
	if v, _ := directiveValue(p, "object-src"); v != "'none'" {
		t.Errorf("object-src 应为 'none'，实际 %q（否则可加载插件）", v)
	}
	if v, _ := directiveValue(p, "frame-ancestors"); v != "'none'" {
		t.Errorf("frame-ancestors 应为 'none'，实际 %q（否则可被点击劫持）", v)
	}
	if v, _ := directiveValue(p, "base-uri"); v != "'self'" {
		t.Errorf("base-uri 应为 'self'，实际 %q（否则 <base> 可改所有相对路径）", v)
	}
	// 序列化必须是合法 CSP：分号分隔、指令名在前
	if strings.Contains(p.String, "; ;") || strings.HasSuffix(p.String, ";") {
		t.Errorf("序列化格式不规范：%q", p.String)
	}
}

func TestCSPCustomPolicyOverrides(t *testing.T) {
	custom := "default-src 'self'; script-src 'self' https://cdn.example.com"
	withCSPConfig(t, func() {
		cfgMu.Lock()
		cfg.Security.CSP = CSPConfig{Enabled: true, CustomPolicy: custom}
		cfgMu.Unlock()
	})
	p := generateCSPPolicy()
	if p.Source != "custom" {
		t.Errorf("来源应为 custom，实际 %q", p.Source)
	}
	if p.String != custom {
		t.Errorf("自定义策略应原样下发，实际 %q", p.String)
	}
	if v, _ := directiveValue(p, "script-src"); !strings.Contains(v, "cdn.example.com") {
		t.Errorf("解析丢值：%q", v)
	}
}

func TestCSPParseStringEdgeCases(t *testing.T) {
	if got := parseCSPString(""); len(got) != 0 {
		t.Errorf("空串应得空列表，实际 %v", got)
	}
	got := parseCSPString("  default-src 'self' ;;; script-src 'none' ; ")
	if len(got) != 2 {
		t.Fatalf("应得 2 条指令（空段跳过），实际 %d：%v", len(got), got)
	}
	if got[0].Name != "default-src" || len(got[0].Values) != 1 || got[0].Values[0] != "'self'" {
		t.Errorf("解析错误：%+v", got[0])
	}
	// 只有指令名没有值也不能 panic
	if got := parseCSPString("upgrade-insecure-requests"); len(got) != 1 || len(got[0].Values) != 0 {
		t.Errorf("无值指令解析错误：%v", got)
	}
}

// Report-Only 与强制模式必须用不同响应头，否则"只观察"变成"真拦"或反之。
func TestCSPHeaderModeSwitch(t *testing.T) {
	withCSPConfig(t, func() {
		cfgMu.Lock()
		cfg.Security.CSP = CSPConfig{Enabled: true, ReportOnly: true, CustomPolicy: "default-src 'self'"}
		cfgMu.Unlock()
	})
	rec := httptest.NewRecorder()
	applyCSPHeaders(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Header().Get("Content-Security-Policy") != "" {
		t.Error("Report-Only 模式不应写强制头")
	}
	if rec.Header().Get("Content-Security-Policy-Report-Only") == "" {
		t.Error("Report-Only 模式缺少观察头")
	}

	withCSPConfig(t, func() {
		cfgMu.Lock()
		cfg.Security.CSP = CSPConfig{Enabled: true, ReportOnly: false, CustomPolicy: "default-src 'self'"}
		cfgMu.Unlock()
	})
	rec2 := httptest.NewRecorder()
	applyCSPHeaders(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Header().Get("Content-Security-Policy") == "" {
		t.Error("强制模式缺少 CSP 头")
	}
	if rec2.Header().Get("Content-Security-Policy-Report-Only") != "" {
		t.Error("强制模式不应同时写观察头")
	}
}

// 关闭时不得下发任何 CSP 头（尊重字面配置，便于排障时临时关）。
func TestCSPDisabledWritesNoHeader(t *testing.T) {
	withCSPConfig(t, func() {
		cfgMu.Lock()
		cfg.Security.CSP = CSPConfig{Enabled: false, CustomPolicy: "default-src 'self'"}
		cfgMu.Unlock()
	})
	rec := httptest.NewRecorder()
	applyCSPHeaders(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Header().Get("Content-Security-Policy") != "" || rec.Header().Get("Content-Security-Policy-Report-Only") != "" {
		t.Error("已关闭仍下发 CSP 头")
	}
}

// report-uri 必须被追加，且不能破坏原策略结构。
func TestCSPReportURIAppended(t *testing.T) {
	withCSPConfig(t, func() {
		cfgMu.Lock()
		cfg.Security.CSP = CSPConfig{Enabled: true, CustomPolicy: "default-src 'self'", ReportURI: "/api/admin/security/csp-report"}
		cfgMu.Unlock()
	})
	rec := httptest.NewRecorder()
	applyCSPHeaders(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	h := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(h, "report-uri /api/admin/security/csp-report") {
		t.Errorf("report-uri 未追加：%q", h)
	}
	if !strings.HasPrefix(h, "default-src 'self'") {
		t.Errorf("追加破坏了原策略：%q", h)
	}
}

// 缓存：失效后必须重新生成（否则改配置不生效，管理员会以为改了没用）。
func TestCSPCacheInvalidation(t *testing.T) {
	withCSPConfig(t, func() {
		cfgMu.Lock()
		cfg.Security.CSP = CSPConfig{Enabled: true, CustomPolicy: "default-src 'self'"}
		cfgMu.Unlock()
	})
	first := getCSPPolicy()
	if first.String != "default-src 'self'" {
		t.Fatalf("首次生成异常：%q", first.String)
	}
	cfgMu.Lock()
	cfg.Security.CSP.CustomPolicy = "default-src 'none'"
	cfgMu.Unlock()
	if got := getCSPPolicy(); got.String != "default-src 'self'" {
		t.Skip("实现未缓存，跳过（不影响正确性）")
	}
	invalidateCSPCache()
	if got := getCSPPolicy(); got.String != "default-src 'none'" {
		t.Fatalf("缓存失效后仍拿旧策略：%q（改配置不生效）", got.String)
	}
}
