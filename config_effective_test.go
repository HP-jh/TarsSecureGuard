package main

// "0 = 用默认" 的登记与文档一致性。
//
// 这条测试防的是同一类事故重复发生：某个数值字段 0 表示默认，
// 但没人写下来，于是下一个读它的人（脚本、面板、未来的我）把它当零值用。

import (
	"os"
	"strings"
	"testing"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"net/http"
	"net/http/httptest"
)

func TestZeroDefaultCatalogUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range zeroDefaultCatalog() {
		key := e.Section + "." + e.Field
		if seen[key] {
			t.Errorf("登记项重复：%s", key)
		}
		seen[key] = true
		if e.Meaning == "" || e.Default == "" {
			t.Errorf("%s 缺少语义或默认值说明", key)
		}
		if !strings.Contains(e.Meaning, "0") {
			t.Errorf("%s 的语义说明没解释 0 的含义", key)
		}
	}
}

// 每个登记项都必须出现在配置文档里，否则等于没登记。
func TestZeroDefaultCatalogDocumented(t *testing.T) {
	b, err := os.ReadFile("docs/configuration.md")
	if err != nil {
		t.Fatalf("读配置文档失败：%v", err)
	}
	doc := string(b)
	for _, e := range zeroDefaultCatalog() {
		key := e.Section + "." + e.Field
		if !strings.Contains(doc, key) {
			t.Errorf("docs/configuration.md 缺少 %s（0 = 默认这件事必须写下来）", key)
		}
	}
}

// 生效值必须是正数：0 漏到运行时就是"零配额"，会把所有请求打死。
func TestEffectiveLimitsPositive(t *testing.T) {
	l := currentEffectiveLimits()
	if l.ChatPerMin <= 0 || l.AdminPerMin <= 0 || l.ModelPerMin <= 0 {
		t.Fatalf("分类配额出现非正数：%+v", l)
	}
	if l.PerIPTotal <= 0 {
		t.Fatalf("单 IP 总量出现非正数：%d（0 漏到运行时=全员 429）", l.PerIPTotal)
	}
	if l.WindowSec <= 0 || l.MaxReq <= 0 {
		t.Fatalf("滑窗参数非正：%d 秒 / %d 次", l.WindowSec, l.MaxReq)
	}
}

// 接口契约：GET 200 且带上生效值；非 GET 必须 405（走 kernel.RequireMethod）。
func TestEffectiveLimitsEndpoint(t *testing.T) {
	rec := httptest.NewRecorder()
	handleEffectiveLimits(rec, httptest.NewRequest(http.MethodGet, "/api/admin/limits/effective", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 期望 200，实际 %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`"perIpTotal"`, `"zeroMeansDefault"`, `"limits"`} {
		if !strings.Contains(body, want) {
			t.Errorf("响应缺少 %s：%s", want, body)
		}
	}

	rec2 := httptest.NewRecorder()
	handleEffectiveLimits(rec2, httptest.NewRequest(http.MethodPost, "/api/admin/limits/effective", nil))
	if rec2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST 期望 405，实际 %d", rec2.Code)
	}
	_ = kernel.RequireMethod // 显式依赖：方法校验必须走 kernel，不手写
}
