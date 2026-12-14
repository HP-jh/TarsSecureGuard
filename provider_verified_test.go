package main

// v5.5.84：provider 档案必须自报"有没有被实测过"。
// 31 份 JSON 里只有少数有自动化回归；不写清楚，UI 和 README 就会
// 把"抄了官方文档"说成"都跑通了"。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProviderVerifiedField(t *testing.T) {
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	preg.mu.RLock()
	defer preg.mu.RUnlock()

	if len(preg.order) < 31 {
		t.Fatalf("provider 档案只剩 %d 份，预期 31", len(preg.order))
	}
	tested := 0
	for _, id := range preg.order {
		s := preg.specs[id]
		if s.Verified == "" {
			t.Errorf("provider %s 缺少 verified 字段：不能默认成已验证", id)
			continue
		}
		if s.Verified != "unverified" {
			tested++
		}
	}
	if tested < 5 {
		t.Errorf("有回归覆盖的 provider 只有 %d 份，README 声称 5 份", tested)
	}
}

func TestProvidersAPIReturnsVerified(t *testing.T) {
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/admin/v32/providers?lite=1&limit=10", nil)
	handleV32Providers(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Providers []map[string]any `json:"providers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("响应不是合法 JSON: %v", err)
	}
	if len(got.Providers) == 0 {
		t.Fatal("providers 为空")
	}
	for _, p := range got.Providers {
		if _, ok := p["verified"]; !ok {
			t.Errorf("provider %v 的响应缺少 verified", p["id"])
		}
	}
}
