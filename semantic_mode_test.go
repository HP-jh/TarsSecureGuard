package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestSemanticGuardModeView(t *testing.T) {
	setV3ForTest(map[string]interface{}{"semanticGuard": map[string]interface{}{"enabled": true, "degrade": true, "engineUrl": ""}})
	v := semanticGuardModeView()
	if v["mode"] != "rule_degrade" || v["label"] != "规则降级模式" || v["degrade"] != true || v["engineConfigured"] != false {
		t.Fatalf("default degrade view wrong: %+v", v)
	}
	setV3ForTest(map[string]interface{}{"semanticGuard": map[string]interface{}{"enabled": true, "degrade": false, "engineUrl": "http://127.0.0.1:9999/score"}})
	v = semanticGuardModeView()
	if v["mode"] != "strict_fail_closed" || v["degrade"] != false || v["engineConfigured"] != true {
		t.Fatalf("strict view wrong: %+v", v)
	}
	setV3ForTest(map[string]interface{}{"semanticGuard": map[string]interface{}{"enabled": false}})
	v = semanticGuardModeView()
	if v["mode"] != "off" || v["enabled"] != false {
		t.Fatalf("off view wrong: %+v", v)
	}
}

func TestSemanticGuardModeInStatusAndConfig(t *testing.T) {
	dir := setupTempApp(t)
	oldPath := configPath
	configPath = filepath.Join(dir, "config.json")
	defer func() { configPath = oldPath }()
	resetConfigForTest(t)
	setV3ForTest(map[string]interface{}{"semanticGuard": map[string]interface{}{"enabled": true, "degrade": true}})
	t.Cleanup(func() { setV3ForTest(nil) })

	// 设置与引导接口都能读到当前语义防护模式
	st := httptest.NewRequest(http.MethodGet, "/api/admin/security/status", nil)
	sw := httptest.NewRecorder()
	handleSecurity360Summary(sw, st)
	if sw.Code != http.StatusOK || !strings.Contains(sw.Body.String(), `"mode":"rule_degrade"`) || !strings.Contains(sw.Body.String(), `"semanticGuard"`) {
		t.Fatalf("security status missing semanticGuard: code=%d body=%s", sw.Code, sw.Body.String())
	}
	ow := httptest.NewRecorder()
	handleOnboardingStatus(ow, httptest.NewRequest(http.MethodGet, "/api/onboarding/status", nil))
	if !strings.Contains(ow.Body.String(), `"semanticGuard"`) || !strings.Contains(ow.Body.String(), `"规则降级模式"`) {
		t.Fatalf("onboarding status missing semantic mode: %s", ow.Body.String())
	}

	// 配置白名单放行布尔值且拒绝非布尔
	if !isConfigPathAllowed("semanticGuard.degrade") {
		t.Fatal("semanticGuard.degrade should be allowed via admin config API")
	}
	if !validateConfigValue("semanticGuard.degrade", false) || validateConfigValue("semanticGuard.degrade", "false") {
		t.Fatal("semanticGuard.degrade must only accept bool")
	}
	body := bytes.NewBufferString(`{"semanticGuard.degrade":false}`)
	req := httptest.NewRequest(http.MethodPost, "/api/admin/config", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleConfig(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("config set code=%d body=%s", w.Code, w.Body.String())
	}
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["applied"] != float64(1) {
		t.Fatalf("config set not applied: %s", w.Body.String())
	}
	cfgMu.RLock()
	degrade := cfg.SemanticGuard.Degrade
	cfgMu.RUnlock()
	if degrade == nil || *degrade {
		t.Fatalf("semanticGuard.degrade not persisted to cfg: %+v", degrade)
	}
	// 运行时热路径读的是 v3cfg 快照：接口切换后必须立即看到新模式
	if got := sgGetConfig(); got.Degrade {
		t.Fatalf("v3cfg snapshot not refreshed after config POST: degrade=%v", got.Degrade)
	}
	if mode := semanticGuardModeView()["mode"]; mode != "strict_fail_closed" {
		t.Fatalf("mode after toggle=%v, want strict_fail_closed", mode)
	}
}
