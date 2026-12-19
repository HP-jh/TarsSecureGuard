package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupTempApp(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TSG_APP_DIR", dir)
	return dir
}

func TestClientBootstrapLoopbackOnly(t *testing.T) {
	setupTempApp(t)
	oldPath := configPath
	configPath = filepath.Join(t.TempDir(), "config.json")
	defer func() { configPath = oldPath }()
	resetConfigForTest(t)
	cfgMu.Lock()
	cfg.Security.APIKey = "bootstrap-test-key-0123456789abcdef"
	cfg.Identity.DisplayName = "测试管理员"
	cfg.Identity.AutoKey = true
	cfgMu.Unlock()

	// 回环 GET 成功，返回自动填充密钥与身份
	req := httptest.NewRequest(http.MethodGet, "/api/client/bootstrap", nil)
	req.RemoteAddr = "127.0.0.1:23456"
	w := httptest.NewRecorder()
	handleClientBootstrap(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("loopback bootstrap code=%d body=%s", w.Code, w.Body.String())
	}
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["api_key"] != "bootstrap-test-key-0123456789abcdef" {
		t.Fatalf("bootstrap key mismatch: %v", out["api_key"])
	}
	if cc := w.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("bootstrap must be no-store, got %q", cc)
	}

	cases := []struct {
		name   string
		remote string
		origin string
		sfs    string
	}{
		{"non-loopback", "10.0.0.8:5555", "", ""},
		{"evil-origin", "127.0.0.1:5555", "https://evil.example", ""},
		{"cross-site-fetch", "127.0.0.1:5555", "", "cross-site"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/api/client/bootstrap", nil)
		r.RemoteAddr = tc.remote
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if tc.sfs != "" {
			r.Header.Set("Sec-Fetch-Site", tc.sfs)
		}
		rec := httptest.NewRecorder()
		handleClientBootstrap(rec, r)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: code=%d want 403", tc.name, rec.Code)
		}
	}
}

func TestEnsureLocalIdentityRotatesOldDefaultKey(t *testing.T) {
	dir := setupTempApp(t)
	oldPath := configPath
	configPath = filepath.Join(dir, "config.json")
	defer func() { configPath = oldPath }()
	resetConfigForTest(t)
	yes := true
	cfgMu.Lock()
	cfg.Security.APIKey = apiKeyDefault
	cfg.Security.DefaultKeyAllowed = &yes
	cfg.Users = nil
	cfgMu.Unlock()

	generated, changed := ensureLocalIdentity()
	if !generated || !changed {
		t.Fatalf("old default key must be rotated: generated=%v changed=%v", generated, changed)
	}
	cfgMu.RLock()
	key := cfg.Security.APIKey
	users := append([]User(nil), cfg.Users...)
	allowed := cfg.Security.DefaultKeyAllowed != nil && *cfg.Security.DefaultKeyAllowed
	gen := cfg.Security.APIKeyGenerated
	display := cfg.Identity.DisplayName
	cfgMu.RUnlock()
	if desktopIsWeakKey(key) || len(key) < 32 {
		t.Fatalf("rotated key weak: len=%d", len(key))
	}
	if allowed {
		t.Fatal("default key channel should be disabled after auto rotation")
	}
	if !gen {
		t.Fatal("APIKeyGenerated should be true")
	}
	if len(users) != 1 || users[0].Role != "global_admin" || users[0].APIKey != key || !users[0].Enabled {
		t.Fatalf("local admin user not provisioned: %+v", users)
	}
	if display == "" {
		t.Fatal("display name should be auto-filled")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "gateway-key.txt"))
	if err != nil || !strings.Contains(string(raw), "KEY="+key) {
		t.Fatalf("gateway-key.txt not synced: %v", err)
	}
	// 已有自定义密钥不得被覆盖
	cfgMu.Lock()
	cfg.Security.APIKey = "custom-existing-key-0123456789abcdef"
	cfgMu.Unlock()
	gen2, _ := ensureLocalIdentity()
	if gen2 {
		t.Fatal("existing strong key must not be rotated")
	}
	cfgMu.RLock()
	after := cfg.Security.APIKey
	cfgMu.RUnlock()
	if after != "custom-existing-key-0123456789abcdef" {
		t.Fatalf("custom key overwritten: %q", after)
	}
}

func TestIdentityMeAndProfile(t *testing.T) {
	dir := setupTempApp(t)
	oldPath := configPath
	configPath = filepath.Join(dir, "config.json")
	defer func() { configPath = oldPath }()
	resetConfigForTest(t)
	cfgMu.Lock()
	cfg.Security.APIKey = "identity-test-key-0123456789abcdef"
	cfg.Security.APIKeyGenerated = true
	cfg.Identity.DisplayName = "本机管理员"
	cfg.Users = []User{{ID: "u-1", Name: "admin", DisplayName: "本机管理员", APIKey: cfg.Security.APIKey, Role: "global_admin", Tenant: "*", Enabled: true}}
	cfgMu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/api/identity/me", nil)
	req.Header.Set("X-API-Key", "identity-test-key-0123456789abcdef")
	w := httptest.NewRecorder()
	handleIdentityMe(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("identity me code=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "本机管理员") || !strings.Contains(w.Body.String(), "global_admin") {
		t.Fatalf("identity payload missing fields: %s", w.Body.String())
	}

	body := bytes.NewBufferString(`{"displayName":"小张"}`)
	preq := httptest.NewRequest(http.MethodPost, "/api/identity/profile", body)
	preq.Header.Set("X-API-Key", "identity-test-key-0123456789abcdef")
	preq.Header.Set("Content-Type", "application/json")
	pw := httptest.NewRecorder()
	handleIdentityProfile(pw, preq)
	if pw.Code != http.StatusOK {
		t.Fatalf("profile update code=%d body=%s", pw.Code, pw.Body.String())
	}
	if !strings.Contains(pw.Body.String(), "小张") {
		t.Fatalf("profile response missing new name: %s", pw.Body.String())
	}
	cfgMu.RLock()
	got := cfg.Users[0].DisplayName
	cfgMu.RUnlock()
	if got != "小张" {
		t.Fatalf("user displayName not persisted: %q", got)
	}

	bad := httptest.NewRequest(http.MethodPost, "/api/identity/profile", bytes.NewBufferString(`{"displayName":""}`))
	bad.Header.Set("X-API-Key", "identity-test-key-0123456789abcdef")
	bad.Header.Set("Content-Type", "application/json")
	bw := httptest.NewRecorder()
	handleIdentityProfile(bw, bad)
	if bw.Code != http.StatusBadRequest {
		t.Fatalf("empty displayName should be 400, got %d", bw.Code)
	}
}

func TestOnboardingWelcomeWithAutoKey(t *testing.T) {
	setupTempApp(t)
	oldPath := configPath
	configPath = filepath.Join(t.TempDir(), "config.json")
	defer func() { configPath = oldPath }()
	oldNoBrowser, oldDisable := noBrowser, desktopDisable
	noBrowser, desktopDisable = false, false
	defer func() { noBrowser, desktopDisable = oldNoBrowser, oldDisable }()
	resetConfigForTest(t)
	cfgMu.Lock()
	cfg.Security.APIKey = "welcome-test-key-0123456789abcdef"
	cfg.Security.APIKeyGenerated = true
	cfgMu.Unlock()

	st := httptest.NewRequest(http.MethodGet, "/api/onboarding/status", nil)
	st.RemoteAddr = "127.0.0.1:12345"
	sw := httptest.NewRecorder()
	handleOnboardingStatus(sw, st)
	if !strings.Contains(sw.Body.String(), `"keyAuto":true`) || !strings.Contains(sw.Body.String(), `"firstRun":true`) {
		t.Fatalf("welcome status wrong: %s", sw.Body.String())
	}
	// 自动密钥已存在时，免鉴权接口不得改写管理密钥
	req := httptest.NewRequest(http.MethodPost, "/api/onboarding/apikey", bytes.NewBufferString(`{"key":"another-strong-key-0123456789abcdef"}`))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleOnboardingAPIKey(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("auto key onboarding overwrite should be 409, got %d body=%s", w.Code, w.Body.String())
	}
	done := httptest.NewRequest(http.MethodPost, "/api/onboarding/complete", bytes.NewBufferString(`{}`))
	done.RemoteAddr = "127.0.0.1:12345"
	done.Header.Set("Content-Type", "application/json")
	dw := httptest.NewRecorder()
	handleOnboardingComplete(dw, done)
	if dw.Code != http.StatusOK {
		t.Fatalf("complete code=%d body=%s", dw.Code, dw.Body.String())
	}
	if desktopWelcomeNeeded() {
		t.Fatal("welcome should be marked done")
	}
}
