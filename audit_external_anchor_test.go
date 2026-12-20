package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/auditanchor"
)

func TestExternalAnchorConfigValidation(t *testing.T) {
	if !isConfigPathAllowed("audit.anchor.enabled") || !isConfigPathAllowed("audit.anchor.url") || !isConfigPathAllowed("audit.anchor.intervalMinutes") {
		t.Fatal("audit.anchor.* must be whitelisted")
	}
	if !validateConfigValue("audit.anchor.enabled", true) || validateConfigValue("audit.anchor.enabled", "true") {
		t.Fatal("audit.anchor.enabled must only accept bool")
	}
	if !validateConfigValue("audit.anchor.url", "") || !validateConfigValue("audit.anchor.url", "https://anchor.example/log") {
		t.Fatal("valid empty/https anchor URL rejected")
	}
	if validateConfigValue("audit.anchor.url", "ftp://anchor.example/log") || validateConfigValue("audit.anchor.url", "file:///etc/passwd") ||
		validateConfigValue("audit.anchor.url", "https://a.example/\nX: y") {
		t.Fatal("invalid anchor URL accepted")
	}
	if !validateConfigValue("audit.anchor.intervalMinutes", float64(15)) || validateConfigValue("audit.anchor.intervalMinutes", float64(0)) ||
		validateConfigValue("audit.anchor.intervalMinutes", float64(1441)) || validateConfigValue("audit.anchor.intervalMinutes", "15") {
		t.Fatal("intervalMinutes bounds wrong")
	}
	if !externalAnchorDue(10, time.Now().Add(time.Hour)) {
		t.Fatal("zero last-run should always be due")
	}
	auditExternalAnchorLastRun.Store(time.Now().UnixNano())
	if externalAnchorDue(10, time.Now().Add(time.Minute)) || !externalAnchorDue(10, time.Now().Add(11*time.Minute)) {
		t.Fatal("interval due calculation wrong")
	}
}

func TestExternalAnchorLocalAndRemoteFlow(t *testing.T) {
	d := auditSandbox(t)
	resetConfigForTest(t)
	t.Setenv("TSG_AUDIT_EXTERNAL_ANCHOR_PATH", filepath.Join(d, "state", "audit-external-anchors.jsonl"))
	defer auditExternalAnchorLastRun.Store(0)

	cfgMu.Lock()
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: "ext-anchor-admin-key-0123456789", Enabled: true}}
	cfgMu.Unlock()
	writeAuditN(t, 3)

	// 默认关闭：不创建检查点，状态接口明确 disabled
	if _, _, _, err := externalAnchorCreate(); err == nil {
		t.Fatal("disabled external anchor should reject create")
	}
	if st := externalAnchorStatusView(); st["enabled"] != false || st["mode"] != "disabled" {
		t.Fatalf("default status should be disabled: %+v", st)
	}

	var mu sync.Mutex
	var received []auditanchor.Checkpoint
	failNext := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if failNext {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var cp auditanchor.Checkpoint
		if err := json.Unmarshal(body, &cp); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := auditanchor.Verify(cp); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received = append(received, cp)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	// 通过管理配置接口启用外部锚定（白名单 + 值校验 + 落盘）
	body := `{"audit.anchor.enabled":true,"audit.anchor.url":"` + srv.URL + `/anchor","audit.anchor.intervalMinutes":15}`
	req := httptest.NewRequest(http.MethodPost, "/api/admin/config", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleConfig(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"applied":3`) {
		t.Fatalf("enable external anchor via config failed: code=%d body=%s", w.Code, w.Body.String())
	}

	// POST 立即生成并投递；外部服务收到的检查点签名可验
	req = httptest.NewRequest(http.MethodPost, "/api/admin/audit/anchor/external", nil)
	req.Header.Set("X-API-Key", "ext-anchor-admin-key-0123456789")
	w = httptest.NewRecorder()
	handleAuditExternalAnchor(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("manual external anchor code=%d body=%s", w.Code, w.Body.String())
	}
	var out map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["created"] != true || out["success"] != true {
		t.Fatalf("manual anchor response wrong: %+v", out)
	}
	mu.Lock()
	gotCount := len(received)
	mu.Unlock()
	if gotCount != 1 {
		t.Fatalf("remote anchor received %d, want 1", gotCount)
	}
	journal := &auditanchor.Journal{Path: os.Getenv("TSG_AUDIT_EXTERNAL_ANCHOR_PATH")}
	cp, err := journal.Latest()
	if err != nil || cp == nil {
		t.Fatalf("journal latest missing: %+v err=%v", cp, err)
	}
	if dg, derr := auditanchor.Digest(*cp); derr != nil || dg == "" {
		t.Fatalf("journal latest digest wrong: %v %v", dg, derr)
	}
	if err := auditanchor.Verify(*cp); err != nil {
		t.Fatalf("journal checkpoint verify: %v", err)
	}
	if os.Getenv("TSG_AUDIT_EXTERNAL_ANCHOR_PATH") != filepath.Join(d, "state", "audit-external-anchors.jsonl") {
		t.Fatal("test path isolation broken")
	}

	// 同一本地锚点再次触发：不重复追加，但仍重新投递
	req = httptest.NewRequest(http.MethodPost, "/api/admin/audit/anchor/external", nil)
	req.Header.Set("X-API-Key", "ext-anchor-admin-key-0123456789")
	w = httptest.NewRecorder()
	handleAuditExternalAnchor(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"created":false`) {
		t.Fatalf("second manual anchor should reuse checkpoint: code=%d body=%s", w.Code, w.Body.String())
	}
	if n, _ := journal.Count(); n != 1 {
		t.Fatalf("duplicate checkpoint appended: %d", n)
	}

	// 外部服务失败：502 + 失败状态可见，本地检查点仍在
	mu.Lock()
	failNext = true
	mu.Unlock()
	req = httptest.NewRequest(http.MethodPost, "/api/admin/audit/anchor/external", nil)
	req.Header.Set("X-API-Key", "ext-anchor-admin-key-0123456789")
	w = httptest.NewRecorder()
	handleAuditExternalAnchor(w, req)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"statusCode":500`) {
		t.Fatalf("delivery failure should be 502 with status: code=%d body=%s", w.Code, w.Body.String())
	}
	// GET 状态：管理员/审计员可读，暴露模式、检查点数与最近投递结果
	req = httptest.NewRequest(http.MethodGet, "/api/admin/audit/anchor/external", nil)
	req.Header.Set("X-API-Key", "ext-anchor-admin-key-0123456789")
	w = httptest.NewRecorder()
	handleAuditExternalAnchor(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"mode":"remote_push"`) || !strings.Contains(w.Body.String(), `"checkpointCount":1`) || !strings.Contains(w.Body.String(), `"ok":false`) {
		t.Fatalf("status view wrong: code=%d body=%s", w.Code, w.Body.String())
	}

	// 清空 URL：仅本地签名检查点，不依赖外部服务
	cfgMu.Lock()
	cfg.Audit.Anchor.URL = ""
	cfgMu.Unlock()
	_, _, delivery, err := externalAnchorCreate()
	if err != nil || !delivery.OK || delivery.Error != "local_only" {
		t.Fatalf("local-only delivery wrong: %+v err=%v", delivery, err)
	}
	if st := externalAnchorStatusView(); st["mode"] != "local_signed" || st["urlConfigured"] != false {
		t.Fatalf("local-only status wrong: %+v", st)
	}
}
