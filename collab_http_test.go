package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

func collabTestEnv(t *testing.T, enabled bool, domains []string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TSG_APP_DIR", dir)
	isolateAuditForTest(t)
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	pol := collabPolicyFile{Enabled: enabled, AllowDomains: domains, MaxSessions: 1, MaxPages: 4, SessionTTLMinutes: 10,
		Pins: map[string]string{"example.com": "93.184.216.34"}}
	b, _ := json.Marshal(pol)
	if err := os.WriteFile(filepath.Join(dir, "state", "collab-policy.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	collabBusOnce = sync.Once{}
	collabBusVal = nil
	collabBrokerM.Lock()
	collabBroker = nil
	collabBrokerM.Unlock()
	cfgMu.Lock()
	oldUsers := cfg.Users
	cfg.Users = []User{{Name: "admin", Role: "admin", APIKey: "collab-test-key", Enabled: true}}
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Users = oldUsers
		cfgMu.Unlock()
	})
}

func collabPost(t *testing.T, path string, h http.HandlerFunc, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "collab-test-key")
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func collabGet(t *testing.T, path string, h http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-API-Key", "collab-test-key")
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func collabCard(t *testing.T, agent string, priv ed25519.PrivateKey) mesh.Card {
	t.Helper()
	now := time.Now()
	c := mesh.Card{NodeID: "node-collab", AgentID: agent, Level: 1,
		IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := c.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCollabSurfaceDisabledByDefault(t *testing.T) {
	collabTestEnv(t, false, nil)
	if rec := collabGet(t, "/api/collab/agents", collabGuard(handleCollabAgents)); rec.Code != http.StatusNotFound {
		t.Fatalf("未启用时协作面必须 404，实得 %d", rec.Code)
	}
	// 启用后同一守卫应放行；写操作还要求 admin 角色
	collabTestEnv(t, true, []string{"example.com"})
	if rec := collabGet(t, "/api/collab/agents", collabGuard(handleCollabAgents)); rec.Code != http.StatusOK {
		t.Fatalf("启用后应 200，实得 %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/collab/enroll", strings.NewReader("{}"))
	req.Header.Set("X-API-Key", "wrong-key")
	rec := httptest.NewRecorder()
	collabWrite(handleCollabEnroll)(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("错误 API Key 应 401，实得 %d", rec.Code)
	}
}

func TestCollabDelegationChain(t *testing.T) {
	collabTestEnv(t, true, []string{"example.com"})

	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)
	agents := []struct {
		name string
		priv ed25519.PrivateKey
		sk   string
	}{{"home:writer", privA, "draft"}, {"home:searcher", privB, "web.search"}}

	for _, a := range agents {
		pub := a.priv.Public().(ed25519.PublicKey)
		if rec := collabPost(t, "/api/collab/enroll", handleCollabEnroll, map[string]any{
			"agent": a.name, "pubkey": base64.StdEncoding.EncodeToString(pub), "expiresMinutes": 60,
		}); rec.Code != http.StatusOK {
			t.Fatalf("登记 %s 失败: %d %s", a.name, rec.Code, rec.Body.String())
		}
		if rec := collabPost(t, "/api/collab/register", handleCollabRegister, map[string]any{
			"card": collabCard(t, a.name, a.priv), "skills": []string{a.sk},
		}); rec.Code != http.StatusOK {
			t.Fatalf("注册 %s 失败: %d %s", a.name, rec.Code, rec.Body.String())
		}
	}

	rec := collabPost(t, "/api/collab/token", handleCollabToken, map[string]any{
		"subject": "home:writer", "target": "home:searcher", "skill": "web.search", "depth": 1, "ttlSeconds": 120,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("签票失败: %d %s", rec.Code, rec.Body.String())
	}
	var tok json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &tok); err != nil {
		t.Fatal(err)
	}

	deleg := map[string]any{
		"id": "task-1", "from": "home:writer", "to": "home:searcher",
		"skill": "web.search", "intent": "查竞品定价", "nonce": "nonce-1",
		"delegation": tok,
		"deadline":   time.Now().Add(90 * time.Second),
	}
	if r := collabPost(t, "/api/collab/delegate", handleCollabDelegate, deleg); r.Code != http.StatusOK {
		t.Fatalf("合规委托应放行: %d %s", r.Code, r.Body.String())
	}
	// 同一张票再换 nonce 必须拒（票据一次性）
	deleg["nonce"] = "nonce-2"
	if r := collabPost(t, "/api/collab/delegate", handleCollabDelegate, deleg); r.Code != http.StatusForbidden {
		t.Fatalf("重复使用票据应 403，实得 %d %s", r.Code, r.Body.String())
	}

	rec = collabGet(t, "/api/collab/audit", handleCollabAudit)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"chain":"intact"`) {
		t.Fatalf("审计链应完好: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "task-1") {
		t.Fatal("审计里应能看到被拒的任务 id")
	}

	// 浏览器：每 agent 独立 profile，导航过白名单
	r := collabPost(t, "/api/collab/browser/open", handleCollabBrowserOpen, map[string]any{"agent": "home:writer"})
	if r.Code != http.StatusOK {
		t.Fatalf("开浏览器会话失败: %d %s", r.Code, r.Body.String())
	}
	var opened struct {
		Session struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &opened); err != nil {
		t.Fatal(err)
	}
	if rec := collabPost(t, "/api/collab/browser/navigate", handleCollabBrowserNavigate,
		map[string]any{"sessionId": opened.Session.ID, "url": "https://evil.com/x"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("非白名单域名应拒绝，实得 %d", rec.Code)
	}
	if rec := collabPost(t, "/api/collab/browser/navigate", handleCollabBrowserNavigate,
		map[string]any{"sessionId": opened.Session.ID, "url": "https://example.com/pricing"}); rec.Code != http.StatusOK {
		t.Fatalf("白名单域名应允许，实得 %d %s", rec.Code, rec.Body.String())
	}
}
