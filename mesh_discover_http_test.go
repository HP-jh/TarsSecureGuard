package main

// v5.5.89 自动发现的 HTTP 面回归：发现本身不等于信任，
// 只有签名有效、未过期、非本机的卡才能被 /api/mesh/trust 写入信任列表。

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

func newMeshPeerCard(t *testing.T, nodeID string) mesh.Card {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成测试密钥失败: %v", err)
	}
	_ = pub
	now := time.Now()
	c := mesh.Card{
		NodeID:    nodeID,
		AgentID:   "peer-agent",
		Level:     mesh.LevelPlan,
		Caps:      []string{"guarded-chat"},
		Endpoint:  "127.0.0.1:9443",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Hour),
	}
	if err := c.Sign(priv); err != nil {
		t.Fatalf("签测试能力卡失败: %v", err)
	}
	return c
}

func meshTrustPost(t *testing.T, c mesh.Card) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]interface{}{"card": c})
	if err != nil {
		t.Fatalf("编码信任请求失败: %v", err)
	}
	rec := httptest.NewRecorder()
	handleMeshTrust(rec, httptest.NewRequest(http.MethodPost, "/api/mesh/trust", bytes.NewReader(body)))
	return rec
}

func meshTestConfigPath(t *testing.T) {
	t.Helper()
	old := configPath
	configPath = filepath.Join(t.TempDir(), "config.json")
	t.Cleanup(func() { configPath = old })
}

func TestTrustRejectsTamperedCard(t *testing.T) {
	meshTestSetup(t, true)
	c := newMeshPeerCard(t, "peer-tampered")
	c.NodeID = "peer-renamed" // 改了 canonical 字段，签名必须失效

	rec := meshTrustPost(t, c)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("篡改卡应 403，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "设备身份校验失败") {
		t.Errorf("拒绝原因不可读: %s", rec.Body.String())
	}
}

func TestTrustRejectsExpiredCard(t *testing.T) {
	meshTestSetup(t, true)
	c := newMeshPeerCard(t, "peer-expired")
	c.ExpiresAt = time.Now().Add(-time.Minute)
	// 过期字段在 canonical 里，改完必须重签，否则会先被签名校验拒掉。
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Sign(priv); err != nil {
		t.Fatalf("重签过期卡失败: %v", err)
	}

	rec := meshTrustPost(t, c)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("过期卡应 403，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "已过期") {
		t.Errorf("过期原因不可读: %s", rec.Body.String())
	}
}

func TestTrustAcceptsPeerOnceAndPersists(t *testing.T) {
	meshTestConfigPath(t)
	meshTestSetup(t, true)
	oldTrusted := append([]string(nil), cfg.Mesh.TrustedFingerprints...)
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Mesh.TrustedFingerprints = oldTrusted
		cfgMu.Unlock()
	})

	c := newMeshPeerCard(t, "peer-ok")
	fp := c.Fingerprint()

	for i := 0; i < 2; i++ {
		rec := meshTrustPost(t, c)
		if rec.Code != http.StatusOK {
			t.Fatalf("第 %d 次信任应 200，实际 %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}
	cfgMu.RLock()
	got := append([]string(nil), cfg.Mesh.TrustedFingerprints...)
	cfgMu.RUnlock()
	count := 0
	for _, v := range got {
		if v == fp {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("同一指纹应只落一次，实际 %d：%v", count, got)
	}
	if getMeshHub().Card(c.NodeID, c.AgentID) == nil {
		t.Error("信任后必须登记进 Hub")
	}
}

func TestTrustRejectsSelf(t *testing.T) {
	meshTestSetup(t, true)
	self, err := ownMeshCard()
	if err != nil {
		t.Fatalf("读取本机卡失败: %v", err)
	}

	rec := meshTrustPost(t, *self)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("信任本机应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "不能把本机") {
		t.Errorf("拒绝本机原因不可读: %s", rec.Body.String())
	}
}

func TestDiscoverDisabledReturnsGuidance(t *testing.T) {
	meshTestSetup(t, false)
	rec := httptest.NewRecorder()
	handleMeshDiscover(rec, httptest.NewRequest(http.MethodGet, "/api/mesh/discover", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("禁用时发现页仍应可读，实际 %d", rec.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("发现响应不是 JSON: %v", err)
	}
	if body["enabled"] != false {
		t.Errorf("禁用时应返回 enabled=false：%v", body["enabled"])
	}
	if _, ok := body["peers"]; !ok {
		t.Error("禁用时也要返回 peers 空列表，前端才能画引导页")
	}
}

func meshTrustPostWithKey(t *testing.T, c mesh.Card, key string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{"card": c, "accessKey": key})
	rec := httptest.NewRecorder()
	handleMeshTrust(rec, httptest.NewRequest(http.MethodPost, "/api/mesh/trust", bytes.NewReader(body)))
	return rec
}

func TestTrustRequiresAccessKeyWhenConfigured(t *testing.T) {
	meshTestConfigPath(t)
	meshTestSetup(t, true)
	cfgMu.Lock()
	oldHash, oldHint := cfg.Mesh.AccessKeyHash, cfg.Mesh.AccessKeyHint
	cfg.Mesh.AccessKeyHash = meshAccessKeyHash("team-key")
	cfg.Mesh.AccessKeyHint = "team-k"
	cfg.Mesh.TrustedFingerprints = nil
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Mesh.AccessKeyHash, cfg.Mesh.AccessKeyHint = oldHash, oldHint
		cfgMu.Unlock()
	})
	c := newMeshPeerCard(t, "peer-key")
	if rec := meshTrustPostWithKey(t, c, "wrong-key"); rec.Code != http.StatusForbidden {
		t.Fatalf("错误访问密钥应 403，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := meshTrustPostWithKey(t, c, "team-key"); rec.Code != http.StatusOK {
		t.Fatalf("正确访问密钥应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
}
