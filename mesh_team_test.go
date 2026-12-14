package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

func teamTestSandbox(t *testing.T) *mesh.Card {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TSG_APP_DIR", dir)
	resetConfigForTest(t)
	cfgMu.Lock()
	cfg.Mesh.Enabled = true
	cfgMu.Unlock()
	t.Cleanup(func() {
		teamInboxMu.Lock()
		teamInboxOnce = sync.Once{}
		teamInbox = nil
		teamInboxSeen = nil
		teamInboxMu.Unlock()
	})
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	card := &mesh.Card{NodeID: "boss-node", AgentID: "gateway", Level: mesh.LevelAdmin, PubKey: pub, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := card.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := getMeshHub().Register(card); err != nil {
		t.Fatal(err)
	}
	cfgMu.Lock()
	cfg.Mesh.OwnerFingerprint = card.Fingerprint()
	cfgMu.Unlock()
	return card
}

func TestTeamMessageSignedAndAccept(t *testing.T) {
	card := teamTestSandbox(t)
	// 为了让签名能复算，从 Hub 里拿回同一张卡；测试私钥另存在闭包里不可得，
	// 这里改走 teamTestMessage 生成一次消息并直接验签。
	m := teamTestMessage(t, card)
	signedCard := meshCardByFingerprint(m.FromFingerprint)
	if err := verifyTeamMessage(signedCard, &m); err != nil {
		t.Fatalf("合法消息验签失败: %v", err)
	}
	if err := teamAcceptMessage(m); err != nil {
		t.Fatalf("合法消息应进收件箱: %v", err)
	}
	msgs, unread := teamInboxList()
	if len(msgs) != 1 || unread != 1 || msgs[0].Text != "下午三点开会" {
		t.Fatalf("收件箱状态不对: len=%d unread=%d %+v", len(msgs), unread, msgs)
	}
	if err := teamAcceptMessage(m); err != nil {
		t.Fatalf("重复消息按成功处理: %v", err)
	}
	if got, _ := teamInboxList(); len(got) != 1 {
		t.Fatal("重复消息不应重复入箱")
	}
}

func TestTeamMessageTamperRejected(t *testing.T) {
	card := teamTestSandbox(t)
	m := teamTestMessage(t, card)
	m.Text = "改过的内容"
	if err := verifyTeamMessage(meshCardByFingerprint(m.FromFingerprint), &m); err == nil {
		t.Fatal("篡改正文后验签必须失败")
	}
}

func TestMeshAccessKeyHash(t *testing.T) {
	const key = "test-access-key"
	cfgMu.Lock()
	oldHash := cfg.Mesh.AccessKeyHash
	cfg.Mesh.AccessKeyHash = meshAccessKeyHash(key)
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Mesh.AccessKeyHash = oldHash
		cfgMu.Unlock()
	})
	if !meshAccessKeyValid(key) {
		t.Fatal("正确访问密钥应通过")
	}
	if meshAccessKeyValid("wrong") {
		t.Fatal("错误访问密钥必须拒绝")
	}
}

func teamTestMessage(t *testing.T, c *mesh.Card) TeamMessage {
	t.Helper()
	// 用 Hub 中的公钥无法反推私钥，因此测试里重新生成一对并覆盖注册。
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c2 := &mesh.Card{NodeID: "boss-node", AgentID: "gateway", Level: mesh.LevelAdmin, PubKey: pub, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := c2.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := getMeshHub().Register(c2); err != nil {
		t.Fatal(err)
	}
	cfgMu.Lock()
	cfg.Mesh.OwnerFingerprint = c2.Fingerprint()
	cfgMu.Unlock()
	m := TeamMessage{
		ID: "msg-1", FromNode: c2.NodeID, FromAgent: c2.AgentID, FromNickname: "王老板",
		FromRole: mesh.RoleOwner, FromFingerprint: c2.Fingerprint(), Text: "下午三点开会", SentAt: time.Now().Unix(),
	}
	if err := signTeamMessage(priv, &m); err != nil {
		t.Fatal(err)
	}
	return m
}
