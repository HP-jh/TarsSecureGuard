package collab

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func cardAt(t *testing.T, agent string, level int, priv ed25519.PrivateKey, now time.Time) *mesh.Card {
	t.Helper()
	client := agent
	if i := strings.Index(agent, ":"); i > 0 {
		client = agent[:i]
	}
	c := &mesh.Card{NodeID: "node-x", AgentID: agent, Level: level, Caps: []string{"collab"},
		IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := c.Sign(priv); err != nil {
		t.Fatal(err)
	}
	_ = client
	return c
}

func TestCollabDelegationAttenuation(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	root, err := NewRoot("gw:home", "a:writer", "*", "*", 3, 5*time.Minute, "jti-root", now, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Verify(pub); err != nil {
		t.Fatalf("根票应验签通过: %v", err)
	}
	if err := root.Govern("a:writer", "b:searcher", "web.search", now); err != nil {
		t.Fatalf("根票应覆盖该调用: %v", err)
	}
	child, err := Attenuate(root, "jti-child", "b:searcher", "web.search", now.Add(2*time.Minute), pub)
	if err != nil {
		t.Fatal(err)
	}
	if child.MaxDepth != 2 || child.Parent != root.Digest() {
		t.Fatalf("子票应减一跳并引用父摘要: %+v", child)
	}
	child.Sign(priv) // 子票同样由网关签，但它只能是父票的子集
	if err := child.Verify(pub); err != nil {
		t.Fatal(err)
	}
	// 放大尝试：子票不能指向父票之外的目标/技能，也不能给更长有效期
	if _, err := Attenuate(root, "jti-bad", "c:shell", "shell.exec", now.Add(10*time.Minute), pub); err == nil {
		t.Fatal("扩大范围的转授权必须被拒")
	}
	if _, err := Attenuate(child, "jti-deep", "b:searcher", "web.search", now.Add(3*time.Minute), pub); err == nil {
		t.Fatal("超过父票有效期的子票必须被拒")
	}
	// 一路收窄到 MaxDepth=0，叶子票不能再转
	grand, err := Attenuate(child, "jti-grand", "b:searcher", "web.search", now.Add(90*time.Second), pub)
	if err != nil {
		t.Fatalf("二跳收窄应允许: %v", err)
	}
	grand.Sign(priv)
	leaf, err := Attenuate(grand, "jti-leaf", "b:searcher", "web.search", now.Add(time.Minute), pub)
	if err != nil {
		t.Fatalf("三跳收窄应允许: %v", err)
	}
	leaf.Sign(priv)
	if leaf.MaxDepth != 0 {
		t.Fatalf("叶子票应为 0 跳: %d", leaf.MaxDepth)
	}
	if _, err := Attenuate(leaf, "jti-bad2", "b:searcher", "web.search", now.Add(time.Minute), pub); err == nil {
		t.Fatal("MaxDepth=0 的票不能再转授权")
	}
}

func enroll(t *testing.T, b *Bus, agent string, priv ed25519.PrivateKey, now time.Time) {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	if err := b.Enroll(agent, pub, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("登记 %s 失败: %v", agent, err)
	}
}

func TestCollabBusAdmitsAndAudits(t *testing.T) {
	pub, priv := keys(t)
	_, agentPriv := keys(t)
	now := time.Now()
	b := NewBus(pub)
	b.clock = func() time.Time { return now }
	enroll(t, b, "a:writer", agentPriv, now)
	enroll(t, b, "b:searcher", agentPriv, now)
	if err := b.Register(cardAt(t, "a:writer", 2, agentPriv, now), []string{"draft"}, "https://a.local"); err != nil {
		t.Fatal(err)
	}
	if err := b.Register(cardAt(t, "b:searcher", 2, agentPriv, now), []string{"web.search"}, "https://b.local"); err != nil {
		t.Fatal(err)
	}
	if got := b.Discover("web.search"); len(got) != 1 || got[0].ID != "b:searcher" {
		t.Fatalf("按技能发现只应命中 b:searcher: %+v", got)
	}
	d, err := NewRoot("gw:home", "a:writer", "web.search", "b:searcher", 1, 3*time.Minute, "jti-1", now, priv)
	if err != nil {
		t.Fatal(err)
	}
	r, err := b.Submit(Task{ID: "t-1", From: "a:writer", To: "b:searcher", Skill: "web.search",
		Intent: "查一下竞品定价", Nonce: "n-1", Delegation: d, Deadline: now.Add(2 * time.Minute)})
	if err != nil {
		t.Fatalf("合规委托应放行: %v", err)
	}
	if len(r.Path) != 1 || r.AuditHash == "" {
		t.Fatalf("回执应带路径与审计哈希: %+v", r)
	}
	if _, err := b.VerifyChain(); err != nil {
		t.Fatalf("审计链应完好: %v", err)
	}
}

func TestCollabBusDeniesRecorded(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	b := NewBus(pub)
	b.clock = func() time.Time { return now }
	_, apriv := keys(t)
	_, bpriv := keys(t)
	enroll(t, b, "a:writer", apriv, now)
	enroll(t, b, "b:searcher", bpriv, now)
	_ = b.Register(cardAt(t, "a:writer", 2, apriv, now), []string{"draft"}, "")
	_ = b.Register(cardAt(t, "b:searcher", 2, bpriv, now), []string{"web.search"}, "")
	d, _ := NewRoot("gw:home", "a:writer", "web.search", "b:searcher", 1, 3*time.Minute, "jti-d", now, priv)
	base := Task{ID: "t-2", From: "a:writer", To: "b:searcher", Skill: "web.search",
		Intent: "搜资料", Nonce: "n-2", Delegation: d, Deadline: now.Add(time.Minute)}

	if _, err := b.Submit(base); err != nil {
		t.Fatal(err)
	}
	replay := base
	if _, err := b.Submit(replay); err == nil {
		t.Fatal("同 nonce 重放必须被拒")
	}
	// 同一张票换 nonce 再用，也必须拒：票据一次性
	again := base
	again.Nonce = "n-3"
	if _, err := b.Submit(again); err == nil {
		t.Fatal("票据重复使用必须被拒")
	}
	// 越权目标：票只给 b:searcher，却试图调 c:shell
	if _, err := b.Submit(Task{ID: "t-3", From: "a:writer", To: "c:shell", Skill: "web.search",
		Intent: "越权", Nonce: "n-4", Delegation: d}); err == nil {
		t.Fatal("超票据目标的调用必须被拒")
	}
	// 无票据
	if _, err := b.Submit(Task{ID: "t-4", From: "a:writer", To: "b:searcher", Skill: "web.search", Intent: "裸调", Nonce: "n-5"}); err == nil {
		t.Fatal("无票据必须被拒")
	}
	// 拒绝也要留痕
	au := b.Audits()
	denied := 0
	for _, e := range au {
		if e.Outcome == "deny" {
			denied++
		}
	}
	if denied < 3 {
		t.Fatalf("被拒的尝试必须写审计，实得 %d 条拒绝", denied)
	}
	if _, err := b.VerifyChain(); err != nil {
		t.Fatalf("含拒绝记录的审计链也应完好: %v", err)
	}
}

func TestCollabAuditTamperDetected(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	b := NewBus(pub)
	b.clock = func() time.Time { return now }
	_, apriv := keys(t)
	_, bpriv := keys(t)
	enroll(t, b, "a:writer", apriv, now)
	enroll(t, b, "b:searcher", bpriv, now)
	_ = b.Register(cardAt(t, "a:writer", 2, apriv, now), []string{"draft"}, "")
	_ = b.Register(cardAt(t, "b:searcher", 2, bpriv, now), []string{"web.search"}, "")
	d, _ := NewRoot("gw:home", "a:writer", "*", "*", 2, 3*time.Minute, "jti-t", now, priv)
	if _, err := b.Submit(Task{ID: "t-5", From: "a:writer", To: "b:searcher", Skill: "web.search", Intent: "搜", Nonce: "n-6", Delegation: d}); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.audit[0].Intent = "被改过的意图"
	b.mu.Unlock()
	if seq, err := b.VerifyChain(); err == nil || seq != 1 {
		t.Fatalf("改动审计字段必须被检出（seq=1）: seq=%d err=%v", seq, err)
	}
}

func TestCollabAgentIDShape(t *testing.T) {
	for _, bad := range []string{"", "a", "a:", ":b", "a:b:c", "a:/b", "a b:c"} {
		if _, err := normalizeAgent(bad); err == nil {
			t.Errorf("非法智能体标识应被拒: %q", bad)
		}
	}
	if got, err := normalizeAgent("home:writer"); err != nil || got != "home:writer" {
		t.Errorf("合法标识应通过: %q %v", got, err)
	}
}

func TestCollabEnrollmentRequired(t *testing.T) {
	pub, _ := keys(t)
	now := time.Now()
	b := NewBus(pub)
	b.clock = func() time.Time { return now }
	_, privA := keys(t)
	_, privB := keys(t)
	if err := b.Register(cardAt(t, "a:writer", 2, privA, now), []string{"draft"}, ""); err == nil {
		t.Fatal("没有身份锚时不得注册任何智能体")
	}
	if err := b.Enroll("a:writer", privA.Public().(ed25519.PublicKey), now.Add(-time.Minute)); err == nil {
		t.Fatal("过期时间在过去的登记必须被拒")
	}
	if err := b.Enroll("a:writer", privA.Public().(ed25519.PublicKey), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// 冒名：用另一把私钥签同一 AgentID，必须被登记公钥挡住
	if err := b.Register(cardAt(t, "a:writer", 2, privB, now), []string{"draft"}, ""); err == nil {
		t.Fatal("公钥与登记不符的卡必须被拒")
	}
	if err := b.Register(cardAt(t, "a:writer", 2, privA, now), []string{"draft"}, ""); err != nil {
		t.Fatalf("登记一致的卡应通过: %v", err)
	}
}

func TestCollabTicketRevocation(t *testing.T) {
	pub, priv := keys(t)
	_, agentPriv := keys(t)
	now := time.Now()
	b := NewBus(pub)
	b.clock = func() time.Time { return now }
	enroll(t, b, "a:writer", agentPriv, now)
	enroll(t, b, "b:searcher", agentPriv, now)
	if err := b.Register(cardAt(t, "a:writer", 2, agentPriv, now), []string{"draft"}, "https://a.local"); err != nil {
		t.Fatal(err)
	}
	if err := b.Register(cardAt(t, "b:searcher", 2, agentPriv, now), []string{"web.search"}, "https://b.local"); err != nil {
		t.Fatal(err)
	}

	root, err := NewRoot("gw:home", "a:writer", "web.search", "b:searcher", 2, 3*time.Minute, "jti-r", now, priv)
	if err != nil {
		t.Fatal(err)
	}
	child, err := Attenuate(root, "jti-c", "b:searcher", "web.search", now.Add(2*time.Minute), pub)
	if err != nil {
		t.Fatal(err)
	}
	child.Sign(priv)
	submit := func(id, nonce string, d *Delegation) error {
		_, err := b.Submit(Task{ID: id, From: "a:writer", To: "b:searcher", Skill: "web.search",
			Intent: "查价", Nonce: nonce, Delegation: d, Deadline: now.Add(time.Minute)})
		return err
	}

	// 只认网关签过的票：外来的票不能塞进吊销表，否则谁都能把别人的票打掉。
	_, other := keys(t)
	foreign, err := NewRoot("gw:home", "a:writer", "web.search", "b:searcher", 1, time.Minute, "jti-x", now, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Revoke(foreign); err == nil {
		t.Fatal("非网关签发的票据不得进入吊销表")
	}
	if err := b.Revoke(nil); err == nil {
		t.Fatal("空票据应被拒")
	}

	// 子票正常可用；吊销父票后子票一并失效（子票只带父摘要，按摘要连坐）。
	if err := submit("t-c1", "n-c1", child); err != nil {
		t.Fatalf("未吊销时应放行: %v", err)
	}
	if err := b.Revoke(root); err != nil {
		t.Fatal(err)
	}
	if err := b.Revoke(root); err != nil {
		t.Fatalf("重复吊销应幂等: %v", err)
	}
	err = submit("t-c2", "n-c2", child)
	if err == nil {
		t.Fatal("父票被吊销后，子票必须连坐失效")
	}
	if !strings.Contains(err.Error(), "token_revoked") {
		t.Fatalf("拒绝码应为 token_revoked: %v", err)
	}

	// 吊销自身：同一张票换个 nonce 也必须被拒（不是只靠 JTI 一次性）。
	d2, err := NewRoot("gw:home", "a:writer", "web.search", "b:searcher", 1, 2*time.Minute, "jti-2", now, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := submit("t-2a", "n-2a", d2); err != nil {
		t.Fatalf("新票应可用: %v", err)
	}
	fresh, err := NewRoot("gw:home", "a:writer", "web.search", "b:searcher", 1, 2*time.Minute, "jti-3", now, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Revoke(fresh); err != nil {
		t.Fatal(err)
	}
	if err := submit("t-3", "n-3", fresh); err == nil || !strings.Contains(err.Error(), "token_revoked") {
		t.Fatalf("已吊销票据必须被拒: %v", err)
	}
	if b.RevokedCount() == 0 {
		t.Fatal("吊销表应有条目")
	}
}
