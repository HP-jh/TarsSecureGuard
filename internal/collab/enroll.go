package collab

// enroll.go 解决"谁能自称某个智能体"。
//
// 能力卡是自签名的：任何拿到私钥的人都能签一张 AgentID=某人的卡。
// 所以光验自签名等于"谁都能注册"，协作面会变成冒名池。
// 正确做法是先做身份登记（enrollment）：管理员在网关上把 agentID 钉到一把公钥、
// 给一个有效期；之后只有用这把私钥签的能力卡才能注册，登记过期即失效。

import (
	"crypto/ed25519"
	"errors"
	"time"
)

// Anchor 是一条身份锚：agentID ↔ 公钥，带有效期。
type Anchor struct {
	Agent   string            `json:"agent"`
	PubKey  ed25519.PublicKey `json:"pubKey"`
	Expires time.Time         `json:"expires"`
}

// Enroll 在总线上钉一个身份。重复登记同一 agent 视为轮换公钥（需管理员显式操作）。
func (b *Bus) Enroll(agent string, pub ed25519.PublicKey, expires time.Time) error {
	id, err := normalizeAgent(agent)
	if err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return deny("enroll_pubkey", "公钥长度非法")
	}
	now := b.clock()
	if expires.IsZero() || now.After(expires) {
		return deny("enroll_expiry", "登记有效期非法")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.anchors == nil {
		b.anchors = map[string]Anchor{}
	}
	b.anchors[id] = Anchor{Agent: id, PubKey: append(ed25519.PublicKey(nil), pub...), Expires: expires}
	return nil
}

// Anchor 查询某 agent 的身份锚（副本），未登记返回 false。
func (b *Bus) AnchorOf(agent string) (Anchor, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.anchors[agent]
	if !ok {
		return Anchor{}, false
	}
	a.PubKey = append(ed25519.PublicKey(nil), a.PubKey...)
	return a, true
}

// verifyAnchor 在持锁状态下校验卡的公钥是否等于登记公钥且未过期。
func (b *Bus) verifyAnchorLocked(agent string, pub ed25519.PublicKey, now time.Time) error {
	a, ok := b.anchors[agent]
	if !ok {
		return deny("agent_unenrolled", "智能体未在网关登记身份")
	}
	if now.After(a.Expires) {
		return deny("agent_anchor_expired", "身份登记已过期，请重新登记")
	}
	if !pub.Equal(a.PubKey) {
		return deny("agent_pubkey", "能力卡公钥与登记公钥不一致")
	}
	return nil
}

// ErrNotEnrolled 方便调用方区分"身份问题"与其他拒绝（HTTP 层映射 401/403）。
func ErrNotEnrolled(err error) bool {
	var d *ErrDenied
	if errors.As(err, &d) {
		return d.Code == "agent_unenrolled" || d.Code == "agent_anchor_expired" || d.Code == "agent_pubkey"
	}
	return false
}
