// Package collab 是网关里的"智能体协作面"：智能体之间不直连，只通过网关拿
// 一张可衰减的授权票据（Delegation）再发任务。网关因此同时是路由、仲裁和证据。
//
// 三条不可协商的规则：
//  1. 没有票据就不能跨智能体调用（默认拒绝，不看内网/同机这些"信任"借口）；
//  2. 票据只能越用越窄（目标、技能、剩余跳数、有效期都只能收缩），不能"转授权"放大；
//  3. 每一次委托都立刻进哈希链审计，事后可离线重算。
package collab

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

// Delegation 是网关签给某个智能体的"代为请求"票据。
// 它描述的是"谁可以替谁，向谁，请求什么技能，最多还能转几手，到什么时候为止"。
type Delegation struct {
	Issuer   string        `json:"issuer"`   // 签发者，网关身份，如 gw:client-home
	Subject  string        `json:"subject"`  // 被授权方，如 client-home:writer
	Skill    string        `json:"skill"`    // 允许的技能；"*" 表示不限（仅根票）
	Target   string        `json:"target"`   // 允许的目标；"*" 表示不限（仅根票）
	MaxDepth int           `json:"maxDepth"` // 还能转几手；0 表示不得再转
	Expires  time.Time     `json:"expires"`
	Parent   string        `json:"parent,omitempty"` // 父票摘要（hex），根票为空
	JTI      string        `json:"jti"`              // 票据唯一号，用于吊销与防重放
	Sig      []byte        `json:"sig"`
	PQ       *pqsign.Proof `json:"pq,omitempty"` // 可选 ML-DSA 附加证明
}

// ErrDenied 是协作面的统一拒绝类型，Code 可供审计与前端展示，不外泄内部细节。
type ErrDenied struct {
	Code   string
	Reason string
}

func (e *ErrDenied) Error() string { return e.Code + ": " + e.Reason }

func deny(code, reason string) error { return &ErrDenied{Code: code, Reason: reason} }

func (d *Delegation) canonical() ([]byte, error) {
	cp := *d
	cp.Sig = nil
	cp.PQ = nil
	return json.Marshal(&cp)
}

// Digest 返回票据摘要（hex sha256），子票的 Parent 必须等于它。
func (d *Delegation) Digest() string {
	b, err := d.canonical()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Sign 用网关私钥给票据签名。
func (d *Delegation) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("票据私钥长度非法")
	}
	b, err := d.canonical()
	if err != nil {
		return err
	}
	d.Sig = ed25519.Sign(priv, b)
	return nil
}

// SignDual 在 Ed25519 之外再挂 ML-DSA 证明。
func (d *Delegation) SignDual(priv ed25519.PrivateKey, alg string, seed []byte) error {
	if err := d.Sign(priv); err != nil {
		return err
	}
	b, err := d.canonical()
	if err != nil {
		return err
	}
	proof, err := pqsign.Sign(alg, seed, priv, b)
	if err != nil {
		return err
	}
	d.PQ = proof
	return nil
}

// Verify 校验签名与字段合法性（不含过期与目标是否可达，那由 Bus 负责）。
func (d *Delegation) Verify(pub ed25519.PublicKey) error {
	return d.VerifyWithPolicy(pub, false)
}

// VerifyWithPolicy 按 requirePQ 决定"票据没有 PQ 证明"是否放行。
func (d *Delegation) VerifyWithPolicy(pub ed25519.PublicKey, requirePQ bool) error {
	if d == nil {
		return deny("token_nil", "票据为空")
	}
	if d.Subject == "" || d.JTI == "" || d.Issuer == "" {
		return deny("token_fields", "票据缺少 issuer/subject/jti")
	}
	if d.MaxDepth < 0 || d.MaxDepth > 8 {
		return deny("token_depth", "剩余跳数越界")
	}
	if len(d.Sig) != ed25519.SignatureSize {
		return deny("token_sig", "票据签名长度非法")
	}
	b, err := d.canonical()
	if err != nil {
		return deny("token_encode", "票据无法序列化")
	}
	if !ed25519.Verify(pub, b, d.Sig) {
		return deny("token_signature", "票据签名不匹配")
	}
	if err := pqsign.VerifyWithPolicy(d.PQ, pub, b, requirePQ); err != nil {
		return deny("token_pq", "票据后量子证明无效: "+err.Error())
	}
	return nil
}

// Govern 判断票据是否可用于 from → to 的 skill 请求。
func (d *Delegation) Govern(from, to, skill string, now time.Time) error {
	if d.Subject != from {
		return deny("token_subject", "票据不是发给调用方的")
	}
	if d.Expires.IsZero() || now.After(d.Expires) {
		return deny("token_expired", "票据已过期")
	}
	if d.MaxDepth <= 0 {
		return deny("token_depth", "票据已无剩余跳数")
	}
	if d.Target != "*" && d.Target != to {
		return deny("token_target", "票据目标不包含该接收方")
	}
	if d.Skill != "*" && d.Skill != skill {
		return deny("token_skill", "票据技能不包含该技能")
	}
	return nil
}

// Attenuate 生成一张子票：只能比父票更窄。
// 这是整套协作面最关键的一条：转授权必须是"单调收缩"，否则一张票能滚成全权。
func Attenuate(parent *Delegation, childID, target, skill string, expires time.Time, parentPub ed25519.PublicKey) (*Delegation, error) {
	if err := parent.Verify(parentPub); err != nil {
		return nil, err
	}
	if parent.MaxDepth <= 0 {
		return nil, deny("atten_cap", "父票不可再转授权")
	}
	if target == "" || skill == "" || childID == "" {
		return nil, deny("atten_fields", "子票 target/skill/jti 不能为空")
	}
	if parent.Target != "*" && parent.Target != target {
		return nil, deny("atten_target", "子票目标超出父票范围")
	}
	if parent.Skill != "*" && parent.Skill != skill {
		return nil, deny("atten_skill", "子票技能超出父票范围")
	}
	if expires.IsZero() || expires.After(parent.Expires) {
		return nil, deny("atten_expiry", "子票有效期不能超过父票")
	}
	return &Delegation{
		Issuer:   parent.Issuer,
		Subject:  parent.Subject, // 被授权方不变：票据代表的是同一个主体
		Skill:    skill,
		Target:   target,
		MaxDepth: parent.MaxDepth - 1,
		Expires:  expires,
		Parent:   parent.Digest(),
		JTI:      childID,
	}, nil
}

// NewRoot 签一张根票（只有网关能签），target/skill 通常用 "*"。
func NewRoot(issuer, subject, skill, target string, depth int, ttl time.Duration, jti string, now time.Time, priv ed25519.PrivateKey) (*Delegation, error) {
	if subject == "" || jti == "" || issuer == "" {
		return nil, deny("root_fields", "根票缺少 issuer/subject/jti")
	}
	if depth < 0 || depth > 8 {
		return nil, deny("root_depth", "根票跳数越界")
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		return nil, deny("root_ttl", "根票有效期非法（应 ≤ 24h）")
	}
	if skill == "" {
		skill = "*"
	}
	if target == "" {
		target = "*"
	}
	d := &Delegation{
		Issuer: issuer, Subject: subject, Skill: skill, Target: target,
		MaxDepth: depth, Expires: now.Add(ttl), JTI: jti,
	}
	if err := d.Sign(priv); err != nil {
		return nil, err
	}
	return d, nil
}

// NewRootDual 签一张带 ML-DSA 附加证明的根票（v5.5.85）。
func NewRootDual(issuer, subject, skill, target string, depth int, ttl time.Duration, jti string, now time.Time, priv ed25519.PrivateKey, alg string, seed []byte) (*Delegation, error) {
	d, err := NewRoot(issuer, subject, skill, target, depth, ttl, jti, now, priv)
	if err != nil {
		return nil, err
	}
	if err := d.SignDual(priv, alg, seed); err != nil {
		return nil, err
	}
	return d, nil
}

// scopeLabel 用于审计与日志：把票据压成"目标/技能/剩余跳数"三元，不落正文。
func (d *Delegation) scopeLabel() string {
	return fmt.Sprintf("%s|%s|%d", d.Target, d.Skill, d.MaxDepth)
}

// normalizeAgent 统一 agent 标识形状 client:name，拒绝空段与路径注入字符。
func normalizeAgent(id string) (string, error) {
	id = strings.TrimSpace(id)
	parts := strings.Split(id, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", deny("agent_id", "智能体标识必须是 client:name")
	}
	for _, p := range parts {
		if strings.ContainsAny(p, "/\\ \t\n\r\x00") {
			return "", deny("agent_id", "智能体标识含非法字符")
		}
	}
	return id, nil
}

// NewDenied 供 HTTP 层构造成本固定的拒绝（避免各处手写 code/reason 漂移）。
func NewDenied(code, reason string) error { return deny(code, reason) }
