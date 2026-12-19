package collab

// bus.go 是网关的"智能体总线"：登记能力卡、发现技能、验收委托、写审计链。
// 与 internal/mesh 的分工：mesh 管"节点/机器"；这里管"同一网关内外的智能体互相调用"。
// 二者共用 ed25519 签名口径，但信任边界不同——节点准入用离线信任锚，
// 智能体委托用网关签发的短票据（默认 5 分钟），过期即失效。

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

// AgentView 是对外可见的智能体摘要：只给"能做什么"，不给内部记忆与工具清单细节。
type AgentView struct {
	ID       string    `json:"id"`
	Client   string    `json:"client"`
	Level    int       `json:"level"`
	Skills   []string  `json:"skills"`
	Endpoint string    `json:"endpoint,omitempty"`
	Expires  time.Time `json:"expires"`
}

type entry struct {
	card     mesh.Card
	skills   []string
	endpoint string
}

// Task 是一次跨智能体委托。正文不进总线（只留 hash），避免网关成为数据面。
type Task struct {
	ID         string      `json:"id"`
	From       string      `json:"from"`
	To         string      `json:"to"`
	Skill      string      `json:"skill"`
	Intent     string      `json:"intent"`
	PayloadSHA string      `json:"payload_sha256,omitempty"`
	Deadline   time.Time   `json:"deadline"`
	Nonce      string      `json:"nonce"`
	Path       []string    `json:"path,omitempty"` // 已经过的智能体，用于防环与限深
	Delegation *Delegation `json:"delegation"`
}

// AuditEntry 是一条协作审计。链式哈希，离线可重算；拒绝也要记，因为"试图越权"本身是证据。
type AuditEntry struct {
	Seq        int       `json:"seq"`
	At         time.Time `json:"at"`
	TaskID     string    `json:"taskId"`
	From       string    `json:"from"`
	To         string    `json:"to"`
	Skill      string    `json:"skill"`
	Intent     string    `json:"intent"`
	Outcome    string    `json:"outcome"` // allow / deny
	Code       string    `json:"code,omitempty"`
	TokenScope string    `json:"tokenScope,omitempty"`
	Prev       string    `json:"prev"`
	Hash       string    `json:"hash"`
}

// Receipt 是委托被总线接收后的回执。
type Receipt struct {
	TaskID    string   `json:"taskId"`
	Hop       int      `json:"hop"`
	Path      []string `json:"path"`
	AuditHash string   `json:"auditHash"`
}

// Bus 是并发安全的智能体总线。pub 是网关签发者公钥，只有它签的票据才认。
type Bus struct {
	mu      sync.Mutex
	pub     ed25519.PublicKey
	agents  map[string]*entry
	anchors map[string]Anchor
	seen    map[string]time.Time
	revoked map[string]time.Time
	audit   []AuditEntry
	clock   func() time.Time
	maxTTL  time.Duration
	// v5.5.98：跨客户端任务队列与持久化（broker.go）。
	clients   map[string]*remoteClient
	tasks     map[string]*RemoteTask
	taskOrder []string
	notify    chan struct{}
	storePath string
	// RequirePQ 为 true 时，票据必须带可验证的 ML-DSA 证明。
	RequirePQ bool
}

// NewBus 创建总线。pub 为空时一律拒绝（没有信任锚就不该有协作面）。
func NewBus(pub ed25519.PublicKey) *Bus {
	b := &Bus{
		pub:     pub,
		agents:  map[string]*entry{},
		seen:    map[string]time.Time{},
		revoked: map[string]time.Time{},
		clients: map[string]*remoteClient{},
		tasks:   map[string]*RemoteTask{},
		maxTTL:  maximumTTL(),
		clock:   time.Now,
	}
	return b
}

func maximumTTL() time.Duration { return 5 * time.Minute }

// Register 登记一张智能体能力卡（自签名），并声明技能与回连地址。
func (b *Bus) Register(c *mesh.Card, skills []string, endpoint string) error {
	if c == nil {
		return deny("card_nil", "能力卡为空")
	}
	if len(b.pub) != ed25519.PublicKeySize {
		return deny("bus_no_anchor", "总线没有信任锚，拒绝登记")
	}
	if err := c.Verify(); err != nil {
		return err
	}
	now := b.clock()
	if c.Expired(now) {
		return deny("card_expired", "能力卡已过期")
	}
	if _, err := normalizeAgent(c.AgentID); err != nil {
		return err
	}
	if len(b.anchors) == 0 {
		return deny("bus_unenrolled", "总线没有任何身份锚，拒绝登记")
	}
	sk := normalizeSkills(skills)
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.verifyAnchorLocked(c.AgentID, ed25519.PublicKey(c.PubKey), now); err != nil {
		return err
	}
	if old, ok := b.agents[c.AgentID]; ok && old.card.IssuedAt.After(c.IssuedAt) {
		return deny("card_stale", "已有更新的能力卡，拒绝旧卡覆盖")
	}
	b.agents[c.AgentID] = &entry{card: *c, skills: sk, endpoint: strings.TrimSpace(endpoint)}
	return nil
}

// Discover 按技能发现智能体；skill 为空则返回全部（按 ID 排序，输出稳定）。
func (b *Bus) Discover(skill string) []AgentView {
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]AgentView, 0, len(b.agents))
	for id, e := range b.agents {
		if e.card.Expired(now) {
			continue
		}
		if skill != "" && skill != "*" && !hasSkill(e.skills, skill) {
			continue
		}
		client := id
		if i := strings.Index(id, ":"); i > 0 {
			client = id[:i]
		}
		out = append(out, AgentView{
			ID: id, Client: client, Level: e.card.Level,
			Skills: append([]string(nil), e.skills...), Endpoint: e.endpoint,
			Expires: e.card.ExpiresAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Submit 验收一次委托：票据有效、目标可达、无环、未超深、未重放，才放行。
// 无论放行还是拒绝都写审计——拒绝的尝试同样要留痕。
func (b *Bus) Submit(t Task) (*Receipt, error) {
	now := b.clock()
	if t.ID == "" || t.Nonce == "" || t.Intent == "" {
		return nil, b.recordDeny(t, "task_fields", "任务缺少 id/nonce/intent")
	}
	from, err := normalizeAgent(t.From)
	if err != nil {
		return nil, b.recordDeny(t, "task_from", "调用方标识非法")
	}
	to, err := normalizeAgent(t.To)
	if err != nil {
		return nil, b.recordDeny(t, "task_to", "接收方标识非法")
	}
	if from == to {
		return nil, b.recordDeny(t, "task_self", "不允许向自己委托")
	}
	if !t.Deadline.IsZero() && now.After(t.Deadline) {
		return nil, b.recordDeny(t, "task_deadline", "任务已过截止时间")
	}
	if t.Delegation == nil {
		return nil, b.recordDeny(t, "token_missing", "没有委托票据")
	}
	if err := t.Delegation.VerifyWithPolicy(b.pub, b.RequirePQ); err != nil {
		return nil, b.recordDeny(t, "token_invalid", "票据验签失败")
	}
	// 票据有效期不得超过总线上限：长票据等于长期通行证，协作面只认短票。
	if t.Delegation.Expires.Sub(now) > b.maxTTL {
		return nil, b.recordDeny(t, "token_ttl", "票据有效期超过总线上限")
	}
	// 吊销先于其它判定：一张已经吊销的票，不管后面哪一项能过，都不该被放行。
	if b.ticketRevoked(t.Delegation, now) {
		return nil, b.recordDeny(t, "token_revoked", "票据已被吊销")
	}
	if err := t.Delegation.Govern(from, to, t.Skill, now); err != nil {
		return nil, b.recordDeny(t, "token_scope", "票据不覆盖本次调用")
	}

	b.mu.Lock()
	target, ok := b.agents[to]
	if !ok {
		b.mu.Unlock()
		return nil, b.recordDeny(t, "target_unknown", "接收方未登记")
	}
	if target.card.Expired(now) {
		b.mu.Unlock()
		return nil, b.recordDeny(t, "target_expired", "接收方能力卡过期")
	}
	if t.Skill != "" && t.Skill != "*" && !hasSkill(target.skills, t.Skill) {
		b.mu.Unlock()
		return nil, b.recordDeny(t, "target_skill", "接收方没声明该技能")
	}
	for _, hop := range t.Path {
		if hop == to {
			b.mu.Unlock()
			return nil, b.recordDeny(t, "task_cycle", "委托路径出现回环")
		}
	}
	// 跳数：Path 里已经有 n 个智能体，本次是第 n+1 跳，不能超过票据允许的深度。
	if len(t.Path) > t.Delegation.MaxDepth {
		b.mu.Unlock()
		return nil, b.recordDeny(t, "task_depth", "委托跳数超出票据授权")
	}
	if at, ok := b.seen["nonce:"+t.Nonce]; ok && now.Sub(at) < 24*time.Hour {
		b.mu.Unlock()
		return nil, b.recordDeny(t, "task_replay", "nonce 已被使用")
	}
	b.seen["nonce:"+t.Nonce] = now
	if at, ok := b.seen["jti:"+t.Delegation.JTI]; ok && now.Sub(at) < 24*time.Hour {
		b.mu.Unlock()
		return nil, b.recordDeny(t, "token_replay", "票据已被使用过")
	}
	b.seen["jti:"+t.Delegation.JTI] = now
	sweep(b.seen, now)
	b.mu.Unlock()

	path := append(append([]string(nil), t.Path...), to)
	e := b.appendAudit(t, from, to, "allow", "", t.Delegation.scopeLabel())
	return &Receipt{TaskID: t.ID, Hop: len(path), Path: path, AuditHash: e.Hash}, nil
}

// Revoke 吊销一张票据。只认网关自己签过的票：否则任何人都能往吊销表里塞
// 别人的 jti，把无关票据打成失效（吊销表本身就是一条攻击面）。
//
// 吊销同时记 jti 与摘要，原因是子票只带父票摘要（Parent），不带父票 jti：
// 想"连坐"就必须能按摘要比对。这样吊销一张父票，它派生出去的所有子票在
// 下一次 Submit 时一并失效，不需要遍历或回收子票。
func (b *Bus) Revoke(d *Delegation) error {
	if d == nil {
		return deny("token_nil", "票据为空")
	}
	if err := d.VerifyWithPolicy(b.pub, b.RequirePQ); err != nil {
		return deny("token_revoke_untrusted", "只能吊销网关签发的票据")
	}
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.revoked["jti:"+d.JTI] = now
	if dg := d.Digest(); dg != "" {
		b.revoked["digest:"+dg] = now
	}
	sweep(b.revoked, now)
	return nil
}

// ticketRevoked 判断票据本身或它的祖先是否已被吊销。
func (b *Bus) ticketRevoked(d *Delegation, now time.Time) bool {
	if d == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if at, ok := b.revoked["jti:"+d.JTI]; ok && now.Sub(at) < 24*time.Hour {
		return true
	}
	if d.Parent != "" {
		if at, ok := b.revoked["digest:"+d.Parent]; ok && now.Sub(at) < 24*time.Hour {
			return true
		}
	}
	return false
}

// RevokedCount 供审计面展示吊销表规模（吊销条目本身不落盘，重启即空）。
func (b *Bus) RevokedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.revoked)
}

func (b *Bus) recordDeny(t Task, code, reason string) error {
	e := b.appendAudit(t, t.From, t.To, "deny", code, "")
	_ = e
	return deny(code, reason)
}

func (b *Bus) appendAudit(t Task, from, to, outcome, code, scope string) AuditEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := AuditEntry{
		Seq: len(b.audit) + 1, At: b.clock(), TaskID: t.ID, From: from, To: to,
		Skill: t.Skill, Intent: t.Intent, Outcome: outcome, Code: code, TokenScope: scope,
	}
	if n := len(b.audit); n > 0 {
		e.Prev = b.audit[n-1].Hash
	}
	e.Hash = auditHash(e)
	b.audit = append(b.audit, e)
	if b.storePath != "" {
		_ = b.saveLocked()
	}
	return e
}

// Audits 返回审计链快照（副本），供 HTTP 面与离线校验使用。
func (b *Bus) Audits() []AuditEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]AuditEntry(nil), b.audit...)
}

// VerifyChain 重算整条链，返回首个断点的序号（0 表示完好）。
func (b *Bus) VerifyChain() (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	prev := ""
	for i := range b.audit {
		e := b.audit[i]
		if e.Prev != prev {
			return e.Seq, errors.New("审计链在第 " + strconv.Itoa(e.Seq) + " 条断链：prev 不匹配")
		}
		if e.Hash != auditHash(e) {
			return e.Seq, errors.New("审计链在第 " + strconv.Itoa(e.Seq) + " 条被改动：hash 不匹配")
		}
		prev = e.Hash
	}
	return 0, nil
}

func auditHash(e AuditEntry) string {
	cp := e
	cp.Hash = ""
	s := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		cp.Seq, cp.At.UTC().Format(time.RFC3339Nano), cp.TaskID, cp.From, cp.To,
		cp.Skill, cp.Intent, cp.Outcome, cp.Code, cp.TokenScope, cp.Prev)
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sweep(m map[string]time.Time, now time.Time) {
	for k, at := range m {
		if now.Sub(at) > 24*time.Hour {
			delete(m, k)
		}
	}
}

func hasSkill(skills []string, want string) bool {
	for _, s := range skills {
		if s == want {
			return true
		}
	}
	return false
}

func normalizeSkills(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(strings.ToLower(s))
		if s == "" || s == "*" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
