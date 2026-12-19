package collab

// broker.go —— v5.5.98 网关中介的跨客户端任务队列（持久化、票据验签、领取/回传）。
//
// 只有网关掌握签发锚与任务账本：远端客户端凭一次性下发的令牌认领发给自己的任务，
// 正文只在该客户端与网关之间传输，审计链只记录任务摘要与状态转移。
// 客户端只存令牌哈希；令牌明文只在登记时返回一次。

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	RemoteTaskQueued    = "queued"
	RemoteTaskRunning   = "running"
	RemoteTaskCompleted = "completed"
	RemoteTaskFailed    = "failed"
	RemoteTaskExpired   = "expired"
	RemoteTaskCancelled = "cancelled"

	remoteTokenPrefix  = "tsgcol_"
	remoteOnlineWindow = 45 * time.Second
	remoteMaxPayload   = 16000
	remoteMaxResult    = 64000
	remoteMaxIntent    = 500
	remoteMaxError     = 1000
	remoteMaxClients   = 128
	remoteMaxTasks     = 400
	remoteDefaultTTL   = 24 * time.Hour
	remoteMaxTTL       = 7 * 24 * time.Hour
)

// RemoteClientView 是客户端对外可见摘要（绝不含令牌或哈希）。
type RemoteClientView struct {
	Agent     string    `json:"agent"`
	Client    string    `json:"client"`
	Name      string    `json:"name,omitempty"`
	Skills    []string  `json:"skills"`
	Online    bool      `json:"online"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"createdAt"`
	LastSeen  time.Time `json:"lastSeen,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitempty"`
	Metadata  string    `json:"metadata,omitempty"`
	Pending   int       `json:"pending"`
	Running   int       `json:"running"`
}

type remoteClient struct {
	Agent     string    `json:"agent"`
	Name      string    `json:"name"`
	Skills    []string  `json:"skills"`
	TokenHash string    `json:"tokenHash"`
	CreatedAt time.Time `json:"createdAt"`
	LastSeen  time.Time `json:"lastSeen,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitempty"`
	Revoked   bool      `json:"revoked,omitempty"`
	Metadata  string    `json:"metadata,omitempty"`
}

// RemoteTask 是一条跨客户端智能体任务。Payload/Result 仅由网关中转并持久化。
type RemoteTask struct {
	ID          string      `json:"id"`
	From        string      `json:"from"`
	To          string      `json:"to"`
	Skill       string      `json:"skill"`
	Intent      string      `json:"intent"`
	Payload     string      `json:"payload,omitempty"`
	Status      string      `json:"status"`
	CreatedAt   time.Time   `json:"createdAt"`
	UpdatedAt   time.Time   `json:"updatedAt"`
	Deadline    time.Time   `json:"deadline"`
	ClaimedAt   time.Time   `json:"claimedAt,omitempty"`
	CompletedAt time.Time   `json:"completedAt,omitempty"`
	Result      string      `json:"result,omitempty"`
	Error       string      `json:"error,omitempty"`
	Nonce       string      `json:"-"`
	Delegation  *Delegation `json:"delegation,omitempty"`
	AuditHash   string      `json:"auditHash,omitempty"`
}

type brokerPersist struct {
	Clients []remoteClient `json:"clients"`
	Tasks   []RemoteTask   `json:"tasks"`
	Audit   []AuditEntry   `json:"audit"`
}

// SetStorePath 绑定持久化文件并加载既有状态；空路径表示纯内存（单测用）。
func (b *Bus) SetStorePath(path string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.storePath = strings.TrimSpace(path)
	if b.storePath == "" {
		return nil
	}
	raw, err := os.ReadFile(b.storePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("读取协作状态失败: %w", err)
	}
	if len(raw) == 0 {
		return nil
	}
	var st brokerPersist
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("解析协作状态失败: %w", err)
	}
	if b.clients == nil {
		b.clients = map[string]*remoteClient{}
	}
	if b.tasks == nil {
		b.tasks = map[string]*RemoteTask{}
	}
	for i := range st.Clients {
		c := st.Clients[i]
		if c.Agent == "" || c.TokenHash == "" {
			continue
		}
		cp := c
		b.clients[c.Agent] = &cp
	}
	for i := range st.Tasks {
		t := st.Tasks[i]
		if t.ID == "" {
			continue
		}
		cp := t
		b.tasks[t.ID] = &cp
	}
	b.audit = append([]AuditEntry(nil), st.Audit...)
	b.rebuildTaskOrderLocked()
	if seq, verr := b.verifyChainLocked(); verr != nil {
		return errors.New("协作状态审计链损坏（seq=" + strconvItoa(seq) + "）: " + verr.Error())
	}
	return nil
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func (b *Bus) verifyChainLocked() (int, error) {
	prev := ""
	for i := range b.audit {
		e := b.audit[i]
		if e.Prev != prev {
			return e.Seq, errors.New("审计链 prev 不匹配")
		}
		if e.Hash != auditHash(e) {
			return e.Seq, errors.New("审计链 hash 不匹配")
		}
		prev = e.Hash
	}
	return 0, nil
}

func (b *Bus) rebuildTaskOrderLocked() {
	ids := make([]string, 0, len(b.tasks))
	for id := range b.tasks {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, c := b.tasks[ids[i]], b.tasks[ids[j]]
		if a.CreatedAt.Equal(c.CreatedAt) {
			return a.ID < c.ID
		}
		return a.CreatedAt.Before(c.CreatedAt)
	})
	b.taskOrder = ids
}

func (b *Bus) saveLocked() error {
	if b.storePath == "" {
		return nil
	}
	st := brokerPersist{
		Clients: make([]remoteClient, 0, len(b.clients)),
		Tasks:   make([]RemoteTask, 0, len(b.tasks)),
		Audit:   append([]AuditEntry(nil), b.audit...),
	}
	for _, c := range b.clients {
		st.Clients = append(st.Clients, *c)
	}
	sort.Slice(st.Clients, func(i, j int) bool { return st.Clients[i].Agent < st.Clients[j].Agent })
	for _, id := range b.taskOrder {
		if t, ok := b.tasks[id]; ok {
			st.Tasks = append(st.Tasks, *t)
		}
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化协作状态失败: %w", err)
	}
	dir := filepath.Dir(b.storePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建协作状态目录失败: %w", err)
	}
	tmp := b.storePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("写入协作状态临时文件失败: %w", err)
	}
	if err := os.Rename(tmp, b.storePath); err != nil {
		return fmt.Errorf("替换协作状态文件失败: %w", err)
	}
	return nil
}

func (b *Bus) persist() {
	b.mu.Lock()
	defer b.mu.Unlock()
	_ = b.saveLocked()
}

func (b *Bus) notifyChannelLocked() chan struct{} {
	if b.notify == nil {
		b.notify = make(chan struct{})
	}
	return b.notify
}

func (b *Bus) signalLocked() {
	if b.notify != nil {
		close(b.notify)
		b.notify = nil
	}
}

func (b *Bus) notifyWaiters() {
	b.mu.Lock()
	b.signalLocked()
	b.mu.Unlock()
}

func newRemoteToken() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("生成客户端令牌失败: %w", err)
	}
	token := remoteTokenPrefix + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

func remoteTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func normalizeRemoteSkills(skills []string) []string {
	cleaned := normalizeSkills(skills)
	out := make([]string, 0, len(cleaned))
	seen := map[string]bool{}
	for _, s := range cleaned {
		if len(s) > 64 || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) > 32 {
		out = out[:32]
	}
	if len(out) == 0 {
		out = []string{"*"}
	}
	sort.Strings(out)
	return out
}

func normalizeRemoteTaskInput(from, to, skill, intent, payload string, now, deadline time.Time) (string, string, string, string, string, error) {
	from, err := normalizeAgent(from)
	if err != nil {
		return "", "", "", "", "", deny("task_from", "调用方标识非法")
	}
	to, err = normalizeAgent(to)
	if err != nil {
		return "", "", "", "", "", deny("task_to", "接收方标识非法")
	}
	if from == to {
		return "", "", "", "", "", deny("task_self", "不允许向自己委托")
	}
	skill = strings.TrimSpace(skill)
	if skill == "" || len(skill) > 64 || strings.ContainsAny(skill, " \t\r\n") {
		return "", "", "", "", "", deny("task_skill", "技能名必填且不含空白（≤64 字符）")
	}
	intent = strings.TrimSpace(intent)
	if intent == "" || utf8.RuneCountInString(intent) > remoteMaxIntent {
		return "", "", "", "", "", deny("task_intent", "意图必填且不超过 500 字")
	}
	if strings.ContainsAny(intent, "\x00") {
		return "", "", "", "", "", deny("task_intent", "意图含非法控制字符")
	}
	if utf8.RuneCountInString(payload) > remoteMaxPayload {
		return "", "", "", "", "", deny("task_payload", "任务负载超过 16000 字上限")
	}
	if strings.ContainsRune(payload, 0) {
		return "", "", "", "", "", deny("task_payload", "任务负载含非法控制字符")
	}
	if !deadline.After(now.Add(5 * time.Second)) {
		return "", "", "", "", "", deny("task_deadline", "任务截止时间必须晚于当前至少 5 秒")
	}
	if deadline.Sub(now) > maximumTTL() {
		return "", "", "", "", "", deny("task_deadline", "任务截止时间不得超过 5 分钟（短票口径）")
	}
	return from, to, skill, intent, payload, nil
}

func clientIsActive(c *remoteClient, now time.Time) bool {
	if c == nil || c.Revoked {
		return false
	}
	return c.ExpiresAt.IsZero() || now.Before(c.ExpiresAt)
}

// EnrollRemoteClient 登记远端客户端智能体并返回一次性令牌明文。
func (b *Bus) EnrollRemoteClient(agent, name string, skills []string, ttl time.Duration, replace bool) (RemoteClientView, string, error) {
	if len(b.pub) != ed25519.PublicKeySize {
		return RemoteClientView{}, "", deny("bus_no_anchor", "总线没有信任锚，拒绝登记")
	}
	agent, err := normalizeAgent(agent)
	if err != nil {
		return RemoteClientView{}, "", deny("client_agent", "客户端智能体标识非法（需形如 client:agent）")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = agent
	}
	if utf8.RuneCountInString(name) > 80 || strings.ContainsAny(name, "\r\n\x00") {
		return RemoteClientView{}, "", deny("client_name", "客户端名称非法或超过 80 字")
	}
	if ttl <= 0 {
		ttl = remoteDefaultTTL
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if ttl > remoteMaxTTL {
		ttl = remoteMaxTTL
	}
	sk := normalizeRemoteSkills(skills)
	token, hash, err := newRemoteToken()
	if err != nil {
		return RemoteClientView{}, "", err
	}
	now := b.clock()
	b.mu.Lock()
	if b.clients == nil {
		b.clients = map[string]*remoteClient{}
	}
	if old, ok := b.clients[agent]; ok && clientIsActive(old, now) && !replace {
		b.mu.Unlock()
		return RemoteClientView{}, "", deny("client_exists", "客户端已登记；如需轮换令牌请传 replace=true")
	}
	if _, ok := b.clients[agent]; !ok && len(b.clients) >= remoteMaxClients {
		b.mu.Unlock()
		return RemoteClientView{}, "", deny("client_limit", "客户端数量已达上限")
	}
	c := &remoteClient{
		Agent: agent, Name: name, Skills: sk, TokenHash: hash,
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	// 轮换令牌时保留既有在线时间，但清掉旧令牌哈希（已由新哈希覆盖）。
	b.clients[agent] = c
	view := b.clientViewLocked(c, now)
	err = b.saveLocked()
	b.signalLocked()
	b.mu.Unlock()
	b.appendAudit(Task{ID: "client:" + agent, From: "gateway", To: agent, Skill: "client.enroll", Intent: name},
		"gateway", agent, "allow", "client_enroll", "client")
	b.persist()
	if err != nil {
		return RemoteClientView{}, "", err
	}
	return view, token, nil
}

func (b *Bus) clientViewLocked(c *remoteClient, now time.Time) RemoteClientView {
	v := RemoteClientView{
		Agent: c.Agent, Name: c.Name, Skills: append([]string(nil), c.Skills...),
		Online:  clientIsActive(c, now) && !c.LastSeen.IsZero() && now.Sub(c.LastSeen) <= remoteOnlineWindow,
		Revoked: c.Revoked, CreatedAt: c.CreatedAt, LastSeen: c.LastSeen,
		ExpiresAt: c.ExpiresAt, Metadata: c.Metadata,
	}
	if i := strings.Index(c.Agent, ":"); i > 0 {
		v.Client = c.Agent[:i]
	} else {
		v.Client = c.Agent
	}
	for _, t := range b.tasks {
		if t.To != c.Agent {
			continue
		}
		switch t.Status {
		case RemoteTaskQueued:
			v.Pending++
		case RemoteTaskRunning:
			v.Running++
		}
	}
	return v
}

// AuthenticateRemoteToken 用一次性令牌认证远端客户端，返回智能体 ID。
func (b *Bus) AuthenticateRemoteToken(token string) (string, error) {
	token = strings.TrimSpace(token)
	if len(token) < 16 || len(token) > 160 || !strings.HasPrefix(token, remoteTokenPrefix) {
		return "", deny("client_token", "客户端令牌缺失或格式非法")
	}
	hash := remoteTokenHash(token)
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	for agent, c := range b.clients {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(c.TokenHash)) != 1 {
			continue
		}
		if c.Revoked {
			return "", deny("client_revoked", "客户端已被吊销")
		}
		if !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {
			return "", deny("client_expired", "客户端登记已过期")
		}
		return agent, nil
	}
	return "", deny("client_token", "客户端令牌无效")
}

// HeartbeatRemote 刷新在线状态，可更新名称/技能/元数据。
func (b *Bus) HeartbeatRemote(agent, name, metadata string, skills []string) (RemoteClientView, error) {
	agent, err := normalizeAgent(agent)
	if err != nil {
		return RemoteClientView{}, deny("client_agent", "客户端标识非法")
	}
	if utf8.RuneCountInString(metadata) > 200 || strings.ContainsAny(metadata, "\r\n\x00") {
		return RemoteClientView{}, deny("client_metadata", "元数据非法或超过 200 字")
	}
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > 80 || strings.ContainsAny(name, "\r\n\x00") {
		return RemoteClientView{}, deny("client_name", "客户端名称非法或超过 80 字")
	}
	now := b.clock()
	b.mu.Lock()
	c, ok := b.clients[agent]
	if !ok || !clientIsActive(c, now) {
		b.mu.Unlock()
		return RemoteClientView{}, deny("client_inactive", "客户端未登记、已吊销或已过期")
	}
	c.LastSeen = now
	if name != "" {
		c.Name = name
	}
	if metadata != "" {
		c.Metadata = metadata
	}
	if len(skills) > 0 {
		c.Skills = normalizeRemoteSkills(skills)
	}
	view := b.clientViewLocked(c, now)
	err = b.saveLocked()
	b.mu.Unlock()
	return view, err
}

// ListRemoteClients 返回全部客户端摘要（按 Agent 排序）。
func (b *Bus) ListRemoteClients() []RemoteClientView {
	b.expireRemoteTasks()
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]RemoteClientView, 0, len(b.clients))
	for _, c := range b.clients {
		out = append(out, b.clientViewLocked(c, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Agent < out[j].Agent })
	return out
}

func (b *Bus) remoteClientActive(agent string) bool {
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.clients[agent]
	return ok && clientIsActive(c, now)
}

// RevokeRemoteClient 吊销客户端并把其未完成任务标记为 cancelled。
func (b *Bus) RevokeRemoteClient(agent string) error {
	agent, err := normalizeAgent(agent)
	if err != nil {
		return deny("client_agent", "客户端标识非法")
	}
	now := b.clock()
	var changed []*RemoteTask
	b.mu.Lock()
	c, ok := b.clients[agent]
	if !ok {
		b.mu.Unlock()
		return deny("client_unknown", "客户端不存在")
	}
	c.Revoked = true
	for _, t := range b.tasks {
		if t.To == agent && (t.Status == RemoteTaskQueued || t.Status == RemoteTaskRunning) {
			t.Status = RemoteTaskCancelled
			t.Error = "client revoked"
			t.UpdatedAt = now
			t.CompletedAt = now
			changed = append(changed, t)
		}
	}
	err = b.saveLocked()
	b.signalLocked()
	b.mu.Unlock()
	for _, t := range changed {
		b.appendAudit(Task{ID: t.ID, From: t.From, To: t.To, Skill: t.Skill, Intent: t.Intent},
			t.From, t.To, "cancel", "client_revoked", "client")
	}
	b.persist()
	return err
}

// ApproveRemoteTask 验收一张已签名委托票据并排队任务。
func (b *Bus) ApproveRemoteTask(t RemoteTask) (*RemoteTask, error) {
	if len(b.pub) != ed25519.PublicKeySize {
		return nil, deny("bus_no_anchor", "总线没有信任锚")
	}
	now := b.clock()
	from, to, skill, intent, payload, err := normalizeRemoteTaskInput(t.From, t.To, t.Skill, t.Intent, t.Payload, now, t.Deadline)
	if err != nil {
		b.appendAudit(Task{ID: t.ID, From: t.From, To: t.To, Skill: t.Skill, Intent: t.Intent},
			t.From, t.To, "deny", "task_fields", "")
		return nil, err
	}
	if t.Delegation == nil {
		b.appendAudit(Task{ID: t.ID, From: from, To: to, Skill: skill, Intent: intent}, from, to, "deny", "token_missing", "")
		return nil, deny("token_missing", "没有委托票据")
	}
	if err := t.Delegation.VerifyWithPolicy(b.pub, b.RequirePQ); err != nil {
		b.appendAudit(Task{ID: t.ID, From: from, To: to, Skill: skill, Intent: intent}, from, to, "deny", "token_invalid", "")
		return nil, deny("token_invalid", "票据验签失败")
	}
	if t.Delegation.Expires.Sub(now) > b.maxTTL {
		b.appendAudit(Task{ID: t.ID, From: from, To: to, Skill: skill, Intent: intent}, from, to, "deny", "token_ttl", "")
		return nil, deny("token_ttl", "票据有效期超过总线上限")
	}
	if b.ticketRevoked(t.Delegation, now) {
		b.appendAudit(Task{ID: t.ID, From: from, To: to, Skill: skill, Intent: intent}, from, to, "deny", "token_revoked", "")
		return nil, deny("token_revoked", "票据已被吊销")
	}
	if err := t.Delegation.Govern(from, to, skill, now); err != nil {
		b.appendAudit(Task{ID: t.ID, From: from, To: to, Skill: skill, Intent: intent}, from, to, "deny", "token_scope", t.Delegation.scopeLabel())
		return nil, deny("token_scope", "票据不覆盖本次调用")
	}
	id := strings.TrimSpace(t.ID)
	if id == "" {
		raw := make([]byte, 8)
		if _, rerr := rand.Read(raw); rerr != nil {
			return nil, fmt.Errorf("生成任务 ID 失败: %w", rerr)
		}
		id = "rt-" + hex.EncodeToString(raw)
	}
	nonce := strings.TrimSpace(t.Nonce)
	if nonce == "" {
		nonce = id + "-" + t.Delegation.JTI
	}

	b.mu.Lock()
	if b.clients == nil {
		b.clients = map[string]*remoteClient{}
	}
	if b.tasks == nil {
		b.tasks = map[string]*RemoteTask{}
	}
	if _, dup := b.tasks[id]; dup {
		b.mu.Unlock()
		return nil, deny("task_dup", "任务 ID 已存在")
	}
	if len(b.tasks) >= remoteMaxTasks {
		b.pruneTasksLocked(now)
	}
	if len(b.tasks) >= remoteMaxTasks {
		b.mu.Unlock()
		b.appendAudit(Task{ID: id, From: from, To: to, Skill: skill, Intent: intent}, from, to, "deny", "task_limit", "")
		return nil, deny("task_limit", "任务队列已达上限")
	}
	target, ok := b.clients[to]
	if !ok || !clientIsActive(target, now) {
		b.mu.Unlock()
		b.appendAudit(Task{ID: id, From: from, To: to, Skill: skill, Intent: intent}, from, to, "deny", "target_unknown", "")
		return nil, deny("target_unknown", "接收端客户端未登记、已吊销或已过期")
	}
	if skill != "*" && !hasSkill(target.Skills, skill) && !hasSkill(target.Skills, "*") {
		b.mu.Unlock()
		b.appendAudit(Task{ID: id, From: from, To: to, Skill: skill, Intent: intent}, from, to, "deny", "target_skill", "")
		return nil, deny("target_skill", "接收端客户端未声明该技能")
	}
	if at, used := b.seen["nonce:"+nonce]; used && now.Sub(at) < 24*time.Hour {
		b.mu.Unlock()
		return nil, deny("task_replay", "nonce 已被使用")
	}
	if at, used := b.seen["jti:"+t.Delegation.JTI]; used && now.Sub(at) < 24*time.Hour {
		b.mu.Unlock()
		return nil, deny("token_replay", "票据已被使用过")
	}
	b.seen["nonce:"+nonce] = now
	b.seen["jti:"+t.Delegation.JTI] = now
	sweep(b.seen, now)
	task := &RemoteTask{
		ID: id, From: from, To: to, Skill: skill, Intent: intent, Payload: payload,
		Status: RemoteTaskQueued, CreatedAt: now, UpdatedAt: now, Deadline: t.Deadline,
		Nonce: nonce, Delegation: t.Delegation,
	}
	b.tasks[id] = task
	b.taskOrder = append(b.taskOrder, id)
	cp := *task
	err = b.saveLocked()
	b.signalLocked()
	b.mu.Unlock()
	e := b.appendAudit(Task{ID: id, From: from, To: to, Skill: skill, Intent: intent},
		from, to, "allow", "task_queued", t.Delegation.scopeLabel())
	b.mu.Lock()
	if cur, ok := b.tasks[id]; ok {
		cur.AuditHash = e.Hash
		cp.AuditHash = e.Hash
	}
	_ = b.saveLocked()
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &cp, nil
}

func (b *Bus) pruneTasksLocked(now time.Time) {
	if len(b.tasks) < remoteMaxTasks {
		return
	}
	// 先清掉终态/过期的最老任务，保留仍在排队的任务。
	out := b.taskOrder[:0]
	for _, id := range b.taskOrder {
		t, ok := b.tasks[id]
		if !ok {
			continue
		}
		terminal := t.Status == RemoteTaskCompleted || t.Status == RemoteTaskFailed ||
			t.Status == RemoteTaskExpired || t.Status == RemoteTaskCancelled
		if terminal && len(b.tasks) >= remoteMaxTasks {
			delete(b.tasks, id)
			continue
		}
		out = append(out, id)
	}
	b.taskOrder = out
	_ = now
}

func (b *Bus) expireRemoteTasks() {
	now := b.clock()
	b.mu.Lock()
	var expired []*RemoteTask
	for _, t := range b.tasks {
		if (t.Status == RemoteTaskQueued || t.Status == RemoteTaskRunning) && !t.Deadline.IsZero() && !now.Before(t.Deadline) {
			t.Status = RemoteTaskExpired
			t.UpdatedAt = now
			t.CompletedAt = now
			if t.Error == "" {
				t.Error = "task deadline exceeded"
			}
			expired = append(expired, t)
		}
	}
	changed := len(expired) > 0
	if changed {
		_ = b.saveLocked()
		b.signalLocked()
	}
	b.mu.Unlock()
	for _, t := range expired {
		b.appendAudit(Task{ID: t.ID, From: t.From, To: t.To, Skill: t.Skill, Intent: t.Intent},
			t.From, t.To, "expire", "task_deadline", "")
	}
	if changed {
		b.persist()
	}
}

// ClaimRemoteTask 为指定客户端原子认领一条排队任务。
func (b *Bus) ClaimRemoteTask(agent, taskID string) (*RemoteTask, error) {
	agent, err := normalizeAgent(agent)
	if err != nil {
		return nil, deny("client_agent", "客户端标识非法")
	}
	b.expireRemoteTasks()
	now := b.clock()
	b.mu.Lock()
	var picked *RemoteTask
	if id := strings.TrimSpace(taskID); id != "" {
		t, ok := b.tasks[id]
		if !ok {
			b.mu.Unlock()
			return nil, deny("task_unknown", "任务不存在")
		}
		if t.To != agent {
			b.mu.Unlock()
			return nil, deny("task_owner", "任务不属于当前客户端")
		}
		if t.Status != RemoteTaskQueued {
			b.mu.Unlock()
			return nil, deny("task_state", "任务不是待领取状态")
		}
		picked = t
	} else {
		for _, id := range b.taskOrder {
			t, ok := b.tasks[id]
			if !ok || t.To != agent || t.Status != RemoteTaskQueued {
				continue
			}
			picked = t
			break
		}
	}
	if picked == nil {
		b.mu.Unlock()
		return nil, nil
	}
	picked.Status = RemoteTaskRunning
	picked.ClaimedAt = now
	picked.UpdatedAt = now
	cp := *picked
	err = b.saveLocked()
	b.signalLocked()
	b.mu.Unlock()
	e := b.appendAudit(Task{ID: cp.ID, From: cp.From, To: cp.To, Skill: cp.Skill, Intent: cp.Intent},
		cp.From, cp.To, "claim", "task_claim", "")
	b.mu.Lock()
	if cur, ok := b.tasks[cp.ID]; ok {
		cur.AuditHash = e.Hash
	}
	_ = b.saveLocked()
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &cp, nil
}

// CompleteRemoteTask 回传任务结果（只允许任务所属客户端提交 running 的任务）。
func (b *Bus) CompleteRemoteTask(agent, taskID, status, result, errText string) (*RemoteTask, error) {
	agent, err := normalizeAgent(agent)
	if err != nil {
		return nil, deny("client_agent", "客户端标识非法")
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if status != RemoteTaskCompleted && status != RemoteTaskFailed {
		return nil, deny("task_status", "结果状态只能是 completed 或 failed")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, deny("task_unknown", "缺少任务 ID")
	}
	if utf8.RuneCountInString(result) > remoteMaxResult {
		return nil, deny("task_result", "结果超过 64000 字上限")
	}
	if strings.ContainsRune(result, 0) {
		return nil, deny("task_result", "结果含非法控制字符")
	}
	if utf8.RuneCountInString(errText) > remoteMaxError || strings.ContainsAny(errText, "\r\n\x00") {
		return nil, deny("task_error", "错误信息超过 1000 字或含控制字符")
	}
	b.expireRemoteTasks()
	now := b.clock()
	b.mu.Lock()
	t, ok := b.tasks[taskID]
	if !ok {
		b.mu.Unlock()
		return nil, deny("task_unknown", "任务不存在")
	}
	if t.To != agent {
		b.mu.Unlock()
		return nil, deny("task_owner", "任务不属于当前客户端")
	}
	if t.Status != RemoteTaskRunning {
		b.mu.Unlock()
		return nil, deny("task_state", "任务不是运行中状态（可能已过期或重复回传）")
	}
	t.Status = status
	t.Result = result
	t.Error = strings.TrimSpace(errText)
	t.UpdatedAt = now
	t.CompletedAt = now
	cp := *t
	err = b.saveLocked()
	b.signalLocked()
	b.mu.Unlock()
	outcome := "complete"
	code := "task_completed"
	if status == RemoteTaskFailed {
		outcome = "fail"
		code = "task_failed"
	}
	e := b.appendAudit(Task{ID: cp.ID, From: cp.From, To: cp.To, Skill: cp.Skill, Intent: cp.Intent},
		cp.From, cp.To, outcome, code, "")
	b.mu.Lock()
	if cur, ok := b.tasks[cp.ID]; ok {
		cur.AuditHash = e.Hash
		cp.AuditHash = e.Hash
	}
	_ = b.saveLocked()
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &cp, nil
}

// GetRemoteTask 返回任务副本（自动清理已过期任务）。
func (b *Bus) GetRemoteTask(id string) (RemoteTask, bool) {
	b.expireRemoteTasks()
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.tasks[strings.TrimSpace(id)]
	if !ok {
		return RemoteTask{}, false
	}
	return *t, true
}

// ListRemoteTasks 列出任务（按创建时间倒序，可按状态过滤）。
func (b *Bus) ListRemoteTasks(limit int, status string) []RemoteTask {
	b.expireRemoteTasks()
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	status = strings.ToLower(strings.TrimSpace(status))
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]RemoteTask, 0, limit)
	for i := len(b.taskOrder) - 1; i >= 0 && len(out) < limit; i-- {
		t, ok := b.tasks[b.taskOrder[i]]
		if !ok {
			continue
		}
		if status != "" && t.Status != status {
			continue
		}
		out = append(out, *t)
	}
	return out
}

// WaitRemoteTask 阻塞等待任务到达终态或 ctx 结束。
func (b *Bus) WaitRemoteTask(ctx context.Context, id string) (RemoteTask, error) {
	id = strings.TrimSpace(id)
	for {
		b.expireRemoteTasks()
		b.mu.Lock()
		t, ok := b.tasks[id]
		if !ok {
			b.mu.Unlock()
			return RemoteTask{}, deny("task_unknown", "任务不存在")
		}
		cp := *t
		ch := b.notifyChannelLocked()
		b.mu.Unlock()
		if remoteTerminal(cp.Status) {
			return cp, nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			b.mu.Lock()
			cur, exists := b.tasks[id]
			if exists {
				cp = *cur
			}
			b.mu.Unlock()
			if exists && remoteTerminal(cp.Status) {
				return cp, nil
			}
			return cp, ctx.Err()
		}
	}
}

func remoteTerminal(status string) bool {
	switch status {
	case RemoteTaskCompleted, RemoteTaskFailed, RemoteTaskExpired, RemoteTaskCancelled:
		return true
	}
	return false
}

// ClientRemoteTasks 返回发给某客户端的历史任务（供轮询/恢复；不含委托票据）。
func (b *Bus) ClientRemoteTasks(agent string, limit int) []RemoteTask {
	agent, err := normalizeAgent(agent)
	if err != nil {
		return nil
	}
	b.expireRemoteTasks()
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]RemoteTask, 0, limit)
	for i := len(b.taskOrder) - 1; i >= 0 && len(out) < limit; i-- {
		t, ok := b.tasks[b.taskOrder[i]]
		if !ok || t.To != agent {
			continue
		}
		cp := *t
		cp.Delegation = nil
		out = append(out, cp)
	}
	return out
}
