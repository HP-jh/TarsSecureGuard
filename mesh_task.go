package main

// mesh_task.go —— v5.5.89 派工单：把“谁在干什么、卡在哪、要不要我点头”变成可查的状态。
//
//	GET  /api/mesh/tasks             我的派工单（自己派的 + 派给自己的）
//	POST /api/mesh/tasks/dispatch    派一张工单（老板/管理员）
//	POST /api/mesh/tasks/receipt     接单/回执（被派工的一方）
//	POST /api/mesh/tasks/verdict     验收/退回（派工的一方）
//
// 设计参考“会话调度”的做法：每张单有编号（01–99）、状态和负责人，
// 只有需要人做决定的状态（待验收）才推到眼前；聊天通知和工单分开走，
// 工单多一个“回执 → 验收”的闭环，不会发出去就没了下文。
//
// 传输复用发现器的 UDP socket（TSG-TASK/1），消息用 mesh 私钥签名，
// 接收端只认 Hub 里已信任的能力卡；本机若钉了 ownerFingerprint，
// 只接受这台老板设备派来的工单。

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

const (
	taskTitleMaxRunes  = 60
	taskDetailMaxRunes = 1000
	taskTextMaxRunes   = 500
	taskStoreMax       = 200
	taskMaxSkew        = 10 * time.Minute
	taskMaxRecipients  = 32
)

// 工单状态。只允许这几档，前端和文档共用同一套词。
const (
	taskAssigned = "assigned" // 已派工，等对方接
	taskRunning  = "running"  // 执行中
	taskWaiting  = "waiting"  // 等派工人验收
	taskDone     = "done"     // 已验收
	taskRejected = "rejected" // 已退回
)

type Task struct {
	ID       string `json:"id"`    // 16 字节随机 hex，全局唯一
	MsgID    string `json:"msgId"` // 单条消息 ID，用于去重
	Seq      int    `json:"seq"`   // 本机显示编号 1–99
	Kind     string `json:"kind"`  // dispatch | receipt | verdict
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	State    string `json:"state"`
	FromNode string `json:"fromNode"`
	FromNick string `json:"fromNickname"`
	FromRole string `json:"fromRole"`
	FromFP   string `json:"fromFingerprint"`
	ToNode   string `json:"toNode"`
	ToNick   string `json:"toNickname"`
	ToFP     string `json:"toFingerprint"`
	Text     string `json:"text"`
	SentAt   int64  `json:"sentAt"`
	Sig      []byte `json:"sig"`
}

func (t *Task) canonical() ([]byte, error) {
	cp := *t
	cp.Sig = nil
	return json.Marshal(&cp)
}

func signTask(priv ed25519.PrivateKey, t *Task) error {
	if t == nil || len(priv) != ed25519.PrivateKeySize {
		return errors.New("工单或私钥为空")
	}
	b, err := t.canonical()
	if err != nil {
		return err
	}
	t.Sig = ed25519.Sign(priv, b)
	return nil
}

func verifyTask(card *mesh.Card, t *Task) error {
	if card == nil || t == nil {
		return errors.New("缺少发送方设备身份")
	}
	if t.FromNode != card.NodeID || t.FromFP != card.Fingerprint() {
		return errors.New("发送方与设备身份不一致")
	}
	if len(t.Sig) != ed25519.SignatureSize {
		return errors.New("工单签名长度非法")
	}
	b, err := t.canonical()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(card.PubKey), b, t.Sig) {
		return errors.New("工单签名不匹配")
	}
	return nil
}

func taskStateLabel(state string) string {
	switch state {
	case taskAssigned:
		return "已派工"
	case taskRunning:
		return "执行中"
	case taskWaiting:
		return "待验收"
	case taskDone:
		return "已完成"
	case taskRejected:
		return "已退回"
	default:
		return state
	}
}

func taskStateValid(state string) bool {
	switch state {
	case taskAssigned, taskRunning, taskWaiting, taskDone, taskRejected:
		return true
	}
	return false
}

// taskRecord 是本地账本里的一条：工单本体 + 它是派出去还是收进来的。
type taskRecord struct {
	Task
	Direction string `json:"direction"` // out | in
	UpdatedAt int64  `json:"updatedAt"`
}

var (
	taskStoreMu   sync.Mutex
	taskStore     []taskRecord
	taskStoreSeen map[string]bool
	taskStoreOnce sync.Once
)

func taskStorePath() string {
	return filepath.Join(appDir(), "state", "team-tasks.json")
}

func loadTaskStore() {
	taskStoreOnce.Do(func() {
		taskStoreSeen = map[string]bool{}
		b, err := os.ReadFile(taskStorePath())
		if err != nil {
			return
		}
		var stored []taskRecord
		if json.Unmarshal(b, &stored) != nil {
			return
		}
		if len(stored) > taskStoreMax {
			stored = stored[len(stored)-taskStoreMax:]
		}
		taskStore = stored
		for _, r := range stored {
			taskStoreSeen[r.ID+"|"+r.Kind] = true
		}
	})
}

func saveTaskStoreLocked() {
	b, err := json.MarshalIndent(taskStore, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(taskStorePath()), 0o700); err != nil {
		logMsg("[TASK] 创建状态目录失败: " + err.Error())
		return
	}
	tmp := taskStorePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		logMsg("[TASK] 写工单账本失败: " + err.Error())
		return
	}
	if err := os.Rename(tmp, taskStorePath()); err != nil {
		logMsg("[TASK] 落盘工单账本失败: " + err.Error())
	}
}

func taskTrimLocked() {
	if len(taskStore) <= taskStoreMax {
		return
	}
	sort.SliceStable(taskStore, func(i, j int) bool { return taskStore[i].UpdatedAt < taskStore[j].UpdatedAt })
	taskStore = taskStore[len(taskStore)-taskStoreMax:]
}

func taskFindLocked(id string) *taskRecord {
	for i := range taskStore {
		if taskStore[i].ID == id {
			return &taskStore[i]
		}
	}
	return nil
}

func taskNextSeqLocked() int {
	max := 0
	for _, r := range taskStore {
		if r.Direction == "out" && r.Seq > max {
			max = r.Seq
		}
	}
	return max%99 + 1
}

func taskList() ([]taskRecord, map[string]int) {
	loadTaskStore()
	taskStoreMu.Lock()
	defer taskStoreMu.Unlock()
	out := append([]taskRecord(nil), taskStore...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].UpdatedAt > out[j].UpdatedAt })
	counts := map[string]int{taskAssigned: 0, taskRunning: 0, taskWaiting: 0, taskDone: 0, taskRejected: 0}
	for _, r := range out {
		counts[r.State]++
	}
	return out, counts
}

// taskAppendDispatch 给一张新派出的工单分配编号并落账。
// 返回 0 表示账本不可写，调用方应按失败处理，避免“发出去了但本机没记录”。
func taskAppendDispatch(t Task) int {
	loadTaskStore()
	taskStoreMu.Lock()
	defer taskStoreMu.Unlock()
	if taskFindLocked(t.ID) != nil {
		return 0
	}
	t.Seq = taskNextSeqLocked()
	taskStore = append(taskStore, taskRecord{Task: t, Direction: "out", UpdatedAt: time.Now().Unix()})
	taskStoreSeen[t.ID+"|"+t.Kind] = true
	taskTrimLocked()
	saveTaskStoreLocked()
	return t.Seq
}

func taskUpsertDispatch(from Task, direction string) bool {
	loadTaskStore()
	taskStoreMu.Lock()
	defer taskStoreMu.Unlock()
	if taskFindLocked(from.ID) != nil {
		return false
	}
	from.State = taskAssigned
	taskStore = append(taskStore, taskRecord{Task: from, Direction: direction, UpdatedAt: time.Now().Unix()})
	taskStoreSeen[from.ID+"|"+from.Kind] = true
	taskTrimLocked()
	saveTaskStoreLocked()
	return true
}

func taskApplyReply(id, kind, state, text string, at int64) bool {
	loadTaskStore()
	taskStoreMu.Lock()
	defer taskStoreMu.Unlock()
	r := taskFindLocked(id)
	if r == nil {
		return false
	}
	// 重复到达由 MsgID 去重；这里只按收到的事实推进状态。
	_ = at
	if taskStateValid(state) {
		r.State = state
	}
	if text != "" {
		r.Text = text
	}
	if kind != "" {
		r.Kind = kind
	}
	r.UpdatedAt = time.Now().Unix()
	saveTaskStoreLocked()
	return true
}

func taskSeenOrMark(id, kind string) bool {
	loadTaskStore()
	taskStoreMu.Lock()
	defer taskStoreMu.Unlock()
	key := id + "|" + kind
	if taskStoreSeen[key] {
		return true
	}
	taskStoreSeen[key] = true
	return false
}

func newTaskID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func meshPeerByFingerprint(fp string) *mesh.Peer {
	for _, p := range meshDiscoveryPeers() {
		if p.Fingerprint == fp {
			cp := p
			return &cp
		}
	}
	return nil
}

// taskCardByNode 按节点 ID 在已登记卡里找一张；工单只带节点 ID，
// 不带 agent ID，所以这里逐个匹配，而不是拼一个可能不存在的键。
func taskCardByNode(nodeID string) *mesh.Card {
	for _, c := range getMeshHub().Members() {
		if c.NodeID == nodeID {
			cp := c
			return &cp
		}
	}
	return nil
}

func ownMeshFingerprint() string {
	card, err := ownMeshCard()
	if err != nil {
		return ""
	}
	return card.Fingerprint()
}

// ---------- HTTP 面 ----------

func handleMeshTasks(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	if !requireMesh(w) {
		return
	}
	tasks, counts := taskList()
	cfgMu.RLock()
	role := mesh.NormalizeRole(cfg.Mesh.Role)
	cfgMu.RUnlock()
	kernel.WriteJSON(w, map[string]interface{}{
		"tasks":       tasks,
		"counts":      counts,
		"canDispatch": role == mesh.RoleOwner || role == mesh.RoleAdmin,
		"labels": map[string]string{
			taskAssigned: "已派工", taskRunning: "执行中", taskWaiting: "待验收",
			taskDone: "已完成", taskRejected: "已退回",
		},
	})
}

func handleMeshTaskDispatch(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !requireMesh(w) {
		return
	}
	cfgMu.RLock()
	role := mesh.NormalizeRole(cfg.Mesh.Role)
	nickname := cfg.Mesh.Nickname
	cfgMu.RUnlock()
	if role != mesh.RoleOwner && role != mesh.RoleAdmin {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "只有老板或管理员能派工"})
		return
	}
	var req struct {
		Title          string `json:"title"`
		Detail         string `json:"detail"`
		To             string `json:"to"`                       // 目标设备指纹；空 = 所有已连接设备
		Runtime        string `json:"runtime,omitempty"`        // v5.6.2：可选，交给对端 agentBridge 沙箱执行
		Mode           string `json:"mode,omitempty"`           // 组网只允许 readonly
		TimeoutSeconds int    `json:"timeoutSeconds,omitempty"` // 0 = 对端默认
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	title := strings.TrimSpace(req.Title)
	detail := strings.TrimSpace(req.Detail)
	if strings.TrimSpace(req.Runtime) != "" {
		built, berr := buildAgentBridgeDetail(req.Runtime, req.Mode, req.TimeoutSeconds, detail)
		if berr != nil {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": berr.Error()})
			return
		}
		detail = built
	}
	if title == "" || len([]rune(title)) > taskTitleMaxRunes {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "工单标题需为 1-60 个字符"})
		return
	}
	if len([]rune(detail)) > taskDetailMaxRunes {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "工单说明最多 1000 个字符"})
		return
	}
	priv, err := loadMeshKey()
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	card, err := ownMeshCard()
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if nickname == "" {
		nickname = card.NodeID
	}

	peers := meshDiscoveryPeers()
	targets := make([]mesh.Peer, 0, len(peers))
	for _, p := range peers {
		if !p.Trusted || p.Fingerprint == card.Fingerprint() {
			continue
		}
		if req.To != "" && p.Fingerprint != req.To {
			continue
		}
		if len(targets) >= taskMaxRecipients {
			break
		}
		targets = append(targets, p)
	}
	if len(targets) == 0 {
		kernel.WriteJSON(w, map[string]interface{}{"ok": false, "delivered": 0, "message": "没有已连接的设备；先让对方信任并连接"})
		return
	}

	delivered, failed := 0, 0
	seq := 0
	ids := []string{}
	errs := []string{}
	for _, p := range targets {
		t := Task{
			ID: newTaskID(), MsgID: newTaskID(), Kind: "dispatch",
			Title: title, Detail: detail, State: taskAssigned,
			FromNode: card.NodeID, FromNick: nickname, FromRole: role, FromFP: card.Fingerprint(),
			ToNode: p.Card.NodeID, ToNick: p.Nickname, ToFP: p.Fingerprint,
			SentAt: time.Now().Unix(),
		}
		if err := signTask(priv, &t); err != nil {
			failed++
			continue
		}
		body, _ := json.Marshal(&t)
		if err := meshDiscoverySendTask(p.Addr, body); err != nil {
			failed++
			if len(errs) < 4 {
				errs = append(errs, p.Fingerprint+": "+err.Error())
			}
			continue
		}
		got := taskAppendDispatch(t)
		if got == 0 {
			failed++
			errs = append(errs, p.Fingerprint+": 本机工单账本写入失败")
			continue
		}
		delivered++
		ids = append(ids, t.ID)
		if seq == 0 {
			seq = got
		}
	}
	if delivered == 0 {
		kernel.WriteJSON(w, map[string]interface{}{"ok": false, "delivered": 0, "failed": failed, "errors": errs, "message": "没有送达任何设备"})
		return
	}
	auditLog("TASK_DISPATCH", userFromRequestSafe(r), "ids="+strings.Join(ids, ",")+" delivered="+strconv.Itoa(delivered)+" failed="+strconv.Itoa(failed))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "id": ids[0], "seq": seq, "delivered": delivered, "failed": failed, "errors": errs})
}

func handleMeshTaskReceipt(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !requireMesh(w) {
		return
	}
	var req struct {
		ID    string `json:"id"`
		State string `json:"state"` // running | waiting
		Text  string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	state := strings.TrimSpace(req.State)
	if state != taskRunning && state != taskWaiting {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "回执状态只能是执行中或待验收"})
		return
	}
	text := strings.TrimSpace(req.Text)
	if len([]rune(text)) > taskTextMaxRunes {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "回执最多 500 个字符"})
		return
	}
	tasks, _ := taskList()
	var rec *taskRecord
	for i := range tasks {
		if tasks[i].ID == req.ID {
			rec = &tasks[i]
			break
		}
	}
	if rec == nil || rec.Direction != "in" {
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "没有这张派给自己的工单"})
		return
	}
	ownFP := ownMeshFingerprint()
	if ownFP == "" || rec.ToFP != ownFP {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "这张工单不是派给本机的"})
		return
	}
	priv, err := loadMeshKey()
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	t := rec.Task
	t.Kind = "receipt"
	t.MsgID = newTaskID()
	t.State = state
	t.Text = text
	t.SentAt = time.Now().Unix()
	if err := signTask(priv, &t); err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	body, _ := json.Marshal(&t)
	peer := meshPeerByFingerprint(t.FromFP)
	if peer == nil {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "派工设备当前不在线，回执先存在本机，等它上线后再试"})
		return
	}
	if err := meshDiscoverySendTask(peer.Addr, body); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadGateway, map[string]string{"error": "回执没发出去：" + err.Error()})
		return
	}
	taskApplyReply(t.ID, "receipt", state, text, t.SentAt)
	auditLog("TASK_RECEIPT", userFromRequestSafe(r), "id="+t.ID+" state="+state)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "id": t.ID, "state": state})
}

func handleMeshTaskVerdict(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !requireMesh(w) {
		return
	}
	var req struct {
		ID     string `json:"id"`
		Accept bool   `json:"accept"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	note := strings.TrimSpace(req.Note)
	if len([]rune(note)) > taskTextMaxRunes {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "验收意见最多 500 个字符"})
		return
	}
	tasks, _ := taskList()
	var rec *taskRecord
	for i := range tasks {
		if tasks[i].ID == req.ID {
			rec = &tasks[i]
			break
		}
	}
	if rec == nil || rec.Direction != "out" {
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "没有这张自己派出的工单"})
		return
	}
	if rec.State != taskWaiting && rec.State != taskRunning && rec.State != taskRejected {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "这张工单当前不在可验收状态"})
		return
	}
	priv, err := loadMeshKey()
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	state := taskRejected
	if req.Accept {
		state = taskDone
	}
	t := rec.Task
	t.Kind = "verdict"
	t.MsgID = newTaskID()
	t.State = state
	t.Text = note
	t.SentAt = time.Now().Unix()
	if err := signTask(priv, &t); err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	body, _ := json.Marshal(&t)
	peer := meshPeerByFingerprint(t.ToFP)
	if peer == nil {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "执行设备当前不在线，验收结果先记在本机，等它上线后再同步"})
		return
	}
	if err := meshDiscoverySendTask(peer.Addr, body); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadGateway, map[string]string{"error": "验收结果没发出去：" + err.Error()})
		return
	}
	taskApplyReply(t.ID, "verdict", state, note, t.SentAt)
	code := "TASK_VERDICT"
	if req.Accept {
		code = "TASK_ACCEPT"
	}
	auditLog(code, userFromRequestSafe(r), "id="+t.ID+" state="+state)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "id": t.ID, "state": state})
}

// ---------- UDP 入站 ----------

func taskUDPHandler(payload []byte, _ net.Addr) {
	var t Task
	if err := json.Unmarshal(payload, &t); err != nil {
		logMsg("[TASK] 收到非法派工单: " + err.Error())
		return
	}
	if err := taskAcceptMessage(t); err != nil {
		logMsg("[TASK] 拒收派工单: " + err.Error())
		return
	}
}

func taskAcceptMessage(t Task) error {
	if t.ID == "" || t.MsgID == "" {
		return errors.New("工单缺少 id")
	}
	if !taskStateValid(t.State) {
		return errors.New("工单状态非法")
	}
	now := time.Now().Unix()
	diff := now - t.SentAt
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(taskMaxSkew/time.Second) {
		return errors.New("工单时间超出允许范围")
	}
	card := taskCardByNode(t.FromNode)
	if card == nil {
		return errors.New("发送方不是已信任设备")
	}
	if err := verifyTask(card, &t); err != nil {
		return err
	}
	own := ownMeshFingerprint()
	if own == "" {
		return errors.New("本机设备身份不可用")
	}
	switch t.Kind {
	case "dispatch":
		if t.ToFP != own {
			return errors.New("这张工单不是派给本机的")
		}
		if owner := meshOwnerFingerprint(); owner != "" && owner != t.FromFP {
			return errors.New("这张工单不是来自本机钉住的老板设备")
		}
		if taskSeenOrMark(t.ID, t.Kind) {
			return nil // 重复派工按成功吞掉
		}
		taskUpsertDispatch(t, "in")
		auditLog("TASK_RECV", "-", "id="+t.ID+" from="+t.FromNode)
		if strings.HasPrefix(strings.TrimSpace(t.Detail), agentBridgeMarkerPrefix) {
			go agentBridgeHandleMeshDispatch(t)
		}
		return nil
	case "receipt":
		if t.FromFP != own {
			return errors.New("回执必须是本机发出的")
		}
		if taskSeenOrMark(t.MsgID, t.Kind) {
			return nil
		}
		if !taskApplyReply(t.ID, "receipt", t.State, t.Text, t.SentAt) {
			return errors.New("没有对应的派工单")
		}
		auditLog("TASK_RECEIPT_RECV", "-", "id="+t.ID+" state="+t.State)
		return nil
	case "verdict":
		if t.FromFP != own {
			return errors.New("验收结果必须是本机发出的")
		}
		if taskSeenOrMark(t.MsgID, t.Kind) {
			return nil
		}
		if !taskApplyReply(t.ID, "verdict", t.State, t.Text, t.SentAt) {
			return errors.New("没有对应的派工单")
		}
		auditLog("TASK_VERDICT_RECV", "-", "id="+t.ID+" state="+t.State)
		return nil
	}
	return errors.New("未知的工单类型：" + t.Kind)
}
