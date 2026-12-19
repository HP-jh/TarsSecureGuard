package main

// collab_client_http.go —— v5.5.98 跨客户端智能体协作：客户端接入面 + 网关调度面。
//
// 客户端面（独立令牌 tsgcol_*，仅存哈希；协作面关闭时 404）：
//   POST /api/collab/client/heartbeat  在线心跳（可刷新技能/名称/元数据）
//   GET  /api/collab/client/inbox      查看发给本客户端的任务摘要
//   POST /api/collab/client/claim      原子领取一条 queued 任务（变 running）
//   POST /api/collab/client/result     回传 completed / failed 结果
// 网关管理面（需登录；创建/吊销客户端要求 admin）：
//   GET/POST /api/collab/clients       列出客户端 / 登记或轮换客户端令牌
//   POST     /api/collab/clients/revoke 吊销客户端并取消其未完成任务
//   POST     /api/collab/dispatch      经网关签票并排队跨客户端任务（可等待结果）
//   GET      /api/collab/tasks         任务列表或单条任务详情

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/collab"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

const collabClientMaxBody = 512 << 10

func collabClientToken(r *http.Request) string {
	if t := strings.TrimSpace(r.Header.Get("X-TSG-Collab-Token")); t != "" {
		return t
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		t := strings.TrimSpace(auth[len("bearer "):])
		if strings.HasPrefix(t, "tsgcol_") {
			return t
		}
	}
	return ""
}

// collabClientGuard 校验协作面开关 + 客户端令牌，把已认证的 agentID 传给处理器。
func collabClientGuard(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !collabEnabled() {
			http.NotFound(w, r)
			return
		}
		token := collabClientToken(r)
		if token == "" {
			auditLog("COLLAB_CLIENT_AUTH_DENY", "anonymous", "missing token ip="+kernel.ClientIP(r))
			kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{
				"error": "缺少客户端令牌（X-TSG-Collab-Token）", "code": "client_auth",
			})
			return
		}
		bus, err := getCollabBus()
		if err != nil {
			collabError(w, err)
			return
		}
		agent, err := bus.AuthenticateRemoteToken(token)
		if err != nil {
			auditLog("COLLAB_CLIENT_AUTH_DENY", "anonymous", "invalid token ip="+kernel.ClientIP(r))
			kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{
				"error": "客户端令牌无效、已吊销或已过期", "code": "client_auth",
			})
			return
		}
		next(w, r, agent)
	}
}

func collabClientDecodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, collabClientMaxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "请求体不是合法 JSON: " + err.Error()})
		return false
	}
	return true
}

func collabClientTaskSummary(t collab.RemoteTask) map[string]any {
	return map[string]any{
		"id": t.ID, "from": t.From, "to": t.To, "skill": t.Skill,
		"intent": t.Intent, "status": t.Status, "createdAt": t.CreatedAt,
		"updatedAt": t.UpdatedAt, "deadline": t.Deadline,
		"claimedAt": t.ClaimedAt, "completedAt": t.CompletedAt,
		"error": t.Error, "auditHash": t.AuditHash,
	}
}

func collabTaskView(t collab.RemoteTask) map[string]any {
	m := collabClientTaskSummary(t)
	m["payload"] = t.Payload
	m["result"] = t.Result
	m["ticketJti"] = ""
	if t.Delegation != nil {
		m["ticketJti"] = t.Delegation.JTI
	}
	return m
}

func handleCollabClientHeartbeat(w http.ResponseWriter, r *http.Request, agent string) {
	var req struct {
		Name     string   `json:"name"`
		Metadata string   `json:"metadata"`
		Skills   []string `json:"skills"`
	}
	if !collabClientDecodeJSON(w, r, &req) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	view, err := bus.HeartbeatRemote(agent, req.Name, req.Metadata, req.Skills)
	if err != nil {
		collabError(w, err)
		return
	}
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{
		"ok": true, "client": view, "serverTime": time.Now().UTC(),
		"pending": view.Pending, "running": view.Running,
	})
}

func handleCollabClientInbox(w http.ResponseWriter, r *http.Request, agent string) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	tasks := bus.ClientRemoteTasks(agent, 50)
	out := make([]map[string]any, 0, len(tasks))
	for _, t := range tasks {
		out = append(out, collabClientTaskSummary(t))
	}
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "agent": agent, "tasks": out})
}

func handleCollabClientClaim(w http.ResponseWriter, r *http.Request, agent string) {
	var req struct {
		TaskID string `json:"taskId"`
	}
	if !collabClientDecodeJSON(w, r, &req) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	task, err := bus.ClaimRemoteTask(agent, req.TaskID)
	if err != nil {
		collabError(w, err)
		return
	}
	if task == nil {
		kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "task": nil})
		return
	}
	auditLog("COLLAB_CLIENT_CLAIM", agent, "task="+task.ID+" from="+task.From+" skill="+task.Skill)
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "task": collabTaskView(*task)})
}

func handleCollabClientResult(w http.ResponseWriter, r *http.Request, agent string) {
	var req struct {
		TaskID string `json:"taskId"`
		Status string `json:"status"`
		Result string `json:"result"`
		Error  string `json:"error"`
	}
	if !collabClientDecodeJSON(w, r, &req) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	task, err := bus.CompleteRemoteTask(agent, req.TaskID, req.Status, req.Result, req.Error)
	if err != nil {
		collabError(w, err)
		return
	}
	auditLog("COLLAB_CLIENT_RESULT", agent, "task="+task.ID+" status="+task.Status)
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "task": collabClientTaskSummary(*task)})
}

func handleCollabClients(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		collabWrite(handleCollabClientCreate)(w, r)
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "clients": bus.ListRemoteClients()})
}

func handleCollabClientCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Agent          string   `json:"agent"`
		Name           string   `json:"name"`
		Skills         []string `json:"skills"`
		ExpiresMinutes int      `json:"expiresMinutes"`
		Replace        bool     `json:"replace"`
	}
	if !collabDecodeJSON(w, r, &req) {
		return
	}
	if req.ExpiresMinutes <= 0 {
		req.ExpiresMinutes = 24 * 60
	}
	if req.ExpiresMinutes > 7*24*60 {
		req.ExpiresMinutes = 7 * 24 * 60
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	view, token, err := bus.EnrollRemoteClient(req.Agent, req.Name, req.Skills,
		time.Duration(req.ExpiresMinutes)*time.Minute, req.Replace)
	if err != nil {
		auditLog("COLLAB_CLIENT_ENROLL_DENY", "admin", "agent="+req.Agent)
		collabError(w, err)
		return
	}
	auditLog("COLLAB_CLIENT_ENROLL", "admin", "agent="+view.Agent+" replace="+strconv.FormatBool(req.Replace))
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{
		"ok": true, "client": view, "token": token,
		"tokenHint": "令牌仅本次返回，网关只保存 SHA-256 哈希；请立即写入客户端配置",
	})
}

func handleCollabClientsRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Agent string `json:"agent"`
	}
	if !collabDecodeJSON(w, r, &req) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	if err := bus.RevokeRemoteClient(req.Agent); err != nil {
		collabError(w, err)
		return
	}
	auditLog("COLLAB_CLIENT_REVOKE", "admin", "agent="+req.Agent)
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "revoked": req.Agent})
}

func collabLocalAgent(id Identity) string {
	var b strings.Builder
	for _, r := range id.Name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() >= 48 {
			break
		}
	}
	name := strings.TrimSpace(b.String())
	if name == "" {
		name = "local"
	}
	return "gateway:" + name
}

func collabRoleCanDispatch(role string) bool {
	switch role {
	case "admin", "global_admin", "team_lead", "user":
		return true
	}
	return false
}

// dispatchRemoteTask 是网关内部（canvas collab 节点 / 定时任务）与 HTTP 共用的发单入口。
func dispatchRemoteTask(priv ed25519.PrivateKey, bus *collab.Bus, from, to, skill, intent, payload string, ttl time.Duration) (*collab.RemoteTask, error) {
	if ttl <= 0 {
		ttl = 120 * time.Second
	}
	if ttl > 5*time.Minute {
		ttl = 5 * time.Minute
	}
	if ttl < 5*time.Second {
		return nil, errors.New("任务超时不能小于 5 秒")
	}
	nodeID, _, _, _ := meshIdentity()
	jti, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	nonce, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	taskHex, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	d, err := signCollabRoot(priv, "gw:"+nodeID, from, skill, to, 1, ttl, jti, now)
	if err != nil {
		return nil, err
	}
	return bus.ApproveRemoteTask(collab.RemoteTask{
		ID: "rt-" + taskHex, From: from, To: to, Skill: skill, Intent: intent, Payload: payload,
		Deadline: now.Add(ttl), Nonce: nonce, Delegation: d,
	})
}

func handleCollabDispatch(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !collabRoleCanDispatch(id.Role) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "当前角色不能发跨客户端任务"})
		return
	}
	var req struct {
		From        string `json:"from"`
		To          string `json:"to"`
		Skill       string `json:"skill"`
		Intent      string `json:"intent"`
		Payload     string `json:"payload"`
		WaitSeconds int    `json:"waitSeconds"`
		TTLSeconds  int    `json:"ttlSeconds"`
	}
	if !collabDecodeJSON(w, r, &req) {
		return
	}
	if req.WaitSeconds < 0 || req.WaitSeconds > 120 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "waitSeconds 需在 0-120 之间"})
		return
	}
	if req.TTLSeconds <= 0 {
		req.TTLSeconds = 120
		if req.WaitSeconds+5 > req.TTLSeconds {
			req.TTLSeconds = req.WaitSeconds + 5
		}
	}
	if req.TTLSeconds < 5 || req.TTLSeconds > 300 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "ttlSeconds 需在 5-300 之间"})
		return
	}
	if strings.TrimSpace(req.From) == "" {
		req.From = collabLocalAgent(id)
	}
	priv, err := loadMeshKey()
	if err != nil {
		collabError(w, err)
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	task, err := dispatchRemoteTask(priv, bus, req.From, req.To, req.Skill, req.Intent, req.Payload,
		time.Duration(req.TTLSeconds)*time.Second)
	if err != nil {
		auditLog("COLLAB_DISPATCH_DENY", id.Name, "to="+req.To+" skill="+req.Skill+" err="+truncateCanvasText(err.Error(), 160))
		collabError(w, err)
		return
	}
	auditLog("COLLAB_DISPATCH", id.Name, "task="+task.ID+" to="+task.To+" skill="+task.Skill)
	if req.WaitSeconds == 0 {
		kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "task": collabTaskView(*task)})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(req.WaitSeconds)*time.Second)
	defer cancel()
	final, werr := bus.WaitRemoteTask(ctx, task.ID)
	if werr != nil {
		if errors.Is(werr, context.DeadlineExceeded) || errors.Is(werr, context.Canceled) {
			kernel.WriteJSONStatus(w, http.StatusAccepted, map[string]any{
				"ok": true, "pending": true, "task": collabTaskView(final),
			})
			return
		}
		collabError(w, werr)
		return
	}
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "pending": false, "task": collabTaskView(final)})
}

func handleCollabTasks(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	if tid := strings.TrimSpace(r.URL.Query().Get("id")); tid != "" {
		t, ok := bus.GetRemoteTask(tid)
		if !ok {
			kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "任务不存在: " + tid})
			return
		}
		kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "task": collabTaskView(t)})
		return
	}
	limit, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	tasks := bus.ListRemoteTasks(limit, status)
	out := make([]map[string]any, 0, len(tasks))
	for _, t := range tasks {
		out = append(out, collabTaskView(t))
	}
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "tasks": out})
}
