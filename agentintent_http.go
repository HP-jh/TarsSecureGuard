package main

// agentintent_http.go —— R5 的 HTTP 接线：
//   - POST /api/agent/intent            申请能力令牌（必须带意图声明）
//   - GET  /api/admin/agent/tokens      查看在场令牌（不含原文）
//   - POST /api/admin/agent/tokens/revoke  吊销（按 jti / 按用户 / 全部）
//
// 审计口径：签发、拒绝、吊销、每次 shell 调用各记一条，action 前缀统一
// AGENT_CAP_* 与 AGENT_SHELL_*，便于按前缀做审计链核对。

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

// actorPhase 把角色归到产出/验证两类，审计里用来区分"谁在干活、谁在审"。
// 这是 R6 的第二个验收点：审计必须能区分产出调用与验证调用。
func actorPhase(role string) string {
	if role == shell.RoleVerifier {
		return "verify"
	}
	return "produce"
}

// handleAgentIntent POST /api/agent/intent
// 请求体：{"cmd":"kb.add","intent":"记录审计结论"}
func handleAgentIntent(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	name, role, ok := userFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		Cmd    string `json:"cmd"`
		Intent string `json:"intent"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	token, jti, ttl, err := capIssue(name, role, req.Cmd, req.Intent)
	if err != nil {
		auditLog("AGENT_CAP_DENY", name,
			fmt.Sprintf("cmd=%s intent=%q reason=%v", req.Cmd, truncateIntent(req.Intent), err))
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]interface{}{
			"ok": false, "error": err.Error(),
		})
		return
	}
	auditLog("AGENT_CAP_ISSUE", name,
		fmt.Sprintf("cmd=%s jti=%s ttl=%ds intent=%q actor=%s phase=%s",
			req.Cmd, jti, ttl, truncateIntent(req.Intent), role, actorPhase(role)))
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "cap_token": token, "jti": jti, "expires_in": ttl,
		"cmd": req.Cmd, "hint": "把 cap_token 与同一句 intent 一起放进 /api/agent/shell 的请求体",
	})
}

// handleAgentTokens GET /api/admin/agent/tokens
func handleAgentTokens(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "tokens": capList()})
}

// handleAgentTokensRevoke POST /api/admin/agent/tokens/revoke
// 请求体三选一：{"jti":"..."} / {"user":"..."} / {"all":true}
func handleAgentTokensRevoke(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	name, _, ok := userFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		JTI  string `json:"jti"`
		User string `json:"user"`
		All  bool   `json:"all"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	var n int
	var scope string
	switch {
	case req.JTI != "":
		scope = "jti=" + req.JTI
		if capRevokeJTI(req.JTI) {
			n = 1
		}
	case req.User != "":
		scope = "user=" + req.User
		n = capRevokeUser(req.User)
	case req.All:
		scope = "all"
		n = capRevokeAll()
	default:
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{
			"error": "需要 jti、user 或 all 其中一个",
		})
		return
	}
	auditLog("AGENT_CAP_REVOKE", name, fmt.Sprintf("scope=%s revoked=%d by=%s", scope, n, name))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "revoked": n, "scope": scope})
}

// truncateIntent 把意图压缩到审计可读长度，防止超长声明把日志撑爆。
func truncateIntent(s string) string {
	r := []rune(s)
	if len(r) > 60 {
		return string(r[:60]) + "…"
	}
	return s
}
