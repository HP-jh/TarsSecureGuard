package main

// chat_guard.go —— 聊天入口共用的安全链收口。
//
// 目标：/api/chat/completions 与 OpenAI 兼容 /v1/chat/completions 不再各写一份
// 校验顺序；以后新增协议入口也必须从这里走，避免安全阶段按 URL 分叉。
// 外层 gatewayMiddleware（WAF/鉴权/RBAC/限流/配额）保持不变，本文件只负责
// 进入模型路由之前的业务安全链与出站渗漏检测。

import (
	"fmt"
	"net/http"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/tripwire"
)

// prepareChatSecurity 统一执行聊天入口的上下文注入与入站安全链。
// 返回 false 表示已经写出拒绝响应，调用方应立即 return。
func prepareChatSecurity(w http.ResponseWriter, r *http.Request, req *ChatRequest) (Identity, bool) {
	injectContextPack(w, r, req)
	// v4.11.5: 多智能体路由 — 注入 agent system prompt
	if req.AgentID != "" {
		if sysPrompt := getAgentPrompt(req.AgentID); sysPrompt != "" {
			req.Messages = prependSystemMessage(req.Messages, sysPrompt)
		}
	}
	if !tripwireInboundGate(w, r, req.Messages) {
		return Identity{}, false
	}
	// PII 脱敏：在路由到后端前对消息内容脱敏
	req.Messages = maskPIIInMessages(req.Messages)
	// v3.0.0 B 线：语义分级分流（静态 deny / 灰区送本地小模型 / fail-close）
	if !semanticGuardChat(w, r, req) {
		return Identity{}, false
	}
	id, _ := identityFromRequest(r)
	return id, true
}

// guardChatOutbound 统一执行模型回复的 tripwire 出站渗漏检测。
// 返回 false 表示已写出 403 响应，调用方不得再计成功或写正常响应体。
func guardChatOutbound(w http.ResponseWriter, r *http.Request, reply string) bool {
	if blocked, findings := scanOutbound(reply, tripwire.SourceModelOutput); blocked {
		auditLog("TRIPIWIRE_OUTBOUND_BLOCK", userFromRequestSafe(r),
			fmt.Sprintf("findings=%d", len(findings)))
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{
			"error": "响应内容触发渗漏检测（tripwire outbound），已阻断",
		})
		return false
	}
	return true
}

// writeOpenAIError 输出 OpenAI 兼容错误体，供 /v1 协议与协议透传入口共用。
func writeOpenAIError(w http.ResponseWriter, status int, message, backend string) {
	errObj := map[string]string{"message": message}
	if backend != "" {
		errObj["backend"] = backend
	}
	kernel.WriteJSONStatus(w, status, map[string]interface{}{"error": errObj})
}

// checkLoopOutbound 供智能体循环等非 HTTP 直接响应路径复用的出站渗漏校验。
func checkLoopOutbound(text string) error {
	if blocked, findings := scanOutbound(text, tripwire.SourceModelOutput); blocked {
		auditLog("TRIPIWIRE_OUTBOUND_BLOCK", "system", fmt.Sprintf("findings=%d", len(findings)))
		return errStreamBlocked
	}
	return nil
}
