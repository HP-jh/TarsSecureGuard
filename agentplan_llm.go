package main

// agentplan_llm.go —— 智能体计划的模型规划器与审计适配器（v5.5.25 从 agentplan_http.go 拆出）。

import (
	"fmt"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
)

// agentAuditAdapter 审计薄包装。
type agentAuditAdapter struct{}

func (agentAuditAdapter) Audit(action, user, detail string) { auditLog(action, user, detail) }

// agentLLMPlanner 用现有路由拿一份计划文本；本地/云端都不可用时返回错误，
// 调用方据此降级到模板或手工计划（"没有模型也能用"的落点）。
func agentLLMPlanner() *agent.LLMPlanner { return agentLLMPlannerFor("") }

// agentLLMPlannerFor v5.5.19：把职业系统真正接到编排上。
//   - 取该职业的组合，主力模型就绪就用它出计划（provider/model 显式路由）
//   - 主力都不就绪才退回 ""（交给路由自选），并在审计里标明 auto
//   - 审计记录 persona + 模型，便于回看"哪个职业用了哪个模型出的计划"
func agentLLMPlannerFor(personaID string) *agent.LLMPlanner {
	model, combo, ok := primaryReadyModel(personaID)
	return &agent.LLMPlanner{Checks: agentKnownChecks, Generate: func(prompt string) (string, error) {
		if !moduleEnabledByID("chatApi") {
			return "", fmt.Errorf("聊天链路被模块开关关闭，模型规划不可用")
		}
		content, backend, err := routeChat(model, []Message{
			{Role: "system", Content: "你只输出 JSON 计划，不要多余解释。"},
			{Role: "user", Content: prompt},
		}, "agent-plan")
		if err != nil {
			return "", err
		}
		picked := model
		if picked == "" {
			picked = "auto"
		}
		comboID := ""
		if ok {
			comboID = combo.ID
		}
		auditLog("AGENT_PLAN_LLM", "agent", fmt.Sprintf("persona=%s model=%s combo=%s backend=%s len=%d",
			orchestrationForPersona(personaID).Persona, picked, comboID, backend, len(content)))
		return content, nil
	}}
}
