package main

// agentplan_llm.go —— 智能体计划的模型规划器与审计适配器（v5.5.25 从 agentplan_http.go 拆出）。
// v5.5.98：规划器接入关键点链路 —— 模型来自职业×模型库/model.select，
// 职业提示词只在 persona.profile 关键点启用时注入；agent.plan 关闭时拒绝模型规划。

import (
	"errors"
	"fmt"
	"strings"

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
	if strings.TrimSpace(personaID) == "" {
		personaID = currentPersona().ID
	}
	model, combo, ok := primaryReadyModel(personaID)
	comboID := ""
	if ok {
		comboID = combo.ID
	}
	sysPrompt := "你只输出 JSON 计划，不要多余解释。"
	kp, kpOn := keypointChatPlan(personaID)
	if kpOn {
		if keypointStepEnabled(kp, "persona.profile") {
			sysPrompt += keypointPersonaHint(personaID)
		}
		if keypointStepEnabled(kp, "model.select") {
			if km := keypointStepModel(kp, "agent.plan"); km != "" {
				model = km
			}
		} else if strings.TrimSpace(comboID) == "" {
			// model.select 关闭且无显式组合时让路由自选，不偷偷套用模型库。
			model = ""
		}
		if !keypointStepEnabled(kp, "agent.plan") {
			model = ""
		}
	}
	return &agent.LLMPlanner{Checks: agentKnownChecks, Generate: func(prompt string) (string, error) {
		if !moduleEnabledByID("chatApi") {
			return "", errors.New("聊天链路被模块开关关闭，模型规划不可用")
		}
		if kpOn && !keypointStepEnabled(kp, "agent.plan") {
			return "", errors.New("关键点 agent.plan 已关闭，模型规划不可用")
		}
		content, backend, err := routeChat(model, []Message{
			{Role: "system", Content: sysPrompt},
			{Role: "user", Content: prompt},
		}, "agent-plan")
		if err != nil {
			return "", err
		}
		picked := model
		if picked == "" {
			picked = "auto"
		}
		auditLog("AGENT_PLAN_LLM", "agent", fmt.Sprintf("persona=%s model=%s combo=%s backend=%s mode=%s len=%d",
			orchestrationForPersona(personaID).Persona, picked, comboID, backend, kp.Mode, len(content)))
		return content, nil
	}}
}
