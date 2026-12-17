package main

// agentplan_plan.go —— v5.5.25 从 agentplan_http.go 拆出的计划生成面。
// 拆分原因：单文件长期增长，且每次整文件重写风险高；拆分后每块职责单一。
//   POST /api/agent/plan   生成计划（manual / template / llm 三选一）

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// agentKnownChecks 内置只读检查器的唯一名称表。
// 名字写错/模型幻觉在生成阶段就拒，不让"未知检查器"拖到执行期。
var agentKnownChecks = []string{
	"platform.resources", "modules.state", "guards.state",
	"audit.chain", "caps.state", "whitelist.baseline", "secret.state",
}

// handleAgentPlan GET: 模板与来源清单；POST: 生成计划。
func handleAgentPlan(w http.ResponseWriter, r *http.Request) {
	name, role, ok := userFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if r.Method == http.MethodGet {
		kernel.WriteJSON(w, map[string]interface{}{
			"ok": true, "templates": agent.Templates, "maxSteps": agent.MaxSteps,
			"planners": []string{"manual", "template", "llm"}, "profile": profileName(),
			"checks": agentKnownChecks,
			"hint":   "没有模型也能用：POST 时带 steps（手工）或 template（模板），模型规划是可选项",
		})
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Goal     string       `json:"goal"`
		Template string       `json:"template"`
		Steps    []agent.Step `json:"steps"`
		UseModel bool         `json:"use_model"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, agentPlanMaxBody)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.Goal) == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "缺少 goal"})
		return
	}

	persona := currentPersona()
	kp, kpOn := keypointChatPlan(persona.ID)
	if req.UseModel && kpOn && moduleEnabledByID("chatApi") && !keypointStepEnabled(kp, "agent.plan") {
		auditLog("AGENT_PLAN_REJECT", name, "persona="+persona.ID+" reason=agent.plan_disabled")
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]interface{}{
			"ok": false, "error": "关键点 agent.plan 已关闭，不能使用模型规划",
			"hint": "到 /api/admin/keypoints 重新启用 agent.plan 或重置关键点配置",
		})
		return
	}
	var llm *agent.LLMPlanner
	if req.UseModel {
		llm = agentLLMPlannerFor(persona.ID)
	}
	p, err := agent.Choose(req.Goal, agent.Request{ManualSteps: req.Steps, Template: req.Template}, llm)
	if err != nil {
		auditLog("AGENT_PLAN_FAIL", name, fmt.Sprintf("planner=%s err=%v", pickStr(req.Template, "manual/auto"), err))
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{
			"ok": false, "error": err.Error(), "templates": agent.TemplateKeys(),
			"hint": "改传 steps（手工计划）或 template（内置模板）；use_model=true 需要先接通聊天链路",
		})
		return
	}
	// 检查器名对照注册表核一遍：Validate 只要求 check 非空，
	// audit.chian 这类名字要到执行期才炸，会被误认为网关故障。
	if err := p.ValidateWithChecks(agentKnownChecks); err != nil {
		auditLog("AGENT_PLAN_BADCHECK", name, fmt.Sprintf("planner=%s err=%v", p.Planner, err))
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{
			"ok": false, "error": err.Error(), "availableChecks": agentKnownChecks,
			"hint": "check 步骤只能引用内置检查器；不确定时改用 note 步骤或 template 模板",
		})
		return
	}
	// 给每一步标出"当前角色要过第几层信任级"，让人在跑之前就能看见代价。
	requires := map[string]string{}
	shellIDs := make([]string, 0, len(p.Steps))
	for _, s := range p.Steps {
		if s.Kind != agent.KindShell {
			continue
		}
		shellIDs = append(shellIDs, s.ID)
		if agentShell == nil {
			initAgentShell()
		}
		white, trust, okc := agentShell.AuthorizeFor(role, s.Command)
		_ = white
		if okc {
			requires[s.ID] = fmt.Sprintf("%s（角色 %s）", trust, white)
		} else {
			requires[s.ID] = "无权"
		}
	}
	// v5.5.19：响应里带出职业编排档与模型建议。
	orch := orchestrationForPersona(persona.ID)
	rec := recommendModels(persona.ID, orch.TaskClass, 3)
	orchOut := map[string]interface{}{
		"persona": orch.Persona, "name": orch.Name, "taskClass": orch.TaskClass,
		"planDepth": orch.PlanDepth, "maxSteps": orch.MaxSteps, "verifier": orch.Verifier,
		"modelHops": orch.ModelHops, "toolBudget": orch.ToolBudget, "auditLevel": orch.AuditLevel,
		"overSoftLimit": len(p.Steps) > orch.MaxSteps,
		"hint":          "maxSteps 只是软上限：超过不截断计划，但请拆计划或换更浅的档",
	}
	if len(rec.Combos) > 0 {
		orchOut["combo"] = rec.Combos[0]
	}
	if kpOn {
		orchOut["mode"] = kp.Mode
		orchOut["modeSource"] = kp.ModeSource
		orchOut["keypointActive"] = kp.Active
		orchOut["primaryModel"] = kp.PrimaryModel
	}
	auditLog("AGENT_PLAN", name, fmt.Sprintf("planner=%s steps=%d role=%s persona=%s mode=%s goal=%q",
		p.Planner, len(p.Steps), role, orch.Persona, kp.Mode, truncateIntent(p.Goal)))
	out := map[string]interface{}{"ok": true, "plan": p, "requires": requires, "orchestration": orchOut, "tokensRequired": shellIDs, "timeoutSeconds": int(agent.PlanTimeout.Seconds()), "availableChecks": agentKnownChecks, "checksUsed": p.CheckSteps()}
	if kpOn {
		out["keypoint"] = kp
	}
	if len(shellIDs) > 1 {
		out["tokensHint"] = fmt.Sprintf("本计划含 %d 个 shell 步，每个都要单独 POST /api/agent/intent 换令牌，执行时用 cap_tokens{step_id:token} 传入", len(shellIDs))
	}
	kernel.WriteJSON(w, out)
}
