package main

// agentplan_http.go —— E4 的 HTTP 接线：
//   GET  /api/agent/plan        列出模板 + 当前可用计划来源
//   POST /api/agent/plan        生成计划（manual / template / llm 三选一）
//   POST /api/agent/plan/run    执行计划（逐步过闸门，报告由内置 Verifier 出）
//
// 与 R5 的分工：计划接口只出"纸面"，任何 shell 步骤真正执行时仍然要
// cap_token + 六层闸门；计划不能给自己授权。run 接口的 cap_token 透传给
// 执行适配器，由 capVerify 校验用户+角色+命令+意图四要素。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

// agentPlanMaxBody 计划请求体上限：一份 16 步的计划远小于这个数。
const agentPlanMaxBody = 64 << 10

// agentExecAdapter 把受限 shell 包成 agent.Executor。
type agentExecAdapter struct{}

func (agentExecAdapter) Preflight(s agent.Step, user, role string) (bool, string, string) {
	if agentShell == nil {
		initAgentShell()
	}
	caller := shell.Caller{Name: user, Role: role}
	d := agentShell.Preflight(caller, s.Command, s.Args, s.Intent)
	return d.Allowed, string(d.Layer), d.Reason
}

func (agentExecAdapter) Execute(s agent.Step, user, role, capToken string) (string, error) {
	if agentShell == nil {
		initAgentShell()
	}
	// 四要素校验：令牌绑定的用户/角色/命令/意图必须与这一步完全一致，
	// 防止拿 A 步的令牌去跑 B 步。
	if err := capVerify(capToken, user, role, s.Command, s.Intent); err != nil {
		return "", err
	}
	caller := shell.Caller{Name: user, Role: role}
	d := agentShell.Preflight(caller, s.Command, s.Args, s.Intent)
	if !d.Allowed {
		return "", fmt.Errorf("闸门拦截@%s：%s", d.Layer, d.Reason)
	}
	out, err := agentShell.Execute(caller, s.Command, s.Args, d)
	if err != nil {
		return "", err
	}
	auditLog("AGENT_PLAN_EXEC", user, fmt.Sprintf("cmd=%s intent=%q trail=%s", s.Command, truncateIntent(s.Intent), d.TrailString()))
	if str, okStr := out.(string); okStr {
		return str, nil
	}
	return scrubJSONSecrets(out), nil
}

// agentCheckAdapter 内置只读检查器。
type agentCheckAdapter struct{}

func (agentCheckAdapter) Run(name string) (string, error) {
	switch name {
	case "platform.resources":
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		// 进程视角的资源：比"整机内存"更能说明网关自己的水位
		return fmt.Sprintf("os=%s/%s cpu=%d核 进程RSS=%dMB 堆=%dMB GC次数=%d",
			runtime.GOOS, runtime.GOARCH, runtime.NumCPU(),
			ms.Sys/(1<<20), ms.HeapAlloc/(1<<20), ms.NumGC), nil
	case "modules.state":
		on, off := 0, 0
		for _, m := range moduleRegistry {
			if moduleEnabledByID(m.ID) {
				on++
			} else {
				off++
			}
		}
		return fmt.Sprintf("profile=%s denied=%d enabled=%d disabled=%d", profileName(), profileDeniedCount(), on, off), nil
	case "guards.state":
		sg := sgGetConfig()
		return fmt.Sprintf("enabled=%v degrade=%v engine=%v total=%d blocked=%d degraded=%d",
			sg.Enabled, sg.Degrade, sg.EngineURL != "", sgStats.Total, sgStats.Blocked, sgStats.Degraded), nil
	case "audit.chain":
		day := time.Now().Format("2006-01-02")
		okN, badN, detail := auditV2Verify(day)
		if badN > 0 {
			return "", fmt.Errorf("审计链校验失败：%d 条断裂（%s）", badN, detail)
		}
		return fmt.Sprintf("date=%s verified=%d broken=%d", day, okN, badN), nil
	case "caps.state":
		toks := capList()
		return fmt.Sprintf("in_flight=%d", len(toks)), nil
	case "whitelist.baseline":
		v := wlRegistryView()
		b, _ := json.Marshal(v)
		return scrubSecretValues(string(b)), nil
	case "secret.state":
		return fmt.Sprintf("runtime_secrets=%d（只报条数，不报值）", len(collectSecretValues())), nil
	default:
		return "", fmt.Errorf("未知检查器 %q（可用：platform.resources modules.state guards.state audit.chain caps.state whitelist.baseline secret.state）", name)
	}
}

// agentAuditAdapter 审计薄包装。
type agentAuditAdapter struct{}

func (agentAuditAdapter) Audit(action, user, detail string) { auditLog(action, user, detail) }

// agentLLMPlanner 用现有路由拿一份计划文本；本地/云端都不可用时返回错误，
// 调用方据此降级到模板或手工计划（"没有模型也能用"的落点）。
func agentLLMPlanner() *agent.LLMPlanner { return agentLLMPlannerFor("") }

// agentLLMPlannerFor v5.5.19：把职业系统真正接到编排上。
// 之前这里永远 routeChat("")——职业只写了记忆，选什么模型完全无感。现在：
//   - 取该职业的组合，主力模型就绪就用它出计划（provider/model 显式路由）
//   - 主力都不就绪才退回 ""（交给路由自选），并在审计里标明 auto
//   - 审计记录 persona + 模型，便于回看"哪个职业用了哪个模型出的计划"
func agentLLMPlannerFor(personaID string) *agent.LLMPlanner {
	model, combo, ok := primaryReadyModel(personaID)
	return &agent.LLMPlanner{Generate: func(prompt string) (string, error) {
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
			"hint": "没有模型也能用：POST 时带 steps（手工）或 template（模板），模型规划是可选项",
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
	var llm *agent.LLMPlanner
	if req.UseModel {
		llm = agentLLMPlannerFor(persona.ID)
	}
	p, err := agent.Choose(req.Goal, agent.Request{ManualSteps: req.Steps, Template: req.Template}, llm)
	if err != nil {
		auditLog("AGENT_PLAN_FAIL", name, fmt.Sprintf("planner=%s err=%v", pickStr(req.Template, "manual/auto"), err))
		// 模型不可用是"可选能力缺失"，给出可操作的替代路径而不是 500
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{
			"ok": false, "error": err.Error(), "templates": agent.TemplateKeys(),
			"hint": "改传 steps（手工计划）或 template（内置模板）；use_model=true 需要先接通聊天链路",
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
		rt, ct, okc := agentShell.AuthorizeFor(role, s.Command)
		if okc {
			requires[s.ID] = fmt.Sprintf("%s（角色 %s）", ct, rt)
		} else {
			requires[s.ID] = "无权"
		}
	}
	// v5.5.19：响应里带出职业编排档与模型建议——计划来源、步数上限、
	// 验证强度、主力/兜底模型一次给全，前端不必再另调职业接口拼装。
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
	if len(rec.Recommended) > 0 {
		orchOut["primary"] = rec.Recommended[0].ID
	}
	if rec.Fallback != nil {
		orchOut["fallback"] = rec.Fallback.ID
	}
	auditLog("AGENT_PLAN", name, fmt.Sprintf("planner=%s steps=%d role=%s persona=%s goal=%q",
		p.Planner, len(p.Steps), role, orch.Persona, truncateIntent(p.Goal)))
	out := map[string]interface{}{"ok": true, "plan": p, "requires": requires, "orchestration": orchOut, "tokensRequired": shellIDs, "timeoutSeconds": int(agent.PlanTimeout.Seconds())}
	if len(shellIDs) > 1 {
		// v5.5.23：令牌绑定命令+意图，一个令牌只能对一条 shell 步；
		// 多步 shell 计划必须在执行时用 cap_tokens 按 step_id 分别传。
		out["tokensHint"] = fmt.Sprintf("本计划含 %d 个 shell 步，每个都要单独 POST /api/agent/intent 换令牌，执行时用 cap_tokens{step_id:token} 传入", len(shellIDs))
	}
	kernel.WriteJSON(w, out)
}

// handleAgentPlanRun POST /api/agent/plan/run
// 请求体：{"plan":{...},"cap_token":"...","cap_tokens":{"s1":"...","s2":"..."}}
// cap_tokens 按 step_id 提供多步 shell 计划各自的能力令牌；未列出的步骤回落到 cap_token。
func handleAgentPlanRun(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	name, role, ok := userFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	// 验证者只验证不执行：这是 R6 的角色分工，不是策略可调项。
	if role == shell.RoleVerifier {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{
			"error": "verifier 只验证不执行计划", "hint": "请用 /api/agent/capabilities 读取能力表，或交回 agent 角色执行",
		})
		return
	}
	var req struct {
		Plan      *agent.Plan       `json:"plan"`
		CapToken  string            `json:"cap_token"`
		CapTokens map[string]string `json:"cap_tokens"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, agentPlanMaxBody)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	if req.Plan == nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "缺少 plan"})
		return
	}
	// 客户端回传的计划要重新校验：不能靠"我上次校验过"。
	if err := req.Plan.Validate(); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// cap_tokens 的键必须指向计划里真实存在的 shell 步：写错 step_id 的令牌
	// 不该被静默忽略，否则看起来"给了令牌却还是没跑"。
	if len(req.CapTokens) > 0 {
		shellSteps := map[string]bool{}
		for _, s := range req.Plan.Steps {
			if s.Kind == agent.KindShell {
				shellSteps[s.ID] = true
			}
		}
		if len(req.CapTokens) > agent.MaxSteps {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{
				"error": fmt.Sprintf("cap_tokens 条目 %d 超过计划上限 %d", len(req.CapTokens), agent.MaxSteps),
			})
			return
		}
		for id := range req.CapTokens {
			if !shellSteps[id] {
				kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{
					"error": fmt.Sprintf("cap_tokens 里的步骤 %q 不是本计划的 shell 步", id),
					"hint":  "键必须是 steps[].id，且该步 kind=shell",
				})
				return
			}
		}
	}
	run := &agent.Runner{Exec: agentExecAdapter{}, Checks: agentCheckAdapter{}, Audit: agentAuditAdapter{}, Tokens: req.CapTokens}
	rep := run.Run(req.Plan.Snapshot(), name, role, req.CapToken)
	status := http.StatusOK
	if !rep.Passed {
		status = http.StatusUnprocessableEntity
	}
	kernel.WriteJSONStatus(w, status, map[string]interface{}{"ok": rep.Passed, "report": rep})
}

// pickStr 小工具：第一个非空值。
func pickStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
