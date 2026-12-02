package main

// agentplan_run.go —— v5.5.25 从 agentplan_http.go 拆出的计划执行面。
//   POST /api/agent/plan/run   逐步过闸门执行，报告由内置 Verifier 出

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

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
	// 检查器名同样要核：旧客户端/手写 plan 可能带着不存在的 check 名。
	if err := req.Plan.ValidateWithChecks(agentKnownChecks); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{
			"error": err.Error(), "availableChecks": agentKnownChecks,
		})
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
