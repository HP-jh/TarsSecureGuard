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
