package main

// agentplan_adapters.go —— 智能体计划的执行/检查适配器（v5.5.25 从 agentplan_http.go 拆出）。
//
// 计划接口只出"纸面"，任何 shell 步骤真正执行时仍然要 cap_token + 六层闸门；
// 计划不能给自己授权。run 接口的 cap_token 透传给执行适配器，由 capVerify
// 校验用户+角色+命令+意图四要素。

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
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

// Execute 兼容旧接口：不带预算时走默认单步上限（callTimeout）。
func (a agentExecAdapter) Execute(s agent.Step, user, role, capToken string) (string, error) {
	return a.ExecuteWithin(s, user, role, capToken, 0)
}

// ExecuteWithin 实现 agent.BudgetExecutor：把计划剩余预算交给受限 shell，
// 让"单步 10 秒"与"计划 60 秒"两个上限真正一起生效，而不是只在步与步之间判。
func (a agentExecAdapter) ExecuteWithin(s agent.Step, user, role, capToken string, budget time.Duration) (string, error) {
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
	out, err := agentShell.ExecuteWithin(caller, s.Command, s.Args, d, budget)
	if err != nil {
		// 单步超时换成 agent 包的哨兵：Runner 据 errors.Is 把它标成 step_timeout，
		// 不混进 denied（那是策略拒绝）。
		if errors.Is(err, shell.ErrTimeout) {
			return "", fmt.Errorf("%w：%v", agent.ErrStepTimeout, err)
		}
		return "", err
	}
	auditLog("AGENT_PLAN_EXEC", user, fmt.Sprintf("cmd=%s intent=%q trail=%s", s.Command, truncateIntent(s.Intent), d.TrailString()))
	if str, okStr := out.(string); okStr {
		return str, nil
	}
	return scrubJSONSecrets(out), nil
}

// agentCheckAdapter 内置只读检查器。名称表在 agentplan_plan.go 的 agentKnownChecks。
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
		// 锚点规模一起报：链验通过不代表锚点在长大，"无界增长"要看数字。
		a := auditAnchorStats()
		if a.readErr != nil {
			// v5.5.34：锚点文件在但读不了，等于证据不可用——不能当成"没有锚点"报健康
			return "", fmt.Errorf("锚点文件不可读：该日链只验了 HMAC，尾部截断与整日删除无从判断：%w", a.readErr)
		}
		return fmt.Sprintf("date=%s verified=%d broken=%d anchor_exists=%v anchor_bytes=%d anchor_lines=%d anchor_days=%d anchor_tail=%d",
			day, okN, badN, a.Exists, a.Bytes, a.Lines, a.Days, a.TailBytes), nil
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
		return "", fmt.Errorf("未知检查器 %q（可用：%s）", name, strings.Join(agentKnownChecks, " "))
	}
}
