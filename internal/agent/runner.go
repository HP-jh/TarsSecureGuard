package agent

// runner.go —— 逐步执行计划。
//
// 执行纪律：
//  1. 每一步先 Preflight（六层闸门），拒绝即记录并继续下一步（不中止整份计划，
//     让报告能完整反映"哪几步被拦了"）；
//  2. shell 步骤必须带 cap_token，令牌校验由注入的 Executor 负责；
//  3. 每步一条审计，最后一条计划级审计；
//  4. note 步不调用任何东西，只作为报告里的说明。

import (
	"fmt"
	"time"
)

// Executor 执行适配器：主程序把受限 shell 的 Preflight/Execute 包进来。
type Executor interface {
	Preflight(step Step, user, role string) (allowed bool, layer, reason string)
	Execute(step Step, user, role, capToken string) (out string, err error)
}

// Checker 内置检查器集合：name → 只读检查。
type Checker interface {
	Run(name string) (detail string, err error)
}

// Auditor 审计适配器（主程序 auditLog 的薄包装）。
type Auditor interface {
	Audit(action, user, detail string)
}

// Item 单个步骤的执行结果。
type Item struct {
	StepID string `json:"step_id"`
	Kind   string `json:"kind"`
	Title  string `json:"title,omitempty"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	Layer  string `json:"layer,omitempty"` // 被拦时的闸门层
}

// Runner 计划执行器。
type Runner struct {
	Exec   Executor
	Checks Checker
	Audit  Auditor
}

// Run 执行整份计划，返回验证报告（报告由 Verify 生成，单一口径）。
func (r *Runner) Run(p *Plan, user, role, capToken string) *Report {
	started := time.Now()
	items := make([]Item, 0, len(p.Steps))
	denied := 0

	for _, s := range p.Steps {
		it := Item{StepID: s.ID, Kind: s.Kind, Title: s.Title}
		switch s.Kind {
		case KindShell:
			if r.Exec == nil {
				it.OK, it.Detail = false, "执行器未接线"
				break
			}
			allowed, layer, reason := r.Exec.Preflight(s, user, role)
			if !allowed {
				denied++
				it.OK, it.Layer, it.Detail = false, layer, "被闸门拦下："+reason
				r.audit("AGENT_PLAN_STEP_DENY", user, fmt.Sprintf("plan=%s step=%s cmd=%s layer=%s reason=%s", p.ID, s.ID, s.Command, layer, reason))
				break
			}
			out, err := r.Exec.Execute(s, user, role, capToken)
			if err != nil {
				it.OK, it.Detail = false, "执行失败："+err.Error()
			} else {
				it.OK, it.Detail = true, out
			}
		case KindCheck:
			if r.Checks == nil {
				it.OK, it.Detail = false, "检查器未接线"
				break
			}
			d, err := r.Checks.Run(s.Check)
			if err != nil {
				it.OK, it.Detail = false, "检查失败："+err.Error()
			} else {
				it.OK, it.Detail = true, d
			}
		case KindNote:
			it.OK, it.Detail = true, s.Expect
		default:
			it.OK, it.Detail = false, "未知步骤类型 "+s.Kind
		}
		r.audit("AGENT_PLAN_STEP", user, fmt.Sprintf("plan=%s step=%s kind=%s ok=%v", p.ID, s.ID, s.Kind, it.OK))
		items = append(items, it)
	}

	rep := Verify(p, items)
	rep.Started = started
	rep.Finished = time.Now()
	r.audit("AGENT_PLAN_RUN", user, fmt.Sprintf("plan=%s planner=%s steps=%d denied=%d passed=%v role=%s",
		p.ID, p.Planner, len(p.Steps), denied, rep.Passed, role))
	return rep
}

func (r *Runner) audit(action, user, detail string) {
	if r.Audit != nil {
		r.Audit.Audit(action, user, detail)
	}
}
