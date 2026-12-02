package agent

// verify.go —— 验证子代理的判定口径（R6 的制度化落点）。
//
// 验证只看两件事：每一步是否成功、证据是否落地。
// 它不看"谁说的"、不看模型的自述、也不因为计划来自模板就放宽。

import (
	"fmt"
	"strings"
	"time"
)

// Report 验证报告。
type Report struct {
	PlanID   string `json:"plan_id"`
	Goal     string `json:"goal"`
	Planner  string `json:"planner"`
	Verifier string `json:"verifier"`
	Passed   bool   `json:"passed"`
	Items    []Item `json:"items"`
	Denied   int    `json:"denied"`
	// v5.5 L3-5：部分失败的语义。计划不整体回滚，只把"已经落地的写操作"列出来，
	// 让后续的人/计划决定补偿；自动回滚在缺少幂等保证时会二次破坏。
	Partial        bool     `json:"partial"`
	CompletedShell []string `json:"completed_shell,omitempty"`
	RollbackHint   string   `json:"rollback_hint,omitempty"`
	// TimedOut 计划级墙钟超时（不是某一步被闸门拦）：剩余步骤整体未执行。
	TimedOut bool      `json:"timed_out,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
}

// Verify 汇总步骤结果。规则：
//   - shell / check 步骤必须 ok，任何一步不 ok 即整体不通过；
//   - note 步骤不参与判定（它只是说明）；
//   - 没有 shell 也没有 check 的计划视为空计划，不通过。
func Verify(p *Plan, items []Item) *Report {
	rep := &Report{
		PlanID:   p.ID,
		Goal:     p.Goal,
		Planner:  p.Planner,
		Verifier: "builtin:rule",
		Items:    items,
		Passed:   true,
	}
	actionable := 0
	for _, it := range items {
		switch it.Kind {
		case KindShell, KindCheck:
			actionable++
			if !it.OK {
				rep.Passed = false
				// 计划超时不是"拒绝"：被拦是策略判定，超时是资源预算，
				// 混进 denied 会让人以为策略在拦东西；单步超时同理。
				if it.Layer != "" && it.Layer != PlanTimeoutLayer && it.Layer != StepTimeoutLayer {
					rep.Denied++
				}
			} else if it.Kind == KindShell {
				rep.CompletedShell = append(rep.CompletedShell, it.StepID)
			}
		case KindNote:
			// 不参与判定
		default:
			rep.Passed = false
		}
	}
	if actionable == 0 {
		rep.Passed = false
	}
	// 有失败、但失败前已有 shell 步骤落地 → 部分完成，不是干净的"没做成"。
	if !rep.Passed && len(rep.CompletedShell) > 0 {
		rep.Partial = true
		rep.RollbackHint = fmt.Sprintf("计划部分执行：%s 已生效，失败点之后未执行；"+
			"网关不自动回滚（写操作未必幂等），请核对上述步骤的副作用后人工补偿",
			strings.Join(rep.CompletedShell, ", "))
	}
	return rep
}
