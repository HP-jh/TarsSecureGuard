package agent

// verify.go —— 验证子代理的判定口径（R6 的制度化落点）。
//
// 验证只看两件事：每一步是否成功、证据是否落地。
// 它不看"谁说的"、不看模型的自述、也不因为计划来自模板就放宽。

import "time"

// Report 验证报告。
type Report struct {
	PlanID   string    `json:"plan_id"`
	Goal     string    `json:"goal"`
	Planner  string    `json:"planner"`
	Verifier string    `json:"verifier"`
	Passed   bool      `json:"passed"`
	Items    []Item    `json:"items"`
	Denied   int       `json:"denied"`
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
				if it.Layer != "" {
					rep.Denied++
				}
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
	return rep
}
