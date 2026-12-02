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
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrStepTimeout 单步撞到墙钟上限。执行器实现 BudgetExecutor 时用它回报：
// 与"被闸门拒绝"（策略判定）和"计划整体超时"（预算先于该步耗尽）都不同。
var ErrStepTimeout = errors.New("单步执行超过墙钟上限")

// StepTimeoutLayer 单步超时对应的层标记：报告里据此把"跑太久"从 denied 里分出来。
const StepTimeoutLayer = "step_timeout"

// BudgetExecutor 执行器可选扩展：实现后 Runner 会把该步剩余的计划预算
// （budget - 已用）一并传下去，让执行器用"截止点"硬切，而不是只靠
// "下一步不再开始"。未实现的执行器回落 Execute，行为完全不变。
type BudgetExecutor interface {
	ExecuteWithin(step Step, user, role, capToken string, budget time.Duration) (string, error)
}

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
	// ElapsedMS 该步自身的墙钟耗时（毫秒）。超时后回头查"是哪一步吃掉了
	// 预算"靠它：未执行的步骤为 0，被闸门拦下的步骤也记（拦之前已经花了时间）。
	ElapsedMS int64 `json:"elapsed_ms,omitempty"`
}

// Runner 计划执行器。
//
// Tokens（v5.5.23）按 step_id 提供能力令牌。原因：令牌绑定的是
// 用户+角色+命令+意图，一个令牌只可能对上一条 shell 命令；多步 shell 计划
// 拿同一个令牌去跑第二步，必然被 capVerify 判"不匹配"，且报错落在执行阶段，
// 看起来像闸门故障。Tokens 让每步各带自己的令牌；Run 的 capToken 作为
// 没有被单独指定时的默认值（单步计划与旧调用方行为不变）。
type Runner struct {
	Exec        Executor
	Checks      Checker
	Audit       Auditor
	Tokens      map[string]string
	MaxDuration time.Duration // 计划级墙钟上限；零值用 PlanTimeout
}

// PlanTimeout 一份计划允许占用的墙钟上限。
// 单步 shell 自己有 10 秒上限，但 16 步串起来最坏仍是 160 秒；
// 检查器（例如整日审计链重算）也可能远超单步预算。这个上限保证
// 一个请求不会无限期占住连接与执行槽：到点后剩下的步骤标"未执行"、
// 整份计划判不通过（fail-closed），而不是继续往下跑。
const PlanTimeout = 60 * time.Second

// PlanTimeoutLayer 计划超时对应的"层"标记：用于把"没时间跑"和"被闸门拦"分开计数。
const PlanTimeoutLayer = "plan_timeout"

// Run 执行整份计划，返回验证报告（报告由 Verify 生成，单一口径）。
func (r *Runner) Run(p *Plan, user, role, capToken string) *Report {
	started := time.Now()
	budget := r.MaxDuration
	if budget <= 0 {
		budget = PlanTimeout
	}
	items := make([]Item, 0, len(p.Steps))
	denied := 0
	timedOut := false

	for i, s := range p.Steps {
		// 计划级墙钟先于这一步判定：到点就把剩余步骤整体标成"未执行"，
		// 不再调用执行器/检查器——否则上限只挡住"开始"，挡不住"一直跑"。
		if time.Since(started) > budget {
			timedOut = true
			for _, rest := range p.Steps[i:] {
				items = append(items, Item{
					StepID: rest.ID, Kind: rest.Kind, Title: rest.Title,
					OK: false, Layer: PlanTimeoutLayer,
					Detail: fmt.Sprintf("计划超出 %.0f 秒上限，该步未执行（前面已完成的步骤不会自动回滚）", budget.Seconds()),
				})
			}
			r.audit("AGENT_PLAN_TIMEOUT", user, fmt.Sprintf("plan=%s budget=%s steps=%d done=%d",
				p.ID, budget, len(p.Steps), i))
			break
		}
		it := Item{StepID: s.ID, Kind: s.Kind, Title: s.Title}
		stepAt := time.Now()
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
			tok := r.tokenFor(s.ID, capToken)
			if tok == "" {
				// 闸门过了但没令牌：直接在这一步收口，不把空令牌交给执行器
				// （执行器可能对空令牌另有解释，错误信息也会变得含糊）。
				denied++
				it.OK, it.Layer, it.Detail = false, "cap_token", "该步骤没有能力令牌：多步 shell 计划需按 step_id 提供 cap_tokens（令牌绑定命令+意图，不能复用）"
				r.audit("AGENT_PLAN_STEP_NOTOKEN", user, fmt.Sprintf("plan=%s step=%s cmd=%s", p.ID, s.ID, s.Command))
				break
			}
			remain := budget - time.Since(started)
			var out string
			var err error
			if be, ok := r.Exec.(BudgetExecutor); ok {
				out, err = be.ExecuteWithin(s, user, role, tok, remain)
			} else {
				out, err = r.Exec.Execute(s, user, role, tok)
			}
			if err != nil {
				if errors.Is(err, ErrStepTimeout) {
					it.OK, it.Layer, it.Detail = false, StepTimeoutLayer, "执行超时："+err.Error()
					r.audit("AGENT_PLAN_STEP_TIMEOUT", user, fmt.Sprintf("plan=%s step=%s cmd=%s remain_ms=%d", p.ID, s.ID, s.Command, remain.Milliseconds()))
				} else {
					it.OK, it.Detail = false, "执行失败："+err.Error()
				}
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
		it.ElapsedMS = time.Since(stepAt).Milliseconds()
		r.audit("AGENT_PLAN_STEP", user, fmt.Sprintf("plan=%s step=%s kind=%s ok=%v elapsed_ms=%d", p.ID, s.ID, s.Kind, it.OK, it.ElapsedMS))
		items = append(items, it)
	}

	rep := Verify(p, items)
	rep.Started = started
	rep.Finished = time.Now()
	rep.TimedOut = timedOut
	// 计划整体超时，没被执行的步骤在 Verify 里已经判 false；这里再显式标注，
	// 让读报告的人一眼分清"被闸门拦了"还是"时间不够没跑"。
	r.audit("AGENT_PLAN_RUN", user, fmt.Sprintf("plan=%s planner=%s steps=%d denied=%d passed=%v timedout=%v role=%s",
		p.ID, p.Planner, len(p.Steps), denied, rep.Passed, timedOut, role))
	return rep
}

// tokenFor 取该步的能力令牌：步骤单独指定优先，否则用默认令牌。
// 空白串一律视为"没有令牌"，避免把 " " 当成有效令牌递进执行器。
func (r *Runner) tokenFor(stepID, fallback string) string {
	if t, ok := r.Tokens[stepID]; ok {
		if tt := strings.TrimSpace(t); tt != "" {
			return tt
		}
	}
	return strings.TrimSpace(fallback)
}

func (r *Runner) audit(action, user, detail string) {
	if r.Audit != nil {
		r.Audit.Audit(action, user, detail)
	}
}
