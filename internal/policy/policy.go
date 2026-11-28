package policy

// policy.go —— v5.0 统一策略决策入口。
//
// 背景：TSG 的授权散在五层——IP/身份基线、租户角色矩阵、守门人动作策略、
// 能力令牌、命令信任级。每层都合理，但没有一条统一的决策链：
//   - 出问题时要翻五份日志才知道是哪层拒的；
//   - 新加一层要改所有调用点；
//   - 审计里的 reason 是自由文本，没法聚合统计。
//
// 本包不做"再发明一套策略"，只做三件事：
//   1. 把各层的判定结果统一成 Decision{Allow/NeedConfirm/Deny, Layer, Code, Reason}；
//   2. Engine 按注册顺序执行，deny 短路、confirm 记录、allow 继续，并保留 trail；
//   3. Code 是稳定枚举，审计可以按 code 聚合，不再依赖中文原因串。
//
// 各层仍然是原来的实现（由主程序注入），本包只负责编排与口径。

import (
	"fmt"
	"strings"
)

// Action 决策对象类型。
type Action string

const (
	ActionHTTP  Action = "http"
	ActionTool  Action = "tool"
	ActionShell Action = "shell"
)

// Verdict 三态判定。
type Verdict int

const (
	Allow Verdict = iota
	NeedConfirm
	Deny
)

func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case NeedConfirm:
		return "confirm"
	default:
		return "deny"
	}
}

// 稳定原因码。新增层时必须复用这些码或在此登记，禁止在调用点随手写字符串。
const (
	CodeAllow           = "allow"
	CodeRoleDenied      = "role_denied"
	CodeWriteDenied     = "write_denied"
	CodeGatekeeperDeny  = "gatekeeper_deny"
	CodeConfirmRequired = "confirm_required"
	CodeCapTokenInvalid = "cap_token_invalid"
	CodeTrustTooLow     = "trust_too_low"
	CodeUnknownAction   = "unknown_action"
	CodeStageError      = "stage_error"
)

// Input 一次决策的输入。字段保持最小：只放各层真正需要的。
type Input struct {
	Action   Action
	Role     string
	Method   string
	Path     string
	Tool     string
	Command  string
	Intent   string
	CapToken string
	Extra    map[string]string
}

// Decision 统一决策结果。
type Decision struct {
	Verdict Verdict     `json:"verdict"`
	Layer   string      `json:"layer"`
	Code    string      `json:"code"`
	Reason  string      `json:"reason,omitempty"`
	Trail   []TrailItem `json:"trail,omitempty"`
}

// TrailItem 单层判定留痕。
type TrailItem struct {
	Layer   string  `json:"layer"`
	Verdict Verdict `json:"verdict"`
	Code    string  `json:"code"`
	Reason  string  `json:"reason,omitempty"`
	MS      int64   `json:"ms,omitempty"`
}

// Allowed 便捷判定。
func (d Decision) Allowed() bool { return d.Verdict == Allow }

// String 审计友好的单行摘要。
func (d Decision) String() string {
	parts := []string{fmt.Sprintf("verdict=%s layer=%s code=%s", d.Verdict, d.Layer, d.Code)}
	if d.Reason != "" {
		parts = append(parts, "reason="+strings.ReplaceAll(d.Reason, "\n", " "))
	}
	return strings.Join(parts, " ")
}

// StageFn 单层判定函数。返回 nil 表示该层不适用（例如 HTTP 请求不走 shell 信任级）。
type StageFn func(Input) *Decision

// Stage 具名层。
type Stage struct {
	Name string
	Fn   StageFn
}

// Engine 决策引擎。零值不可用，必须 New。
type Engine struct {
	stages []Stage
}

func New(stages ...Stage) *Engine {
	e := &Engine{}
	for _, s := range stages {
		if s.Fn != nil {
			e.stages = append(e.stages, s)
		}
	}
	return e
}

// Stages 返回层名，供启动日志与文档核对。
func (e *Engine) Stages() []string {
	out := make([]string, 0, len(e.stages))
	for _, s := range e.stages {
		out = append(out, s.Name)
	}
	return out
}

// Decide 执行全部层。
//   - 任一 Deny：立即短路，返回该层结论；
//   - 任一 NeedConfirm：记录，继续跑后面的层（后面的 Deny 仍然可以否决）；
//   - 全部 Allow：若中间有 confirm，最终返回 confirm。
func (e *Engine) Decide(in Input) Decision {
	d := Decision{Verdict: Allow, Layer: "none", Code: CodeAllow}
	if e == nil || len(e.stages) == 0 {
		d.Code = CodeUnknownAction
		d.Reason = "未注册任何策略层"
		return d
	}
	var confirm *Decision
	for _, s := range e.stages {
		dec := s.Fn(in)
		if dec == nil {
			continue
		}
		item := TrailItem{Layer: s.Name, Verdict: dec.Verdict, Code: dec.Code, Reason: dec.Reason}
		d.Trail = append(d.Trail, item)
		switch dec.Verdict {
		case Deny:
			d.Verdict = Deny
			d.Layer = s.Name
			d.Code = dec.Code
			d.Reason = dec.Reason
			return d
		case NeedConfirm:
			if confirm == nil {
				cp := *dec
				if cp.Layer == "" {
					cp.Layer = s.Name
				}
				confirm = &cp
			}
		}
	}
	if confirm != nil {
		d.Verdict = NeedConfirm
		d.Layer = confirm.Layer
		d.Code = confirm.Code
		d.Reason = confirm.Reason
	}
	return d
}
