// Package agent 提供"意图 → 计划 → 逐步授权执行 → 验证"的智能体驱动骨架。
//
// 三条设计原则：
//  1. 没有模型也能用：模板计划（TemplatePlanner）与手工计划（ManualPlanner）
//     不依赖任何推理后端，全部走内置检查器；
//  2. 计划只是纸面：每一步真正执行前仍要过六层闸门 + 能力令牌，
//     计划本身不能给自己授权；
//  3. 验证独立于执行：内置 Verifier 只看"每步是否成功、证据是否落地"，
//     不接受"模型说自己做完了"。
//
// 包内不 import 任何主程序代码，执行/检查/审计全部以接口注入，
// 因此可以单独 `go build ./internal/agent`，也能被裁剪档复用。
package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrUnknownCheck 计划引用了不存在的检查器。调用方可用 errors.Is 判定，
// 与"计划结构不合法"区分开（后者是写法问题，这个是名字对不上注册表）。
var ErrUnknownCheck = errors.New("计划引用了不存在的检查器")

// MaxSteps 单个计划的步骤上限。超过就拆计划，不允许一个计划包办全部运维。
const MaxSteps = 16

// 步骤类型。
const (
	KindShell = "shell" // 走受限 shell，必须带 intent 与 cap_token
	KindCheck = "check" // 走内置检查器（只读）
	KindNote  = "note"  // 只是说明/汇总，不执行任何动作
	KindTool  = "tool"  // v5.0 循环内的工具调用（由模型发起，走白名单 + 守门人）
)

// Step 计划中的一步。
type Step struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Title   string   `json:"title,omitempty"`
	Command string   `json:"command,omitempty"` // kind=shell
	Args    []string `json:"args,omitempty"`
	Intent  string   `json:"intent,omitempty"`
	Check   string   `json:"check,omitempty"`  // kind=check
	Expect  string   `json:"expect,omitempty"` // 期望结果的人类可读说明
}

// Plan 一份计划。Planner 字段记录它从哪来（manual/template/llm），
// 审计与复核时据此判断"这份计划是谁出的"。
type Plan struct {
	ID        string    `json:"id"`
	Goal      string    `json:"goal"`
	Planner   string    `json:"planner"`
	Steps     []Step    `json:"steps"`
	Warnings  []string  `json:"warnings,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// NewID 生成计划 ID（进程内随机，不含任何用户信息）。
func NewID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("plan-%d", time.Now().UnixNano())
	}
	return "plan-" + hex.EncodeToString(b)
}

// Validate 计划结构校验。校验失败即拒绝生成，不做"尽力修补"。
func (p *Plan) Validate() error {
	if strings.TrimSpace(p.Goal) == "" {
		return fmt.Errorf("计划缺少目标（goal）")
	}
	if len(p.Steps) == 0 {
		return fmt.Errorf("计划没有任何步骤")
	}
	if len(p.Steps) > MaxSteps {
		return fmt.Errorf("步骤数 %d 超过上限 %d，请拆成多个计划", len(p.Steps), MaxSteps)
	}
	seen := map[string]bool{}
	for i := range p.Steps {
		s := &p.Steps[i]
		if s.ID == "" {
			s.ID = fmt.Sprintf("s%d", i+1)
		}
		if seen[s.ID] {
			return fmt.Errorf("步骤 ID 重复: %s", s.ID)
		}
		seen[s.ID] = true
		switch s.Kind {
		case KindShell:
			if s.Command == "" {
				return fmt.Errorf("步骤 %s 是 shell 动作但没写 command", s.ID)
			}
			if strings.TrimSpace(s.Intent) == "" {
				return fmt.Errorf("步骤 %s 缺少意图声明（intent），不允许无声明执行", s.ID)
			}
		case KindCheck:
			if s.Check == "" {
				return fmt.Errorf("步骤 %s 是检查动作但没写 check 名称", s.ID)
			}
		case KindNote:
			// note 不执行任何动作，只要标题或期望说明不为空即可
		default:
			return fmt.Errorf("步骤 %s 的类型 %q 不合法（shell/check/note）", s.ID, s.Kind)
		}
	}
	return nil
}

// ValidateWithChecks 在 Validate 之上核验 check 步引用的检查器名称。
// known 为空表示调用方没有提供清单（保持旧行为，不额外限制）。
//
// 为什么要在生成阶段做：模型给出的 check 名是自由文本，写成 audit.chian
// 这种拼错的名字，Validate 只看得见"非空"，会一路放行到执行期才在
// 适配器里报"未知检查器"——报告里多一条失败步，人还得回头猜是模型幻觉
// 还是网关故障。OWASP LLM05:2025 要求把模型输出当下游不可信输入来校验，
// 检查器名属于"下游可执行符号"，就该在纸面阶段对照注册表核一遍。
func (p *Plan) ValidateWithChecks(known []string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if len(known) == 0 {
		return nil
	}
	set := make(map[string]bool, len(known))
	for _, k := range known {
		set[k] = true
	}
	for _, s := range p.Steps {
		if s.Kind != KindCheck {
			continue
		}
		if !set[s.Check] {
			return fmt.Errorf("%w：步骤 %s 引用了 %q（可用：%s）", ErrUnknownCheck, s.ID, s.Check, strings.Join(known, " "))
		}
	}
	return nil
}

// CheckSteps 返回计划里引用到的检查器名（去重、按出现顺序）。
// 调用方可以据此在生成响应里回报"这份计划会调哪些检查器"。
func (p *Plan) CheckSteps() []string {
	if p == nil {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(p.Steps))
	for _, s := range p.Steps {
		if s.Kind != KindCheck || seen[s.Check] {
			continue
		}
		seen[s.Check] = true
		out = append(out, s.Check)
	}
	return out
}

// Snapshot 取计划的一份浅拷贝，避免调用方改动运行中的计划。
func (p *Plan) Snapshot() *Plan {
	if p == nil {
		return nil
	}
	out := *p
	out.Steps = append([]Step(nil), p.Steps...)
	out.Warnings = append([]string(nil), p.Warnings...)
	return &out
}
