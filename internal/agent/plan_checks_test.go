package agent

// plan_checks_test.go —— v5.5.25：check 步引用的检查器名要在纸面阶段核对。
//
// 背景：Validate 只要求 check 字段非空，模型写出 audit.chian 这类不存在的
// 名字会一路放行，到执行期才在适配器里才报"未知检查器"——报告里多一条
// 失败步，人还得猜是模型幻觉还是网关故障。

import (
	"strings"
	"testing"
)

var knownForTest = []string{"platform.resources", "modules.state", "audit.chain"}

func TestPlanChecksUnknownRejected(t *testing.T) {
	p := &Plan{Goal: "查审计", Steps: []Step{
		{ID: "s1", Kind: KindCheck, Check: "audit.chain"},
		{ID: "s2", Kind: KindCheck, Check: "audit.chian"}, // 拼错
	}}
	// 旧口径（不看注册表）确实放行——这是被补的洞，不是顺手改语义。
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate 只看非空，不该拒: %v", err)
	}
	err := p.ValidateWithChecks(knownForTest)
	if err == nil || !strings.Contains(err.Error(), "audit.chian") {
		t.Fatalf("不存在的检查器应被点名拒绝，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "platform.resources") {
		t.Fatalf("拒绝信息应列出可用检查器，实际: %v", err)
	}
}

func TestPlanChecksKnownAccepted(t *testing.T) {
	p := &Plan{Goal: "每日巡检", Steps: []Step{
		{ID: "s1", Kind: KindCheck, Check: "platform.resources"},
		{ID: "s2", Kind: KindCheck, Check: "modules.state"},
		{ID: "s3", Kind: KindShell, Command: "help", Intent: "确认命令"},
		{ID: "s4", Kind: KindNote, Expect: "汇总"},
	}}
	if err := p.ValidateWithChecks(knownForTest); err != nil {
		t.Fatalf("全部检查器都存在，应通过: %v", err)
	}
	if got := strings.Join(p.CheckSteps(), ","); got != "platform.resources,modules.state" {
		t.Fatalf("CheckSteps 应为去重出现序，实际 %q", got)
	}
}

func TestPlanChecksEmptyListKeepsLegacy(t *testing.T) {
	p := &Plan{Goal: "自定义", Steps: []Step{
		{ID: "s1", Kind: KindCheck, Check: "some.future.check"},
	}}
	// 没提供注册表 = 不额外限制（裁剪档/第三方复用不会被绑死）。
	if err := p.ValidateWithChecks(nil); err != nil {
		t.Fatalf("未提供清单时不应额外拒: %v", err)
	}
}

func TestLLMPlannerPromptListsChecksAndRejectsUnknown(t *testing.T) {
	var promptSeen string
	l := LLMPlanner{Checks: knownForTest, Generate: func(p string) (string, error) {
		promptSeen = p
		return `{"steps":[{"kind":"check","check":"audit.chian","title":"查审计"}]}`, nil
	}}
	_, err := l.Plan("查审计链", Request{})
	if err == nil || !strings.Contains(err.Error(), "不存在的检查器") {
		t.Fatalf("模型幻觉出的检查器名应被拒，实际: %v", err)
	}
	if !strings.Contains(promptSeen, "audit.chain") || !strings.Contains(promptSeen, "只能取") {
		t.Fatalf("提示词应把可用检查器列给模型，实际: %s", promptSeen)
	}
}

func TestLLMPlannerAcceptsKnownCheck(t *testing.T) {
	l := LLMPlanner{Checks: knownForTest, Generate: func(string) (string, error) {
		return `{"steps":[{"kind":"check","check":"audit.chain","title":"查审计"}]}`, nil
	}}
	// 用模板式目标，注意 Plan 的 goal 来自调用方
	p, err := l.Plan("查审计链", Request{})
	if err != nil {
		t.Fatalf("合法检查器应通过: %v", err)
	}
	if p.Planner != "llm" || len(p.Steps) != 1 || p.Steps[0].Check != "audit.chain" {
		t.Fatalf("计划内容不对: %+v", p)
	}
}
