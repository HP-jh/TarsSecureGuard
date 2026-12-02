package agent

// plan_elapsed_test.go —— v5.5.25：每步墙钟耗时进报告。
//
// 计划级上限到点后，剩余步骤整体标"未执行"，可"到底是哪一步吃掉了预算"
// 以前查不出来：报告里只有整份计划的 started/finished，审计行也只有 ok。
// 60 秒预算被 3 个检查器吃掉时，人只能靠猜。这里钉住三条：
// 真跑过的步骤记到耗时、被超时跳过的步骤为 0、审计行带 elapsed_ms。

import (
	"strings"
	"testing"
	"time"
)

// auditRec 记录审计行的动作与细节，用来核 elapsed_ms 是否落进证据链。
type auditRec struct{ lines []string }

func (a *auditRec) Audit(action, user, detail string) {
	a.lines = append(a.lines, action+" "+detail)
}

func TestPlanStepElapsedRecorded(t *testing.T) {
	aud := &auditRec{}
	r := &Runner{Exec: &slowExec{delay: 15 * time.Millisecond}, Audit: aud}
	p := &Plan{ID: "p-elapsed", Goal: "看耗时", Steps: []Step{
		{ID: "s1", Kind: KindShell, Command: "kb.list", Intent: "列出知识库"},
		{ID: "s2", Kind: KindNote, Title: "汇总", Expect: "一句话"},
	}}
	rep := r.Run(p, "alice", "viewer", "tok-elapsed")
	if !rep.Passed {
		t.Fatalf("正常计划应通过，得到 %+v", rep.Items)
	}
	if len(rep.Items) != 2 {
		t.Fatalf("步骤数应为 2，得到 %d", len(rep.Items))
	}
	if rep.Items[0].ElapsedMS < 8 {
		t.Fatalf("跑过 15ms 的 shell 步应记到至少 8ms，得到 %dms", rep.Items[0].ElapsedMS)
	}
	total := rep.Finished.Sub(rep.Started).Milliseconds()
	if rep.Items[0].ElapsedMS > total+1 {
		t.Fatalf("单步耗时 %dms 不应超过整份计划墙钟 %dms", rep.Items[0].ElapsedMS, total)
	}
	found := false
	for _, l := range aud.lines {
		if strings.Contains(l, "AGENT_PLAN_STEP") && strings.Contains(l, "elapsed_ms=") {
			found = true
		}
	}
	if !found {
		t.Fatalf("步骤审计行应带 elapsed_ms，实际：%v", aud.lines)
	}
}

func TestPlanElapsedZeroForSkipped(t *testing.T) {
	r := &Runner{
		Checks:      &slowCheck{delay: 6 * time.Millisecond},
		Audit:       &fakeAudit{},
		MaxDuration: 2 * time.Millisecond,
	}
	p := &Plan{ID: "p-skip", Goal: "超时", Steps: []Step{
		{ID: "c1", Kind: KindCheck, Check: "platform.resources"},
		{ID: "c2", Kind: KindCheck, Check: "modules.state"},
		{ID: "c3", Kind: KindCheck, Check: "guards.state"},
	}}
	rep := r.Run(p, "alice", "viewer", "")
	if !rep.TimedOut {
		t.Fatal("预算 2ms、单步 6ms，应判定计划超时")
	}
	if !rep.Items[0].OK || rep.Items[0].ElapsedMS < 3 {
		t.Fatalf("第一个检查步真跑过，应 ok 且记到耗时，得到 ok=%v elapsed=%dms",
			rep.Items[0].OK, rep.Items[0].ElapsedMS)
	}
	for _, it := range rep.Items[1:] {
		if it.ElapsedMS != 0 {
			t.Fatalf("被超时跳过的步骤 %s 耗时应为 0，得到 %dms", it.StepID, it.ElapsedMS)
		}
		if it.Layer != PlanTimeoutLayer {
			t.Fatalf("被跳过的步骤 %s 应标 %s，得到 %q", it.StepID, PlanTimeoutLayer, it.Layer)
		}
	}
}
