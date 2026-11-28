package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

type scriptedChat struct {
	mu      sync.Mutex
	replies []ChatReply
	calls   int
	seen    [][]Message
}

func (c *scriptedChat) Chat(ctx context.Context, msgs []Message, tools []ToolDef, maxTokens int) (ChatReply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, append([]Message(nil), msgs...))
	i := c.calls
	c.calls++
	if i >= len(c.replies) {
		return ChatReply{Content: "no more scripted replies"}, nil
	}
	return c.replies[i], nil
}

type fakeTools struct {
	allowed map[string]bool
	run     []string
}

func (f *fakeTools) Allowed(name string) bool { return f.allowed[name] }
func (f *fakeTools) Run(ctx context.Context, name string, args json.RawMessage) (string, error) {
	f.run = append(f.run, name)
	return `{"ok":true,"tool":"` + name + `"}`, nil
}
func (f *fakeTools) Defs() []ToolDef {
	return []ToolDef{{Name: "tars_status", Description: "状态"}, {Name: "tars_time", Description: "时间"}}
}

type memStore struct {
	plan *Plan
	prog *Progress
}

func (m *memStore) Save(p *Plan, prog *Progress) error {
	cp := *prog
	m.plan, m.prog = p.Snapshot(), &cp
	return nil
}
func (m *memStore) Load(id string) (*Plan, *Progress, error) {
	if m.plan == nil || m.plan.ID != id {
		return nil, nil, nil
	}
	cp := *m.prog
	return m.plan, &cp, nil
}

func TestLoopToolRoundTrip(t *testing.T) {
	chat := &scriptedChat{replies: []ChatReply{
		{ToolCalls: []ToolCall{{ID: "c1", Name: "tars_status", Arguments: `{}`}}, PromptTokens: 10, CompletionTokens: 5},
		{Content: "状态正常，内存 3GB。", PromptTokens: 20, CompletionTokens: 8},
	}}
	tl := &fakeTools{allowed: map[string]bool{"tars_status": true}}
	st := &memStore{}
	l := &Loop{Chat: chat, Tools: tl, Store: st, Budget: DefaultBudget()}
	p := &Plan{ID: "plan-test1", Goal: "查看网关状态", Planner: "test"}
	res := l.Run(context.Background(), p, nil)

	if !res.Passed || res.Turns != 2 || res.ToolCalls != 1 {
		t.Fatalf("unexpected result: passed=%v turns=%d tools=%d reason=%s", res.Passed, res.Turns, res.ToolCalls, res.Reason)
	}
	if len(tl.run) != 1 || tl.run[0] != "tars_status" {
		t.Fatalf("tool not executed: %v", tl.run)
	}
	// 第二次调用必须看到工具观察（回灌生效）
	last := chat.seen[len(chat.seen)-1]
	found := false
	for _, m := range last {
		if strings.Contains(m.Content, "<untrusted_tool_result") && strings.Contains(m.Content, "tars_status") {
			found = true
		}
	}
	if !found {
		t.Fatalf("tool result not fed back: %#v", last)
	}
	if st.prog == nil || !st.prog.Done || st.prog.Answer == "" {
		t.Fatalf("checkpoint not saved: %#v", st.prog)
	}
}

func TestLoopDeniesUnknownTool(t *testing.T) {
	chat := &scriptedChat{replies: []ChatReply{
		{ToolCalls: []ToolCall{{ID: "c1", Name: "tars_config_set", Arguments: `{}`}}},
		{Content: "被拒绝后改用只读信息。"},
	}}
	tl := &fakeTools{allowed: map[string]bool{"tars_status": true}}
	l := &Loop{Chat: chat, Tools: tl, Budget: DefaultBudget()}
	p := &Plan{ID: "plan-test2", Goal: "改配置", Planner: "test"}
	res := l.Run(context.Background(), p, nil)
	if res.Denied != 1 {
		t.Fatalf("expected 1 denial, got %d", res.Denied)
	}
	if len(tl.run) != 0 {
		t.Fatalf("denied tool must not run: %v", tl.run)
	}
	if !res.Passed {
		t.Fatalf("loop should continue after denial: %s", res.Reason)
	}
}

func TestLoopTurnBudget(t *testing.T) {
	chat := &scriptedChat{replies: []ChatReply{
		{ToolCalls: []ToolCall{{ID: "c1", Name: "tars_status", Arguments: `{}`}}},
		{ToolCalls: []ToolCall{{ID: "c2", Name: "tars_status", Arguments: `{}`}}},
	}}
	tl := &fakeTools{allowed: map[string]bool{"tars_status": true}}
	b := DefaultBudget()
	b.MaxTurns = 2
	l := &Loop{Chat: chat, Tools: tl, Budget: b}
	p := &Plan{ID: "plan-test3", Goal: "永远查状态", Planner: "test"}
	res := l.Run(context.Background(), p, nil)
	if res.Passed {
		t.Fatal("expected budget stop, got pass")
	}
	if res.Reason != "轮次上限" {
		t.Fatalf("reason=%q", res.Reason)
	}
	if res.Turns != 2 {
		t.Fatalf("turns=%d", res.Turns)
	}
}

func TestLoopResumeDone(t *testing.T) {
	st := &memStore{plan: &Plan{ID: "plan-done", Goal: "x", Planner: "test"}, prog: &Progress{
		PlanID: "plan-done", Turns: 2, Done: true, Answer: "完成", UpdatedAt: time.Now(),
	}}
	l := &Loop{Chat: &scriptedChat{}, Store: st, Budget: DefaultBudget()}
	res, err := l.Resume(context.Background(), "plan-done")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed || res.Answer != "完成" || res.Turns != 2 {
		t.Fatalf("resume result: %#v", res)
	}
}

func TestTruncateBytesKeepsUTF8(t *testing.T) {
	s := strings.Repeat("中", 10)
	out := truncateBytes(s, 4)
	if !strings.HasSuffix(out, "[truncated]") {
		t.Fatalf("not truncated: %q", out)
	}
	for _, r := range out {
		if r != '…' && r != '[' && r != 't' && r != 'r' && r != 'u' && r != 'n' && r != 'c' && r != 'a' && r != 'd' && r != ']' && r != '\n' {
			if r == '\uFFFD' {
				t.Fatalf("broken utf8: %q", out)
			}
		}
	}
}
