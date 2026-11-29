package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// v5.1：智能体循环里工具执行跑在独立 goroutine，panic 不会被 HTTP 中间件接住。
// executeToolAs 必须自己兜底，否则一个写坏的第三方工具能直接带走整个网关。
func TestExecuteToolAsRecoversPanic(t *testing.T) {
	initTools()
	tools["panic_probe"] = Tool{
		Name:        "panic_probe",
		Description: "test only",
		InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		Handler: func(map[string]interface{}) (interface{}, error) {
			panic("boom from tool")
		},
	}
	defer delete(tools, "panic_probe")

	id := Identity{Name: "tester", Role: "admin", Tenant: "*", Global: true}
	out, err := executeToolAs(id, "panic_probe", map[string]interface{}{})
	if err == nil {
		t.Fatalf("want error, got out=%v", out)
	}
	if !strings.Contains(err.Error(), "工具执行异常") {
		t.Fatalf("err=%v, want recovered panic message", err)
	}
}

// 结果必须走 channel 回传：ctx 超时后 goroutine 仍会写回，不能和数据竞争。
func TestLoopToolAdapterTimeoutDoesNotRace(t *testing.T) {
	initTools()
	called := make(chan struct{})
	tools["slow_probe"] = Tool{
		Name:        "slow_probe",
		Description: "test only",
		InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		Handler: func(map[string]interface{}) (interface{}, error) {
			close(called)
			ctx, cancel := context.WithTimeout(context.Background(), 0)
			defer cancel()
			<-ctx.Done()
			return "done", nil
		},
	}
	defer delete(tools, "slow_probe")

	id := Identity{Name: "tester", Role: "admin", Tenant: "*", Global: true}
	a := &loopToolAdapter{id: id, allowed: map[string]bool{"slow_probe": true}, names: []string{"slow_probe"}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Run(ctx, "slow_probe", json.RawMessage(`{}`)); err == nil {
		t.Fatal("want ctx error")
	}
	// 等后台 goroutine 至少进到 Handler，再删 map，避免测试收尾时与它抢读 tools。
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("后台工具未启动")
	}
}
