// agent_shell_stats_test.go —— v5.5.28：状态接口暴露智能体 shell 执行计数。
//
// 只钉接口形状与"计数确实来自执行器"，不重复 internal/shell 里的计数语义测试。
package main

import (
	"testing"

	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

func TestStatusReportsAgentShellStats(t *testing.T) {
	old := agentShell
	agentShell = shell.New(nil, nil, "test")
	defer func() { agentShell = old }()

	payload := statusPayload()
	raw, ok := payload["agent_shell"]
	if !ok {
		t.Fatal("状态载荷缺少 agent_shell 字段")
	}
	stats, ok := raw.(shell.Stats)
	if !ok {
		t.Fatalf("agent_shell 类型应为 shell.Stats，实际 %T", raw)
	}
	if stats.Exec != 0 || stats.Timeout != 0 || stats.Detached != 0 || stats.InFlight != 0 {
		t.Fatalf("新建执行器计数应为零值，实际 %+v", stats)
	}
}
