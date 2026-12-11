package main

import (
	"strings"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/core/audit"
)

// 通道顺序是约定：文本先落、内存次之、链再次、syslog、SSE 最后。
// 顺序变了"文件里有、链里没有"的窗口就会变大，排查时判断断点会变难。
func TestAuditSinkOrder(t *testing.T) {
	got := strings.Join(auditSinkNames(), ",")
	want := "filelog,memlog,chain,syslog,sse"
	if got != want {
		t.Fatalf("审计通道顺序 = %q，想要 %q", got, want)
	}
}

// 文本行格式必须与 v5.5.79 及之前逐字符一致（前端解析、历史日志检索都按这个格式）。
func TestAuditEventTextFormat(t *testing.T) {
	e := audit.Event{
		Action:     "ACCESS_DENIED",
		Actor:      "alice",
		Detail:     "path=/api/x",
		SafeAction: "ACCESS_DENIED",
		SafeActor:  "alice",
		SafeDetail: "path=/api/x",
		Time:       time.Date(2026, 1, 2, 3, 4, 5, 0, time.Local),
	}
	got := auditEventText(e)
	want := "[2026-01-02 03:04:05] ACTION=ACCESS_DENIED USER=alice IP=- DETAIL=path=/api/x"
	if got != want {
		t.Fatalf("文本行格式漂移：\n got=%q\nwant=%q", got, want)
	}
}

// 未预清洗时退回现场清洗，保证任何调用路径都不会把原值直接写到展示通道。
func TestAuditEventTextFallsBackToSanitize(t *testing.T) {
	e := audit.Event{
		Action: "A\nB",
		Actor:  "u",
		Detail: "d",
		Time:   time.Now(),
	}
	got := auditEventText(e)
	if strings.Contains(got, "\n") {
		t.Fatalf("文本行含裸换行，可被伪造：%q", got)
	}
}

// 单通道 panic 不能吃掉后面的通道（这里直接在真实 fanout 上验证隔离生效）。
func TestAuditFanoutSurvivesPanic(t *testing.T) {
	resetConfigForTest(t)
	cfgMu.Lock()
	cfg.Security.AuditLogEnabled = true // 不依赖测试顺序里的默认值
	cfgMu.Unlock()

	saved := auditFanout
	defer func() { auditFanout = saved }()

	var after int
	auditFanout = audit.NewFanout([]audit.Sink{
		audit.SinkFunc{N: "boom", F: func(audit.Event) { panic("sink 坏了") }},
		audit.SinkFunc{N: "after", F: func(audit.Event) { after++ }},
	}, func(string, any) {})

	auditLog("TEST_EVENT", "system", "probe")

	if after != 1 {
		t.Fatalf("panic 之后的通道没有执行：after=%d", after)
	}
}
