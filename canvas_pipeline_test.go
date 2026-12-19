package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func enableCollabForCanvasTest(t *testing.T) {
	t.Helper()
	dir := os.Getenv("TSG_APP_DIR")
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(collabPolicyFile{Enabled: true, MaxSessions: 1, MaxPages: 2, SessionTTLMinutes: 5})
	if err := os.WriteFile(filepath.Join(dir, "state", "collab-policy.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	collabBusOnce = sync.Once{}
	collabBusVal = nil
}

func resetCanvasScheduleState(t *testing.T) {
	t.Helper()
	canvasSchedMu.Lock()
	oldState := canvasSchedState
	oldRunning := canvasSchedRunning
	oldLoaded := canvasSchedLoaded
	canvasSchedState = map[string]canvasScheduleEntry{}
	canvasSchedRunning = map[string]bool{}
	canvasSchedLoaded = true
	canvasSchedMu.Unlock()
	t.Cleanup(func() {
		canvasSchedMu.Lock()
		canvasSchedState = oldState
		canvasSchedRunning = oldRunning
		canvasSchedLoaded = oldLoaded
		canvasSchedMu.Unlock()
	})
}

func TestCanvasModulePipelineRunsTool(t *testing.T) {
	setupKeypointCanvasTest(t)
	flow := CanvasFlow{
		ID: "flow-mod", Name: "模块流水线", Persona: "general",
		Nodes: []CanvasNode{
			{ID: "start", Type: "trigger", Label: "开始"},
			{ID: "sec", Type: "keypoint", Keypoint: "security.inbound"},
			{ID: "time", Type: "module", Label: "读取时间", Module: "builtinTools", Action: "time"},
		},
		Edges: []CanvasEdge{{From: "start", To: "sec"}, {From: "sec", To: "time"}},
	}
	compiled, valid := compileCanvasFlow(flow, "测试模块节点", "", "")
	if !valid.OK {
		t.Fatalf("模块流水线应通过校验: %v", valid.Errors)
	}
	if len(compiled.Stages) != 1 || compiled.Stages[0].Type != "module" || compiled.Stages[0].Action != "time" {
		t.Fatalf("编译阶段异常: %+v", compiled.Stages)
	}
	out := runCanvasCompiled(context.TODO(), Identity{Name: "tester", Role: "admin", Tenant: tenantDefault}, compiled,
		canvasRunRequest{CanvasID: flow.ID, Goal: "现在几点", TimeoutSec: 20})
	if out.StageError != "" {
		t.Fatalf("模块阶段执行失败: %s", out.StageError)
	}
	if len(out.Stages) != 1 || out.Stages[0].Status != "ok" || !strings.Contains(out.Stages[0].Output, "datetime") {
		t.Fatalf("模块阶段输出异常: %+v", out.Stages)
	}
	if out.Result != nil {
		t.Fatal("只有模块节点时不应额外跑默认智能体")
	}
	if !strings.Contains(out.Output, "datetime") {
		t.Fatalf("流水线最终输出缺失: %q", out.Output)
	}

	// 未知模块动作与缺少技能必须被校验拒绝
	bad := CanvasFlow{ID: "bad", Name: "非法", Persona: "general", Nodes: []CanvasNode{
		{ID: "start", Type: "trigger"},
		{ID: "m", Type: "module", Module: "nope", Action: "x"},
		{ID: "c", Type: "collab", RemoteAgent: "not-an-agent", Skill: ""},
	}, Edges: []CanvasEdge{{From: "start", To: "m"}}}
	if v := validateCanvasFlow(bad); v.OK {
		t.Fatal("未知模块动作与非法跨端节点应被校验拒绝")
	}
}

func TestCanvasCollabStageViaGatewayBroker(t *testing.T) {
	setupKeypointCanvasTest(t)
	enableCollabForCanvasTest(t)
	bus, err := getCollabBus()
	if err != nil {
		t.Fatalf("初始化协作总线失败: %v", err)
	}
	if _, _, err := bus.EnrollRemoteClient("laptop:writer", "笔记本", []string{"draft"}, time.Hour, false); err != nil {
		t.Fatalf("登记远端客户端失败: %v", err)
	}
	flow := CanvasFlow{
		ID: "flow-cross", Name: "跨端流水线", Persona: "general",
		Nodes: []CanvasNode{
			{ID: "start", Type: "trigger"},
			{ID: "sec", Type: "keypoint", Keypoint: "security.inbound"},
			{ID: "remote", Type: "collab", Label: "跨端写作", RemoteAgent: "laptop:writer", Skill: "draft",
				Input: "请写：{{goal}}", Config: map[string]string{"waitSeconds": "3"}},
		},
		Edges: []CanvasEdge{{From: "start", To: "sec"}, {From: "sec", To: "remote"}},
	}
	compiled, valid := compileCanvasFlow(flow, "总结今天的进展", "", "")
	if !valid.OK {
		t.Fatalf("跨端画布校验失败: %v", valid.Errors)
	}
	if len(compiled.Stages) != 1 || compiled.Stages[0].Type != "collab" || compiled.Stages[0].RemoteAgent != "laptop:writer" {
		t.Fatalf("跨端阶段编译异常: %+v", compiled.Stages)
	}
	done := make(chan canvasRunOutcome, 1)
	go func() {
		done <- runCanvasCompiled(context.TODO(), Identity{Name: "tester", Role: "admin", Tenant: tenantDefault}, compiled,
			canvasRunRequest{CanvasID: flow.ID, Goal: "总结今天的进展", TimeoutSec: 20})
	}()
	var claimedID, payload string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tk, cerr := bus.ClaimRemoteTask("laptop:writer", "")
		if cerr != nil {
			t.Fatalf("领取失败: %v", cerr)
		}
		if tk != nil {
			claimedID, payload = tk.ID, tk.Payload
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if claimedID == "" {
		t.Fatal("跨端任务未在等待窗口内入队")
	}
	if !strings.Contains(payload, "请写：总结今天的进展") {
		t.Fatalf("跨端任务负载应包含渲染后的输入模板: %q", payload)
	}
	if _, err := bus.CompleteRemoteTask("laptop:writer", claimedID, "completed", "跨端结果：已经写好", ""); err != nil {
		t.Fatalf("回传跨端结果失败: %v", err)
	}
	var out canvasRunOutcome
	select {
	case out = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("画布等待跨端结果超时")
	}
	if out.StageError != "" {
		t.Fatalf("跨端阶段应成功: %s", out.StageError)
	}
	if len(out.Stages) != 1 || out.Stages[0].TaskID != claimedID || out.Stages[0].Output != "跨端结果：已经写好" {
		t.Fatalf("跨端阶段结果异常: %+v", out.Stages)
	}
	if out.Output != "跨端结果：已经写好" {
		t.Fatalf("流水线最终输出异常: %q", out.Output)
	}
}

func TestCanvasCronAndScheduleValidation(t *testing.T) {
	utc := time.UTC
	spec, err := parseCanvasCron5("0 9 * * 1-5")
	if err != nil {
		t.Fatalf("合法 cron 不应报错: %v", err)
	}
	sat := time.Date(2026, 12, 19, 10, 30, 0, 0, utc)
	next, err := spec.next(sat, utc)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 21, 9, 0, 0, 0, utc)
	if !next.Equal(want) {
		t.Fatalf("工作日 9 点应从周六跳到周一 9 点，实得 %s", next)
	}
	if _, err := parseCanvasCron5("* * *"); err == nil {
		t.Fatal("字段不足的 cron 必须拒绝")
	}
	if _, err := parseCanvasCron5("61 * * * *"); err == nil {
		t.Fatal("分钟越界的 cron 必须拒绝")
	}
	nextInt, err := canvasScheduleNext(&CanvasSchedule{Mode: "interval", IntervalMinutes: 15}, sat)
	if err != nil || !nextInt.Equal(sat.Add(15*time.Minute)) {
		t.Fatalf("interval 下一次触发时间错误: %s %v", nextInt, err)
	}
	if _, err := canvasScheduleNext(&CanvasSchedule{Mode: "cron", Cron: "bad"}, sat); err == nil {
		t.Fatal("非法 cron 应报错")
	}
	// Windows 无系统 zoneinfo，必须靠 time/tzdata 内嵌时区库；这条断言在 Windows 上会拦截误删。
	loc, err := canvasScheduleLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("IANA 时区 Asia/Shanghai 应可加载: %v", err)
	}
	if _, off := time.Date(2026, 12, 19, 9, 0, 0, 0, loc).Zone(); off != 8*3600 {
		t.Fatalf("Asia/Shanghai 偏移应为 +08:00，实得 %d 秒", off)
	}
	bad := CanvasFlow{ID: "f", Name: "定时测试", Persona: "general", Nodes: []CanvasNode{{ID: "start", Type: "trigger"}},
		Edges: []CanvasEdge{}, Schedule: &CanvasSchedule{Enabled: true, Mode: "cron", Cron: "0 9 * * *"}}
	bad.Nodes = append(bad.Nodes, CanvasNode{ID: "m", Type: "module", Module: "builtinTools", Action: "time"})
	bad.Edges = append(bad.Edges, CanvasEdge{From: "start", To: "m"})
	if v := validateCanvasFlow(bad); v.OK {
		t.Fatal("启用定时但缺少 goal 必须校验失败")
	}
	bad.Schedule.Goal = "巡检"
	if v := validateCanvasFlow(bad); !v.OK {
		t.Fatalf("补齐 goal 后应通过: %v", v.Errors)
	}
}

func TestCanvasScheduleSaveAndTickRunsModuleFlow(t *testing.T) {
	setupKeypointCanvasTest(t)
	resetCanvasScheduleState(t)
	flow := CanvasFlow{
		ID: "flow-sched", Name: "定时巡检", Persona: "general",
		Nodes: []CanvasNode{
			{ID: "start", Type: "trigger"},
			{ID: "sec", Type: "keypoint", Keypoint: "security.inbound"},
			{ID: "time", Type: "module", Label: "读取时间", Module: "builtinTools", Action: "time"},
		},
		Edges:    []CanvasEdge{{From: "start", To: "sec"}, {From: "sec", To: "time"}},
		Schedule: &CanvasSchedule{Enabled: true, Mode: "interval", IntervalMinutes: 5, Goal: "检查网关状态并记录", Timezone: "UTC"},
	}
	b, _ := json.Marshal(flow)
	req := httptest.NewRequest(http.MethodPost, "/api/admin/canvas", strings.NewReader(string(b)))
	rec := httptest.NewRecorder()
	handleCanvas(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"intervalMinutes":5`) {
		t.Fatalf("保存带定时的画布失败: %d %s", rec.Code, rec.Body.String())
	}
	// 元数据里应能看到模块动作、插件列表与调度状态
	getReq := httptest.NewRequest(http.MethodGet, "/api/admin/canvas", nil)
	getRec := httptest.NewRecorder()
	handleCanvas(getRec, getReq)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), `"modules"`) || !strings.Contains(getRec.Body.String(), `"scheduleStatus"`) {
		t.Fatalf("画布元数据缺少模块/调度信息: %s", getRec.Body.String())
	}

	ctx, cancel := context.WithTimeout(context.TODO(), 5*time.Second)
	defer cancel()
	now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	canvasScheduleTick(ctx, now)
	status := canvasScheduleStatus()["flow-sched"]
	if !status.NextRunAt.Equal(now.Add(5 * time.Minute)) {
		t.Fatalf("首轮 tick 应只安排下一次触发: %+v", status)
	}
	canvasScheduleTick(ctx, now.Add(6*time.Minute))
	deadline := time.Now().Add(3 * time.Second)
	for {
		st := canvasScheduleStatus()["flow-sched"]
		if st.LastStatus == "ok" && !st.LastRunAt.IsZero() {
			if st.LastDurationMs < 0 || st.LastError != "" {
				t.Fatalf("定时执行状态异常: %+v", st)
			}
			break
		}
		if st.LastStatus == "failed" {
			t.Fatalf("定时执行失败: %+v", st)
		}
		if time.Now().After(deadline) {
			t.Fatalf("定时任务未在预期时间完成: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
