package main

// v5.7.0 思维导图根包测试：HTTP CRUD、异步运行、A/B 选择、模块沉淀、只读工具与 Shell 接入。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mindmap"
	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

func setupMindmapTest(t *testing.T) {
	t.Helper()
	setupKeypointCanvasTest(t)
	modMu.Lock()
	oldMM := modStates["mindmap"]
	modStates["mindmap"] = true
	modMu.Unlock()
	t.Cleanup(func() {
		modMu.Lock()
		modStates["mindmap"] = oldMM
		modMu.Unlock()
	})
}

func mindmapTestReq(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-API-Key", m1TestKey)
	r.RemoteAddr = "127.0.0.1:43210"
	return r
}

func TestAgentMindmapHTTPLifecycle(t *testing.T) {
	setupMindmapTest(t)
	// 创建故事模板
	w := httptest.NewRecorder()
	handleMindmapCollection(w, mindmapTestReq(http.MethodPost, "/api/mindmaps", `{"name":"测试导图","template":"story","positioning":"测试项目定位"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("创建导图失败: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		Document mindmap.Document `json:"document"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.Document.ID == "" {
		t.Fatalf("解析创建响应失败: %v %s", err, w.Body.String())
	}
	id := created.Document.ID
	p := "/api/mindmaps/" + id

	// 列表与快照
	w = httptest.NewRecorder()
	handleMindmapCollection(w, mindmapTestReq(http.MethodGet, "/api/mindmaps", ""))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), id) {
		t.Fatalf("列表应包含导图: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	handleMindmapDoc(w, mindmapTestReq(http.MethodGet, p, ""), id)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"layers"`) {
		t.Fatalf("快照读取失败: %d %s", w.Code, w.Body.String())
	}

	// 未鉴权读取应 401
	w = httptest.NewRecorder()
	handleMindmapCollection(w, httptest.NewRequest(http.MethodGet, "/api/mindmaps", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("未鉴权应 401，实际 %d", w.Code)
	}

	// 上下文接口（不因内容协商返回 JSON 包装，应是 markdown 正文）
	w = httptest.NewRecorder()
	handleMindmapContext(w, mindmapTestReq(http.MethodGet, p+"/context", ""), id)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "测试项目定位") || w.Header().Get("X-TSG-Mindmap-Version") == "" {
		t.Fatalf("上下文导出失败: %d %v %s", w.Code, w.Header(), w.Body.String())
	}

	// 新增节点 → 修改 → 删除子节点
	w = httptest.NewRecorder()
	handleMindmapNodeAdd(w, mindmapTestReq(http.MethodPost, p+"/nodes", `{"parentId":"prompt-a","type":"note","title":"补充备注","prompt":"记录"}`), id)
	if w.Code != http.StatusOK {
		t.Fatalf("新增节点失败: %d %s", w.Code, w.Body.String())
	}
	var added struct {
		NodeID string `json:"nodeId"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &added)
	if added.NodeID == "" {
		t.Fatal("新增节点缺少 nodeId")
	}
	w = httptest.NewRecorder()
	handleMindmapNodeItem(w, mindmapTestReq(http.MethodDelete, p+"/nodes/"+added.NodeID, ""), id, added.NodeID)
	if w.Code != http.StatusOK {
		t.Fatalf("删除节点失败: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	handleMindmapNodeItem(w, mindmapTestReq(http.MethodDelete, p+"/nodes/root", ""), id, "root")
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("删除根节点应 422，实际 %d", w.Code)
	}

	// 只读工具
	out, err := executeTool("tars_mindmap_list", map[string]interface{}{})
	if err != nil || !strings.Contains(mustJSON(out), id) {
		t.Fatalf("tars_mindmap_list 应列出导图: %v %s", err, mustJSON(out))
	}
	out, err = executeTool("tars_mindmap_context", map[string]interface{}{"id": id, "format": "json"})
	if err != nil || !strings.Contains(mustJSON(out), "context") {
		t.Fatalf("tars_mindmap_context 应返回上下文: %v", err)
	}

	// Shell 只读接口（所有不可变写入命令都不应存在）
	initAgentShell()
	if _, ok := agentShell.Commands()["mind.list"]; !ok {
		t.Fatal("shell 缺少 mind.list")
	}
	caller := shell.Caller{Name: "tester", Role: "verifier", IP: "127.0.0.1"}
	d := agentShell.Preflight(caller, "mind.context", []string{id, "markdown"}, "查看导图上下文")
	if !d.Allowed {
		t.Fatalf("verifier 应可只读 mind.context: %+v", d)
	}
	if _, err := agentShell.Execute(caller, "mind.context", []string{id, "markdown"}, d); err != nil {
		t.Fatalf("mind.context 执行失败: %v", err)
	}
}

func TestAgentMindmapRunChoiceAndPromote(t *testing.T) {
	setupMindmapTest(t)
	w := httptest.NewRecorder()
	handleMindmapCollection(w, mindmapTestReq(http.MethodPost, "/api/mindmaps", `{"name":"协作运行测试","template":"story","positioning":"验证多智能体协作与人工选择"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("创建导图失败: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		Document mindmap.Document `json:"document"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	id := created.Document.ID

	// 用假执行器替换真实模型/桥：验证状态机、并行分支、A/B 暂停恢复与模块沉淀。
	oldOverride := mindmapExecOverride
	mindmapExecOverride = func(ctx context.Context, doc *mindmap.Document, node mindmap.Node, prompt string) (mindmapExecResult, error) {
		return mindmapExecResult{Output: "完成 " + node.ID, Target: "test:stub"}, nil
	}
	t.Cleanup(func() { mindmapExecOverride = oldOverride })

	w = httptest.NewRecorder()
	handleMindmapRun(w, mindmapTestReq(http.MethodPost, "/api/mindmaps/"+id+"/run", `{"model":"test-model"}`), id)
	if w.Code != http.StatusOK {
		t.Fatalf("启动运行失败: %d %s", w.Code, w.Body.String())
	}
	waitMindmapStatus(t, id, "waiting_choice")
	store := mindmapStore()
	doc, err := store.Load(id)
	if err != nil {
		t.Fatalf("加载导图失败: %v", err)
	}
	choiceNode := doc.NodeByID("choice-1")
	if choiceNode == nil || choiceNode.Status != "waiting_choice" {
		t.Fatalf("应停在 choice-1 等待人工选择: %+v", choiceNode)
	}
	// 选择路径 A 后继续跑到完成
	w = httptest.NewRecorder()
	handleMindmapChoice(w, mindmapTestReq(http.MethodPost, "/api/mindmaps/"+id+"/choice", `{"optionKey":"A"}`), id)
	if w.Code != http.StatusOK {
		t.Fatalf("选择路径失败: %d %s", w.Code, w.Body.String())
	}
	waitMindmapStatus(t, id, "done")
	rt, _ := store.LoadRuntime(id)
	if rt == nil {
		t.Fatal("缺少运行态")
	}
	var sawBranch, sawChoice, sawDone, sawCollab bool
	for _, ev := range rt.Events {
		switch ev.Type {
		case "collab_branch_done":
			sawBranch = true
		case "node_done":
			if ev.NodeID == "collab-1" {
				sawCollab = true
			}
		case "choice_wait":
			sawChoice = true
		case "run_done":
			sawDone = true
		}
	}
	if !sawBranch || !sawChoice || !sawDone || !sawCollab {
		t.Fatalf("事件时间线不完整: branch=%v collab=%v choice=%v done=%v", sawBranch, sawCollab, sawChoice, sawDone)
	}
	doc, _ = store.Load(id)
	ch := doc.NodeByID("choice-1")
	if ch == nil || ch.Selected != "A" {
		t.Fatalf("选择结果应持久化为 A: %+v", ch)
	}
	if b := doc.NodeByID("branch-b"); b != nil && b.Status != "skipped" {
		t.Fatalf("未选分支应标记 skipped: %+v", b)
	}
	mods := mindmapListModules()
	if len(mods) == 0 || mods[0].SourceMapID != id {
		t.Fatalf("运行完成应沉淀模块: %+v", mods)
	}
	cfgMu.Lock()
	foundFlow := false
	for _, f := range cfg.Canvas.Flows {
		if f.ID == "mm-"+id {
			foundFlow = true
		}
	}
	cfgMu.Unlock()
	if !foundFlow {
		t.Fatal("模块沉淀应生成画布流 mm-<id>")
	}
	// 定时任务（仅生成画布流不启用也可）
	w = httptest.NewRecorder()
	handleMindmapSchedule(w, mindmapTestReq(http.MethodPost, "/api/mindmaps/"+id+"/schedule",
		`{"enabled":false,"mode":"interval","intervalMinutes":60,"timezone":"Asia/Shanghai","goal":"定时验证"}`), id)
	if w.Code != http.StatusOK {
		t.Fatalf("生成画布流/定时配置失败: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	handleMindmapSchedule(w, mindmapTestReq(http.MethodPost, "/api/mindmaps/"+id+"/schedule",
		`{"enabled":true,"mode":"interval","intervalMinutes":60,"timezone":"Asia/Shanghai","goal":"定时验证"}`), id)
	if w.Code != http.StatusOK {
		t.Fatalf("启用定时失败: %d %s", w.Code, w.Body.String())
	}
}

func waitMindmapStatus(t *testing.T, id, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rt, err := mindmapStore().LoadRuntime(id)
		if err == nil && rt != nil && rt.Status == want && (want == "waiting_choice" || !mindmapIsBusy(id)) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	rt, _ := mindmapStore().LoadRuntime(id)
	t.Fatalf("等待状态 %s 超时，当前: %+v", want, rt)
}
