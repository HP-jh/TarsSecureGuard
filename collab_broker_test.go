package main

import (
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

func collabClientCall(t *testing.T, method, path, token string, h http.HandlerFunc, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd *strings.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rd)
	if token != "" {
		req.Header.Set("X-TSG-Collab-Token", token)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func TestCollabClientBrokerHTTPLifecycle(t *testing.T) {
	collabTestEnv(t, true, nil)
	rec := collabPost(t, "/api/collab/clients", handleCollabClients, map[string]any{
		"agent": "laptop:writer", "name": "笔记本写作助手", "skills": []string{"draft"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("登记客户端失败: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Token  string `json:"token"`
		Client struct {
			Agent  string   `json:"agent"`
			Skills []string `json:"skills"`
		} `json:"client"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || !strings.HasPrefix(created.Token, "tsgcol_") {
		t.Fatalf("登记响应缺令牌: %v %s", err, rec.Body.String())
	}
	// 重复登记未传 replace 必须拒绝
	if dup := collabPost(t, "/api/collab/clients", handleCollabClients, map[string]any{
		"agent": "laptop:writer", "skills": []string{"draft"},
	}); dup.Code == http.StatusOK {
		t.Fatalf("重复登记应拒绝，实得 %d", dup.Code)
	}
	// 令牌明文不落盘
	statePath := filepath.Join(os.Getenv("TSG_APP_DIR"), "state", "collab-bus.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("协作状态文件未写入: %v", err)
	}
	if strings.Contains(string(raw), created.Token) {
		t.Fatal("协作状态文件不得保存客户端令牌明文")
	}

	// 客户端认证 + 心跳
	hb := collabClientGuard(handleCollabClientHeartbeat)
	if r := collabClientCall(t, http.MethodPost, "/api/collab/client/heartbeat", "tsgcol_wrong", hb, map[string]any{}); r.Code != http.StatusUnauthorized {
		t.Fatalf("错误令牌应 401，实得 %d", r.Code)
	}
	if r := collabClientCall(t, http.MethodPost, "/api/collab/client/heartbeat", "", hb, map[string]any{}); r.Code != http.StatusUnauthorized {
		t.Fatalf("缺少令牌应 401，实得 %d", r.Code)
	}
	if r := collabClientCall(t, http.MethodPost, "/api/collab/client/heartbeat", created.Token, hb, map[string]any{
		"metadata": "win11", "skills": []string{"draft", "review"},
	}); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"online":true`) {
		t.Fatalf("心跳失败: %d %s", r.Code, r.Body.String())
	}

	// 发任务（不等待）
	dispatch := collabPost(t, "/api/collab/dispatch", handleCollabDispatch, map[string]any{
		"from": "gateway:tester", "to": "laptop:writer", "skill": "draft",
		"intent": "写一段总结", "payload": "请总结今天的进展", "waitSeconds": 0,
	})
	if dispatch.Code != http.StatusOK {
		t.Fatalf("发任务失败: %d %s", dispatch.Code, dispatch.Body.String())
	}
	var disp struct {
		Task struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"task"`
	}
	if err := json.Unmarshal(dispatch.Body.Bytes(), &disp); err != nil || disp.Task.ID == "" || disp.Task.Status != "queued" {
		t.Fatalf("任务响应异常: %v %s", err, dispatch.Body.String())
	}
	// 未声明技能必须被拒（先登记第二个技能检查）
	if bad := collabPost(t, "/api/collab/dispatch", handleCollabDispatch, map[string]any{
		"from": "gateway:tester", "to": "laptop:writer", "skill": "shell", "intent": "越权",
		"payload": "x", "waitSeconds": 0,
	}); bad.Code != http.StatusForbidden {
		t.Fatalf("未声明技能应 403，实得 %d %s", bad.Code, bad.Body.String())
	}

	// inbox 摘要不发正文
	inbox := collabClientCall(t, http.MethodGet, "/api/collab/client/inbox", created.Token, collabClientGuard(handleCollabClientInbox), nil)
	if inbox.Code != http.StatusOK || !strings.Contains(inbox.Body.String(), disp.Task.ID) {
		t.Fatalf("inbox 应看到任务: %d %s", inbox.Code, inbox.Body.String())
	}
	if strings.Contains(inbox.Body.String(), "请总结今天的进展") {
		t.Fatal("inbox 摘要不应包含任务正文")
	}

	// claim 原子领取
	claim := collabClientCall(t, http.MethodPost, "/api/collab/client/claim", created.Token, collabClientGuard(handleCollabClientClaim), map[string]any{})
	if claim.Code != http.StatusOK || !strings.Contains(claim.Body.String(), `"status":"running"`) || !strings.Contains(claim.Body.String(), "请总结今天的进展") {
		t.Fatalf("领取任务失败: %d %s", claim.Code, claim.Body.String())
	}
	// 已领取后再次 claim 应为空
	again := collabClientCall(t, http.MethodPost, "/api/collab/client/claim", created.Token, collabClientGuard(handleCollabClientClaim), map[string]any{})
	if again.Code != http.StatusOK || !strings.Contains(again.Body.String(), `"task":null`) {
		t.Fatalf("无任务时 claim 应返回 null: %d %s", again.Code, again.Body.String())
	}

	// 结果回传
	result := collabClientCall(t, http.MethodPost, "/api/collab/client/result", created.Token, collabClientGuard(handleCollabClientResult), map[string]any{
		"taskId": disp.Task.ID, "status": "completed", "result": "今天完成了跨客户端协作闭环。",
	})
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"status":"completed"`) {
		t.Fatalf("回传结果失败: %d %s", result.Code, result.Body.String())
	}
	// 重复回传必须拒
	if dup := collabClientCall(t, http.MethodPost, "/api/collab/client/result", created.Token, collabClientGuard(handleCollabClientResult), map[string]any{
		"taskId": disp.Task.ID, "status": "completed", "result": "again",
	}); dup.Code == http.StatusOK {
		t.Fatalf("重复回传应拒绝，实得 %d", dup.Code)
	}

	// 管理面查询任务 + 审计链完好
	got := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/collab/tasks?id="+disp.Task.ID, nil)
	req.Header.Set("X-API-Key", "collab-test-key")
	handleCollabTasks(got, req)
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "跨客户端协作闭环") {
		t.Fatalf("任务详情应含结果: %d %s", got.Code, got.Body.String())
	}
	audit := collabGet(t, "/api/collab/audit", handleCollabAudit)
	if audit.Code != http.StatusOK || !strings.Contains(audit.Body.String(), `"chain":"intact"`) || !strings.Contains(audit.Body.String(), disp.Task.ID) {
		t.Fatalf("审计链应完好并含任务: %d %s", audit.Code, audit.Body.String())
	}

	// 模拟网关重启：同一状态文件重新加载，任务和客户端仍在
	collabBusOnce = sync.Once{}
	collabBusVal = nil
	bus, err := getCollabBus()
	if err != nil {
		t.Fatalf("重启后加载协作总线失败: %v", err)
	}
	if task, ok := bus.GetRemoteTask(disp.Task.ID); !ok || task.Status != "completed" || task.Result == "" {
		t.Fatalf("重启后任务状态丢失: %+v ok=%v", task, ok)
	}
	if agent, err := bus.AuthenticateRemoteToken(created.Token); err != nil || agent != "laptop:writer" {
		t.Fatalf("重启后客户端令牌应仍有效: %q %v", agent, err)
	}

	// 吊销后令牌失效
	rv := collabPost(t, "/api/collab/clients/revoke", handleCollabClientsRevoke, map[string]any{"agent": "laptop:writer"})
	if rv.Code != http.StatusOK {
		t.Fatalf("吊销客户端失败: %d %s", rv.Code, rv.Body.String())
	}
	if r := collabClientCall(t, http.MethodPost, "/api/collab/client/heartbeat", created.Token, hb, map[string]any{}); r.Code != http.StatusUnauthorized {
		t.Fatalf("吊销后心跳应 401，实得 %d", r.Code)
	}
}

func TestCollabClientBrokerWaitRemote(t *testing.T) {
	collabTestEnv(t, true, nil)
	clientRec := collabPost(t, "/api/collab/clients", handleCollabClients, map[string]any{
		"agent": "desk:searcher", "skills": []string{"web.search"},
	})
	var created struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(clientRec.Body.Bytes(), &created)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- collabPost(t, "/api/collab/dispatch", handleCollabDispatch, map[string]any{
			"from": "gateway:tester", "to": "desk:searcher", "skill": "web.search",
			"intent": "查资料", "payload": "查一下网关稳定性", "waitSeconds": 3,
		})
	}()
	bus, _ := getCollabBus()
	var taskID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tasks := bus.ClientRemoteTasks("desk:searcher", 5)
		for _, tk := range tasks {
			if tk.Status == "queued" {
				taskID = tk.ID
			}
		}
		if taskID != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if taskID == "" {
		t.Fatal("等待中的任务未进入队列")
	}
	claim := collabClientCall(t, http.MethodPost, "/api/collab/client/claim", created.Token, collabClientGuard(handleCollabClientClaim), map[string]any{"taskId": taskID})
	if claim.Code != http.StatusOK {
		t.Fatalf("领取失败: %d %s", claim.Code, claim.Body.String())
	}
	res := collabClientCall(t, http.MethodPost, "/api/collab/client/result", created.Token, collabClientGuard(handleCollabClientResult), map[string]any{
		"taskId": taskID, "status": "completed", "result": "网关稳定",
	})
	if res.Code != http.StatusOK {
		t.Fatalf("回传失败: %d %s", res.Code, res.Body.String())
	}
	select {
	case rec := <-done:
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "网关稳定") || !strings.Contains(rec.Body.String(), `"pending":false`) {
			t.Fatalf("长等待发单应直接拿到结果: %d %s", rec.Code, rec.Body.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("等待发单响应超时")
	}
}

func TestCollabSurfaceDisabledClient404(t *testing.T) {
	collabTestEnv(t, false, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/collab/client/inbox", nil)
	req.Header.Set("X-TSG-Collab-Token", "tsgcol_whatever123456")
	rec := httptest.NewRecorder()
	collabClientGuard(handleCollabClientInbox)(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("协作面关闭时客户端接口必须 404，实得 %d", rec.Code)
	}
}
