package main

// mindmap_run.go —— 思维导图异步运行状态机：队列推进、并发协作、A/B 暂停与恢复、事件时间线。

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mindmap"
)

type mindmapRunRequest struct {
	Model   string `json:"model"`
	Persona string `json:"persona"`
	DryRun  bool   `json:"dryRun"`
}

type mindmapActiveHandle struct {
	runID  string
	cancel context.CancelFunc
}

var (
	mindmapRunMu      sync.Mutex
	mindmapActiveRuns = map[string]*mindmapActiveHandle{}
)

func mindmapNewRunID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err == nil {
		return "mmrun-" + hex.EncodeToString(b)
	}
	return "mmrun-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}

func mindmapReserveRun(id, runID string) (context.Context, context.CancelFunc, *mindmapActiveHandle, bool) {
	mindmapRunMu.Lock()
	defer mindmapRunMu.Unlock()
	if _, exists := mindmapActiveRuns[id]; exists {
		return nil, nil, nil, false
	}
	ctx, cancel := context.WithTimeout(context.TODO(), 30*time.Minute)
	h := &mindmapActiveHandle{runID: runID, cancel: cancel}
	mindmapActiveRuns[id] = h
	return ctx, cancel, h, true
}

// mindmapReleaseRun 只释放自己持有的槽位：等待人工选择后旧协程与选择后的新协程
// 共用同一个 RunID，必须按句柄指针区分，避免旧协程退出时误删新协程的占用。
func mindmapReleaseRun(id string, token *mindmapActiveHandle) {
	if token == nil {
		return
	}
	mindmapRunMu.Lock()
	if h, ok := mindmapActiveRuns[id]; ok && h == token {
		delete(mindmapActiveRuns, id)
	}
	mindmapRunMu.Unlock()
}

func mindmapLaunchReserved(ctx context.Context, cancel context.CancelFunc, token *mindmapActiveHandle, id string, actor Identity, doc *mindmap.Document, rt *mindmap.RunState, req mindmapRunRequest, store *mindmap.Store) {
	go func() {
		defer cancel()
		defer mindmapReleaseRun(id, token)
		mindmapRunLoop(ctx, id, actor, doc, rt, req, store, token)
	}()
}

// mindmapIsBusy 表示该导图正在后台运行或等待人工选择（此时禁止编辑以保护运行态一致）。
func mindmapIsBusy(id string) bool {
	mindmapRunMu.Lock()
	_, active := mindmapActiveRuns[id]
	mindmapRunMu.Unlock()
	if active {
		return true
	}
	rt, err := mindmapStore().LoadRuntime(id)
	if err == nil && rt != nil && (rt.Status == "running" || rt.Status == "waiting_choice") {
		return true
	}
	return false
}

func mindmapAppendEvent(rt *mindmap.RunState, typ, nodeID, title, status, msg string, durMs int64) {
	seq := 1
	if n := len(rt.Events); n > 0 {
		seq = rt.Events[n-1].Seq + 1
	}
	ev := mindmap.Event{
		Seq: seq, Time: time.Now().UTC(), Type: typ, NodeID: nodeID, Title: title,
		Status: status, Message: mindmapTruncateRunes(msg, 500), DurationMs: durMs,
	}
	rt.Events = append(rt.Events, ev)
	if len(rt.Events) > mindmap.MaxEvents {
		rt.Events = rt.Events[len(rt.Events)-mindmap.MaxEvents:]
	}
}

func mindmapRunPersist(store *mindmap.Store, doc *mindmap.Document, rt *mindmap.RunState) {
	if doc != nil {
		if err := store.Save(doc); err != nil {
			logMsg("[MINDMAP] 保存文档失败: " + err.Error())
		}
	}
	if doc != nil && rt != nil {
		if err := store.SaveRuntime(doc.ID, rt); err != nil {
			logMsg("[MINDMAP] 保存运行态失败: " + err.Error())
		}
	}
}

func mindmapMarkQueueSkipped(doc *mindmap.Document, rt *mindmap.RunState, now time.Time) {
	for _, id := range rt.Queue {
		if idx := doc.NodeIndex(id); idx >= 0 && doc.Nodes[idx].Status == "idle" {
			doc.Nodes[idx].Status = "skipped"
			doc.Nodes[idx].UpdatedAt = now
		}
	}
}

func handleMindmapRun(w http.ResponseWriter, r *http.Request, id string) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	actor, ok := mindmapRequireRole(w, r, []string{"admin", "global_admin", "team_lead", "user", "agent"})
	if !ok {
		return
	}
	var req mindmapRunRequest
	if r.ContentLength != 0 && !mindmapDecodeJSON(w, r, &req) {
		return
	}
	store := mindmapStore()
	doc, ok := mindmapLoadDoc(w, id)
	if !ok {
		return
	}
	doc.Normalize()
	validation := mindmap.Validate(doc)
	if !validation.OK {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{"ok": false, "error": "导图校验未通过", "validation": validation})
		return
	}
	if req.DryRun {
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "dryRun": true, "validation": validation, "document": doc})
		return
	}
	personaID := strings.TrimSpace(req.Persona)
	if personaID == "" {
		personaID = currentPersona().ID
	}
	plan := resolveKeypointPlanWith(personaID, nil)
	if !keypointStepEnabled(plan, "agent.plan") {
		auditLog("MINDMAP_RUN_REJECT", actor.Name, "map="+id+" reason=agent.plan_disabled")
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]interface{}{"ok": false, "error": "关键点 agent.plan 已关闭，不能运行思维导图"})
		return
	}
	secReq := ChatRequest{Model: strings.TrimSpace(req.Model), Messages: []Message{{Role: "user", Content: mindmapSecurityText(doc)}}}
	if _, ok := prepareChatSecurity(w, r, &secReq); !ok {
		return
	}
	if rt, _ := store.LoadRuntime(id); rt != nil && rt.Status == "waiting_choice" {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图正在等待人工决策，请先选择路径"})
		return
	}
	runID := mindmapNewRunID()
	ctx, cancel, token, ok := mindmapReserveRun(id, runID)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图已有运行中的任务"})
		return
	}
	now := time.Now().UTC()
	for i := range doc.Nodes {
		n := &doc.Nodes[i]
		n.Status, n.Output, n.Error, n.Selected, n.UpdatedAt = "idle", "", "", "", now
	}
	if err := mindmapPlaceDevices(doc); err != nil {
		cancel()
		mindmapReleaseRun(id, token)
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	if err := store.Save(doc); err != nil {
		cancel()
		mindmapReleaseRun(id, token)
		mindmapWriteError(w, err)
		return
	}
	rt := &mindmap.RunState{
		RunID: runID, MapID: id, Status: "running", StartedAt: now,
		Queue: []string{}, Events: []mindmap.Event{}, Model: strings.TrimSpace(req.Model), Persona: personaID,
	}
	if root := doc.Root(); root != nil {
		rt.Queue = append(rt.Queue, root.ID)
	}
	if err := store.SaveRuntime(id, rt); err != nil {
		cancel()
		mindmapReleaseRun(id, token)
		mindmapWriteError(w, err)
		return
	}
	auditLog("MINDMAP_RUN", actor.Name, "map="+id+" run="+runID)
	mindmapLaunchReserved(ctx, cancel, token, id, actor, doc, rt, req, store)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "runId": runID, "status": "running", "runtime": rt})
}

func mindmapSecurityText(doc *mindmap.Document) string {
	var b strings.Builder
	b.WriteString(doc.Positioning)
	for _, n := range doc.Nodes {
		if strings.TrimSpace(n.Prompt) != "" {
			b.WriteString("\n" + n.Title + "：" + n.Prompt)
		}
		if b.Len() > 12000 {
			break
		}
	}
	return mindmapTruncateRunes(b.String(), 8000)
}

func mindmapRunLoop(ctx context.Context, id string, actor Identity, doc *mindmap.Document, rt *mindmap.RunState, req mindmapRunRequest, store *mindmap.Store, token *mindmapActiveHandle) {
	failRun := func(nodeID, title string, err error, dur int64) {
		now := time.Now().UTC()
		if idx := doc.NodeIndex(nodeID); idx >= 0 && nodeID != "" {
			doc.Nodes[idx].Status = "failed"
			doc.Nodes[idx].Error = mindmapTruncateRunes(err.Error(), 1000)
			doc.Nodes[idx].UpdatedAt = now
		}
		rt.LastError = mindmapTruncateRunes(err.Error(), 1000)
		rt.Status = "failed"
		rt.CurrentNode = ""
		rt.FinishedAt = now
		mindmapAppendEvent(rt, "node_failed", nodeID, title, "failed", rt.LastError, dur)
		mindmapMarkQueueSkipped(doc, rt, now)
		mindmapRunPersist(store, doc, rt)
		mindmapSyncKB(doc, rt)
	}
	for {
		if err := ctx.Err(); err != nil {
			failRun("", "", fmt.Errorf("运行超时或已取消: %w", err), 0)
			return
		}
		if len(rt.Queue) == 0 {
			now := time.Now().UTC()
			rt.Status = "done"
			rt.CurrentNode = ""
			rt.FinishedAt = now
			rt.Output = mindmapRunDigest(doc)
			mindmapAppendEvent(rt, "run_done", "", "", "done", "导图执行完成", 0)
			mindmapRunPersist(store, doc, rt)
			mindmapSyncKB(doc, rt)
			return
		}
		nodeID := rt.Queue[0]
		rt.Queue = rt.Queue[1:]
		node := doc.NodeByID(nodeID)
		if node == nil || node.Status == "skipped" {
			continue
		}
		if node.Type == "choice" {
			if node.Selected != "" {
				continue
			}
			now := time.Now().UTC()
			opts := node.Options
			if len(opts) < 2 {
				opts = []mindmap.Option{{Key: "A", Label: "路径 A"}, {Key: "B", Label: "路径 B"}}
			}
			rt.Status = "waiting_choice"
			rt.CurrentNode = nodeID
			rt.PendingChoice = &mindmap.PendingChoice{
				NodeID: nodeID, Title: node.Title, Options: opts, RunID: rt.RunID, CreatedAt: now,
			}
			if idx := doc.NodeIndex(nodeID); idx >= 0 {
				doc.Nodes[idx].Status = "waiting_choice"
				doc.Nodes[idx].UpdatedAt = now
			}
			mindmapAppendEvent(rt, "choice_wait", nodeID, node.Title, "waiting_choice", "等待人工选择路径", 0)
			// 先释放运行槽，再落盘 waiting_choice：前端看到可决策状态后立即点选不会撞上 409。
			mindmapReleaseRun(id, token)
			mindmapRunPersist(store, doc, rt)
			mindmapSyncKB(doc, rt)
			return
		}
		started := time.Now()
		if idx := doc.NodeIndex(nodeID); idx >= 0 {
			doc.Nodes[idx].Status = "running"
			doc.Nodes[idx].UpdatedAt = started
		}
		rt.CurrentNode = nodeID
		mindmapAppendEvent(rt, "node_start", nodeID, node.Title, "running", "", 0)
		mindmapRunPersist(store, doc, rt)
		if node.Type == "collab" {
			if !mindmapRunCollab(ctx, id, actor, doc, rt, nodeID, req, store) {
				rt.CurrentNode = ""
				rt.FinishedAt = time.Now().UTC()
				mindmapRunPersist(store, doc, rt)
				mindmapSyncKB(doc, rt)
				return
			}
			rt.CurrentNode = ""
			continue
		}
		var output string
		var target, taskID string
		var err error
		if node.Type == "positioning" {
			output = doc.Positioning
			if strings.TrimSpace(node.Prompt) != "" {
				output = node.Prompt
			}
			target = "positioning"
		} else if node.Type == "module" {
			output, _, _, err = mindmapPromoteNode(doc, rt, nodeID)
			target = "module"
		} else {
			res, exErr := mindmapExecuteNode(ctx, actor, doc, rt, *node, req.Model, rt.Persona)
			err = exErr
			output, target, taskID = res.Output, res.Target, res.TaskID
		}
		dur := time.Since(started).Milliseconds()
		if err != nil {
			failRun(nodeID, node.Title, err, dur)
			return
		}
		now := time.Now().UTC()
		idx := doc.NodeIndex(nodeID)
		doc.Nodes[idx].Status = "done"
		doc.Nodes[idx].Output = mindmapTruncateRunes(strings.TrimSpace(output), mindmap.MaxOutput)
		doc.Nodes[idx].Error = ""
		doc.Nodes[idx].UpdatedAt = now
		if taskID != "" {
			if doc.Nodes[idx].Meta == nil {
				doc.Nodes[idx].Meta = map[string]string{}
			}
			doc.Nodes[idx].Meta["lastTaskId"] = taskID
			doc.Nodes[idx].Meta["lastTarget"] = target
		}
		rt.CurrentNode = ""
		mindmapAppendEvent(rt, "node_done", nodeID, node.Title, "done", mindmapTruncateRunes(output, 240), dur)
		children := doc.ChildrenOf(nodeID)
		if len(children) > 0 {
			rt.Queue = append(children, rt.Queue...)
		}
		mindmapRunPersist(store, doc, rt)
	}
}

func mindmapRunDigest(doc *mindmap.Document) string {
	if n := doc.NodeByID("summary-1"); n != nil && strings.TrimSpace(n.Output) != "" {
		return mindmapTruncateRunes(n.Output, 4000)
	}
	var last string
	for _, n := range doc.Nodes {
		if n.Status == "done" && strings.TrimSpace(n.Output) != "" {
			last = n.Title + "：" + mindmapTruncateRunes(n.Output, 600)
		}
	}
	return last
}

// mindmapRunCollab 并行执行 collab 节点的直接子节点（上限 4），每个分支完成即写事件与落盘。
func mindmapRunCollab(ctx context.Context, id string, actor Identity, doc *mindmap.Document, rt *mindmap.RunState, nodeID string, req mindmapRunRequest, store *mindmap.Store) bool {
	children := doc.ChildrenOf(nodeID)
	nodeIdx := doc.NodeIndex(nodeID)
	if len(children) == 0 {
		now := time.Now().UTC()
		if nodeIdx >= 0 {
			doc.Nodes[nodeIdx].Status = "done"
			doc.Nodes[nodeIdx].Output = "（没有协作分支）"
			doc.Nodes[nodeIdx].UpdatedAt = now
		}
		mindmapAppendEvent(rt, "node_done", nodeID, doc.Nodes[nodeIdx].Title, "done", "无协作分支", 0)
		mindmapRunPersist(store, doc, rt)
		return true
	}
	type branch struct {
		node   mindmap.Node
		prompt string
		output string
		err    error
		start  time.Time
	}
	branches := make([]*branch, len(children))
	for i, cid := range children {
		cn := doc.NodeByID(cid)
		if cn == nil {
			continue
		}
		b := &branch{node: *cn}
		if cn.Type != "kb" {
			b.prompt = mindmapBuildPrompt(doc, rt, *cn)
		}
		branches[i] = b
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i := range branches {
		b := branches[i]
		if b == nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			b.start = time.Now()
			mu.Lock()
			if idx := doc.NodeIndex(b.node.ID); idx >= 0 {
				doc.Nodes[idx].Status = "running"
				doc.Nodes[idx].UpdatedAt = b.start
			}
			mindmapAppendEvent(rt, "collab_branch_start", b.node.ID, b.node.Title, "running", "并行分支开始", 0)
			mindmapRunPersist(store, doc, rt)
			mu.Unlock()
			var res mindmapExecResult
			var err error
			if b.node.Type == "kb" {
				res, err = mindmapExecKBNode(doc, b.node)
			} else {
				res, err = mindmapExecutePrepared(ctx, actor, doc, b.node, b.prompt, req.Model, rt.Persona)
			}
			dur := time.Since(b.start).Milliseconds()
			mu.Lock()
			defer mu.Unlock()
			idx := doc.NodeIndex(b.node.ID)
			if err != nil {
				if idx >= 0 {
					doc.Nodes[idx].Status = "failed"
					doc.Nodes[idx].Error = mindmapTruncateRunes(err.Error(), 1000)
					doc.Nodes[idx].UpdatedAt = time.Now().UTC()
				}
				mindmapAppendEvent(rt, "collab_branch_failed", b.node.ID, b.node.Title, "failed", err.Error(), dur)
				b.err = err
			} else {
				b.output = mindmapTruncateRunes(strings.TrimSpace(res.Output), mindmap.MaxOutput)
				if idx >= 0 {
					doc.Nodes[idx].Status = "done"
					doc.Nodes[idx].Output = b.output
					doc.Nodes[idx].Error = ""
					doc.Nodes[idx].UpdatedAt = time.Now().UTC()
				}
				mindmapAppendEvent(rt, "collab_branch_done", b.node.ID, b.node.Title, "done", mindmapTruncateRunes(b.output, 200), dur)
			}
			mindmapRunPersist(store, doc, rt)
		}()
	}
	wg.Wait()
	now := time.Now().UTC()
	var failures []string
	var lines []string
	for _, b := range branches {
		if b == nil {
			continue
		}
		if b.err != nil {
			failures = append(failures, b.node.Title+": "+b.err.Error())
		} else {
			lines = append(lines, "## "+b.node.Title+"\n"+b.output)
		}
	}
	title := ""
	if nodeIdx >= 0 {
		title = doc.Nodes[nodeIdx].Title
	}
	if len(failures) > 0 {
		if nodeIdx >= 0 {
			doc.Nodes[nodeIdx].Status = "failed"
			doc.Nodes[nodeIdx].Error = mindmapTruncateRunes(strings.Join(failures, "；"), 1000)
			doc.Nodes[nodeIdx].UpdatedAt = now
		}
		rt.LastError = doc.Nodes[nodeIdx].Error
		rt.Status = "failed"
		rt.FinishedAt = now
		mindmapAppendEvent(rt, "node_failed", nodeID, title, "failed", strings.Join(failures, "；"), 0)
		mindmapMarkQueueSkipped(doc, rt, now)
		mindmapRunPersist(store, doc, rt)
		return false
	}
	aggregate := fmt.Sprintf("并行协作汇总（%d 路）：\n\n%s", len(lines), strings.Join(lines, "\n\n"))
	if nodeIdx >= 0 {
		doc.Nodes[nodeIdx].Status = "done"
		doc.Nodes[nodeIdx].Output = mindmapTruncateRunes(aggregate, mindmap.MaxOutput)
		doc.Nodes[nodeIdx].Error = ""
		doc.Nodes[nodeIdx].UpdatedAt = now
	}
	mindmapAppendEvent(rt, "node_done", nodeID, title, "done", "并行协作完成："+strconv.Itoa(len(lines))+" 路", 0)
	var grandchildren []string
	for _, cid := range children {
		grandchildren = append(grandchildren, doc.ChildrenOf(cid)...)
	}
	if len(grandchildren) > 0 {
		rt.Queue = append(grandchildren, rt.Queue...)
	}
	mindmapRunPersist(store, doc, rt)
	return true
}

func handleMindmapChoice(w http.ResponseWriter, r *http.Request, id string) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	actor, ok := mindmapRequireRole(w, r, mindmapChoiceRoles)
	if !ok {
		return
	}
	var req struct {
		OptionKey string `json:"optionKey"`
		Note      string `json:"note"`
	}
	if !mindmapDecodeJSON(w, r, &req) {
		return
	}
	store := mindmapStore()
	rt, err := store.LoadRuntime(id)
	if err != nil {
		mindmapWriteError(w, err)
		return
	}
	if rt == nil || rt.Status != "waiting_choice" || rt.PendingChoice == nil {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "当前没有等待人工选择的决策节点"})
		return
	}
	doc, ok := mindmapLoadDoc(w, id)
	if !ok {
		return
	}
	idx := doc.NodeIndex(rt.PendingChoice.NodeID)
	if idx < 0 {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "待决策节点已不存在"})
		return
	}
	node := &doc.Nodes[idx]
	key := strings.TrimSpace(req.OptionKey)
	var picked *mindmap.Option
	for i := range node.Options {
		if node.Options[i].Key == key {
			picked = &node.Options[i]
			break
		}
	}
	if picked == nil {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": "选项不存在: " + key})
		return
	}
	if node.Selected != "" {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "该决策节点已经选择过"})
		return
	}
	if rt.RunID == "" {
		rt.RunID = mindmapNewRunID()
	}
	ctx, cancel, token, reserved := mindmapReserveRun(id, rt.RunID)
	if !reserved {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图已有任务在运行"})
		return
	}
	now := time.Now().UTC()
	node.Selected = key
	node.Status = "done"
	node.Output = "用户选择路径 " + key + "：" + picked.Label
	if strings.TrimSpace(req.Note) != "" {
		node.Output += "\n备注：" + mindmapTruncateRunes(strings.TrimSpace(req.Note), 500)
	}
	node.UpdatedAt = now
	var chosen []string
	for _, cid := range doc.ChildrenOf(node.ID) {
		cidx := doc.NodeIndex(cid)
		if cidx < 0 {
			continue
		}
		opt := doc.Nodes[cidx].Meta["option"]
		if opt == key || (opt == "" && strings.HasPrefix(strings.ToLower(doc.Nodes[cidx].Title), "路径"+strings.ToLower(key))) {
			chosen = append(chosen, cid)
		} else if opt != "" {
			doc.Nodes[cidx].Status = "skipped"
			doc.Nodes[cidx].UpdatedAt = now
		}
	}
	rt.PendingChoice = nil
	rt.Status = "running"
	rt.LastError = ""
	rt.CurrentNode = ""
	rt.Queue = append(chosen, rt.Queue...)
	mindmapAppendEvent(rt, "choice_selected", node.ID, node.Title, "done", "用户选择路径 "+key+"："+picked.Label, 0)
	if err := store.Save(doc); err != nil {
		cancel()
		mindmapReleaseRun(id, token)
		mindmapWriteError(w, err)
		return
	}
	if err := store.SaveRuntime(id, rt); err != nil {
		cancel()
		mindmapReleaseRun(id, token)
		mindmapWriteError(w, err)
		return
	}
	auditLog("MINDMAP_CHOICE", actor.Name, "map="+id+" node="+node.ID+" option="+key)
	mindmapSyncKB(doc, rt)
	mindmapLaunchReserved(ctx, cancel, token, id, actor, doc, rt, mindmapRunRequest{Model: rt.Model, Persona: rt.Persona}, store)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "runId": rt.RunID, "status": "running", "selected": key})
}

// mindmapRunErrorText 汇总错误串（保留 errors.Is 信息）。
func mindmapRunErrorText(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "运行超时：" + err.Error()
	}
	return err.Error()
}
