package main

// mindmap_kb.go —— 思维导图与知识库融合、可复用模块沉淀、画布流生成与定时任务接线。

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mindmap"
)

type mindmapModuleRecord struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	SourceMapID string         `json:"sourceMapId"`
	Positioning string         `json:"positioning,omitempty"`
	Summary     string         `json:"summary,omitempty"`
	CanvasID    string         `json:"canvasId,omitempty"`
	CanvasError string         `json:"canvasError,omitempty"`
	CreatedAt   time.Time      `json:"createdAt"`
	UpdatedAt   time.Time      `json:"updatedAt"`
	Nodes       []mindmap.Node `json:"nodes,omitempty"`
	Edges       []mindmap.Edge `json:"edges,omitempty"`
}

var (
	mindmapModuleMu   sync.Mutex
	mindmapUniqueLock = &sync.Mutex{}
)

func mindmapModulesPath() string {
	return filepath.Join(appDir(), "state", "mindmap-modules.json")
}

func mindmapLoadModulesLocked() ([]mindmapModuleRecord, error) {
	data, err := os.ReadFile(mindmapModulesPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []mindmapModuleRecord{}, nil
		}
		return nil, fmt.Errorf("读取模块注册表失败: %w", err)
	}
	var list []mindmapModuleRecord
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("解析模块注册表失败: %w", err)
	}
	if list == nil {
		list = []mindmapModuleRecord{}
	}
	return list, nil
}

func mindmapSaveModulesLocked(list []mindmapModuleRecord) error {
	dir := filepath.Dir(mindmapModulesPath())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建模块目录失败: %w", err)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("编码模块注册表失败: %w", err)
	}
	tmp := mindmapModulesPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("写模块临时文件失败: %w", err)
	}
	if err := os.Rename(tmp, mindmapModulesPath()); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("替换模块注册表失败: %w", err)
	}
	return nil
}

func mindmapListModules() []mindmapModuleRecord {
	mindmapModuleMu.Lock()
	defer mindmapModuleMu.Unlock()
	list, err := mindmapLoadModulesLocked()
	if err != nil {
		return []mindmapModuleRecord{}
	}
	return list
}

func mindmapAddModule(rec mindmapModuleRecord) error {
	mindmapModuleMu.Lock()
	defer mindmapModuleMu.Unlock()
	list, err := mindmapLoadModulesLocked()
	if err != nil {
		list = []mindmapModuleRecord{}
	}
	updated := false
	for i := range list {
		if list[i].ID == rec.ID {
			list[i] = rec
			updated = true
			break
		}
	}
	if !updated {
		list = append([]mindmapModuleRecord{rec}, list...)
	}
	if len(list) > 128 {
		list = list[:128]
	}
	return mindmapSaveModulesLocked(list)
}

// mindmapKBMarkdown 生成写入知识库的 Markdown 文档（frontmatter + 上下文快照）。
func mindmapKBMarkdown(doc *mindmap.Document, rt *mindmap.RunState) string {
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("title: " + strings.ReplaceAll(doc.Name, "\n", " ") + "\n")
	b.WriteString("mindmap_id: " + doc.ID + "\n")
	b.WriteString("type: tsg-mindmap\n")
	b.WriteString(fmt.Sprintf("version: %d\n", doc.Version))
	b.WriteString("tags: [mindmap, tsg-mindmap]\n")
	b.WriteString("---\n\n")
	b.WriteString("导图入口：`/api/mindmaps/" + doc.ID + "`；上下文接口：`/api/mindmaps/" + doc.ID + "/context`。\n\n")
	b.WriteString(mindmap.BuildContext(doc, rt, mindmap.ContextOptions{
		Format: "markdown", MaxRunes: 30000, IncludeRuns: true, OutputRunes: 2000, IncludeEmpty: true,
	}))
	return b.String()
}

func mindmapSyncKBEntry(doc *mindmap.Document, rt *mindmap.RunState) (*KnowledgeEntry, error) {
	if kb == nil {
		return nil, errors.New("知识库未初始化")
	}
	if doc == nil {
		return nil, errors.New("导图为空")
	}
	entryID := "mindmap:" + doc.ID
	existing, _ := kb.Get(entryID)
	e := &KnowledgeEntry{
		ID: entryID, Category: "mindmap", Name: "思维导图：" + doc.Name,
		Level: LevelInternal, Tags: []string{"mindmap", "tsg-mindmap", "map:" + doc.ID},
		CreatedAt: time.Now().UTC(),
	}
	if existing != nil {
		e.CreatedAt = existing.CreatedAt
		e.Version = existing.Version
		for _, t := range existing.Tags {
			e.Tags = appendUniqueStr(e.Tags, t)
		}
	}
	e.Content = mindmapKBMarkdown(doc, rt)
	applyMarkdownFields(e, e.Content)
	e.Meta = map[string]interface{}{
		"mindmapId": doc.ID, "version": doc.Version, "nodeCount": len(doc.Nodes), "type": "tsg-mindmap",
	}
	if err := kb.Put(e); err != nil {
		return nil, fmt.Errorf("写入知识库失败: %w", err)
	}
	kbIndexEntry(e)
	return e, nil
}

func mindmapSyncKB(doc *mindmap.Document, rt *mindmap.RunState) {
	if _, err := mindmapSyncKBEntry(doc, rt); err != nil {
		logMsg("[MINDMAP] 知识库同步跳过: " + err.Error())
	}
}

func handleMindmapKB(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method == http.MethodGet {
		if _, ok := mindmapRequireRole(w, r, mindmapReadRoles); !ok {
			return
		}
		if kb == nil {
			kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "知识库未初始化"})
			return
		}
		entry, err := kb.Get("mindmap:" + id)
		if err != nil {
			kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "尚未同步到知识库"})
			return
		}
		kernel.WriteJSON(w, map[string]interface{}{
			"ok": true, "entryId": entry.ID, "name": entry.Name, "category": entry.Category,
			"level": entry.Level, "version": entry.Version, "updatedAt": entry.UpdatedAt,
			"tags": entry.Tags, "preview": kbPreview(entry.Content, 600),
		})
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	actor, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
	if !ok {
		return
	}
	store := mindmapStore()
	doc, ok := mindmapLoadDoc(w, id)
	if !ok {
		return
	}
	rt := mindmapRuntimeView(store, id)
	entry, err := mindmapSyncKBEntry(doc, rt)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	auditLog("MINDMAP_KB", actor.Name, "map="+id+" entry="+entry.ID)
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "entryId": entry.ID, "version": entry.Version, "updatedAt": entry.UpdatedAt,
	})
}

// mindmapCanvasAgentID 把节点目标映射到画布已知内置智能体（未知回落默认，保证画布可编译）。
func mindmapCanvasAgentID(node mindmap.Node) string {
	t := strings.TrimSpace(node.Target)
	if canvasAgentKnown(t) && t != "" {
		return t
	}
	switch node.Type {
	case "review":
		return "security-analyst"
	case "summary":
		return "summarizer"
	case "develop":
		return "code-assistant"
	default:
		return "default"
	}
}

// mindmapBuildCanvasFlow 把导图执行过程编译为可复用、可定时的 CanvasFlow。
func mindmapBuildCanvasFlow(doc *mindmap.Document, flowID string, schedule *CanvasSchedule) (CanvasFlow, error) {
	if doc == nil {
		return CanvasFlow{}, errors.New("导图为空")
	}
	persona := currentPersona().ID
	if !canvasPersonaKnown(persona) {
		persona = "general"
	}
	flow := CanvasFlow{
		ID: flowID, Name: mindmapTruncateRunes("导图模块："+doc.Name, 120),
		Description: mindmapTruncateRunes("由思维导图 "+doc.ID+" 沉淀；定位："+doc.Positioning, 900),
		Persona:     persona, Schedule: schedule,
	}
	flow.Nodes = []CanvasNode{
		{ID: "start", Type: "trigger", Label: "开始"},
		{ID: "sec", Type: "keypoint", Keypoint: "security.inbound", Label: "入站安全（锁定）"},
		{ID: "plan", Type: "keypoint", Keypoint: "agent.plan", Label: "智能体规划"},
		{ID: "guard", Type: "keypoint", Keypoint: "tool.guard", Label: "工具守卫（锁定）"},
		{ID: "exec", Type: "keypoint", Keypoint: "model.execute", Label: "模型执行（锁定）"},
	}
	flow.Edges = []CanvasEdge{
		{From: "start", To: "sec"}, {From: "sec", To: "plan"},
		{From: "plan", To: "guard"}, {From: "guard", To: "exec"},
	}
	choiceByID := map[string]mindmap.Node{}
	for _, n := range doc.Nodes {
		if n.Type == "choice" {
			choiceByID[n.ID] = n
		}
	}
	prev := "exec"
	stageSeq := 0
	for _, n := range doc.Nodes {
		switch n.Type {
		case "positioning", "choice", "collab", "module", "note", "kb":
			continue
		}
		if n.Status == "skipped" {
			continue
		}
		if parentChoice, ok := choiceByID[n.ParentID]; ok {
			if parentChoice.Selected == "" || n.Meta["option"] != parentChoice.Selected {
				continue
			}
		}
		if len(flow.Nodes) >= canvasMaxNodes-1 {
			break
		}
		stageSeq++
		id := fmt.Sprintf("s%d", stageSeq)
		var cn CanvasNode
		if strings.EqualFold(n.TargetKind, "client") && isCanvasCollabAgent(n.Target) {
			skill := strings.TrimSpace(n.Skill)
			if skill == "" {
				skill = "agent.bridge"
			}
			cn = CanvasNode{
				ID: id, Type: "collab", Label: mindmapTruncateRunes(n.Title, 120),
				RemoteAgent: strings.TrimSpace(n.Target), Skill: skill,
				Input:  mindmapTruncateRunes(n.Prompt, 1900),
				Config: map[string]string{"waitSeconds": "60", "intent": mindmapTruncateRunes(n.Title, 100)},
			}
		} else {
			cn = CanvasNode{
				ID: id, Type: "agent", Label: mindmapTruncateRunes(n.Title, 120),
				AgentID: mindmapCanvasAgentID(n),
				Input:   mindmapTruncateRunes(n.Prompt, 1900),
			}
		}
		flow.Nodes = append(flow.Nodes, cn)
		flow.Edges = append(flow.Edges, CanvasEdge{From: prev, To: id})
		prev = id
	}
	if stageSeq == 0 {
		cn := CanvasNode{ID: "s1", Type: "agent", AgentID: "default", Label: "执行项目定位", Input: mindmapTruncateRunes(doc.Positioning, 1900)}
		flow.Nodes = append(flow.Nodes, cn)
		flow.Edges = append(flow.Edges, CanvasEdge{From: "exec", To: "s1"})
	}
	valid := validateCanvasFlow(flow)
	if !valid.OK {
		return flow, errors.New("画布流校验失败: " + strings.Join(valid.Errors, "；"))
	}
	return flow, nil
}

func mindmapUpsertCanvasFlow(flow CanvasFlow) (CanvasFlow, error) {
	now := time.Now().UTC()
	cfgMu.Lock()
	idx := -1
	for i := range cfg.Canvas.Flows {
		if cfg.Canvas.Flows[i].ID == flow.ID {
			idx = i
			break
		}
	}
	if idx < 0 && len(cfg.Canvas.Flows) >= canvasMaxFlows {
		cfgMu.Unlock()
		return flow, errors.New("画布数量已达上限（32）")
	}
	if idx >= 0 {
		flow.Version = cfg.Canvas.Flows[idx].Version + 1
	} else {
		flow.Version = 1
	}
	flow.UpdatedAt = now
	if idx >= 0 {
		cfg.Canvas.Flows[idx] = cloneCanvasFlow(flow)
	} else {
		cfg.Canvas.Flows = append(cfg.Canvas.Flows, cloneCanvasFlow(flow))
	}
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	return flow, nil
}

// mindmapPromoteNode 把当前导图执行过程沉淀为模块记录并生成/更新画布流。
func mindmapPromoteNode(doc *mindmap.Document, rt *mindmap.RunState, nodeID string) (output, moduleID, canvasID string, err error) {
	if doc == nil {
		return "", "", "", errors.New("导图为空")
	}
	mindmapUniqueLock.Lock()
	moduleID = "mmmod-" + strings.TrimPrefix(mindmap.NewID(), "mm-")
	mindmapUniqueLock.Unlock()
	now := time.Now().UTC()
	summary := ""
	if n := doc.NodeByID("summary-1"); n != nil {
		summary = mindmapTruncateRunes(strings.TrimSpace(n.Output), 4000)
	}
	if summary == "" && rt != nil {
		summary = mindmapTruncateRunes(strings.TrimSpace(rt.Output), 4000)
	}
	if summary == "" {
		summary = mindmapRunDigest(doc)
	}
	flowID := "mm-" + doc.ID
	canvasID = flowID
	rec := mindmapModuleRecord{
		ID: moduleID, Name: mindmapTruncateRunes(doc.Name+" · 模块", 120), SourceMapID: doc.ID,
		Positioning: doc.Positioning, Summary: summary, CanvasID: canvasID,
		CreatedAt: now, UpdatedAt: now,
		Nodes: append([]mindmap.Node(nil), doc.Nodes...), Edges: append([]mindmap.Edge(nil), doc.Edges...),
	}
	flow, flowErr := mindmapBuildCanvasFlow(doc, flowID, nil)
	if flowErr == nil {
		if _, upErr := mindmapUpsertCanvasFlow(flow); upErr != nil {
			flowErr = upErr
		}
	}
	if flowErr != nil {
		rec.CanvasError = flowErr.Error()
	}
	if addErr := mindmapAddModule(rec); addErr != nil {
		return "", "", "", fmt.Errorf("保存模块记录失败: %w", addErr)
	}
	if idx := doc.NodeIndex(nodeID); idx >= 0 {
		doc.Nodes[idx].ModuleID = moduleID
		if doc.Nodes[idx].Meta == nil {
			doc.Nodes[idx].Meta = map[string]string{}
		}
		doc.Nodes[idx].Meta["canvasId"] = canvasID
		doc.Nodes[idx].UpdatedAt = now
	}
	var b strings.Builder
	b.WriteString("已沉淀为可复用模块：\n- 模块 ID：" + moduleID + "\n- 画布 ID：" + canvasID + "\n- 来源导图：" + doc.ID + "\n")
	if rec.CanvasError != "" {
		b.WriteString("- 画布生成提示：" + rec.CanvasError + "\n")
	}
	b.WriteString("- 摘要：" + mindmapTruncateRunes(summary, 1200) + "\n")
	return b.String(), moduleID, canvasID, nil
}

func handleMindmapPromote(w http.ResponseWriter, r *http.Request, id string) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	actor, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
	if !ok {
		return
	}
	if mindmapIsBusy(id) {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图正在运行或等待决策，暂不能沉淀模块"})
		return
	}
	store := mindmapStore()
	doc, ok := mindmapLoadDoc(w, id)
	if !ok {
		return
	}
	rt := mindmapRuntimeView(store, id)
	target := ""
	for i := len(doc.Nodes) - 1; i >= 0; i-- {
		if doc.Nodes[i].Type == "module" {
			target = doc.Nodes[i].ID
			break
		}
	}
	if target == "" {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": "导图中没有 module 类型节点，无法沉淀"})
		return
	}
	output, moduleID, canvasID, err := mindmapPromoteNode(doc, rt, target)
	if err != nil {
		mindmapWriteError(w, err)
		return
	}
	idx := doc.NodeIndex(target)
	doc.Nodes[idx].Status = "done"
	doc.Nodes[idx].Output = output
	doc.Nodes[idx].Error = ""
	if err := store.Save(doc); err != nil {
		mindmapWriteError(w, err)
		return
	}
	mindmapSyncKB(doc, rt)
	auditLog("MINDMAP_PROMOTE", actor.Name, "map="+id+" module="+moduleID+" canvas="+canvasID)
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "moduleId": moduleID, "canvasId": canvasID, "output": output, "document": doc,
	})
}

func handleMindmapSchedule(w http.ResponseWriter, r *http.Request, id string) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	actor, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
	if !ok {
		return
	}
	if mindmapIsBusy(id) {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图正在运行或等待决策，暂不能配置定时任务"})
		return
	}
	var sched CanvasSchedule
	if !mindmapDecodeJSON(w, r, &sched) {
		return
	}
	doc, ok := mindmapLoadDoc(w, id)
	if !ok {
		return
	}
	if strings.TrimSpace(sched.Goal) == "" {
		sched.Goal = doc.Positioning
	}
	flow, err := mindmapBuildCanvasFlow(doc, "mm-"+doc.ID, &sched)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	var errs []string
	validateCanvasSchedule(&sched, flow.Persona, func(m string) { errs = append(errs, m) })
	if len(errs) > 0 {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{"ok": false, "error": "定时配置校验未通过", "errors": errs})
		return
	}
	flow.Schedule = &sched
	saved, err := mindmapUpsertCanvasFlow(flow)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	auditLog("MINDMAP_SCHEDULE", actor.Name, fmt.Sprintf("map=%s flow=%s enabled=%v", id, saved.ID, sched.Enabled))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "flowId": saved.ID, "flow": saved, "schedule": saved.Schedule})
}
