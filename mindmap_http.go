package main

// mindmap_http.go —— v5.7.0 3D 分层思维导图的 HTTP 入口与文档 CRUD。
// 领域逻辑在 internal/mindmap；本文件只做鉴权、JSON 编解码、审计与网关适配。

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mindmap"
)

const mindmapMaxBody = 2 << 20

var (
	mindmapReadRoles   = []string{"admin", "global_admin", "team_lead", "user", "agent", "verifier"}
	mindmapWriteRoles  = []string{"admin", "global_admin", "team_lead"}
	mindmapChoiceRoles = []string{"admin", "global_admin", "team_lead", "user"}
	mindmapAdminRoles  = []string{"admin", "global_admin"}
)

func mindmapStore() *mindmap.Store {
	return mindmap.NewStore(filepath.Join(appDir(), "state", "mindmaps"))
}

func mindmapNewNodeID() string {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err == nil {
		return "n-" + hex.EncodeToString(b)
	}
	return fmt.Sprintf("n-%x", time.Now().UnixNano())
}

func mindmapRoleAllowed(role string, allowed []string) bool {
	for _, r := range allowed {
		if role == r {
			return true
		}
	}
	return false
}

func mindmapRequireRole(w http.ResponseWriter, r *http.Request, allowed []string) (Identity, bool) {
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return Identity{}, false
	}
	if !mindmapRoleAllowed(id.Role, allowed) {
		auditLog("MINDMAP_DENY", id.Name, "role="+id.Role+" path="+r.URL.Path)
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "当前角色无权执行该思维导图操作"})
		return Identity{}, false
	}
	return id, true
}

func mindmapDecodeJSON(w http.ResponseWriter, r *http.Request, dst interface{}) bool {
	r.Body = http.MaxBytesReader(w, r.Body, mindmapMaxBody)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		msg := "请求体不是合法 JSON"
		if !errors.Is(err, io.EOF) {
			msg += ": " + err.Error()
		}
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": msg})
		return false
	}
	return true
}

func mindmapWriteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mindmap.ErrNotFound):
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "导图不存在"})
	case errors.Is(err, mindmap.ErrInvalid):
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
	case errors.Is(err, mindmap.ErrTooLarge):
		kernel.WriteJSONStatus(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
	default:
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
}

func mindmapLoadDoc(w http.ResponseWriter, id string) (*mindmap.Document, bool) {
	doc, err := mindmapStore().Load(id)
	if err != nil {
		mindmapWriteError(w, err)
		return nil, false
	}
	return doc, true
}

func mindmapRuntimeView(store *mindmap.Store, id string) *mindmap.RunState {
	rt, err := store.LoadRuntime(id)
	if err != nil || rt == nil {
		return &mindmap.RunState{MapID: id, Status: "idle", Events: []mindmap.Event{}}
	}
	if rt.Events == nil {
		rt.Events = []mindmap.Event{}
	}
	return rt
}

func mindmapSnapshot(id string) (map[string]interface{}, error) {
	store := mindmapStore()
	doc, err := store.Load(id)
	if err != nil {
		return nil, err
	}
	rt := mindmapRuntimeView(store, id)
	valid := mindmap.Validate(doc)
	return map[string]interface{}{
		"ok":         true,
		"document":   doc,
		"runtime":    rt,
		"validation": valid,
		"devices":    mindmapDeviceSnapshot(),
		"agents":     canvasAgentsList(),
		"models":     canvasModelsList(),
		"modules":    mindmapListModules(),
		"layers":     mindmap.DefaultLayers(),
	}, nil
}

func handleMindmapCollection(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if _, ok := mindmapRequireRole(w, r, mindmapReadRoles); !ok {
			return
		}
		list, err := mindmapStore().List()
		if err != nil {
			mindmapWriteError(w, err)
			return
		}
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "maps": list, "total": len(list), "moduleEnabled": moduleEnabledByID("mindmap")})
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	id, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
	if !ok {
		return
	}
	var req struct {
		Name        string `json:"name"`
		Template    string `json:"template"`
		Positioning string `json:"positioning"`
		Description string `json:"description"`
	}
	if !mindmapDecodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if utf8.RuneCountInString(req.Name) > mindmap.MaxNameRunes {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": "导图名称不超过 120 字"})
		return
	}
	var doc *mindmap.Document
	switch strings.ToLower(strings.TrimSpace(req.Template)) {
	case "empty", "blank":
		doc = mindmap.NewDocument(req.Name, strings.TrimSpace(req.Positioning))
	case "", "story":
		doc = mindmap.NewStoryTemplate(req.Name)
		if strings.TrimSpace(req.Positioning) != "" {
			doc.Positioning = strings.TrimSpace(req.Positioning)
			if len(doc.Nodes) > 0 {
				doc.Nodes[0].Prompt = doc.Positioning
			}
		}
	default:
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": "template 只支持 story 或 empty"})
		return
	}
	if strings.TrimSpace(req.Description) != "" {
		doc.Description = strings.TrimSpace(req.Description)
	}
	doc.Normalize()
	mindmap.Layout(doc)
	if v := mindmap.Validate(doc); !v.OK {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{"ok": false, "error": "导图校验未通过", "validation": v})
		return
	}
	if err := mindmapStore().Save(doc); err != nil {
		mindmapWriteError(w, err)
		return
	}
	auditLog("MINDMAP_CREATE", id.Name, "map="+doc.ID+" template="+req.Template)
	mindmapSyncKB(doc, nil)
	kernel.WriteJSONStatus(w, http.StatusCreated, map[string]interface{}{"ok": true, "document": doc})
}

func handleMindmapModules(w http.ResponseWriter, r *http.Request) {
	if _, ok := mindmapRequireRole(w, r, mindmapReadRoles); !ok {
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "modules": mindmapListModules()})
}

func handleMindmapImport(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	id, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
	if !ok {
		return
	}
	var doc mindmap.Document
	if !mindmapDecodeJSON(w, r, &doc) {
		return
	}
	if doc.ID == "" {
		doc.ID = mindmap.NewID()
	}
	if !mindmap.IsSafeID(doc.ID) {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": "导图 ID 非法"})
		return
	}
	store := mindmapStore()
	if _, err := store.Load(doc.ID); err == nil {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "同 ID 导图已存在，请先导出或改名后导入"})
		return
	}
	doc.Normalize()
	doc.CreatedAt = time.Now().UTC()
	doc.Version = 0
	mindmap.Layout(&doc)
	if v := mindmap.Validate(&doc); !v.OK {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{"ok": false, "error": "导入导图校验未通过", "validation": v})
		return
	}
	if err := store.Save(&doc); err != nil {
		mindmapWriteError(w, err)
		return
	}
	auditLog("MINDMAP_IMPORT", id.Name, "map="+doc.ID)
	mindmapSyncKB(&doc, nil)
	kernel.WriteJSONStatus(w, http.StatusCreated, map[string]interface{}{"ok": true, "document": &doc})
}

// handleMindmapItem 处理 /api/mindmaps/{id}/... 全部子路由。
func handleMindmapItem(w http.ResponseWriter, r *http.Request) {
	if _, ok := mindmapRequireRole(w, r, mindmapReadRoles); !ok {
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/mindmaps/"), "/")
	if rest == "" {
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "缺少导图 ID"})
		return
	}
	parts := strings.Split(rest, "/")
	id := parts[0]
	if !mindmap.IsSafeID(id) {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "导图 ID 非法"})
		return
	}
	sub := ""
	if len(parts) > 1 {
		sub = parts[1]
	}
	switch {
	case sub == "":
		handleMindmapDoc(w, r, id)
	case sub == "validate":
		handleMindmapValidate(w, r, id)
	case sub == "layout":
		handleMindmapLayout(w, r, id)
	case sub == "nodes":
		if len(parts) == 2 {
			handleMindmapNodeAdd(w, r, id)
		} else if len(parts) == 3 && mindmap.IsSafeID(parts[2]) {
			handleMindmapNodeItem(w, r, id, parts[2])
		} else {
			kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "未知节点路径"})
		}
	case sub == "run" && len(parts) == 2:
		handleMindmapRun(w, r, id)
	case sub == "choice" && len(parts) == 2:
		handleMindmapChoice(w, r, id)
	case sub == "context" && len(parts) == 2:
		handleMindmapContext(w, r, id)
	case sub == "export" && len(parts) == 2:
		handleMindmapExport(w, r, id)
	case sub == "kb" && len(parts) == 2:
		handleMindmapKB(w, r, id)
	case sub == "promote" && len(parts) == 2:
		handleMindmapPromote(w, r, id)
	case sub == "schedule" && len(parts) == 2:
		handleMindmapSchedule(w, r, id)
	default:
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "未知思维导图接口"})
	}
}

func handleMindmapDoc(w http.ResponseWriter, r *http.Request, id string) {
	switch r.Method {
	case http.MethodGet:
		snap, err := mindmapSnapshot(id)
		if err != nil {
			mindmapWriteError(w, err)
			return
		}
		kernel.WriteJSON(w, snap)
	case http.MethodPut:
		actor, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
		if !ok {
			return
		}
		if mindmapIsBusy(id) {
			kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图正在运行或等待决策，暂不能保存修改"})
			return
		}
		store := mindmapStore()
		existing, err := store.Load(id)
		if err != nil {
			mindmapWriteError(w, err)
			return
		}
		var doc mindmap.Document
		if !mindmapDecodeJSON(w, r, &doc) {
			return
		}
		if doc.ID == "" {
			doc.ID = id
		}
		if doc.ID != id {
			kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": "请求体 ID 与路径不一致"})
			return
		}
		doc.Version = existing.Version
		doc.CreatedAt = existing.CreatedAt
		doc.Normalize()
		mindmap.Layout(&doc)
		if v := mindmap.Validate(&doc); !v.OK {
			kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{"ok": false, "error": "导图校验未通过", "validation": v})
			return
		}
		if err := store.Save(&doc); err != nil {
			mindmapWriteError(w, err)
			return
		}
		auditLog("MINDMAP_SAVE", actor.Name, fmt.Sprintf("map=%s nodes=%d version=%d", id, len(doc.Nodes), doc.Version))
		rt := mindmapRuntimeView(store, id)
		mindmapSyncKB(&doc, rt)
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "document": &doc, "validation": mindmap.Validate(&doc)})
	case http.MethodDelete:
		actor, ok := mindmapRequireRole(w, r, mindmapAdminRoles)
		if !ok {
			return
		}
		if mindmapIsBusy(id) {
			kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图正在运行或等待决策，暂不能删除"})
			return
		}
		if err := mindmapStore().Delete(id); err != nil {
			mindmapWriteError(w, err)
			return
		}
		auditLog("MINDMAP_DELETE", actor.Name, "map="+id)
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "deleted": id})
	default:
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func handleMindmapValidate(w http.ResponseWriter, r *http.Request, id string) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if _, ok := mindmapRequireRole(w, r, mindmapReadRoles); !ok {
		return
	}
	doc, ok := mindmapLoadDoc(w, id)
	if !ok {
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "validation": mindmap.Validate(doc)})
}

func handleMindmapLayout(w http.ResponseWriter, r *http.Request, id string) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	actor, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
	if !ok {
		return
	}
	if mindmapIsBusy(id) {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图正在运行或等待决策，暂不能重新布局"})
		return
	}
	store := mindmapStore()
	doc, ok := mindmapLoadDoc(w, id)
	if !ok {
		return
	}
	mindmap.Layout(doc)
	if err := store.Save(doc); err != nil {
		mindmapWriteError(w, err)
		return
	}
	auditLog("MINDMAP_LAYOUT", actor.Name, "map="+id)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "document": doc})
}

func handleMindmapNodeAdd(w http.ResponseWriter, r *http.Request, id string) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	actor, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
	if !ok {
		return
	}
	if mindmapIsBusy(id) {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图正在运行或等待决策，暂不能新增节点"})
		return
	}
	var req struct {
		ParentID   string            `json:"parentId"`
		Type       string            `json:"type"`
		Title      string            `json:"title"`
		Prompt     string            `json:"prompt"`
		Layer      *int              `json:"layer"`
		TargetKind string            `json:"targetKind"`
		Target     string            `json:"target"`
		Runtime    string            `json:"runtime"`
		Skill      string            `json:"skill"`
		Options    []mindmap.Option  `json:"options"`
		Meta       map[string]string `json:"meta"`
	}
	if !mindmapDecodeJSON(w, r, &req) {
		return
	}
	store := mindmapStore()
	doc, ok := mindmapLoadDoc(w, id)
	if !ok {
		return
	}
	parentID := strings.TrimSpace(req.ParentID)
	if parentID == "" {
		parentID = "root"
	}
	parent := doc.NodeByID(parentID)
	if parent == nil {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": "父节点不存在: " + parentID})
		return
	}
	typ := strings.ToLower(strings.TrimSpace(req.Type))
	if typ == "" {
		typ = "prompt"
	}
	layer := mindmap.DefaultLayerFor(typ, parent.Type)
	if req.Layer != nil {
		layer = *req.Layer
	}
	node := mindmap.Node{
		ID: mindmapNewNodeID(), ParentID: parentID, Type: typ, Title: strings.TrimSpace(req.Title),
		Prompt: req.Prompt, Layer: layer, Status: "idle", TargetKind: strings.TrimSpace(req.TargetKind),
		Target: strings.TrimSpace(req.Target), Runtime: strings.TrimSpace(req.Runtime),
		Skill: strings.TrimSpace(req.Skill), Options: req.Options, Meta: req.Meta,
	}
	if node.Title == "" {
		node.Title = "新节点"
	}
	if node.TargetKind == "" {
		node.TargetKind = "local"
	}
	doc.Nodes = append(doc.Nodes, node)
	doc.Normalize()
	if len(doc.Nodes) > mindmap.MaxNodes {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": "节点数量已达上限"})
		return
	}
	mindmap.Layout(doc)
	if v := mindmap.Validate(doc); !v.OK {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{"ok": false, "error": "新增节点后导图校验未通过", "validation": v})
		return
	}
	if err := store.Save(doc); err != nil {
		mindmapWriteError(w, err)
		return
	}
	auditLog("MINDMAP_NODE_ADD", actor.Name, "map="+id+" node="+node.ID)
	mindmapSyncKB(doc, nil)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "document": doc, "nodeId": node.ID})
}

func handleMindmapNodeItem(w http.ResponseWriter, r *http.Request, id, nodeID string) {
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		actor, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
		if !ok {
			return
		}
		if mindmapIsBusy(id) {
			kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图正在运行或等待决策，暂不能修改节点"})
			return
		}
		store := mindmapStore()
		doc, ok := mindmapLoadDoc(w, id)
		if !ok {
			return
		}
		idx := doc.NodeIndex(nodeID)
		if idx < 0 {
			kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "节点不存在: " + nodeID})
			return
		}
		var in mindmap.Node
		if !mindmapDecodeJSON(w, r, &in) {
			return
		}
		cur := &doc.Nodes[idx]
		if strings.TrimSpace(in.Title) != "" {
			cur.Title = strings.TrimSpace(in.Title)
		}
		cur.Prompt = in.Prompt
		cur.Layer = in.Layer
		cur.TargetKind = strings.ToLower(strings.TrimSpace(in.TargetKind))
		if cur.TargetKind == "" {
			cur.TargetKind = "local"
		}
		cur.Target = strings.TrimSpace(in.Target)
		cur.Runtime = strings.TrimSpace(in.Runtime)
		cur.Skill = strings.TrimSpace(in.Skill)
		cur.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
		if cur.Type == "choice" && len(in.Options) >= 2 {
			cur.Options = in.Options
		}
		if in.Meta != nil {
			cur.Meta = in.Meta
		}
		if in.Pinned {
			cur.Pinned = true
			cur.X, cur.Y, cur.Z = in.X, in.Y, in.Z
		} else {
			cur.Pinned = false
		}
		doc.Normalize()
		mindmap.Layout(doc)
		if v := mindmap.Validate(doc); !v.OK {
			kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{"ok": false, "error": "节点校验未通过", "validation": v})
			return
		}
		if err := store.Save(doc); err != nil {
			mindmapWriteError(w, err)
			return
		}
		auditLog("MINDMAP_NODE_SAVE", actor.Name, "map="+id+" node="+nodeID)
		mindmapSyncKB(doc, nil)
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "document": doc, "node": doc.Nodes[idx]})
	case http.MethodDelete:
		actor, ok := mindmapRequireRole(w, r, mindmapWriteRoles)
		if !ok {
			return
		}
		if mindmapIsBusy(id) {
			kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "导图正在运行或等待决策，暂不能删除节点"})
			return
		}
		store := mindmapStore()
		doc, ok := mindmapLoadDoc(w, id)
		if !ok {
			return
		}
		idx := doc.NodeIndex(nodeID)
		if idx < 0 {
			kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "节点不存在: " + nodeID})
			return
		}
		if doc.Nodes[idx].ParentID == "" {
			kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]string{"error": "不能删除根节点"})
			return
		}
		drop := map[string]bool{nodeID: true}
		for changed := true; changed; {
			changed = false
			for _, n := range doc.Nodes {
				if !drop[n.ID] && drop[n.ParentID] {
					drop[n.ID] = true
					changed = true
				}
			}
		}
		kept := make([]mindmap.Node, 0, len(doc.Nodes))
		for _, n := range doc.Nodes {
			if !drop[n.ID] {
				kept = append(kept, n)
			}
		}
		doc.Nodes = kept
		edges := make([]mindmap.Edge, 0, len(doc.Edges))
		for _, e := range doc.Edges {
			if !drop[e.From] && !drop[e.To] {
				edges = append(edges, e)
			}
		}
		doc.Edges = edges
		mindmap.Layout(doc)
		if v := mindmap.Validate(doc); !v.OK {
			kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{"ok": false, "error": "删除后导图校验未通过", "validation": v})
			return
		}
		if err := store.Save(doc); err != nil {
			mindmapWriteError(w, err)
			return
		}
		auditLog("MINDMAP_NODE_DELETE", actor.Name, "map="+id+" node="+nodeID)
		mindmapSyncKB(doc, nil)
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "document": doc, "deleted": nodeID})
	default:
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func handleMindmapContext(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := mindmapRequireRole(w, r, mindmapReadRoles); !ok {
		return
	}
	store := mindmapStore()
	doc, err := store.Load(id)
	if err != nil {
		mindmapWriteError(w, err)
		return
	}
	rt := mindmapRuntimeView(store, id)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	maxRunes, _ := strconv.Atoi(r.URL.Query().Get("maxRunes"))
	out := mindmap.BuildContext(doc, rt, mindmap.ContextOptions{
		Format: format, MaxRunes: maxRunes, IncludeRuns: true, OutputRunes: 1200, IncludeEmpty: true,
	})
	w.Header().Set("X-TSG-Mindmap-Version", strconv.Itoa(doc.Version))
	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	}
	_, _ = w.Write([]byte(out))
}

func handleMindmapExport(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := mindmapRequireRole(w, r, mindmapReadRoles); !ok {
		return
	}
	doc, ok := mindmapLoadDoc(w, id)
	if !ok {
		return
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		mindmapWriteError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", id+".mindmap.json"))
	_, _ = w.Write(data)
}

// mindmapFileStat 用于诊断（不暴露到无权限接口）。
func mindmapFileStat(id string) (int64, bool) {
	if !mindmap.IsSafeID(id) {
		return 0, false
	}
	st, err := os.Stat(filepath.Join(appDir(), "state", "mindmaps", id+".mindmap.json"))
	if err != nil {
		return 0, false
	}
	return st.Size(), true
}
