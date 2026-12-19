package main

// 智能体受限 shell 的 HTTP 接线层。
//
// 本文件是 internal/shell 与根包之间的三个适配器：
//   1. platformHost：把 internal/platform.Provider 包装成 shell.hostCap；
//   2. kbAdapter：把 *KnowledgeBase 包装成 shell.kbCap，并在这里做
//      按角色的敏感度分级——授权发生在能力边界，不依赖调用方自觉；
//   3. handleAgentShell：POST /api/agent/shell 的处理函数，
//      requireRole 门禁 + 审计 + shell.Run。
//
// 安全不变量：shell 包内没有任何 os/exec；本层也不为 shell 打开任何子进程。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mindmap"
	"github.com/HP-jh/TarsSecureGuard/internal/platform"
	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

// agentShell 实例在 main() 启动时构造（见 main.go 的 initAgentShell）。
var agentShell *shell.Shell

func initAgentShell() {
	agentShell = shell.New(platformHost{}, kbAdapter{maxLevel: levelForRole("")}, version)
	agentShell.SetMindmap(mindmapShellAdapter{})
	initAgentShellDrift(agentShell)
}

// mindmapShellAdapter 把思维导图存储适配成 shell 的只读 mindCap（v5.7.0）。
type mindmapShellAdapter struct{}

func (mindmapShellAdapter) List() ([]map[string]interface{}, error) {
	list, err := mindmapStore().List()
	if err != nil {
		return nil, err
	}
	out := make([]map[string]interface{}, 0, len(list))
	for _, s := range list {
		out = append(out, map[string]interface{}{
			"id": s.ID, "name": s.Name, "version": s.Version, "nodeCount": s.NodeCount,
			"runtime": s.Runtime, "updatedAt": s.UpdatedAt,
		})
	}
	return out, nil
}

func (mindmapShellAdapter) Get(id string) (map[string]interface{}, error) {
	return mindmapSnapshot(strings.TrimSpace(id))
}

func (mindmapShellAdapter) Context(id, format string, maxRunes int) (string, error) {
	store := mindmapStore()
	doc, err := store.Load(strings.TrimSpace(id))
	if err != nil {
		return "", err
	}
	rt := mindmapRuntimeView(store, strings.TrimSpace(id))
	return mindmap.BuildContext(doc, rt, mindmap.ContextOptions{
		Format: format, MaxRunes: maxRunes, IncludeRuns: true, OutputRunes: 1200, IncludeEmpty: true,
	}), nil
}

// levelForRole 把角色映射到知识库可读上限。未知角色按最低处理（fail-closed）。
func levelForRole(role string) (max KnowledgeLevel) {
	switch role {
	case "admin", "global_admin", "global_auditor", "auditor":
		return LevelConfidential
	case "agent", "user", "team_lead":
		return LevelInternal
	default:
		return LevelPublic
	}
}

// platformHost 适配 internal/platform.Provider → shell.hostCap。
type platformHost struct{}

func (platformHost) SysInfo(ctx context.Context) (map[string]interface{}, error) {
	p := platform.Current()
	info, err := p.SystemInfo(ctx)
	if err != nil {
		return nil, err
	}
	return structToMap(info), nil
}

func (platformHost) Ports(ctx context.Context) ([]map[string]interface{}, error) {
	ports, err := platform.Current().ListeningPorts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]interface{}, 0, len(ports))
	for _, x := range ports {
		out = append(out, structToMap(x))
	}
	return out, nil
}

func (platformHost) Processes(ctx context.Context, limit int) ([]map[string]interface{}, error) {
	procs, err := platform.Current().Processes(ctx, limit)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]interface{}, 0, len(procs))
	for _, x := range procs {
		out = append(out, structToMap(x))
	}
	return out, nil
}

func (platformHost) Services(ctx context.Context) ([]map[string]interface{}, error) {
	svcs, err := platform.Current().Services(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]interface{}, 0, len(svcs))
	for _, x := range svcs {
		out = append(out, structToMap(x))
	}
	return out, nil
}

func (platformHost) Firewall(ctx context.Context) (map[string]interface{}, error) {
	fw, err := platform.Current().Firewall(ctx)
	m := structToMap(fw)
	if err != nil {
		m["warning"] = err.Error() // 部分数据 + warning：C1 原则，不静默
	}
	return m, nil
}

// kbAdapter 适配 *KnowledgeBase → shell.kbCap，按角色做敏感度分级。
type kbAdapter struct {
	maxLevel KnowledgeLevel
}

func (a kbAdapter) entryToMap(e *KnowledgeEntry) map[string]interface{} {
	return map[string]interface{}{
		"id": e.ID, "name": e.Name, "category": e.Category,
		"level": e.Level.String(), "tags": e.Tags,
		"content":    e.Content,
		"updated_at": e.UpdatedAt.Format(time.RFC3339),
		"version":    e.Version,
	}
}

// readable 判断调用方可否读取该条目。
func (a kbAdapter) readable(e *KnowledgeEntry) bool { return e.Level <= a.maxLevel }

func (kbAdapter) Search(c shell.Caller, query string, max int) ([]map[string]interface{}, error) {
	adm := kbAdapter{maxLevel: levelForRole(c.Role)}
	if adm.maxLevel == 0 && c.Role != "readonly" && c.Role != "user" {
		// fail-closed：未知角色不给内部条目
		adm.maxLevel = LevelPublic
	}
	entries := kb.List("", adm.maxLevel)
	q := strings.ToLower(query)
	out := []map[string]interface{}{}
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.Name), q) ||
			strings.Contains(strings.ToLower(e.Content), q) ||
			entryHasTag(e, q) {
			out = append(out, adm.entryToMap(e))
			if len(out) >= max {
				break
			}
		}
	}
	return out, nil
}

func entryHasTag(e *KnowledgeEntry, q string) bool {
	for _, t := range e.Tags {
		if strings.EqualFold(t, q) {
			return true
		}
	}
	return false
}

func (a kbAdapter) GetByID(c shell.Caller, id string) (map[string]interface{}, error) {
	a.maxLevel = levelForRole(c.Role) // 授权随调用方实时推导，构造值仅兜底
	e, err := kb.Get(id)
	if err != nil {
		return nil, err
	}
	if !a.readable(e) {
		return nil, fmt.Errorf("条目敏感度高于当前角色上限")
	}
	return a.entryToMap(e), nil
}

func (a kbAdapter) ListByCategory(c shell.Caller, category string, max int) ([]map[string]interface{}, error) {
	a.maxLevel = levelForRole(c.Role)
	entries := kb.List(category, a.maxLevel)
	out := []map[string]interface{}{}
	for _, e := range entries {
		out = append(out, a.entryToMap(e))
		if len(out) >= max {
			break
		}
	}
	return out, nil
}

func (a kbAdapter) Stats(c shell.Caller) map[string]interface{} {
	a.maxLevel = levelForRole(c.Role)
	entries := kb.List("", a.maxLevel)
	byCat := map[string]int{}
	byLevel := map[string]int{}
	for _, e := range entries {
		byCat[e.Category]++
		byLevel[e.Level.String()]++
	}
	return map[string]interface{}{
		"total": len(entries), "by_category": byCat, "by_level": byLevel,
		"max_level": a.maxLevel.String(),
	}
}

func (a kbAdapter) Add(c shell.Caller, title, category, content string, tags []string) (map[string]interface{}, error) {
	e := &KnowledgeEntry{
		Name:     title,
		Category: category,
		Level:    LevelInternal, // 智能体写入固定 L1
		Content:  content,
		Tags:     tags,
		Meta: map[string]interface{}{
			"source":   "agent_shell",
			"agent":    c.Name,
			"agent_ip": c.IP,
		},
	}
	if err := kb.Put(e); err != nil {
		return nil, err
	}
	return map[string]interface{}{"id": e.ID, "checksum": e.Checksum}, nil
}

func (a kbAdapter) DeleteByID(c shell.Caller, id string) error {
	// shell 层已限定管理员才能到达这里；适配层不再二次放行
	return kb.Delete(id)
}

// structToMap 走 JSON 往返，把 platform 的结构体转成通用 map（字段名取 json tag）。
func structToMap(v interface{}) map[string]interface{} {
	b, _ := json.Marshal(v)
	m := map[string]interface{}{}
	json.Unmarshal(b, &m)
	return m
}

// handleAgentShell POST /api/agent/shell
// 请求体：{"cmd":"kb.search","args":["xxx"],"intent":"...","cap_token":"..."}
//
// 三条硬性要求（R5）：
//  1. intent 必填——没有声明就拒绝，并记 AGENT_SHELL_DENY；
//  2. cap_token 必须由 /api/agent/intent 签发，绑定同一用户/命令/意图；
//  3. 每次调用都写一条审计，带六层闸门轨迹与 actor/phase（R1/R6）。
func handleAgentShell(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	name, role, ok := userFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		Cmd      string   `json:"cmd"`
		Args     []string `json:"args"`
		Intent   string   `json:"intent"`
		CapToken string   `json:"cap_token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	caller := shell.Caller{Name: name, Role: role, IP: kernel.ClientIP(r)}

	deny := func(reason string, err error) {
		auditLog("AGENT_SHELL_DENY", name,
			fmt.Sprintf("cmd=%s reason=%s actor=%s phase=%s intent=%q err=%v",
				req.Cmd, reason, role, actorPhase(role), truncateIntent(req.Intent), err))
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]interface{}{
			"ok": false, "error": err.Error(), "reason": reason, "cmd": req.Cmd,
			"hint": "先 POST /api/agent/intent 声明意图并换取 cap_token，再把两者一起提交",
		})
	}

	if req.Args == nil {
		req.Args = []string{}
	}
	// 令牌校验先于闸门：没有合法授权就不用浪费六层的计算。
	if err := capVerify(req.CapToken, name, role, req.Cmd, req.Intent); err != nil {
		deny("token_invalid", err)
		return
	}

	// v5.5 L3-3：意图漂移判定放在闸门之前——声明本身就是要被审视的对象。
	if why, hit := IntentDrifted(name, req.Intent, agentShell.CommandTrust(req.Cmd) >= shell.TrustWrite); hit {
		auditLogT("INTENT_DRIFT", "*", "", name, "cmd="+req.Cmd+" "+why)
		sseEmitIntercept("warn", "意图漂移", req.Cmd, caller.IP, "/api/agent/shell")
	}
	d := agentShell.Preflight(caller, req.Cmd, req.Args, req.Intent)
	status := "ok"
	if !d.Allowed {
		status = "deny@" + string(d.Layer)
	}
	// 每次调用一条审计：六个层的结果全在 trail 里，拒绝能定位到层。
	auditLog("AGENT_SHELL", name,
		fmt.Sprintf("cmd=%s status=%s trust=%s/%s layer=%s trail=%s actor=%s phase=%s intent=%q",
			req.Cmd, status, d.Trust, d.Command, d.Layer, d.TrailString(),
			role, actorPhase(role), truncateIntent(req.Intent)))

	if !d.Allowed {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]interface{}{
			"ok": false, "error": d.Reason, "layer": string(d.Layer), "cmd": req.Cmd,
			"trust": d.Trust.String(), "required": d.Command.String(), "trail": d.Trail,
		})
		return
	}

	out, err := agentShell.Execute(caller, req.Cmd, req.Args, d)
	if err != nil {
		auditLog("AGENT_SHELL_FAIL", name, fmt.Sprintf("cmd=%s actor=%s err=%v", req.Cmd, role, err))
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{
			"ok": false, "error": err.Error(), "cmd": req.Cmd,
		})
		return
	}
	shell.NoteDrift(caller, req.Cmd, d.Command)       // v5.5：网关用 Preflight+Execute，需显式记账
	if what, ok := chainSensitiveReads[req.Cmd]; ok { // 知识库读取同样进链式判定
		markSensitiveRead(name, what)
	}
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "cmd": req.Cmd, "out": out, "trail": d.Trail})
}

// handleAgentCapabilities GET /api/agent/capabilities
// 返回"我这个角色能调哪些命令"的清单：验证者看到的就是一份只读能力表。
func handleAgentCapabilities(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	name, role, ok := userFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "user": name, "role": role, "phase": actorPhase(role),
		"capabilities": agentShell.CapabilitiesFor(role),
	})
}
