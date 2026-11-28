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
	"github.com/HP-jh/TarsSecureGuard/internal/platform"
	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

// agentShell 实例在 main() 启动时构造（见 main.go 的 initAgentShell）。
var agentShell *shell.Shell

func initAgentShell() {
	agentShell = shell.New(platformHost{}, kbAdapter{maxLevel: levelForRole("")}, version)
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
// 请求体：{"cmd":"kb.search","args":["xxx"]}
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
		Cmd  string   `json:"cmd"`
		Args []string `json:"args"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	caller := shell.Caller{Name: name, Role: role, IP: kernel.ClientIP(r)}
	out, err := agentShell.Run(caller, req.Cmd, req.Args)
	status := "ok"
	if err != nil {
		status = "error"
	}
	// 审计每一次调用，含失败——失败模式本身就是情报
	auditLog("AGENT_SHELL", name, "cmd="+req.Cmd+" args="+shell.LogArgs(req.Args)+" status="+status)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{
			"ok": false, "error": err.Error(), "cmd": req.Cmd,
		})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "cmd": req.Cmd, "out": out})
}
