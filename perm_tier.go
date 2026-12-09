package main

// perm_tier.go —— v5.5.58 权限三档（看 / 动 / 管）的运行时接线。
//
// 只做外部工具（mcp: / conn_）：内置 tars_* 工具的安全语义已由守门人
// GK-D1/D2/C1~C3 硬编码，再分一次档只会让两套规则打架。
//
// 三档推导与角色上限在 internal/policy（纯函数、可单测），本文件只负责：
//   - 从配置里取服务器根路径 / 服务器底档；
//   - 按模式（observe / auto）决定"只记"还是"真拦"；
//   - 复用守门人的两段式确认令牌做 step-up（L1 想干 L2/L3 的事，点一次确认）；
//   - 30 分钟记忆：确认过的同一工具不再反复弹；
//   - 审计与计数（计数进 /api/status，给首屏提示卡用）。
//
// 回滚：把 config.json 的 permTier.mode 改成 off，行为等价于本文件不存在。

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/policy"
)

// PermTierCfg 权限后果档配置段（config.json 顶层键 permTier）。
// 默认由 loadConfig 兜底：mode=observe、observedAt=首次启动时间、l3=deny。
type PermTierCfg struct {
	Mode       string `json:"mode"`       // observe（默认，观察期）| auto（生效）| off（关闭）
	L3         string `json:"l3"`         // deny（默认，直接拒）| confirm（每次确认后放行一次）
	ObservedAt string `json:"observedAt"` // 观察期起点（RFC3339）；空 = 用户显式选了观察模式，不到期
}

const (
	permTierObserveWindow = 7 * 24 * time.Hour
	permTierGrantTTL      = 30 * time.Minute
	permTierGrantMax      = 1024
)

var (
	permTierMu         sync.Mutex
	permTierGrants     = map[string]time.Time{} // user|tool -> 到期时间
	permTierRecent     []string                 // 最近被挡/本会被挡的工具名（最多 5）
	permTierWouldBlock int64                    // 观察期"本会被拦"次数（原子）
	permTierDenyCount  int64
	permTierObserveCut bool // 观察期是否已到期切 auto（只审计一次）
)

// permTierSnapshot 读配置快照并补默认值。
func permTierSnapshot() PermTierCfg {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	c := cfg.PermTier
	if c.Mode == "" {
		c.Mode = "observe"
	}
	if c.L3 == "" {
		c.L3 = "deny"
	}
	return c
}

// permTierMode 返回当前生效模式（把"观察期到期"折算成 auto）。
func permTierMode() string {
	c := permTierSnapshot()
	mode := strings.ToLower(strings.TrimSpace(c.Mode))
	switch mode {
	case "off", "auto", "enforce", "observe":
	default:
		mode = "observe" // 未知值按最安全的"只记不拦"处理，绝不默默放成 off
	}
	if mode == "enforce" {
		mode = "auto"
	}
	if mode == "observe" && c.ObservedAt != "" {
		if t, err := time.Parse(time.RFC3339, c.ObservedAt); err == nil {
			if time.Since(t) >= permTierObserveWindow {
				if !permTierObserveCut {
					permTierObserveCut = true
					auditLogT("TIER_OBSERVE_EXPIRED", "", "", "system",
						fmt.Sprintf("观察期已满 %d 天，自动切换 auto 生效", int(permTierObserveWindow.Hours()/24)))
				}
				return "auto"
			}
		}
	}
	return mode
}

// tierFactsFor 只对外部工具（mcp:server:tool / conn_template）构造事实。
// 返回 ok=false 表示该工具不参与分档。
func tierFactsFor(name string, args map[string]interface{}) (policy.ToolFacts, bool) {
	if strings.HasPrefix(name, "conn_") {
		paths, urls := collectScopeValues(args)
		return policy.ToolFacts{Name: strings.TrimPrefix(name, "conn_"), Server: "connector",
			Paths: paths, URLs: urls}, true
	}
	if !strings.HasPrefix(name, "mcp:") {
		return policy.ToolFacts{}, false
	}
	parts := strings.SplitN(strings.TrimPrefix(name, "mcp:"), ":", 2)
	if len(parts) != 2 {
		// 名字不规范：按最坏的服务器底档处理，交给分档默认值抬到 L2。
		return policy.ToolFacts{Name: name}, true
	}
	server, tool := parts[0], parts[1]
	paths, urls := collectScopeValues(args)
	return policy.ToolFacts{
		Name:        tool,
		Server:      server,
		ServerFloor: serverFloorOf(server),
		Bounds:      serverBounds(server),
		Paths:       paths,
		URLs:        urls,
	}, true
}

// serverFloorOf 服务器本身的底档：shell/exec/terminal 类整台都算 L3。
func serverFloorOf(server string) policy.Tier {
	cfgMu.RLock()
	cmd, argv := "", []string(nil)
	for _, s := range cfg.MCP.ExternalServers {
		if s.Name == server {
			cmd, argv = s.Command, s.Args
			break
		}
	}
	cfgMu.RUnlock()
	hay := strings.ToLower(server + " " + cmd + " " + strings.Join(argv, " "))
	for _, k := range []string{"shell", "exec", "terminal", "powershell", "bash", "cmd.exe"} {
		if strings.Contains(hay, k) {
			return policy.TierAdmin
		}
	}
	return policy.TierNone
}

// serverBounds 服务器在 config 里声明的根路径（filesystem 的 args[1:]）。
// args[0] 是脚本/可执行文件路径，不是根，必须跳过。
func serverBounds(server string) []string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	for _, s := range cfg.MCP.ExternalServers {
		if s.Name != server {
			continue
		}
		if len(s.Args) <= 1 {
			return nil
		}
		out := make([]string, 0, len(s.Args)-1)
		for _, a := range s.Args[1:] {
			if strings.HasPrefix(a, "-") { // 跳过命令行开关
				continue
			}
			out = append(out, a)
		}
		return out
	}
	return nil
}

// collectScopeValues 从参数里收路径与 URL（只下钻一层，够覆盖 path/url 这类字段）。
func collectScopeValues(args map[string]interface{}) (paths, urls []string) {
	var walk func(v interface{}, depth int)
	walk = func(v interface{}, depth int) {
		if depth > 2 {
			return
		}
		switch x := v.(type) {
		case string:
			if x == "" || len(x) > 4096 {
				return
			}
			low := strings.ToLower(strings.TrimSpace(x))
			if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
				urls = append(urls, x)
				return
			}
			if len(paths) < 8 && looksPathLike(x) {
				paths = append(paths, x)
			}
		case []interface{}:
			for _, e := range x {
				walk(e, depth+1)
			}
		case map[string]interface{}:
			for _, e := range x {
				walk(e, depth+1)
			}
		}
	}
	for k, v := range args {
		if k == "confirm_token" || k == "_tsgIdentity" {
			continue
		}
		walk(v, 0)
	}
	return paths, urls
}

func looksPathLike(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "\n\r") {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `\\`) {
		return true
	}
	if len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		c := s[0]
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
	}
	return false
}

// tierGrantKey 授予记忆的键：同一用户 + 同一工具。
func tierGrantKey(user, tool string) string { return user + "|" + tool }

func tierGranted(user, tool string) bool {
	permTierMu.Lock()
	defer permTierMu.Unlock()
	exp, ok := permTierGrants[tierGrantKey(user, tool)]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(permTierGrants, tierGrantKey(user, tool))
		return false
	}
	return true
}

func tierRemember(user, tool string) {
	permTierMu.Lock()
	defer permTierMu.Unlock()
	if len(permTierGrants) >= permTierGrantMax { // 简单清扫：先删过期的
		now := time.Now()
		for k, v := range permTierGrants {
			if now.After(v) {
				delete(permTierGrants, k)
			}
		}
	}
	permTierGrants[tierGrantKey(user, tool)] = time.Now().Add(permTierGrantTTL)
}

// permTierGate 工具执行前的档位判定。
// 返回 nil = 放行；返回 *gkConfirmationRequired = 需要一次确认；
// 返回其他 error = 拒绝（调用方转 403 / ERROR）。
func permTierGate(id Identity, name string, args map[string]interface{}) error {
	mode := permTierMode()
	if mode == "off" {
		return nil
	}
	facts, ok := tierFactsFor(name, args)
	if !ok {
		return nil
	}
	req := policy.InferToolTier(facts)
	ceil := policy.RoleCeiling(id.Role)
	grant := policy.MinTier(ceil, req.Tier)
	if grant >= req.Tier {
		return nil
	}
	if req.Tier <= policy.TierNone {
		return nil
	}

	why := fmt.Sprintf("工具 %s 需要「%s」档（依据 %s），当前身份 %s 最高「%s」档",
		name, req.Tier.Label(), req.Code, id.Role, ceil.Label())
	if req.Reason != "" {
		why += "：" + req.Reason
	}

	if mode == "observe" {
		atomic.AddInt64(&permTierWouldBlock, 1)
		noteTierBlocked(name)
		auditLogT("TIER_WOULD_BLOCK", id.Tenant, "", id.Name,
			fmt.Sprintf("tool=%s req=%s grant=%s rule=%s mode=observe", name, req.Tier, grant, req.Code))
		return nil // 观察期只记不拦
	}

	// L3 的两种口径：默认直接拒；l3=confirm 时允许一次确认后放行。
	if req.Tier == policy.TierAdmin && grant < policy.TierAdmin && permTierSnapshot().L3 != "confirm" {
		atomic.AddInt64(&permTierDenyCount, 1)
		noteTierBlocked(name)
		auditLogT("TIER_DENY", id.Tenant, "", id.Name,
			fmt.Sprintf("tool=%s req=%s grant=%s rule=%s l3=deny", name, req.Tier, grant, req.Code))
		recordGuardEvent("tier", "deny", name, id.Name, why, "")
		return errors.New("权限档不足：" + why + "。这一步属不可逆/外发面，需要 global_admin，或把 permTier.l3 设为 confirm 后逐次确认")
	}

	// 30 分钟记忆：确认过一次就不再反复弹（按 用户+工具 记，不按参数）。
	if tierGranted(id.Name, name) {
		return nil
	}

	argsHash := gkBoundArgsHash(name, args)
	if tok, _ := args["confirm_token"].(string); tok != "" {
		if err := gkConsumeConfirm(tok, id.Name, name, argsHash); err != nil {
			auditLogT("TIER_DENY", id.Tenant, "", id.Name, fmt.Sprintf("tool=%s confirm 消费失败: %v", name, err))
			recordGuardEvent("tier", "deny", name, id.Name, "确认令牌无效: "+err.Error(), "")
			return fmt.Errorf("权限档确认失败: %w", err)
		}
		tierRemember(id.Name, name)
		auditLogT("TIER_CONFIRM_OK", id.Tenant, "", id.Name,
			fmt.Sprintf("tool=%s req=%s 由确认提升到本次授予，30 分钟内免再问", name, req.Tier))
		recordGuardEvent("tier", "allow", name, id.Name, "确认升级通过: "+why, "")
		return nil
	}

	if gkRateExceeded(id.Name) {
		auditLogT("TIER_DENY", id.Tenant, "", id.Name, fmt.Sprintf("tool=%s 确认请求频率超限", name))
		return errors.New("权限档确认请求过于频繁，请稍后再试")
	}
	tok, exp, err := gkIssueConfirm(id.Name, name, argsHash)
	if err != nil {
		return fmt.Errorf("权限档确认签发失败: %w", err)
	}
	auditLogT("TIER_CONFIRM_REQUIRED", id.Tenant, "", id.Name,
		fmt.Sprintf("tool=%s req=%s grant=%s rule=%s", name, req.Tier, grant, req.Code))
	recordGuardEvent("tier", "confirm", name, id.Name, why, "")
	return &gkConfirmationRequired{Tool: name, Reason: why, Token: tok, ExpiresAt: exp}
}

// noteTierBlocked 记下最近被挡（或本会被挡）的工具名，供提示卡直接点名。
// 只留 5 条、去重，避免把整张卡撑爆。
func noteTierBlocked(name string) {
	permTierMu.Lock()
	defer permTierMu.Unlock()
	for _, x := range permTierRecent {
		if x == name {
			return
		}
	}
	permTierRecent = append(permTierRecent, name)
	if len(permTierRecent) > 5 {
		permTierRecent = permTierRecent[len(permTierRecent)-5:]
	}
}

// permTierRisks 从真实配置里扫"根过宽 / 能连外网"两类风险，给提示卡用。
// 这类问题不是运行故障，是配置面风险：一句话说清改哪个字段。
func permTierRisks() []map[string]interface{} {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	var out []map[string]interface{}
	for _, s := range cfg.MCP.ExternalServers {
		if !s.Enabled {
			continue
		}
		hay := strings.ToLower(s.Name + " " + s.Command + " " + strings.Join(s.Args, " "))
		// 根过宽：某个根就是整块盘（D:\ 或 /）
		for _, a := range s.Args[1:] {
			t := strings.TrimRight(strings.TrimSpace(a), `\/`)
			if len(t) == 2 && t[1] == ':' {
				out = append(out, map[string]interface{}{
					"level": "red", "id": "mcp-root-wide-" + s.Name,
					"title":  "MCP 服务器 " + s.Name + " 的根是整块盘",
					"detail": "它在 " + a + " 上有完整读写权，删一个目录不可逆。",
					"fix":    "把 mcp.externalServers 里 " + s.Name + " 的根收到具体项目目录",
				})
				break
			}
			if a == "/" {
				out = append(out, map[string]interface{}{
					"level": "red", "id": "mcp-root-wide-" + s.Name,
					"title":  "MCP 服务器 " + s.Name + " 的根是整个文件系统",
					"detail": "根为 /，任意路径都在范围内，等于把主机文件面交给模型。",
					"fix":    "改成具体目录，不要用 /",
				})
				break
			}
		}
		// 能连外网：fetch / http 类服务器
		if strings.Contains(hay, "fetch") || strings.Contains(hay, "http-server") {
			out = append(out, map[string]interface{}{
				"level": "orange", "id": "mcp-open-world-" + s.Name,
				"title":  "MCP 服务器 " + s.Name + " 能抓任意 URL",
				"detail": "公网抓取已按 L1 放行，内网/回环会被抬到 L3 拦下；域名白名单还没接。",
				"fix":    "不需要改；若要从紧，可在 config 里只保留需要的服务器",
			})
		}
	}
	return out
}

// permTierStats 供 /api/status 与首屏提示卡使用。
func permTierStats() map[string]interface{} {
	c := permTierSnapshot()
	permTierMu.Lock()
	recent := append([]string(nil), permTierRecent...)
	permTierMu.Unlock()
	return map[string]interface{}{
		"mode":          permTierMode(),
		"l3":            c.L3,
		"wouldBlock":    atomic.LoadInt64(&permTierWouldBlock),
		"denied":        atomic.LoadInt64(&permTierDenyCount),
		"observeWindow": int(permTierObserveWindow.Hours() / 24),
		"observeSince":  c.ObservedAt,
		"recent":        recent,
		"risks":         permTierRisks(),
	}
}
