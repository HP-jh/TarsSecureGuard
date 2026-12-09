package policy

// tooltier.go —— v5.5.58：外部工具（MCP / 连接器）的自动分档。
//
// 设计前提（决定了这里的每一行）：
//  1. MCP 规范自己写明 tool annotations 只是 hint，客户端不得仅凭注解做安全
//     决策；且四个注解的默认值全是最坏情况（readOnly=false、destructive=true、
//     openWorld=true）。所以注解在本文件里只允许"加严"，不允许单独放宽。
//  2. 用户不该给几十个工具逐个标档。档位必须推导：名字 token → 注解 → 服务器
//     底档，三者取最严；推不出来时落到 L2（要一次确认），不直接放行、也不
//     直接拒绝。
//  3. 内置 tars_* 工具不在这里定档：它们的安全语义已由 gatekeeper 的
//     GK-D1/D2/C1~C3 硬编码，重复分档只会造成"两套规则打架"。

import (
	"net"
	"strings"
)

// 名字 token 分类词表。按"后果"排，命中即停：L3 优先于 L2 优先于 L1。
// 只匹配 name，不匹配 description —— 描述由服务器提供，可被注入。
var (
	tierAdminTokens = map[string]bool{
		"delete": true, "remove": true, "destroy": true, "drop": true,
		"truncate": true, "purge": true, "erase": true, "wipe": true,
		"exec": true, "execute": true, "run": true, "shell": true,
		"eval": true, "spawn": true, "chmod": true, "chown": true,
		"kill": true, "terminate": true, "shutdown": true,
		"upload": true, "send": true, "post": true, "put": true,
		"push": true, "publish": true, "deploy": true, "merge": true,
	}
	tierWriteTokens = map[string]bool{
		"write": true, "create": true, "update": true, "append": true,
		"edit": true, "move": true, "copy": true, "rename": true,
		"start": true, "stop": true, "install": true, "set": true,
		"save": true, "apply": true, "patch": true, "commit": true,
	}
	tierReadTokens = map[string]bool{
		"read": true, "get": true, "list": true, "search": true,
		"fetch": true, "stat": true, "query": true, "describe": true,
		"diff": true, "view": true, "show": true, "info": true,
		"check": true, "count": true, "exist": true, "find": true,
	}
)

// ToolFacts 分档所需的全部事实（由调用方从工具名、catalog 注解、服务器配置取）。
type ToolFacts struct {
	Name        string // 工具名（不含 mcp:server: 前缀）
	Server      string // 服务器名（filesystem / fetch / github ...）
	ServerFloor Tier   // 服务器底档：shell/exec 类 = L3，SaaS 类 = L0，未定 = L0
	Bounds      []string
	Paths       []string // 本次调用参数里的路径值（用于越界判定）
	URLs        []string // 本次调用参数里的 URL 值（用于私网判定）
	ReadOnly    *bool
	Destructive *bool
	OpenWorld   *bool
}

// TierVerdict 推导结果：档位 + 稳定理由码 + 人话理由。
type TierVerdict struct {
	Tier   Tier
	Code   string
	Reason string
}

// 稳定理由码（审计按码聚合，禁止改字）。
const (
	TierRuleNameAdmin    = "tier_name_admin"
	TierRuleNameWrite    = "tier_name_write"
	TierRuleNameRead     = "tier_name_read"
	TierRuleAnnoDestruct = "tier_annotation_destructive"
	TierRuleAnnoReadOnly = "tier_annotation_readonly"
	TierRuleServerFloor  = "tier_server_floor"
	TierRulePathOutside  = "tier_path_out_of_bounds"
	TierRuleURLPrivate   = "tier_url_private"
	TierRuleDefault      = "tier_default_cautious"
)

// InferToolTier 推导一个外部工具的要求档。永不返回 TierNone 之外的"放行"暗示：
// 调用方必须再用 MinTier(角色上限, 要求档) 取小。
func InferToolTier(f ToolFacts) TierVerdict {
	nameTier, nameRule := classifyToolName(f.Name)
	annTier, annRule := classifyAnnotations(f)

	base := MaxTier(f.ServerFloor, nameTier)
	base = MaxTier(base, annTier)
	code, reason := nameRule, ""

	if base == TierNone {
		// 名字、注解、服务器都没给出信息：不猜成只读，也不直接拒，落到要确认的 L2。
		base, code = TierOperate, TierRuleDefault
		reason = "无法从名字或注解判断后果，按需确认处理"
	}
	if f.ServerFloor > TierNone && f.ServerFloor >= nameTier && f.ServerFloor >= annTier {
		code = TierRuleServerFloor
		reason = "服务器 " + f.Server + " 本身属高后果面"
	}
	if annTier > TierNone && annTier >= nameTier && annTier >= f.ServerFloor {
		code = annRule
		switch annRule {
		case TierRuleAnnoDestruct:
			reason = "工具注解声明可能造成破坏性更新"
		case TierRuleAnnoReadOnly:
			reason = "工具注解声明只读，且名字同为读类"
		}
	}
	if nameTier > TierNone && nameTier >= annTier && nameTier >= f.ServerFloor {
		code = nameRule
	}

	// 范围收窄：路径越界、URL 打私网 —— 两者都直接把档位抬到 L3，与名字无关。
	if out := pathOutOfBounds(f.Paths, f.Bounds); out != "" {
		return TierVerdict{Tier: TierAdmin, Code: TierRulePathOutside, Reason: "路径越出服务器允许范围: " + out}
	}
	if host := privateURLHost(f.URLs); host != "" {
		return TierVerdict{Tier: TierAdmin, Code: TierRuleURLPrivate, Reason: "目标主机是本地/内网地址: " + host}
	}
	return TierVerdict{Tier: base, Code: code, Reason: reason}
}

// classifyToolName 按 token 命中词表，返回最严档与理由码。
func classifyToolName(name string) (Tier, string) {
	toks := nameTokens(name)
	for _, t := range toks {
		if tierAdminTokens[t] {
			return TierAdmin, TierRuleNameAdmin
		}
	}
	for _, t := range toks {
		if tierWriteTokens[t] {
			return TierOperate, TierRuleNameWrite
		}
	}
	for _, t := range toks {
		if tierReadTokens[t] {
			return TierObserve, TierRuleNameRead
		}
	}
	return TierNone, ""
}

// classifyAnnotations 注解只允许加严，且 readOnly 需要"名字也像读"这一双条件
// （由 InferToolTier 的 max 合并天然保证：名字是 L2 时 readOnly 不会把它拉低）。
func classifyAnnotations(f ToolFacts) (Tier, string) {
	if f.Destructive != nil && *f.Destructive {
		return TierAdmin, TierRuleAnnoDestruct
	}
	if f.OpenWorld != nil && *f.OpenWorld && f.ReadOnly != nil && !*f.ReadOnly {
		return TierAdmin, TierRuleAnnoDestruct // 会连外网的写：与外发同档
	}
	if f.ReadOnly != nil && *f.ReadOnly {
		return TierObserve, TierRuleAnnoReadOnly
	}
	return TierNone, ""
}

// nameTokens 把驼峰/下划线/连字符/点号拆成小写 token 集合。
// 例：deleteFile / delete_file / notion.delete-pages → {delete, file} / {notion, delete, pages}
func nameTokens(name string) []string {
	var b strings.Builder
	prevLower := false
	for _, r := range name {
		switch {
		case r >= 'A' && r <= 'Z':
			if prevLower {
				b.WriteByte(' ')
			}
			b.WriteRune(r + 32)
			prevLower = false
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevLower = r >= 'a' && r <= 'z'
		default:
			b.WriteByte(' ')
			prevLower = false
		}
	}
	return strings.Fields(b.String())
}

// pathOutOfBounds 返回第一个越界路径；空串表示全部在范围内。
// 只判"看起来是绝对路径"的值，避免把普通字符串误判成路径。
func pathOutOfBounds(paths, bounds []string) string {
	if len(bounds) == 0 {
		return ""
	}
	for _, p := range paths {
		if !looksAbsolutePath(p) {
			continue
		}
		if !withinAnyBound(p, bounds) {
			return p
		}
	}
	return ""
}

func looksAbsolutePath(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `\\`) {
		return true
	}
	// Windows 盘符：C:\ 或 C:/
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		c := p[0]
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
	}
	return false
}

func withinAnyBound(p string, bounds []string) bool {
	np := normalizePath(p)
	for _, b := range bounds {
		nb := normalizePath(b)
		if nb == "" {
			continue
		}
		if np == nb || strings.HasPrefix(np, strings.TrimRight(nb, "/")+"/") {
			return true
		}
	}
	return false
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, `\`, "/")
	p = strings.TrimRight(p, "/")
	if len(p) >= 2 && p[1] == ':' {
		p = strings.ToLower(p[:1]) + p[1:]
	}
	return p
}

// privateURLHost 返回第一个指向本地/内网的 host；空串表示都是公网。
func privateURLHost(urls []string) string {
	for _, u := range urls {
		host := hostOf(u)
		if host == "" {
			continue
		}
		if isPrivateHost(host) {
			return host
		}
	}
	return ""
}

func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	low := strings.ToLower(raw)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return ""
	}
	rest := low[strings.Index(low, "://")+3:]
	for i, r := range rest {
		if r == '/' || r == '?' || r == '#' {
			rest = rest[:i]
			break
		}
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.LastIndex(rest, ":"); i >= 0 && !strings.Contains(rest, "]") {
		rest = rest[:i]
	}
	return strings.Trim(rest, "[]")
}

func isPrivateHost(host string) bool {
	switch host {
	case "localhost", "localhost.localdomain", "ip6-localhost":
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return true
	}
	// 云元数据地址：169.254.169.254 已被 LinkLocal 覆盖，这里补 100.64/10（CGNAT）
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	return false
}
