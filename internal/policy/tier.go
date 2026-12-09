package policy

// tier.go —— v5.5.58：权限后果档（看 / 动 / 管）。
//
// 为什么不是"再发明一套角色"：现有五层各有各的语言（rbac 的 allow/deny、
// 守门人的 allow/confirm/deny、shell 的 observe/write/privileged、MCP 的 pin）。
// 档位只描述"这件事做下去有多难收场"，与角色正交：
//   - 工具/端点有"要求档"（做这件事至少需要多大权限）；
//   - 角色有"上限档"（这个身份最高能给到哪）；
//   - 实际授予 = min(上限, 要求)，不够就拒，而不是静默降级。
//
// 口径对齐 internal/shell/trust.go 的四档（None/Observe/Write/Privileged）：
// 本文件的 L1/L2/L3 与 observe/write/privileged 同义，只是去掉"none"对外
// 展示，保留 TierNone 作为 fail-closed 的兜底值。

import "strings"

// Tier 权限后果档。数值越大，后果越难收场。
type Tier int

const (
	TierNone    Tier = iota // 无权（未知角色 / 吊销态），fail-closed 兜底
	TierObserve             // L1 看：只读、可查、可算
	TierOperate             // L2 动：写入、覆盖、启停（可回滚）
	TierAdmin               // L3 管：删除、执行、外发、安全关键配置
)

// String 稳定英文标识（审计用，禁止改字）。
func (t Tier) String() string {
	switch t {
	case TierObserve:
		return "L1_observe"
	case TierOperate:
		return "L2_operate"
	case TierAdmin:
		return "L3_admin"
	default:
		return "L0_none"
	}
}

// Label 面向用户的短标签（前端/提示卡用）。
func (t Tier) Label() string {
	switch t {
	case TierObserve:
		return "看"
	case TierOperate:
		return "动"
	case TierAdmin:
		return "管"
	default:
		return "无权"
	}
}

// ParseTier 宽松解析：接受 L1/L2/L3、看/动/管、observe/write/admin 等写法。
// 未知值返回 false，调用方必须按最严处理（不得默认放行）。
func ParseTier(s string) (Tier, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "l1", "observe", "read", "readonly", "看", "只读":
		return TierObserve, true
	case "l2", "operate", "write", "动", "可写":
		return TierOperate, true
	case "l3", "admin", "privileged", "管", "管理":
		return TierAdmin, true
	case "l0", "none":
		return TierNone, true
	}
	return TierAdmin, false
}

// MaxTier 取较严的一档（用于"要求档"合并：名字、注解、服务器底档三者取最严）。
func MaxTier(a, b Tier) Tier {
	if a > b {
		return a
	}
	return b
}

// MinTier 取较松的一档（用于"授予档"：角色上限与工具要求取小）。
func MinTier(a, b Tier) Tier {
	if a < b {
		return a
	}
	return b
}

// RoleCeiling 角色上限档。与 tenant.go rbacMatrix 的判定结果一一对应，
// 不新增角色、不改矩阵：这里只是把"能做什么"翻译成"最高到哪一档"。
//
//	global_admin              → L3（安全配置/主机面唯一持有者）
//	admin, team_lead, agent   → L2（本租户运营；team_lead 的管理面写仍由矩阵拒）
//	其余（user/readonly/auditor/global_auditor/verifier）→ L1
//	未知角色                  → L0（fail-closed）
func RoleCeiling(role string) Tier {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "global_admin":
		return TierAdmin
	case "admin", "team_lead", "agent":
		return TierOperate
	case "user", "readonly", "auditor", "global_auditor", "verifier":
		return TierObserve
	}
	return TierNone
}
