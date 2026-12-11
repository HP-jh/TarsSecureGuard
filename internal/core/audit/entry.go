package audit

import "time"

// Entry 是审计 JSONL 哈希链的一行。
//
// 字段、JSON 标签、序列化顺序都**不能改**：历史文件的 hash 是按这些字节算的，
// 改一个标签就会让所有历史条目验签失败（外部标尺：cmd/tsg-audit-verify）。
type Entry struct {
	Seq      int    `json:"seq"`             // 当日文件内单调递增（从 1 起）
	Ts       string `json:"ts"`              // RFC3339Nano
	Action   string `json:"action"`          // 事件名（如 ACCESS_DENIED / GATEKEEPER_DENY）
	Tenant   string `json:"tenant"`          // 租户 ID；全局事件为 "*"
	Group    string `json:"group,omitempty"` // 用户组（可空）
	User     string `json:"user"`            // 操作者；系统事件为 "system"
	IP       string `json:"ip,omitempty"`    // 来源 IP（可空）
	Detail   string `json:"detail"`          // 详情（沿用既有 detail 文本）
	Trace    string `json:"trace,omitempty"` // 观测 trace id（可空）
	PrevHash string `json:"prevHash"`        // 前一条 hash；当日首条为 64 个 "0"
	Hash     string `json:"hash"`            // 本条 hash = H(prevHash + 规范化JSON)
	Alg      string `json:"alg,omitempty"`   // hmac-sha256；空 = 5.5.6 之前的旧链
}

// Genesis 是当日首条的 prevHash。
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// AlgHMAC 是带密钥的链算法名。空 alg 表示旧链（纯 SHA-256）。
const AlgHMAC = "hmac-sha256"

// MaxLineBytes 单条审计行的读取上限，与独立验签器 cmd/tsg-audit-verify 的 8MB 对齐。
// 两边阈值不一致会出现最糟的组合：网关说"已验完"，第三方工具却还能读到更多。
const MaxLineBytes = 8 * 1024 * 1024

// DayLayout 审计文件按天分片，日期格式即文件名的一部分。
const DayLayout = "2006-01-02"

// nowOr 取调用方时区时间；未注入时用本地时间（与历史行为一致）。
func nowOr(f func() time.Time) time.Time {
	if f != nil {
		return f()
	}
	return time.Now()
}
