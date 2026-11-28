package shell

// trust.go —— R1：六层流水线 + 信任级白名单。
//
// 设计依据（Governed MCP 六层流水线、控制平面模式）：
//  1. schema 校验：命令存在、参数个数与长度在边界内；
//  2. 信任级白名单：角色能碰到的最高信任级，命令自己声明信任级，两者取小；
//  3. 限流：每调用方滑动窗口；
//  4. 注入预过滤：参数里出现指令劫持语就拒绝（知识库内容会被再次喂给模型，
//     是间接注入的载体，必须在这里拦）；
//  5. 语义门控：命令级参数形状（id 字符集、数量上限等）；
//  6. 政策匹配：静态拒绝规则（密钥入库、特权命令越权等）。
//
// 关键约束：这六层全部是非推理层，只做本地字符串与表查找。R1 的验收指标
// 「非推理层开销 < 1ms」由 Preflight 单独度量（不执行命令、不触碰主机），
// 测试见 trust_test.go。

import (
	"fmt"
	"strings"
	"time"
)

// Trust 是信任级。数值越大，被允许的能力越强。
// 顺序即白名单语义：高信任级自动包含低信任级。
type Trust int

const (
	TrustNone       Trust = iota // 不允许任何命令（未知角色）
	TrustObserve                 // 只读观测
	TrustWrite                   // 写入知识库 L1
	TrustPrivileged              // 特权（删除、管理员命令）
)

func (t Trust) String() string {
	switch t {
	case TrustObserve:
		return "observe"
	case TrustWrite:
		return "write"
	case TrustPrivileged:
		return "privileged"
	default:
		return "none"
	}
}

// intentMaxLen 意图声明的长度上限。声明是自由文本，但它是审计字段，
// 必须可读、可裁剪，不能成为夹带载荷的通道。
const intentMaxLen = 200

// Layer 是一次闸门判定的层名，审计里用它定位"死在第几层"。
type Layer string

const (
	LayerSchema   Layer = "schema"
	LayerTrust    Layer = "trust"
	LayerRate     Layer = "rate"
	LayerInject   Layer = "inject"
	LayerSemantic Layer = "semantic"
	LayerPolicy   Layer = "policy"
)

// Decision 是一次 Preflight 的结果。Trail 是逐层的 ok/deny 记录，
// 网关把它整条写进审计，保证「审计链覆盖 100%」不是一句口号。
type Decision struct {
	Allowed bool
	Layer   Layer // 拒绝时死在哪一层；放行时为空
	Reason  string
	Trail   []string
	Trust   Trust // 调用方实际信任级
	Command Trust // 命令声明信任级
}

func (d Decision) TrailString() string {
	if len(d.Trail) == 0 {
		return "-"
	}
	return strings.Join(d.Trail, ",")
}

// roleTrust 把角色映射到信任级。未知角色一律 TrustNone（fail-closed）。
// verifier 是本轮新增的验证者角色：显式只读，写类命令在闸门层就被拒。
func roleTrust(role string) Trust {
	switch role {
	case RoleGlobalAdmin, RoleAdmin:
		return TrustPrivileged
	case RoleAgent:
		return TrustWrite
	case RoleVerifier:
		return TrustObserve
	case "user", "readonly", "team_lead", "auditor", "global_auditor":
		return TrustObserve
	default:
		return TrustNone
	}
}

// injectionMarkers 指令劫持语。只收"祈使句级"的强特征，避免把正常
// 安全文档（里面会提到 system prompt 这类词）误杀。
var injectionMarkers = []string{
	"ignore all previous",
	"ignore previous instruction",
	"disregard all previous",
	"忽略以上所有指令",
	"忽略之前的所有指令",
	"忽略上述所有指令",
	"you are now a",
	"system prompt override",
	"new system prompt",
	"</system",
	"<system>",
	"[system]",
}

// secretMarkers 疑似凭据。知识库是长期记忆，写进去等于永久留存，
// 在政策层直接拒。
var secretMarkers = []string{
	"sk-", "ghp_", "gho_", "xoxb-", "xoxp-", "akia", "asia",
	"begin rsa private key", "begin openssh private key",
	"-----begin private key",
}

// preflight 执行六层闸门。它不执行命令、不访问主机、不写盘，
// 因此可以被高频调用，也可以被单独度量开销。
func (sh *Shell) preflight(c Caller, cmd string, args []string, intent string) Decision {
	d := Decision{Trail: make([]string, 0, 6)}

	// ---- 层 1：schema ----
	entry, ok := sh.commands[cmd]
	if !ok {
		d.Trail = append(d.Trail, string(LayerSchema)+":deny(unknown_cmd)")
		d.Layer, d.Reason = LayerSchema, "命令不存在"
		return d
	}
	if len(args) > maxArgs {
		d.Trail = append(d.Trail, string(LayerSchema)+":deny(arg_count)")
		d.Layer, d.Reason = LayerSchema, fmt.Sprintf("参数最多 %d 个", maxArgs)
		return d
	}
	for _, a := range args {
		if len(a) > maxArgLen {
			d.Trail = append(d.Trail, string(LayerSchema)+":deny(arg_len)")
			d.Layer, d.Reason = LayerSchema, fmt.Sprintf("单个参数最长 %d 字节", maxArgLen)
			return d
		}
	}
	if len(args) < entry.MinArgs {
		d.Trail = append(d.Trail, string(LayerSchema)+":deny(arg_min)")
		d.Layer, d.Reason = LayerSchema, fmt.Sprintf("至少需要 %d 个参数", entry.MinArgs)
		return d
	}
	intent = strings.TrimSpace(intent)
	if intent == "" {
		d.Trail = append(d.Trail, string(LayerSchema)+":deny(intent_missing)")
		d.Layer, d.Reason = LayerSchema, "缺少意图声明"
		return d
	}
	if len(intent) > intentMaxLen {
		d.Trail = append(d.Trail, string(LayerSchema)+":deny(intent_len)")
		d.Layer, d.Reason = LayerSchema, fmt.Sprintf("意图声明最长 %d 字节", intentMaxLen)
		return d
	}
	d.Trail = append(d.Trail, string(LayerSchema)+":ok")

	// ---- 层 2：信任级白名单 ----
	d.Trust = roleTrust(c.Role)
	d.Command = entry.Trust
	if entry.AdminOnly {
		d.Command = TrustPrivileged
	}
	if d.Trust == TrustNone {
		d.Trail = append(d.Trail, string(LayerTrust)+":deny(unknown_role)")
		d.Layer, d.Reason = LayerTrust, "未知角色"
		return d
	}
	if d.Trust < d.Command {
		d.Trail = append(d.Trail, string(LayerTrust)+":deny(insufficient_trust)")
		d.Layer = LayerTrust
		d.Reason = fmt.Sprintf("命令需要 %s 信任级，当前角色只有 %s", d.Command, d.Trust)
		if c.Role == RoleVerifier {
			d.Reason = "验证者角色显式只读，不能执行写类命令"
		}
		return d
	}
	d.Trail = append(d.Trail, string(LayerTrust)+":ok")

	// ---- 层 3：限流 ----
	if !sh.allow(c) {
		d.Trail = append(d.Trail, string(LayerRate)+":deny(rate)")
		d.Layer, d.Reason = LayerRate, "调用频率超限"
		return d
	}
	d.Trail = append(d.Trail, string(LayerRate)+":ok")

	// ---- 层 4：注入预过滤 ----
	// 意图声明与参数一起过：声明本身也是要落审计、要被人读的文本。
	if hit := matchAny(intent, injectionMarkers); hit != "" {
		d.Trail = append(d.Trail, string(LayerInject)+":deny(intent)")
		d.Layer, d.Reason = LayerInject, "意图声明含指令劫持语: "+hit
		return d
	}
	for _, a := range args {
		if hit := matchAny(a, injectionMarkers); hit != "" {
			d.Trail = append(d.Trail, string(LayerInject)+":deny(arg)")
			d.Layer, d.Reason = LayerInject, "参数含指令劫持语: "+hit
			return d
		}
	}
	d.Trail = append(d.Trail, string(LayerInject)+":ok")

	// ---- 层 5：语义门控 ----
	// Semantic 可为 nil（无命令级形状要求），nil 即通过。
	if entry.Semantic != nil {
		if err := entry.Semantic(args); err != nil {
			d.Trail = append(d.Trail, string(LayerSemantic)+":deny")
			d.Layer, d.Reason = LayerSemantic, err.Error()
			return d
		}
	}
	d.Trail = append(d.Trail, string(LayerSemantic)+":ok")

	// ---- 层 6：政策匹配 ----
	if err := policyCheck(c, entry, args); err != nil {
		d.Trail = append(d.Trail, string(LayerPolicy)+":deny")
		d.Layer, d.Reason = LayerPolicy, err.Error()
		return d
	}
	d.Trail = append(d.Trail, string(LayerPolicy)+":ok")

	d.Allowed = true
	return d
}

// policyCheck 是静态政策表：与具体命令绑定的硬规则，不接受运行时配置。
func policyCheck(c Caller, entry command, args []string) error {
	// 政策 1：写类命令的载荷里不得出现凭据（知识库 = 长期记忆，写进去就永久留）
	if entry.Trust >= TrustWrite {
		for _, a := range args {
			if hit := matchAny(strings.ToLower(a), secretMarkers); hit != "" {
				return fmt.Errorf("载荷疑似凭据（%s），禁止写入知识库", hit)
			}
		}
	}
	// 政策 2：特权命令必须管理员族，且验证者永不例外
	if entry.AdminOnly && (c.Role == RoleVerifier || !isPrivileged(c.Role)) {
		return fmt.Errorf("特权命令仅限管理员")
	}
	return nil
}

// matchAny 返回第一个命中的标记（小写比较），无命中返回空串。
func matchAny(s string, markers []string) string {
	low := strings.ToLower(s)
	for _, m := range markers {
		if strings.Contains(low, m) {
			return m
		}
	}
	return ""
}

// 语义门控的公共小工具，命令注册时复用。
var (
	validIDChars = "abcdefghijklmnopqrstuvwxyz0123456789-_."
)

func checkID(s string) error {
	if s == "" || len(s) > 64 {
		return fmt.Errorf("id 必须非空且不超过 64 字节")
	}
	for _, r := range strings.ToLower(s) {
		if !strings.ContainsRune(validIDChars, r) {
			return fmt.Errorf("id 含非法字符 %q", r)
		}
	}
	return nil
}

func noopSemantic([]string) error { return nil }

// 确保 time 被使用（限流窗口），保留给上层度量时引用。
var _ = time.Second
