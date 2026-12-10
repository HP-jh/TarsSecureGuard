// Package defense 是防护体系的"结构真相源"：五层定义与请求链阶段顺序。
//
// 这里只放纯数据，不读配置、不碰全局态——所以它可以被后端、文档测试、
// 前端接口共同引用，而不引入任何耦合。运行时"这层现在开没开"由根包的
// defense_ladder.go 现读配置得出，本包不参与判定。
package defense

// Layer 五层之一。层号是"请求在链路上被第几类关卡处理"，不是代码目录。
type Layer struct {
	ID    string // L1..L5
	Name  string // 边界 / 身份 / 数据 / 执行 / 审计
	Scope string // 这一层管什么（一句话，用于文档与前端提示）
	Cost  string // 关掉这一层的代价（用于面板解释"为什么不能关"）
}

// Layers 自下而上五层。顺序即依赖顺序：L1 拦不住的流量才轮到 L2 判断身份。
var Layers = []Layer{
	{
		ID:    "L1",
		Name:  "边界",
		Scope: "请求还没进业务就先筛：WAF、限流、Host 白名单、IP 信誉、动态防护、人工确认、风险分、mTLS",
		Cost:  "攻击面从「被筛过的请求」扩成「全部请求」，后面每一层都要独自扛",
	},
	{
		ID:    "L2",
		Name:  "身份",
		Scope: "你是谁、凭什么是你、能动到哪一档：入站鉴权、默认密钥禁令、RBAC、租户、权限三档、统一策略入口",
		Cost:  "分不清「谁能做什么」，审计也无法归人",
	},
	{
		ID:    "L3",
		Name:  "数据",
		Scope: "数据进得来、出得去吗：出站 PII 脱敏、工具参数 DLP、SSRF 守卫、路径边界、密钥掩码、请求体上限",
		Cost:  "内容层面的泄露与越界静默发生，事后只能靠审计倒推",
	},
	{
		ID:    "L4",
		Name:  "执行",
		Scope: "工具与模型的动作边界：工具白名单、MCP 钉扎、守门人、语义护栏、能力令牌、链式越权告警、Rust 守卫",
		Cost:  "模型能调什么、调到什么程度失去约束，这是 agent 类网关最危险的一层",
	},
	{
		ID:    "L5",
		Name:  "审计",
		Scope: "事后能不能证明：审计哈希链、锚点 MAC、密钥 tripwire、进程自保护、资源守护、浏览器侧策略",
		Cost:  "不是「少一条日志」，而是「任何一次事故都无法自证」",
	},
}

// LayerByID 按层号取层定义；找不到返回零值（调用方据此判断拼写错误）。
func LayerByID(id string) (Layer, bool) {
	for _, l := range Layers {
		if l.ID == id {
			return l, true
		}
	}
	return Layer{}, false
}

// Stage 是请求链上的一个阶段。ID 形如 "L1.waf"，稳定不改——
// 测试、文档、面板都靠它对齐，改名等于破坏可追溯性。
type Stage struct {
	ID    string
	Layer string
	Title string
	// Gate 说明这一阶段的失败语义：block（命中即断）、observe（只记录）、
	// pass（只做转发/包装）、shortcut（命中即提前返回成功响应）。
	Gate string
}

// StagePlan 是 gatewayMiddleware 的权威顺序表。
//
// 注意两件事：
//  1. 这是「执行顺序」，不是「层顺序」。L1.rate-limit 排在 L2.* 之后是因为
//     三维限流需要 identity 里的租户/用户名才能分桶——层号表达归类，顺序表达现实。
//  2. 改动这里必须同改 docs/DEFAULT_SECURE_MATRIX.md，否则 TestStagePlanDocumented 会红。
//     这个约束是刻意的：顺序变更属于安全语义变更，不允许只改代码不改文档。
var StagePlan = []Stage{
	{ID: "L5.obs.slow", Layer: "L5", Title: "慢请求采样", Gate: "observe"},
	{ID: "L5.panic", Layer: "L5", Title: "panic 恢复", Gate: "pass"},
	{ID: "L1.honeypot", Layer: "L1", Title: "蜜罐路由", Gate: "block"},
	{ID: "L1.shadow", Layer: "L1", Title: "影子规则", Gate: "observe"},
	{ID: "L1.anomaly", Layer: "L1", Title: "累计风险分", Gate: "observe"},
	{ID: "L1.honeytoken", Layer: "L1", Title: "蜜令牌", Gate: "block"},
	{ID: "L5.obs.hourly", Layer: "L5", Title: "小时统计", Gate: "observe"},
	{ID: "L5.headers", Layer: "L5", Title: "安全响应头 + CSP", Gate: "pass"},
	{ID: "L3.bodylimit", Layer: "L3", Title: "请求体上限", Gate: "pass"},
	{ID: "L1.ban", Layer: "L1", Title: "封禁期拦截", Gate: "block"},
	{ID: "L1.waf", Layer: "L1", Title: "WAF（含限速/字段级/挑战）", Gate: "block"},
	{ID: "L1.cors", Layer: "L1", Title: "跨域预检", Gate: "shortcut"},
	{ID: "L2.public", Layer: "L2", Title: "公开路由短路", Gate: "shortcut"},
	{ID: "L2.auth", Layer: "L2", Title: "入站鉴权", Gate: "block"},
	{ID: "L2.policy", Layer: "L2", Title: "统一策略判定（RBAC + 三档）", Gate: "block"},
	{ID: "L2.quota", Layer: "L2", Title: "chat 日配额", Gate: "block"},
	{ID: "L1.ratelimit", Layer: "L1", Title: "三维限流", Gate: "block"},
	{ID: "L3.pii", Layer: "L3", Title: "出站 PII 脱敏 + 404 扫描扣分", Gate: "pass"},
}

// StageIDs 返回顺序 ID 切片，供测试与文档比对使用（返回副本，防调用方改坏表）。
func StageIDs() []string {
	out := make([]string, 0, len(StagePlan))
	for _, s := range StagePlan {
		out = append(out, s.ID)
	}
	return out
}

// StagesOfLayer 返回某层的阶段（保持执行顺序）。
func StagesOfLayer(layer string) []Stage {
	var out []Stage
	for _, s := range StagePlan {
		if s.Layer == layer {
			out = append(out, s)
		}
	}
	return out
}
