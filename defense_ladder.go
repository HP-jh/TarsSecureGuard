package main

// defense_ladder.go —— v5.5.83：防护体系五层
//
// 为什么要有这个文件：防护件本身都在（WAF / 限流 / 审计链 / 守卫 / 钉扎…），
// 但"现在到底有哪几层、每层哪几件在生效、关掉一件会失去什么"只写在
// docs/DEFAULT_SECURE_MATRIX.md 里，运行时代码没有单一真相源。结果是：
// UI 只能一页一页翻，doctor 各查各的，新增防护件没人记得登记，
// 关掉一件也没人提醒"它属于哪一层、这一层还剩几件"。
//
// 这里做三件事：
//  1. 登记：五层 × 33 个控制点，每件写清"做什么 / 开关在哪 / 关掉失去什么"。
//  2. 读真值：状态全部现读配置与运行时（不缓存、不写死），面板与事实不漂移。
//  3. 报缺口：只对"该开却关"的项记 gap，分 critical/warn/info；
//     启动时打一行摘要，critical 落审计 DEFENSE_GAP。
//
// 分层口径（自下而上）：
//
//	L1 边界：请求还没进业务就先筛（WAF/限流/Host/信誉/蜜罐/挑战/风险分/mTLS）
//	L2 身份：你是谁、能做什么（鉴权/默认密钥/RBAC/租户/三档/统一策略）
//	L3 数据：数据进得来、出得去吗（PII/DLP/SSRF/路径/密钥掩码/体积）
//	L4 执行：工具与模型的动作边界（白名单/MCP 钉扎/门禁/语义/能力令牌/链式告警）
//	L5 审计：事后能不能证明（哈希链/锚点/tripwire/自保护/资源守护/CSP）
//
// 不变量：本文件只读状态，不改任何判定；唯一副作用是启动时的一行日志与审计。
// 与 DEFAULT_SECURE_MATRIX.md 的关系：文档是"为什么默认这么开"，
// 这里是"此刻实际是什么"，两侧用同一套编号可互相索引。

import (
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// ===================== 层定义 =====================

type defenseLayerDef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Goal string `json:"goal"`
}

var defenseLayerDefs = []defenseLayerDef{
	{ID: "L1", Name: "边界", Goal: "请求还没进业务就先筛一遍：来源像不像攻击、频率像不像压测"},
	{ID: "L2", Name: "身份", Goal: "你是谁、凭什么是你、你能动到哪一档"},
	{ID: "L3", Name: "数据", Goal: "出站内容脱不脱敏、入站路径有没有越界、体积有没有上限"},
	{ID: "L4", Name: "执行", Goal: "工具与模型的动作边界：能不能调、调了能不能收得住"},
	{ID: "L5", Name: "审计", Goal: "事后能不能证明发生过什么，以及这条链断没断"},
}

// ===================== 控制点 =====================

// defenseControl 单个防护件的运行态视图。
// State 取 on / observe / off / always：
//
//	always —— 代码里没有关闭路径（强制），不参与"关掉失去什么"的表述；
//	observe —— 在跑但在观察模式（记分不处置、影子不阻断）；
//	off —— 当前确实没在生效。
type defenseControl struct {
	ID       string `json:"id"`
	Layer    string `json:"layer"`
	Name     string `json:"name"`
	Does     string `json:"does"`     // 一句话：它拦什么
	Switch   string `json:"switch"`   // 配置键 / 代码位置
	State    string `json:"state"`    // on | observe | off | always
	Detail   string `json:"detail"`   // 现读到的真实值
	Severity string `json:"severity"` // off 时的缺口级别：critical | warn | info
}

// ctrl 小构造器，减少 33 条登记的重复字。
func ctrl(id, layer, name, does, sw, state, detail, sev string) defenseControl {
	return defenseControl{ID: id, Layer: layer, Name: name, Does: does,
		Switch: sw, State: state, Detail: detail, Severity: sev}
}

// defenseControls 现读全部控制点状态。
// 每一个状态都现场读取：配置走 cfgMu，运行时走各模块自有锁。
// 单点读取失败不 panic、不编造：读不到就把 detail 写实（"读不到"也是事实）。
func defenseControls() []defenseControl {
	s := readDefenseSnapshot()
	out := make([]defenseControl, 0, 34)
	out = append(out, defenseBoundaryControls(s)...)
	out = append(out, defenseIdentityControls(s)...)
	out = append(out, defenseDataControls(s)...)
	out = append(out, defenseExecutionControls(s)...)
	out = append(out, defenseAuditControls(s)...)
	return out
}

// defenseSnapshot 一次性读取配置，五个分层函数共享同一份快照，避免一屏内反复加锁。
type defenseSnapshot struct {
	wafOn         bool
	mode          string
	profile       string
	piiOn         bool
	piiLv         string
	auditOn       bool
	keyIsDefault  bool
	defKeyAllowed bool
	cspOn         bool
	cspRO         bool
	mtlsOn        bool
	rustShadow    bool
	mtls          MTLSConfig
	tenantN       int
}

func readDefenseSnapshot() defenseSnapshot {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return defenseSnapshot{
		wafOn:         cfg.Security.WAFEnabled,
		mode:          cfg.Security.Mode,
		profile:       cfg.Security.Profile,
		piiOn:         cfg.Security.PIIMaskEnabled,
		piiLv:         cfg.Security.PIIMaskLevel,
		auditOn:       cfg.Security.AuditLogEnabled,
		keyIsDefault:  cfg.Security.APIKey == apiKeyDefault,
		defKeyAllowed: cfg.Security.DefaultKeyAllowed != nil && *cfg.Security.DefaultKeyAllowed,
		tenantN:       len(cfg.Tenants.Tenants),
		cspOn:         cfg.Security.CSP.Enabled,
		cspRO:         cfg.Security.CSP.ReportOnly,
		mtlsOn:        cfg.MTLS.Enabled,
		rustShadow:    cfg.Security.RustGuardShadow != nil && *cfg.Security.RustGuardShadow,
	}
}

func defenseBoundaryControls(s defenseSnapshot) []defenseControl {
	out := make([]defenseControl, 0, 8)
	wafState, wafSev := "on", "critical"
	if !s.wafOn {
		wafState, wafSev = "off", "critical"
	}
	out = append(out, ctrl("waf", "L1", "WAF 规则引擎",
		"路径穿越、双重编码、TRACE/方法改写、注入特征，命中即拒",
		"security.wafEnabled / security.mode / security.profile",
		wafState, fmt.Sprintf("%s · 档 %s", s.mode, orDefault(s.profile, "balanced")), wafSev))

	adminQ, ipQ := classQuota("admin"), perIPTotalQuota()
	out = append(out, ctrl("ratelimit", "L1", "三维限流",
		"IP×端点类 / Key×端点类 / 单 IP 总量，超限 429 并扣信誉",
		"rateLimit.*",
		"on", fmt.Sprintf("admin %d/分 · 单 IP 总量 %d/分", adminQ, ipQ), "warn"))

	out = append(out, ctrl("hostguard", "L1", "Host 白名单",
		"只接受回环名字 + 本机端口，挡 DNS 重绑定",
		"代码：host_guard.go（无开关）",
		"always", fmt.Sprintf("127.0.0.1:%d / localhost / [::1] / tauri.localhost", port), ""))

	ipRepState := "on"
	if !ipRepEnabled() {
		ipRepState = "off"
	}
	out = append(out, ctrl("iprep", "L1", "IP 信誉",
		"WAF 命中、扫描 404、蜜令牌回传都扣分，累计到阈值触发封禁",
		"ipReputation.enabled",
		ipRepState, fmt.Sprintf("阈值封禁 · 动态封禁期 %s", humanDur(banDuration())), "warn"))

	dynaState, dynaDetail := "off", "未初始化"
	if dyna != nil {
		if dyna.cfg.Enabled {
			dynaState = "on"
		}
		ht := "关"
		if dyna.cfg.HoneyTokens.Enabled {
			ht = "开"
		}
		dynaDetail = fmt.Sprintf("蜜罐 %d 条 · 蜜令牌 %s · 影子规则 %d 条",
			len(dyna.cfg.HoneypotRoutes), ht, len(dyna.cfg.ShadowRules))
	}
	out = append(out, ctrl("dynadef", "L1", "动态防护",
		"蜜罐路由、蜜令牌回传、解码扰动、影子规则流水线",
		"代码内置（initDynadef）",
		dynaState, dynaDetail, "warn"))

	chState, chSev := "on", "info"
	if !challengeEnabled() {
		chState, chSev = "off", "info"
	}
	chDetail := "中信号命中先人工确认一次"
	if shadowFieldsEnabled() {
		chDetail = "字段级命中走影子模式：只记录，不阻断"
		if chState == "on" {
			chState = "observe"
		}
	}
	out = append(out, ctrl("challenge", "L1", "人工确认（challenge）",
		"中信号命中不直接判死，先发一次性令牌让人过一关",
		"security.challengeEnabled / security.shadowFields",
		chState, chDetail, chSev))

	anomalyState := "observe"
	if dyna != nil && dyna.cfg.AnomalyBlock {
		anomalyState = "on"
	}
	out = append(out, ctrl("anomaly", "L1", "累计风险分",
		"多条规则命中累加成风险分，到确认/封禁阈值才升级处置",
		"security.dynamicDef.anomalyBlock",
		anomalyState, "只记分不处置（默认）", "info"))

	mtlsState, mtlsSev := "off", "info"
	mtlsDetail := "未启用（可选：需要证书材料）"
	if s.mtlsOn && mtlsFilesPresent(s.mtls) {
		mtlsState, mtlsDetail = "on", "双向证书已齐备，监听切换 TLS"
	}
	out = append(out, ctrl("mtls", "L1", "mTLS",
		"服务端校验客户端证书，出站同步带客户端证书",
		"mtls.enabled",
		mtlsState, mtlsDetail, mtlsSev))
	return out
}

func defenseIdentityControls(s defenseSnapshot) []defenseControl {
	out := make([]defenseControl, 0, 6)
	out = append(out, ctrl("auth", "L2", "入站鉴权",
		"除 health/metrics 白名单外，/api/* 与事件流一律校验密钥",
		"代码：gatewayMiddleware（无开关）",
		"always", "失败 401 + 引导提示", ""))

	dkState, dkSev := "on", "critical"
	dkDetail := "默认密钥通道已关闭：必须显式换 key"
	if s.keyIsDefault {
		dkDetail = "仍在使用默认密钥 tars-gateway-key"
		if s.defKeyAllowed {
			dkState, dkDetail = "off", "默认密钥被显式放行（security.defaultKeyAllowed=true）"
		} else {
			dkState = "off"
		}
		dkSev = "critical"
	}
	out = append(out, ctrl("defaultkey", "L2", "默认密钥禁令",
		"tars-gateway-key 只能用于首次启动，之后必须换成 32 位以上随机串",
		"security.apiKey / security.defaultKeyAllowed",
		dkState, dkDetail, dkSev))

	out = append(out, ctrl("rbac", "L2", "RBAC 矩阵",
		"角色×端点类逐格判定，写方法再做一次二次判定",
		"代码：rbac 矩阵（无开关）",
		"always", "global_admin / tenant_admin / user / readonly", ""))

	tenantState, tenantSev := "off", "info"
	tenantDetail := "未配置租户：单租户模式，按全局管理员隔离"
	if s.tenantN > 0 {
		tenantState, tenantDetail = "on", fmt.Sprintf("%d 个租户，配额与审计按租户切分", s.tenantN)
	}
	out = append(out, ctrl("tenant", "L2", "租户隔离",
		"多租户配额、审计视图、共享记忆按租户切分",
		"tenants.list",
		tenantState, tenantDetail, tenantSev))

	ptMode, ptState, ptSev, ptDetail := permTierMode(), "on", "warn", ""
	switch ptMode {
	case "observe":
		ptState, ptDetail = "observe", "观察期：只记录不拦，到期自动转 auto"
	case "off":
		ptState, ptSev, ptDetail = "off", "warn", "已关闭：外部工具不参与分档"
	case "auto":
		ptDetail = "auto：按工具后果自动分档，越档需 step-up"
	}
	out = append(out, ctrl("permtier", "L2", "权限三档（看/动/管）",
		"外部工具的后果分档：只读 / 可回滚写 / 不可回滚与外发",
		"permTier.mode",
		ptState, ptDetail, ptSev))

	out = append(out, ctrl("policy", "L2", "统一策略入口",
		"所有 HTTP 判定收敛成 Decision{layer,code,reason}，审计可聚合",
		"代码：policy.Decide（无开关）",
		"always", "拒绝原因带层号与码，便于按 code 统计", ""))
	return out
}

func defenseDataControls(s defenseSnapshot) []defenseControl {
	out := make([]defenseControl, 0, 6)
	piiState, piiSev := "on", "warn"
	if !s.piiOn {
		piiState = "off"
	}
	out = append(out, ctrl("pii", "L3", "出站 PII 脱敏",
		"响应流出的证件/手机/邮箱/卡号就地打码",
		"security.piimaskEnabled / piimaskLevel",
		piiState, orDefault(s.piiLv, "full"), piiSev))

	dlpState, dlpSev := "on", "warn"
	if !dlpEnabled() {
		dlpState = "off"
	}
	out = append(out, ctrl("dlp", "L3", "工具参数 DLP",
		"工具出站参数里的密钥/凭证形态先拦，不上游",
		"security.dlpEnabled",
		dlpState, "内置规则集", dlpSev))

	out = append(out, ctrl("ssrf", "L3", "SSRF 守卫",
		"出站连接只看解析后的真实 IP，内网/回环/链路本地一律拒",
		"代码：ssrf_guard.go（无开关）",
		"always", "重定向逐跳复检", ""))

	out = append(out, ctrl("pathguard", "L3", "路径边界",
		"文件读写先解析符号链接再比对允许根，越界即拒",
		"代码：path_guard.go（无开关）",
		"always", "词法比对 + 真实路径解析", ""))

	out = append(out, ctrl("secretmask", "L3", "密钥掩码",
		"日志与审计 detail 里的密钥值先替换成掩码",
		"代码：secret_mask.go（无开关）",
		"always", "收集已知密钥值做精确替换", ""))

	out = append(out, ctrl("maxbody", "L3", "请求体上限",
		"超过上限直接 400，防大包拖内存",
		"代码常量 maxBodyBytes",
		"always", fmt.Sprintf("%d MB", maxBodyBytes>>20), ""))
	return out
}

func defenseExecutionControls(s defenseSnapshot) []defenseControl {
	out := make([]defenseControl, 0, 7)
	allowN := len(toolAllowRegistry())
	out = append(out, ctrl("toolsallow", "L4", "工具白名单",
		"客户端请求的 tools 先对注册表与指纹，未登记的丢掉",
		"代码：tools_allowlist.go（无开关）",
		"always", fmt.Sprintf("%d 个已登记工具", allowN), ""))

	pins := mcpPinSnapshot()
	pinServers := 0
	if m, ok := pins["servers"].(map[string]interface{}); ok {
		pinServers = len(m)
	}
	pinState, pinSev := "on", "warn"
	pinDetail := fmt.Sprintf("%d 台外部 MCP 已钉扎，指纹不符即拒载", pinServers)
	if pinServers == 0 {
		pinState = "observe"
		pinDetail = "尚无外部 MCP：钉扎规则已就绪，接第一台时生效"
	}
	out = append(out, ctrl("mcppin", "L4", "MCP 工具钉扎",
		"工具定义指纹与钉扎不一致就 fail-closed，不偷偷换实现",
		"mcp-tool-pins.json / pins/approve",
		pinState, pinDetail, pinSev))

	gkState, gkSev := "on", "warn"
	if !gatekeeperEnabled() {
		gkState = "off"
	}
	out = append(out, ctrl("gatekeeper", "L4", "守门人",
		"工具调用的硬编码规则：敏感路径、配置写入、危险参数",
		"gatekeeper.enabled / gatekeeper.rules",
		gkState, fmt.Sprintf("代码内置 + 配置追加 %d 条", len(gatekeeperRules())), gkSev))

	sgc := sgGetConfig()
	sgState, sgSev := "on", "warn"
	sgDetail := "静态 deny 规则常开"
	if !sgc.Enabled {
		sgState = "off"
	} else if sgc.EngineURL == "" {
		sgDetail = "引擎未配置：静态规则 + 降级判定"
		if !sgc.Degrade {
			sgState, sgSev = "off", "critical"
			sgDetail = "引擎缺失且关闭了降级：请求会直接 503"
		}
	} else {
		sgDetail = "静态规则 + 本地小模型引擎"
	}
	out = append(out, ctrl("semguard", "L4", "语义护栏",
		"提示注入与越界意图的语义判定，灰区按 IP 限速",
		"semanticGuard.enabled / engineUrl / degrade",
		sgState, sgDetail, sgSev))

	capState, capSev := "on", "warn"
	capDetail := "能力令牌已就绪：一命令一令牌、单次、5 分钟过期"
	if !capEnabled() {
		capState, capSev = "off", "critical"
		capDetail = "令牌密钥未初始化：智能体 shell 无法签发"
	}
	out = append(out, ctrl("capability", "L4", "能力令牌 + 受限 shell",
		"智能体执行命令要带与「用户+角色+命令+意图」绑定的令牌",
		"agent cap token（无配置开关）",
		capState, capDetail, capSev))

	crState, crSev := "on", "info"
	if !chainRiskWarn() {
		crState, crSev = "off", "warn"
	}
	out = append(out, ctrl("chainrisk", "L4", "链式越权告警",
		"「读敏感源 → 外写」的组合动作告警（只告警不阻断）",
		"security.chainRiskWarn",
		crState, "读源+外写组合", crSev))

	rgState, rgSev := "observe", "info"
	rgDetail := "影子对拍未开：Go 与 Rust 守卫各自跑"
	if s.rustShadow {
		rgState, rgDetail = "on", "影子对拍中：差异计入 guard_rust 对比指标"
	}
	out = append(out, ctrl("rustguard", "L4", "Rust 守卫影子",
		"用 Rust 实现同一套判定并影子对拍，为渐进替换攒证据",
		"security.rustGuardShadow",
		rgState, rgDetail, rgSev))
	return out
}

func defenseAuditControls(s defenseSnapshot) []defenseControl {
	out := make([]defenseControl, 0, 6)
	auditState, auditSev := "on", "critical"
	if !s.auditOn {
		auditState = "off"
	}
	out = append(out, ctrl("audit", "L5", "审计哈希链",
		"每条事件带 prevHash，断链能定位到具体序号",
		"security.auditLogEnabled",
		auditState, "写入前 scrub 密钥值", auditSev))

	anchorState := "off"
	anchorDetail := "未找到审计签名密钥：锚点只写不签"
	if _, ok := auditKeyReadOnly(); ok {
		anchorState, anchorDetail = "on", "每日锚点带 MAC，可离线验签"
	}
	out = append(out, ctrl("anchor", "L5", "锚点与 MAC",
		"按天写一条锚点行，用密钥对链头签名",
		"audit key（data/audit-key）",
		anchorState, anchorDetail, "critical"))

	twState, twSev := "on", "warn"
	if !tripwireEnabled() {
		twState = "off"
	}
	out = append(out, ctrl("tripwire", "L5", "密钥形状 tripwire",
		"入站与出站都扫 sk-proj-/AKIA 等密钥形状，命中即拦",
		"tripwire.enabled",
		twState, "入站 + 出站双向", twSev))

	sp := getSelfProtectStatus()
	spState, spSev := "on", "info"
	if !sp.Active {
		spState = "off"
	}
	out = append(out, ctrl("selfprotect", "L5", "进程自保护",
		"只有管理员能发停机信号；普通用户不能把网关关掉",
		"代码：self_protect.go（无配置开关）",
		spState, sp.Message, spSev))

	guardMu.Lock()
	tier := guardTier
	guardMu.Unlock()
	out = append(out, ctrl("resguard", "L5", "资源守护",
		"内存越线分 L0-L3 处置：降级→熔断高耗→停机",
		"resource.memLimitMB",
		"on", fmt.Sprintf("当前 %s", guardTierName(tier)), "info"))

	cspState, cspSev := "on", "info"
	cspDetail := "CSP + X-Frame-Options + nosniff + HSTS"
	if !s.cspOn {
		cspState = "off"
	}
	if s.cspOn && s.cspRO {
		cspState, cspDetail = "observe", "report-only：只报告不阻断"
	}
	out = append(out, ctrl("csp", "L5", "浏览器侧策略",
		"CSP 限制脚本源，禁 iframe 嵌套与 MIME 嗅探",
		"security.csp.enabled / cspReportOnly",
		cspState, cspDetail, cspSev))
	return out
}

// ===================== 缺口判定 =====================

type defenseGap struct {
	ID       string `json:"id"`
	Layer    string `json:"layer"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Say      string `json:"say"` // 现状（为什么算缺口）
	Fix      string `json:"fix"` // 怎么补（可执行配置或动作）
}

// defenseGaps 从控制点推出缺口。规则只有一条：State=off 且 Severity 不是 info。
// info 级（mTLS/tripwire 关闭等）在"可选"栏目里由前端灰显，不进来——
// 否则处处都是"缺口"，真问题会被淹掉。
func defenseGaps(cs []defenseControl) []defenseGap {
	var out []defenseGap
	for _, c := range cs {
		if c.State != "off" || c.Severity == "" || c.Severity == "info" {
			continue
		}
		g := defenseGap{ID: c.ID, Layer: c.Layer, Name: c.Name, Severity: c.Severity}
		g.Say = c.Detail
		g.Fix = defenseFixFor(c.ID, c.Switch)
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		rank := map[string]int{"critical": 0, "warn": 1, "info": 2}
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] < rank[out[j].Severity]
		}
		return out[i].Layer < out[j].Layer
	})
	return out
}

// defenseFixFor 给出可执行的修复建议。只写配置键与动作，不臆造命令。
func defenseFixFor(id, sw string) string {
	switch id {
	case "waf":
		return "security.wafEnabled 置 true（security-core 不允许长期关闭）"
	case "pii":
		return "security.piimaskEnabled 置 true；强度 security.piimaskLevel=full"
	case "dlp":
		return "security.dlpEnabled 置 true（默认开启，只有显式 false 才关）"
	case "audit":
		return "security.auditLogEnabled 置 true；关掉等于放弃事后追溯"
	case "anchor":
		return "确认 data/audit-key 存在且权限 0600；缺失会重新生成并只写不签"
	case "tripwire":
		return "tripwire.enabled 置 true（缺省为开）"
	case "defaultkey":
		return "调用 /api/admin/config（或改 security.apiKey）换成 32 位以上随机串；并删掉 security.defaultKeyAllowed"
	case "capability":
		return "重启网关重新初始化能力令牌密钥；检查 state 目录可写"
	case "semguard":
		return "配置 semanticGuard.engineUrl，或把 semanticGuard.degrade 置 true"
	case "iprep":
		return "ipReputation.enabled 置 true（默认开）"
	case "gatekeeper":
		return "gatekeeper.enabled 置 true"
	case "chainrisk":
		return "security.chainRiskWarn 置 true"
	}
	return "检查 " + sw
}

// ===================== 汇总 =====================

// defenseLadderPayload 组装面板数据：按层分组、计数、缺口、评级。
// grade 口径：critical=0 且 warn<=2 → A；critical=0 → B；critical<=2 → C；其余 D。
func defenseLadderPayload() map[string]interface{} {
	cs := defenseControls()
	gaps := defenseGaps(cs)

	type agg struct {
		total, on, observe, off int
		list                    []defenseControl
	}
	byLayer := map[string]*agg{}
	for _, l := range defenseLayerDefs {
		byLayer[l.ID] = &agg{}
	}
	for _, c := range cs {
		a := byLayer[c.Layer]
		if a == nil {
			continue
		}
		a.total++
		a.list = append(a.list, c)
		switch c.State {
		case "on", "always":
			a.on++
		case "observe":
			a.observe++
		case "off":
			a.off++
		}
	}

	layers := make([]map[string]interface{}, 0, len(defenseLayerDefs))
	total, onAll, obsAll, offAll := 0, 0, 0, 0
	weakest, weakestScore := "", 1.0
	for _, l := range defenseLayerDefs {
		a := byLayer[l.ID]
		total += a.total
		onAll += a.on
		obsAll += a.observe
		offAll += a.off
		score := 1.0
		if a.total > 0 {
			score = float64(a.on) / float64(a.total)
		}
		if score < weakestScore {
			weakestScore, weakest = score, l.ID
		}
		layers = append(layers, map[string]interface{}{
			"id": l.ID, "name": l.Name, "goal": l.Goal,
			"total": a.total, "on": a.on, "observe": a.observe, "off": a.off,
			"controls": a.list,
		})
	}

	crit, warn := 0, 0
	for _, g := range gaps {
		switch g.Severity {
		case "critical":
			crit++
		case "warn":
			warn++
		}
	}
	grade := "A"
	switch {
	case crit == 0 && warn <= 2:
		grade = "A"
	case crit == 0:
		grade = "B"
	case crit <= 2:
		grade = "C"
	default:
		grade = "D"
	}

	return map[string]interface{}{
		"generatedAt": time.Now().Format(time.RFC3339),
		"layers":      layers,
		"gaps":        gaps,
		"counts": map[string]int{
			"total": total, "on": onAll, "observe": obsAll, "off": offAll,
			"critical": crit, "warn": warn,
		},
		"grade":   grade,
		"weakest": weakest,
		"version": version,
	}
}

// ===================== HTTP =====================

// handleDefenseLadder GET /api/admin/defense/ladder
// 只读面板数据；不改任何判定。缺口修复建议仅作为文本返回，用户自己执行。
func handleDefenseLadder(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, defenseLadderPayload())
}

// ===================== 启动打点 =====================

// initDefenseLadder 启动时算一次快照：一行日志 + critical 缺口落审计。
// 不阻塞启动（读取全是内存态），也不缓存结果——面板每次现算。
func initDefenseLadder() {
	p := defenseLadderPayload()
	counts := p["counts"].(map[string]int)
	var perLayer string
	for _, l := range p["layers"].([]map[string]interface{}) {
		perLayer += fmt.Sprintf(" %s %d/%d", l["id"], l["on"], l["total"])
	}
	logMsg(fmt.Sprintf("[DEFENSE] 五层%s · 合计 %d/%d 生效 · 缺口 %d（critical %d）· 评级 %s",
		perLayer, counts["on"], counts["total"], counts["critical"]+counts["warn"], counts["critical"], p["grade"]))
	for _, g := range p["gaps"].([]defenseGap) {
		if g.Severity != "critical" {
			continue
		}
		auditLog("DEFENSE_GAP", "system", fmt.Sprintf("layer=%s control=%s say=%s", g.Layer, g.Name, g.Say))
	}
}

// ===================== 小工具 =====================

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// guardTierName 与 handleGuardStatus 的文案一致（避免两处说法不一）。
func guardTierName(t int) string {
	switch t {
	case 0:
		return "L0 正常"
	case 1:
		return "L1 黄色（降级非核心）"
	case 2:
		return "L2 橙色（熔断高耗）"
	case 3:
		return "L3 红色（停机流程）"
	}
	return "L0 正常"
}

// banDuration 由 firewall_driver.go 提供（动态封禁期），这里只做展示格式化。
func humanDur(d time.Duration) string {
	if d >= time.Hour {
		return fmt.Sprintf("%.0f 小时", d.Hours())
	}
	return fmt.Sprintf("%.0f 分钟", d.Minutes())
}
