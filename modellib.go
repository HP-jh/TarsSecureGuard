package main

// ===================== v5.5.19 模型库（Model Library）=====================
//
// 已有两套"模型认知"，各自都不完整：
//   providers/*.json  —— 客观接入事实：baseURL、协议、models、定价、能力标签
//   capabilities.go   —— 能力标签（vision/tools/longContext/json/reasoning），用于能力改道
// 缺的是"侧重"这一层：同样是 tools 模型，有的写代码强、有的长文强、有的便宜到能当默认主力。
// 职业系统（persona.go）只有 RequiredCaps + ContextWindowMin，于是"开发者"和"学生"
// 拿到的是同一批模型——这就是用户说的"无感"。
//
// 本文件补三件事：
//   1. ModelCard：注册表事实 + 本表主观侧重（strengths/上下文/成本档/一句话定位）
//   2. 职业×模型组合（modelCombo）：主模型 + 复核模型 + 兜底，各自写清为什么这么配
//   3. 编排档（orchestrationProfile）：职业 → 计划深度/步数上限/验证强度/模型跳数，
//      真正接进 /api/agent/plan：职业选定的推荐模型会作为 routeChat 的模型提示，
//      计划响应里也带出编排档，不止写个记忆就完事
//
// 诚实边界：模型规格是"近似值"，以厂商文档为准；未收录的模型按注册表能力标签兜底，
// strengths 由 caps 推导（tools→tools、reasoning→reasoning…），不编造。

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// ModelCard 一张模型卡：可接入事实 + 侧重点。
type ModelCard struct {
	ID         string   `json:"id"` // provider/model（本地 GGUF 用 local/<name>）
	Provider   string   `json:"provider"`
	Model      string   `json:"model"`
	Tier       string   `json:"tier"`       // local | cloud
	Caps       []string `json:"caps"`       // 能力标签（来自注册表/覆盖/推断）
	CapSource  string   `json:"capSource"`  // registry | override | inferred | trait
	Strengths  []string `json:"strengths"`  // 侧重：code/writing/reasoning/vision/cheap/fast/privacy/stable/chinese
	ContextLen int      `json:"contextLen"` // 近似上下文窗口（token）
	Ready      bool     `json:"ready"`      // provider 已配密钥/本地可用
	Notes      string   `json:"notes,omitempty"`
}

// modelTrait 收录模型的"主观侧重"。键为模型名（provider 无关，同名模型共享侧重），
// 个别 provider 特供版本可用 "provider/model" 精确覆盖。
type modelTrait struct {
	Strengths  []string
	ContextLen int
	Notes      string
}

// 侧重词表：写进 strengths，职业画像与任务画像都按同一套词比对。
const (
	strCode      = "code"
	strWriting   = "writing"
	strReasoning = "reasoning"
	strVision    = "vision"
	strCheap     = "cheap"
	strFast      = "fast"
	strPrivacy   = "privacy"
	strStable    = "stable"
	strChinese   = "chinese"
)

var modelTraits = map[string]modelTrait{
	// OpenAI
	"gpt-4o":      {Strengths: []string{strWriting, strVision, strStable}, ContextLen: 128000, Notes: "通用均衡，写作与看图都稳；单价偏高"},
	"gpt-4o-mini": {Strengths: []string{strCheap, strFast}, ContextLen: 128000, Notes: "便宜快，适合分类/抽取/草稿"},
	"gpt-4.1":     {Strengths: []string{strCode, strWriting}, ContextLen: 1000000, Notes: "超长上下文 + 代码，适合整库通读"},
	"o3":          {Strengths: []string{strReasoning, strCode}, ContextLen: 200000, Notes: "深推理，适合定位难 bug/数学；慢且贵"},
	// Anthropic
	"claude-sonnet-4-5": {Strengths: []string{strWriting, strCode, strStable}, ContextLen: 200000, Notes: "长文改写与多文件重构都稳；工具调用链成熟"},
	"claude-opus-4-1":   {Strengths: []string{strWriting, strReasoning}, ContextLen: 200000, Notes: "最强写作/研究，单价最高"},
	"claude-haiku-4-5":  {Strengths: []string{strCheap, strFast}, ContextLen: 200000, Notes: "轻量版，适合批量处理"},
	// DeepSeek
	"deepseek-chat":     {Strengths: []string{strCode, strCheap, strChinese}, ContextLen: 131072, Notes: "中文与代码性价比高，日常主力"},
	"deepseek-reasoner": {Strengths: []string{strReasoning, strChinese}, ContextLen: 131072, Notes: "推理复核，适合数学/逻辑核对"},
	// Google
	"gemini-2.5-pro":   {Strengths: []string{strReasoning, strVision}, ContextLen: 1000000, Notes: "百万级上下文 + 多模态"},
	"gemini-2.5-flash": {Strengths: []string{strCheap, strFast, strVision}, ContextLen: 1000000, Notes: "便宜且快，长文档粗读"},
	// 国内
	"qwen-max":                {Strengths: []string{strChinese, strWriting}, ContextLen: 131072, Notes: "中文写作/改写稳定"},
	"qwen-plus":               {Strengths: []string{strChinese, strCheap}, ContextLen: 131072, Notes: "中文日常，价格友好"},
	"qwen-turbo":              {Strengths: []string{strCheap, strFast}, ContextLen: 131072, Notes: "最便宜的云端中文档"},
	"qwen3-235b-a22b":         {Strengths: []string{strReasoning, strChinese}, ContextLen: 131072, Notes: "开源大模型，推理向"},
	"doubao-seed-1-6-250615":  {Strengths: []string{strChinese, strVision, strFast}, ContextLen: 262144, Notes: "国内多模态，响应快"},
	"glm-4.5":                 {Strengths: []string{strChinese, strReasoning}, ContextLen: 131072, Notes: "中文推理"},
	"glm-4-flash":             {Strengths: []string{strCheap, strChinese}, ContextLen: 131072, Notes: "免费档，适合试跑"},
	"kimi-k2-0711-preview":    {Strengths: []string{strChinese, strReasoning}, ContextLen: 262144, Notes: "长文阅读与中文推理"},
	"ernie-4.5-turbo-128k":    {Strengths: []string{strChinese, strCheap}, ContextLen: 131072, Notes: "中文通用"},
	"hunyuan-turbos":          {Strengths: []string{strChinese, strFast}, ContextLen: 32768, Notes: "中文快答"},
	"mistral-large-latest":    {Strengths: []string{strWriting, strCode}, ContextLen: 131072, Notes: "欧洲系通用"},
	"mistral-small-latest":    {Strengths: []string{strCheap, strFast}, ContextLen: 32768, Notes: "轻量"},
	"llama-3.3-70b":           {Strengths: []string{strCode, strStable}, ContextLen: 131072, Notes: "开源 70B，可自托管"},
	"llama-3.3-70b-versatile": {Strengths: []string{strCode, strCheap}, ContextLen: 131072, Notes: "Groq 加速版，延迟低"},
	"grok-4":                  {Strengths: []string{strReasoning, strFast}, ContextLen: 131072, Notes: "实时信息场景"},
	// 本地（GGUF / Ollama）
	"qwen2.5-3b":          {Strengths: []string{strCheap, strPrivacy, strFast}, ContextLen: 32768, Notes: "本地小模型，断网/隐私兜底"},
	"qwen2.5-7b":          {Strengths: []string{strCheap, strPrivacy}, ContextLen: 32768, Notes: "本地 7B，离线可用的主力兜底"},
	"qwen2.5-coder-3b":    {Strengths: []string{strCode, strPrivacy, strCheap}, ContextLen: 32768, Notes: "本地代码补全"},
	"qwen2.5:3b":          {Strengths: []string{strCheap, strPrivacy}, ContextLen: 32768, Notes: "Ollama 本地"},
	"llama3.1:8b":         {Strengths: []string{strCheap, strPrivacy, strStable}, ContextLen: 131072, Notes: "Ollama 本地通用"},
	"llama3.1-8b":         {Strengths: []string{strCheap, strPrivacy}, ContextLen: 131072, Notes: "本地/低配云 8B"},
	"llama3.1-8b-instant": {Strengths: []string{strCheap, strFast}, ContextLen: 131072, Notes: "极低延迟"},
}

// catalogTrait 查侧重：先精确 "provider/model"，再裸模型名，最后按能力标签兜底。
func catalogTrait(provider, model string, caps []string) (trait modelTrait, source string) {
	key := strings.ToLower(provider + "/" + model)
	if t, ok := modelTraits[key]; ok {
		return t, "trait"
	}
	if t, ok := modelTraits[strings.ToLower(model)]; ok {
		return t, "trait"
	}
	derived := append([]string(nil), caps...)
	return modelTrait{Strengths: derived, Notes: "未收录侧重，按能力标签推导"}, "derived"
}

// catalogContextLen 上下文长度：侧重表 >（注册表未给时）名字启发式。
// 供 persona.go 的模型矩阵使用，避免"gpt-4o"被 inferContextLen 猜成 8k。
func catalogContextLen(provider, model string) int {
	if t, source := catalogTrait(provider, model, nil); source == "trait" && t.ContextLen > 0 {
		return t.ContextLen
	}
	return inferContextLen(model)
}

// modelCardFor 由 provider 规格构造一张卡。
func modelCardFor(spec ProviderSpec, model string, ready bool) ModelCard {
	caps, capSource := modelCapabilitiesFor(spec.ID, model)
	trait, _ := catalogTrait(spec.ID, model, caps)
	ctxLen := trait.ContextLen
	if ctxLen <= 0 {
		ctxLen = inferContextLen(model)
	}
	tier := spec.Kind
	if tier == "" {
		tier = "cloud"
	}
	caps, capSource = ensureCardCaps(caps, capSource, trait.Strengths, tier)
	return ModelCard{
		ID: spec.ID + "/" + model, Provider: spec.ID, Model: model, Tier: tier,
		Caps: caps, CapSource: capSource, Strengths: trait.Strengths,
		ContextLen: ctxLen, Ready: ready, Notes: trait.Notes,
	}
}

// ensureCardCaps 能力标签兜底：注册表与推断都给不出标签时，从侧重表里挑出
// 属于能力词表的项；本地服务仍为空则按 tools 计（Ollama/LM Studio 都能做函数调用，
// 具体模型不支持时能力路由会在调用侧自然报错，不会伪造成功）。来源标注清楚。
func ensureCardCaps(caps []string, source string, strengths []string, tier string) ([]string, string) {
	if len(caps) > 0 {
		return caps, source
	}
	known := map[string]bool{capVision: true, capTools: true, capLongContext: true, capJSONMode: true, capReasoning: true}
	out := make([]string, 0, len(strengths))
	for _, s := range strengths {
		if known[s] && !containsStr(out, s) {
			out = append(out, s)
		}
	}
	if len(out) > 0 {
		return out, "trait"
	}
	if tier == "local" {
		return []string{capTools}, "local-default"
	}
	return []string{capTools}, "provider-default"
}

// modelCatalog 全库：注册表内所有 provider 的生效模型 + 本地 GGUF。
// 结果按 ID 排序，便于 UI 与测试稳定比对。
func modelCatalog() []ModelCard {
	ensureProviderRegistry()
	var out []ModelCard
	liveCache := map[string]bool{}
	for _, pid := range registryOrder() {
		spec, ok := providerSpec(pid)
		if !ok || !providerEnabled(spec) {
			continue
		}
		ready, _ := providerReady(spec)
		if spec.Kind == "local" {
			// 本地 provider 的"就绪"不能只看配置：没在跑的服务不该排在云端前面。
			// 探测结果按 provider 缓存一次，避免 N 个模型各探一次。
			if _, cached := liveCache[pid]; !cached {
				liveCache[pid] = localProviderLive(pid)
			}
			ready = liveCache[pid]
		}
		for _, m := range providerEffectiveModels(spec) {
			if strings.TrimSpace(m) == "" {
				continue
			}
			out = append(out, modelCardFor(spec, m, ready))
		}
	}
	running, cur := modelState()
	for _, gm := range ggufModels {
		card := ModelCard{
			ID: "local/" + gm.ID, Provider: "local", Model: gm.ID, Tier: "local",
			Caps: []string{capTools}, CapSource: "inferred",
			Strengths: catalogTraitLocal(gm.ID), ContextLen: catalogContextLen("local", gm.ID),
			Ready: running && cur == gm.ID, Notes: "本地 GGUF（" + gm.File + "）",
		}
		out = append(out, card)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func catalogTraitLocal(model string) []string {
	t, source := catalogTrait("local", model, []string{capTools})
	if source == "trait" {
		return t.Strengths
	}
	return []string{strPrivacy, strCheap}
}

// localProviderLive 本地服务是否真在跑：只探测有固定本地端口的 ollama / lmstudio；
// 其余本地协议（vllm/llamacpp/localai…）端点可配置，无法在不发请求的情况下判定，
// 一律按"未就绪"处理——宁可标未就绪，也不假装可用。
//
// v5.5.20 修复上一轮自己引入的可靠性缺口：探测走的是 models.go 的 http.Get，
// 没有超时也没有缓存，于是每个 /model-catalog、/model-recommend、/agent/plan
// 请求都会对 localhost 发一次"可以无限等待"的请示。本机某个端口被防火墙丢弃
// （DROP 而不是 RST）时，管理面就跟着卡住。现在：600ms 超时 + 30s 结果缓存，
// 一次请求最多探两个端口，且失败也会被缓存，不再每次重试。
func localProviderLive(pid string) bool {
	localProbeMu.Lock()
	e, cached := localProbeCache[pid]
	localProbeMu.Unlock()
	if cached && localProbeNow().Sub(e.at) < localProbeTTL {
		return e.ok
	}
	// 不可探测的协议在结构上就不发请求：不依赖探测函数内部的 default 分支
	if !probeableLocal(pid) {
		localProbeMu.Lock()
		localProbeCache[pid] = localProbeEntry{ok: false, at: localProbeNow()}
		localProbeMu.Unlock()
		return false
	}
	live := probeLocalProviderFn(pid)
	localProbeMu.Lock()
	localProbeCache[pid] = localProbeEntry{ok: live, at: localProbeNow()}
	localProbeMu.Unlock()
	return live
}

// probeableLocal 有固定本地端口、可安全探测的协议白名单。
func probeableLocal(pid string) bool {
	return pid == "ollama" || pid == "lmstudio"
}

// probeLocalProvider 真正发探测请求（有超时）。
func probeLocalProvider(pid string) bool {
	switch pid {
	case "ollama":
		return httpReachable(ollamaBase+"/api/tags", localProbeTimeout)
	case "lmstudio":
		return httpReachable(lmStudioBase+"/v1/models", localProbeTimeout)
	default:
		return false
	}
}

// httpReachable 带超时的可达性探测。超时/错误都当"不可达"，不 panic、不记日志。
func httpReachable(url string, timeout time.Duration) bool {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

// resetLocalProbeCache 测试用：清空探测缓存。
func resetLocalProbeCache() {
	localProbeMu.Lock()
	localProbeCache = map[string]localProbeEntry{}
	localProbeMu.Unlock()
}

// 本地探测参数：超时上限与结果缓存时长。缓存的意义是"一次请求别把 60 个模型
// 各探一遍"，也避免管理面被一个不响应的本地端口拖住。
const (
	localProbeTimeout = 600 * time.Millisecond
	localProbeTTL     = 30 * time.Second
)

type localProbeEntry struct {
	ok bool
	at time.Time
}

var (
	localProbeMu    sync.Mutex
	localProbeCache = map[string]localProbeEntry{}
	// 下面两个 var 只为测试可替换，生产路径就是真实时间与真实探测。
	localProbeNow        = time.Now
	probeLocalProviderFn = probeLocalProvider
)

// registryOrder 注册表顺序（未加载时为空，调用方须先 ensureProviderRegistry）。
func registryOrder() []string {
	preg.mu.RLock()
	defer preg.mu.RUnlock()
	return append([]string(nil), preg.order...)
}

// ensureProviderRegistry 懒加载：单测的 TestMain 不加载注册表，这里兜底。
func ensureProviderRegistry() {
	preg.mu.RLock()
	n := len(preg.specs)
	preg.mu.RUnlock()
	if n > 0 {
		return
	}
	_ = loadProviderRegistry()
}

// ===================== 职业画像与编排档 =====================

// orchestrationProfile 职业 → 网关内部编排参数（真实接线见 agentplan_http.go）。
// 这是"职业系统调用网关编排"的落点：不是一个提示词，而是计划步数、验证强度、
// 模型跳数、工具预算这些执行参数。
type orchestrationProfile struct {
	Persona    string   `json:"persona"`
	Name       string   `json:"name"`
	TaskClass  string   `json:"taskClass"`  // code | writing | study | research | general
	Strengths  []string `json:"strengths"`  // 该职业的侧重词
	PlanDepth  string   `json:"planDepth"`  // quick | standard | deep
	MaxSteps   int      `json:"maxSteps"`   // 计划步数软上限（超过只提示不截断）
	Verifier   string   `json:"verifier"`   // standard | strict
	ModelHops  int      `json:"modelHops"`  // 允许几次模型改道（0=不换）
	ToolBudget int      `json:"toolBudget"` // 单轮工具调用预算
	AuditLevel string   `json:"auditLevel"` // normal | full
	CostBias   int      `json:"costBias"`   // 0=不在乎价格 1=偏省 2=优先便宜
}

// personaProfiles 职业画像（与 builtInPersonas 的 ID 对齐；未知 ID 落 general）。
var personaProfiles = map[string]orchestrationProfile{
	"student": {
		Persona: "student", Name: "学生", TaskClass: "study",
		Strengths: []string{strCheap, strStable, strChinese},
		PlanDepth: "quick", MaxSteps: 6, Verifier: "standard",
		ModelHops: 0, ToolBudget: 4, AuditLevel: "normal", CostBias: 2,
	},
	"writer": {
		Persona: "writer", Name: "文字创作者", TaskClass: "writing",
		Strengths: []string{strWriting, strChinese, strReasoning},
		PlanDepth: "standard", MaxSteps: 10, Verifier: "standard",
		ModelHops: 1, ToolBudget: 6, AuditLevel: "normal", CostBias: 0,
	},
	"developer": {
		Persona: "developer", Name: "开发者", TaskClass: "code",
		Strengths: []string{strCode, strReasoning},
		PlanDepth: "deep", MaxSteps: 16, Verifier: "strict",
		ModelHops: 2, ToolBudget: 10, AuditLevel: "full", CostBias: 1,
	},
	"researcher": {
		Persona: "researcher", Name: "研究者", TaskClass: "research",
		Strengths: []string{strReasoning, strWriting},
		PlanDepth: "deep", MaxSteps: 16, Verifier: "strict",
		ModelHops: 2, ToolBudget: 8, AuditLevel: "full", CostBias: 0,
	},
	"general": {
		Persona: "general", Name: "通用", TaskClass: "general",
		Strengths: []string{strChinese, strStable},
		PlanDepth: "standard", MaxSteps: 10, Verifier: "standard",
		ModelHops: 1, ToolBudget: 6, AuditLevel: "normal", CostBias: 1,
	},
}

// orchestrationForPersona 取职业编排档；未知职业回退通用档（不报错、不静默改职业）。
func orchestrationForPersona(personaID string) orchestrationProfile {
	if p, ok := personaProfiles[strings.ToLower(personaID)]; ok {
		return p
	}
	return personaProfiles["general"]
}

// ===================== 职业×模型组合 =====================

// modelCombo 一组搭配：主力 + 复核 + 兜底，各自有理由。
type modelCombo struct {
	ID        string   `json:"id"`
	Persona   string   `json:"persona"`
	Name      string   `json:"name"`
	Primary   string   `json:"primary"`            // 主力模型卡 ID
	Reviewer  string   `json:"reviewer,omitempty"` // 复核/审阅模型卡 ID
	Fallback  string   `json:"fallback"`           // 兜底模型卡 ID
	Why       string   `json:"why"`
	UseWhen   []string `json:"useWhen"`
	CostLevel string   `json:"costLevel"` // low | mid | high
}

// comboAt 取某职业的组合清单。
func comboAt(personaID string) []modelCombo {
	var out []modelCombo
	for _, c := range builtInCombos {
		if c.Persona == personaID {
			out = append(out, c)
		}
	}
	return out
}

var builtInCombos = []modelCombo{
	{
		ID: "student.frugal", Persona: "student", Name: "省钱稳当",
		Primary: "deepseek/deepseek-chat", Reviewer: "deepseek/deepseek-reasoner", Fallback: "local/qwen2.5-3b",
		Why:       "课业问答量大、单次价值低：主力用便宜的 deepseek-chat（中文好、带工具），数学/逻辑题再让 reasoner 复核一次，断网时落到本地 3B",
		UseWhen:   []string{"日常问答", "作业批改", "知识点复习"},
		CostLevel: "low",
	},
	{
		ID: "student.offline", Persona: "student", Name: "完全离线",
		Primary: "local/qwen2.5-7b", Reviewer: "local/qwen2.5-coder-3b", Fallback: "local/qwen2.5-3b",
		Why:       "考试季/宿舍断网时不做任何出站请求：本地 7B 打底，代码题用 coder 小模型，资源紧张再降 3B",
		UseWhen:   []string{"无网络", "隐私优先", "低配机器"},
		CostLevel: "low",
	},
	{
		ID: "writer.draft", Persona: "writer", Name: "中文成稿",
		Primary: "openai/gpt-4o", Reviewer: "anthropic/claude-sonnet-4-5", Fallback: "deepseek/deepseek-chat",
		Why:       "中文成稿先要稳定表达与多轮修改，gpt-4o 均衡；定稿前用 claude 过一遍语感与逻辑；云端全挂时用 deepseek 续写",
		UseWhen:   []string{"公众号长文", "方案/PRD", "润色定稿"},
		CostLevel: "mid",
	},
	{
		ID: "writer.longform", Persona: "writer", Name: "超长稿",
		Primary: "google-gemini/gemini-2.5-pro", Reviewer: "anthropic/claude-sonnet-4-5", Fallback: "openai/gpt-4.1",
		Why:       "整本书/几十份素材一次塞进去，只有百万级上下文能避免反复切片丢上下文；复核仍交给 claude 的长文改写",
		UseWhen:   []string{"整书通读", "素材整合", "长篇连载"},
		CostLevel: "high",
	},
	{
		ID: "dev.code", Persona: "developer", Name: "日常改代码",
		Primary: "deepseek/deepseek-chat", Reviewer: "openai/gpt-4o", Fallback: "local/qwen2.5-coder-3b",
		Why:       "日常改代码要便宜 + 工具调用稳：deepseek-chat 打底；合并前用 gpt-4o 做一次 diff 审阅；本机断网用 coder 小模型补全",
		UseWhen:   []string{"小步提交", "单文件重构", "写测试"},
		CostLevel: "low",
	},
	{
		ID: "dev.agent", Persona: "developer", Name: "多文件重构",
		Primary: "anthropic/claude-sonnet-4-5", Reviewer: "openai/o3", Fallback: "deepseek/deepseek-chat",
		Why:       "跨文件重构靠长上下文 + 成熟工具链，claude 稳；卡在难 bug 时用 o3 深推理定位；日常回落到 deepseek 省成本",
		UseWhen:   []string{"跨模块重构", "难 bug 定位", "架构讨论"},
		CostLevel: "high",
	},
	{
		ID: "research.deep", Persona: "researcher", Name: "深推理",
		Primary: "openai/o3", Reviewer: "anthropic/claude-sonnet-4-5", Fallback: "deepseek/deepseek-reasoner",
		Why:       "研究结论要能复核：o3 出推理链，claude 负责把结论写成可读综述并挑漏洞，deepseek-reasoner 做中文侧的第三方复核",
		UseWhen:   []string{"论文精读", "因果推断", "方案对比"},
		CostLevel: "high",
	},
	{
		ID: "research.long", Persona: "researcher", Name: "大材料",
		Primary: "google-gemini/gemini-2.5-pro", Reviewer: "openai/gpt-4o", Fallback: "deepseek/deepseek-chat",
		Why:       "几十份 PDF/网页一次性读入靠百万上下文；gpt-4o 做关键结论的二次确认，避免单模型自洽",
		UseWhen:   []string{"文献综述", "竞品调研", "访谈整理"},
		CostLevel: "mid",
	},
	{
		ID: "general.default", Persona: "general", Name: "通用默认",
		Primary: "deepseek/deepseek-chat", Reviewer: "", Fallback: "local/qwen2.5-3b",
		Why:       "通用场景追求稳与省：中文好、带工具、单价低；本地 3B 兜住断网",
		UseWhen:   []string{"日常问答", "杂项处理"},
		CostLevel: "low",
	},
	{
		ID: "general.vision", Persona: "general", Name: "看图",
		Primary: "openai/gpt-4o", Reviewer: "google-gemini/gemini-2.5-flash", Fallback: "deepseek/deepseek-chat",
		Why:       "截图/扫描件要先看得准：gpt-4o 视觉稳，flash 便宜快可做批量粗筛；纯文本回落 deepseek",
		UseWhen:   []string{"截图问答", "票据/表格识别", "UI 走查"},
		CostLevel: "mid",
	},
}

// ===================== 推荐打分 =====================

// rankedModel 带分数的卡（分数只用于排序，不对外承诺绝对优劣）。
type rankedModel struct {
	ModelCard
	Score int    `json:"score"`
	Why   string `json:"why"`
}

// modelRecommendation 一次推荐结果。
type modelRecommendation struct {
	Persona     string               `json:"persona"`
	PersonaName string               `json:"personaName"`
	Task        string               `json:"task"`
	Profile     orchestrationProfile `json:"profile"`
	Recommended []rankedModel        `json:"recommended"`
	Combos      []modelCombo         `json:"combos"`
	Fallback    *rankedModel         `json:"fallback,omitempty"`
	Notes       []string             `json:"notes,omitempty"`
}

// taskStrengths 任务类 → 需要的侧重词（与职业画像取并集打分）。
func taskStrengths(task string) []string {
	switch strings.ToLower(strings.TrimSpace(task)) {
	case "code", "coding", "dev":
		return []string{strCode, strReasoning}
	case "writing", "write":
		return []string{strWriting, strChinese}
	case "study", "education":
		return []string{strChinese, strCheap, strStable}
	case "research":
		return []string{strReasoning, strLongContextTag, strWriting}
	case "vision", "image":
		return []string{strVision}
	default:
		return nil
	}
}

// strLongContextTag 与 capabilities.go 的 capLongContext 同值，单独给"侧重词"用。
const strLongContextTag = capLongContext

// strengthSet 把字符串切片转成集合。
func strengthSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, s := range items {
		out[strings.ToLower(s)] = true
	}
	return out
}

// scoreCard 打分：侧重命中为主，就绪与成本档为修正项；上下文不足要扣分而不是隐藏。
func scoreCard(card ModelCard, want map[string]bool, prof orchestrationProfile) (int, string) {
	score := 0
	var hits []string
	for _, s := range card.Strengths {
		if want[strings.ToLower(s)] {
			score += 14
			hits = append(hits, s)
		}
	}
	// 就绪是强信号：配了密钥/本地在跑的应当明显压过"只是候选"的模型
	if card.Ready {
		score += 12
	} else {
		score -= 12
	}
	// 成本档：CostBias 越大越偏向 cheap；贵模型不硬禁，只是不占优
	cheap := want[strCheap] || strengthSet(card.Strengths)[strCheap]
	if prof.CostBias >= 2 && cheap {
		score += 14
	} else if prof.CostBias >= 1 && cheap {
		score += 7
	}
	// 本地优先：隐私/学生/离线场景
	if prof.Persona == "student" && card.Tier == "local" {
		score += 8
	}
	if prof.Persona != "student" && card.Tier == "cloud" {
		score += 4
	}
	// 上下文不够要扣分（职业有上下文需求时）
	if min := personaContextMin(prof.Persona); min > 0 && card.ContextLen < min {
		score -= 20
	}
	why := "侧重命中: " + strings.Join(hits, ",")
	if len(hits) == 0 {
		why = "无明显侧重命中，按就绪与成本排序"
	}
	if !card.Ready {
		why += "（密钥未配/未运行，仅作候选）"
	}
	return score, why
}

// personaContextMin 从职业模板取最小上下文需求。
func personaContextMin(personaID string) int {
	if p := personaByID(personaID); p != nil {
		return p.ModelPrefs.ContextWindowMin
	}
	return 0
}

// recommendModels 给"职业 + 任务"出推荐：排序后的模型列表 + 该职业的组合。
func recommendModels(personaID, task string, limit int) modelRecommendation {
	prof := orchestrationForPersona(personaID)
	if strings.TrimSpace(task) == "" {
		task = prof.TaskClass
	}
	want := strengthSet(prof.Strengths)
	extra := strengthSet(taskStrengths(task))
	for k := range extra {
		want[k] = true
	}
	cards := modelCatalog()
	ranked := make([]rankedModel, 0, len(cards))
	for _, c := range cards {
		score, why := scoreCard(c, want, prof)
		ranked = append(ranked, rankedModel{ModelCard: c, Score: score, Why: why})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].Score != ranked[j].Score {
			return ranked[i].Score > ranked[j].Score
		}
		return ranked[i].ID < ranked[j].ID
	})
	if limit <= 0 || limit > len(ranked) {
		limit = len(ranked)
	}
	out := modelRecommendation{
		Persona:     prof.Persona,
		PersonaName: prof.Name,
		Task:        task,
		Profile:     prof,
		Recommended: ranked[:limit],
		Combos:      comboAt(prof.Persona),
	}
	if len(ranked) > 0 {
		fb := ranked[len(ranked)-1]
		out.Fallback = &fb
	}
	if len(out.Combos) == 0 {
		out.Notes = append(out.Notes, "该职业没有内置组合，按单模型推荐")
	}
	readyN := 0
	for _, r := range ranked {
		if r.Ready {
			readyN++
		}
	}
	if readyN == 0 {
		out.Notes = append(out.Notes, "当前没有任何模型就绪：先给某个 provider 配密钥，或启动本地 Ollama/LM Studio")
	} else if len(ranked) > 0 && !ranked[0].Ready {
		out.Notes = append(out.Notes, "排序第一的模型未就绪，先用组合里的兜底或配置密钥")
	}
	return out
}

// routeArgOf 把模型卡 ID 转成 routeChat 认的模型参数：
//   - cloud 的 "provider/model" 原样可用
//   - 本地 "local/<name>" 要去掉前缀（routeChat 认裸名走 llama/ollama）
func routeArgOf(cardID string) string {
	if strings.HasPrefix(cardID, "local/") {
		return strings.TrimPrefix(cardID, "local/")
	}
	return cardID
}

// primaryReadyModel 取该职业主力组合里第一个就绪的主模型参数；都不就绪返回 ""（让路由自选）。
func primaryReadyModel(personaID string) (model string, combo modelCombo, ok bool) {
	combos := comboAt(orchestrationForPersona(personaID).Persona)
	cards := modelCatalog()
	readyByID := map[string]bool{}
	for _, c := range cards {
		readyByID[c.ID] = c.Ready
	}
	for _, c := range combos {
		if readyByID[c.Primary] {
			return routeArgOf(c.Primary), c, true
		}
		if c.Fallback != "" && readyByID[c.Fallback] {
			return routeArgOf(c.Fallback), c, true
		}
	}
	return "", modelCombo{}, false
}

// ===================== REST API =====================

// handleV38ModelCatalog GET /api/admin/v38/model-catalog
// 参数：persona（默认当前职业）、limit（>0 时截断）。
func handleV38ModelCatalog(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	personaID := strings.TrimSpace(r.URL.Query().Get("persona"))
	if personaID == "" {
		personaID = currentPersona().ID
	}
	prof := orchestrationForPersona(personaID)
	want := strengthSet(prof.Strengths)
	cards := modelCatalog()
	fits := make([]rankedModel, 0, len(cards))
	for _, c := range cards {
		score, why := scoreCard(c, want, prof)
		fits = append(fits, rankedModel{ModelCard: c, Score: score, Why: why})
	}
	sort.Slice(fits, func(i, j int) bool {
		if fits[i].Score != fits[j].Score {
			return fits[i].Score > fits[j].Score
		}
		return fits[i].ID < fits[j].ID
	})
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n < len(fits) {
		fits = fits[:n]
	}
	local, cloud := 0, 0
	for _, c := range cards {
		if c.Tier == "local" {
			local++
		} else {
			cloud++
		}
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"ok":      true,
		"persona": prof.Persona,
		"catalog": fits,
		"summary": map[string]interface{}{
			"total": len(cards), "local": local, "cloud": cloud,
			"ready": countReady(cards), "profile": prof,
		},
		"notes": []string{"上下文长度为厂商文档近似值；未收录模型按能力标签推导侧重"},
	})
}

// handleV38ModelRecommend GET /api/admin/v38/model-recommend
// 参数：persona（默认当前职业）、task（默认职业任务类）、limit（默认 5）。
func handleV38ModelRecommend(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	personaID := strings.TrimSpace(r.URL.Query().Get("persona"))
	if personaID == "" {
		personaID = currentPersona().ID
	}
	task := strings.TrimSpace(r.URL.Query().Get("task"))
	limit := 5
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 20 {
		limit = n
	}
	rec := recommendModels(personaID, task, limit)
	auditLog("MODEL_RECOMMEND", "system", fmt.Sprintf("persona=%s task=%s top=%s", rec.Persona, rec.Task, recTop(rec)))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "recommend": rec})
}

// recTop 审计里只记第一名，避免日志膨胀。
func recTop(rec modelRecommendation) string {
	if len(rec.Recommended) == 0 {
		return "-"
	}
	return rec.Recommended[0].ID
}

func countReady(cards []ModelCard) int {
	n := 0
	for _, c := range cards {
		if c.Ready {
			n++
		}
	}
	return n
}
