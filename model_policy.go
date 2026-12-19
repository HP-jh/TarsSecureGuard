package main

// model_policy.go —— v5.5.98 基于模型的网关执行策略。
//
// 用户可以选择速度优先 / 均衡 / 稳定优先，并覆盖超时、重试、缓存模式与兜底模型。
// 模式先给基线参数，再按模型库中的模型画像微调：
//   - 推理 / 深度模型：放宽超时，避免"速度优先"把正常思考截断；
//   - 本地 / 开源模型：冷启动与排队更慢，超时上浮；
//   - 快速小模型：缩短超时，尽早切换候选；
//   - 长上下文请求：按上下文占用比例放大超时；
// 最终结果只影响执行层（超时/重试/回退/缓存），不改变 WAF/鉴权/护栏等安全判定。

import (
	"strings"
	"time"
)

const (
	policyModeSpeed     = "speed"
	policyModeBalanced  = "balanced"
	policyModeStability = "stability"

	policyCacheAuto   = "auto"
	policyCachePrefer = "prefer"
	policyCacheBypass = "bypass"
)

// GatewayPolicySnapshot 一次请求解析出的有效策略，便于观测、审计与 UI 展示。
type GatewayPolicySnapshot struct {
	Mode            string `json:"mode"`
	TimeoutMs       int    `json:"timeoutMs"`
	StreamTimeoutMs int    `json:"streamTimeoutMs"`
	MaxRetries      int    `json:"maxRetries"`
	FallbackModel   string `json:"fallbackModel,omitempty"`
	CacheMode       string `json:"cacheMode"`
	Model           string `json:"model"`
	LatencyClass    string `json:"latencyClass"`
	ContextLen      int    `json:"contextLen,omitempty"`
	LibraryHit      bool   `json:"libraryHit"`
	Derivation      string `json:"derivation"`
}

// GatewayPolicyPreset 面板可选的三档基线。
type GatewayPolicyPreset struct {
	Mode        string `json:"mode"`
	Label       string `json:"label"`
	TimeoutMs   int    `json:"timeoutMs"`
	MaxRetries  int    `json:"maxRetries"`
	CacheMode   string `json:"cacheMode"`
	Description string `json:"description"`
}

func gatewayPolicyPresets() []GatewayPolicyPreset {
	return []GatewayPolicyPreset{
		{policyModeSpeed, "速度优先", 45000, 0, policyCachePrefer, "更短超时、不重试，优先直出与命中缓存；适合交互问答"},
		{policyModeBalanced, "均衡", 90000, 1, policyCacheAuto, "默认档：一次候选回退，按模型画像微调超时"},
		{policyModeStability, "稳定优先", 180000, 2, policyCacheAuto, "更长超时、多候选回退，适合长文生成与关键任务"},
	}
}

func validGatewayPolicyMode(m string) bool {
	return m == policyModeSpeed || m == policyModeBalanced || m == policyModeStability
}

func validGatewayCacheMode(m string) bool {
	return m == "" || m == policyCacheAuto || m == policyCachePrefer || m == policyCacheBypass
}

func gatewayPolicyConfigSnapshot() GatewayPolicyCfg {
	cfgMu.RLock()
	c := cfg.GatewayPolicy
	if c.MaxRetries != nil {
		v := *c.MaxRetries
		c.MaxRetries = &v
	}
	cfgMu.RUnlock()
	return c
}

func policyDefaultsForMode(mode string) (timeoutMs, retries int, cacheMode string) {
	switch mode {
	case policyModeSpeed:
		return 45000, 0, policyCachePrefer
	case policyModeStability:
		return 180000, 2, policyCacheAuto
	default:
		return 90000, 1, policyCacheAuto
	}
}

// libraryPolicyProfile 轻量查询模型画像，供聊天热路径使用：
// 只读内置种子与 HF 缓存，不触发 provider 探测网络请求。
func libraryPolicyProfile(model string) (LibraryModel, bool) {
	model = strings.TrimSpace(model)
	if model == "" {
		return LibraryModel{}, false
	}
	lower := strings.ToLower(model)
	for _, m := range builtinLibraryModels() {
		if strings.ToLower(m.ID) == lower || strings.ToLower(m.Model) == lower {
			return m, true
		}
	}
	// 查 HF 缓存（不拷贝整份切片）
	ensureModelLibraryLoaded()
	modelLibraryMu.RLock()
	for _, m := range modelLibraryCache.Models {
		if strings.ToLower(m.ID) == lower || strings.ToLower(m.Model) == lower {
			ret := m
			modelLibraryMu.RUnlock()
			return ret, true
		}
	}
	modelLibraryMu.RUnlock()
	if pid, bare, ok := strings.Cut(model, "/"); ok {
		if spec, found := providerSpec(pid); found {
			caps, _ := modelCapabilitiesFor(pid, bare)
			trait, _ := catalogTrait(pid, bare, caps)
			ctxLen := trait.ContextLen
			if ctxLen <= 0 {
				ctxLen = inferContextLen(bare)
			}
			tier := spec.Kind
			if tier == "" {
				tier = "cloud"
			}
			return LibraryModel{
				ID: model, Provider: pid, Model: bare, Tier: tier, Source: librarySourceProvider,
				ContextLen: ctxLen, Caps: caps, Strengths: trait.Strengths,
			}, true
		}
	}
	trait, _ := catalogTrait("", model, nil)
	ctxLen := trait.ContextLen
	if ctxLen <= 0 {
		ctxLen = inferContextLen(model)
	}
	return LibraryModel{
		ID: model, Provider: "", Model: model, Tier: "cloud", Source: librarySourceBuiltin,
		ContextLen: ctxLen, Strengths: trait.Strengths,
	}, false
}

func containsAnyStr(list []string, values ...string) bool {
	for _, v := range values {
		if containsStr(list, v) {
			return true
		}
	}
	return false
}

func estimateMessagesTokens(msgs []Message) int {
	var total int64
	for _, m := range msgs {
		total += estimateTokens(m.Content)
	}
	return int(total)
}

// effectiveModelPolicy 计算某个模型 + 请求在用户策略下的有效执行参数。
// v5.5.98：当 gatewayPolicy.mode 未显式设置时，是否采用关键点编排/职业默认档
// 由 keypointEffectivePolicyMode 决定；用户显式设置的模式永远优先。
func effectiveModelPolicy(model string, msgs []Message) GatewayPolicySnapshot {
	raw := gatewayPolicyConfigSnapshot()
	mode := strings.ToLower(strings.TrimSpace(raw.Mode))
	if !validGatewayPolicyMode(mode) {
		if km := keypointEffectivePolicyMode(); validGatewayPolicyMode(km) {
			mode = km
		} else {
			mode = policyModeBalanced
		}
	}
	return effectiveModelPolicyWithMode(mode, model, msgs, raw)
}

// effectiveModelPolicyWithMode 供关键点解析器按指定模式计算策略快照（不修改配置）。
func effectiveModelPolicyWithMode(mode, model string, msgs []Message, raw GatewayPolicyCfg) GatewayPolicySnapshot {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if !validGatewayPolicyMode(mode) {
		mode = policyModeBalanced
	}
	timeoutMs, retries, cacheMode := policyDefaultsForMode(mode)
	if raw.TimeoutMs > 0 {
		timeoutMs = raw.TimeoutMs
	}
	if raw.MaxRetries != nil {
		retries = *raw.MaxRetries
	}
	if retries < 0 {
		retries = 0
	}
	if retries > 4 {
		retries = 4
	}
	cm := strings.ToLower(strings.TrimSpace(raw.CacheMode))
	if validGatewayCacheMode(cm) && cm != "" {
		cacheMode = cm
	}
	if timeoutMs < 5000 {
		timeoutMs = 5000
	}
	if timeoutMs > 280000 {
		timeoutMs = 280000
	}
	profile, hit := libraryPolicyProfile(model)
	latency := "standard"
	notes := []string{mode}
	if hit {
		if containsAnyStr(profile.Strengths, strReasoning) || containsStr(profile.Caps, capReasoning) {
			latency = "deep"
			timeoutMs = int(float64(timeoutMs) * 1.6)
			notes = append(notes, "reasoning+1.6x")
		} else if containsAnyStr(profile.Strengths, strFast) || (profile.ParamsB > 0 && profile.ParamsB <= 15) {
			latency = "fast"
			timeoutMs = int(float64(timeoutMs) * 0.8)
			notes = append(notes, "fast*0.8x")
		}
		if profile.Tier == "local" || profile.Source == librarySourceHuggingFace {
			timeoutMs = int(float64(timeoutMs) * 1.3)
			notes = append(notes, "local/open+1.3x")
		}
		if len(msgs) > 0 && profile.ContextLen > 0 {
			if used := estimateMessagesTokens(msgs); used > profile.ContextLen/2 {
				timeoutMs = int(float64(timeoutMs) * 1.4)
				notes = append(notes, "long-context+1.4x")
			}
		}
		if mode == policyModeStability && (profile.Tier == "local" || profile.Source == librarySourceHuggingFace) && retries < 3 {
			retries++
			notes = append(notes, "local-retry+1")
		}
	}
	if timeoutMs > 280000 {
		timeoutMs = 280000
	}
	if timeoutMs < 5000 {
		timeoutMs = 5000
	}
	streamTimeout := timeoutMs * 2
	if streamTimeout < 120000 {
		streamTimeout = 120000
	}
	if streamTimeout > 280000 {
		streamTimeout = 280000
	}
	return GatewayPolicySnapshot{
		Mode: mode, TimeoutMs: timeoutMs, StreamTimeoutMs: streamTimeout,
		MaxRetries: retries, FallbackModel: strings.TrimSpace(raw.FallbackModel),
		CacheMode: cacheMode, Model: model, LatencyClass: latency,
		ContextLen: profile.ContextLen, LibraryHit: hit,
		Derivation: strings.Join(notes, ", "),
	}
}

func policyTimeout(p GatewayPolicySnapshot) time.Duration {
	if p.TimeoutMs <= 0 {
		return 90 * time.Second
	}
	return time.Duration(p.TimeoutMs) * time.Millisecond
}

func policyStreamTimeout(p GatewayPolicySnapshot) time.Duration {
	if p.StreamTimeoutMs <= 0 {
		return 240 * time.Second
	}
	return time.Duration(p.StreamTimeoutMs) * time.Millisecond
}

func policyCacheEnabled(p GatewayPolicySnapshot) bool {
	return p.CacheMode != policyCacheBypass
}
