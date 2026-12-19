package main

// v3.0.0 C 线：两阶段智能路由（smartRouter 模块）
//
// 设计依据：架构方案第三节 C 线 + 安全评审附加意见 D：
//   - 阶段一：静态规则路由（现有 routeChat，确定性、可预测，永远兜底）
//   - 阶段二：ε-greedy bandit —— 仅当多个后端同时可达时，按探索率 ε 随机换选，
//     否则选历史加权奖励最优者；ε 从 0.1 衰减至 0.02
//   - 奖励函数：成功 1/(1+latency_s)，失败 -1；单次调用即反馈
//   - 防伪造（附加意见 D）：非 admin 用户的结果反馈权重 ×0.1，
//     防止刷评分操纵路由；route_preview 仅 admin
//   - 状态持久化 state/router.json，重启不丢；Python lm-eval 边车按需（Tier 2，不捆绑）

import (
	"encoding/json"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// ===================== 状态 =====================

type rtArm struct {
	Calls     uint64  `json:"calls"`
	Successes uint64  `json:"successes"`
	Failures  uint64  `json:"failures"`
	RewSum    float64 `json:"rewSum"` // 加权奖励和
	AvgLatMs  float64 `json:"avgLatMs"`
}

type rtState struct {
	Arms      map[string]*rtArm `json:"arms"`
	Decisions uint64            `json:"decisions"`
	Epsilon   float64           `json:"epsilon"`
}

var (
	rtMu  sync.Mutex
	rtSt  = rtState{Arms: map[string]*rtArm{}, Epsilon: 0.1}
	rtRng = rand.New(rand.NewSource(time.Now().UnixNano()))
)

const rtStateFile = "state/router.json"

// ===================== 配置 =====================

func rtEnabled() bool {
	c := v3Config()
	if c.Router.Enabled != nil {
		return *c.Router.Enabled && moduleEnabledByID("smartRouter")
	}
	return moduleEnabledByID("smartRouter")
}

func rtEpsilonBounds() (start, min float64) {
	c := v3Config()
	start, min = 0.1, 0.02
	if c.Router.EpsilonStart > 0 && c.Router.EpsilonStart <= 1 {
		start = c.Router.EpsilonStart
	}
	if c.Router.EpsilonMin > 0 && c.Router.EpsilonMin <= start {
		min = c.Router.EpsilonMin
	}
	return
}

// ===================== 持久化 =====================

func rtLoad() {
	rtMu.Lock()
	defer rtMu.Unlock()
	b, err := os.ReadFile(rtStateFile)
	if err != nil {
		return
	}
	var st rtState
	if json.Unmarshal(b, &st) == nil && st.Arms != nil {
		rtSt = st
		start, min := rtEpsilonBounds()
		if rtSt.Epsilon <= 0 || rtSt.Epsilon > start {
			rtSt.Epsilon = start
		}
		if rtSt.Epsilon < min {
			rtSt.Epsilon = min
		}
	}
}

// ===================== 候选与选择 =====================

// rtCandidates 返回当前可达的后端候选（静态路由的自动分支同源判定）
func rtCandidates() []string {
	var out []string
	if running, _ := modelState(); running {
		out = append(out, "llama")
	}
	if lmsReachable() {
		out = append(out, "lmstudio")
	}
	if ollamaReachable() {
		out = append(out, "ollama")
	}
	// v5.5.98：已就绪的云端 provider 也纳入 bandit 候选（修复“云端只看静态路由”）。
	ensureProviderRegistry()
	for _, pid := range registryOrder() {
		spec, ok := providerSpec(pid)
		if !ok || spec.Kind != "cloud" || !providerEnabled(spec) || len(providerEffectiveModels(spec)) == 0 {
			continue
		}
		if ready, _ := providerReady(spec); ready {
			out = append(out, pid)
		}
	}
	return out
}

// rtPick 两阶段选择：返回 (backend, explored)。candidates 由调用方给定。
func rtPick(candidates []string) (string, bool) {
	rtMu.Lock()
	defer rtMu.Unlock()
	if len(candidates) == 0 {
		return "", false
	}
	if len(candidates) == 1 {
		return candidates[0], false
	}
	_, minEps := rtEpsilonBounds()
	// ε 衰减：每次决策 ×0.995，下限 minEps
	if rtSt.Epsilon > minEps {
		rtSt.Epsilon *= 0.995
		if rtSt.Epsilon < minEps {
			rtSt.Epsilon = minEps
		}
	}
	rtSt.Decisions++
	if rtRng.Float64() < rtSt.Epsilon {
		// 探索：随机候选
		return candidates[rtRng.Intn(len(candidates))], true
	}
	// 利用：加权平均奖励最高（无样本的候选给 0.5 先验，鼓励冷启动探索）
	best, bestScore := "", -1e9
	for _, c := range candidates {
		arm := rtSt.Arms[c]
		score := 0.5
		if arm != nil && arm.Calls > 0 {
			score = arm.RewSum / float64(arm.Calls)
			// 成功率极低的候选直接跳过（<20% 且样本 ≥5）
			if arm.Calls >= 5 && float64(arm.Successes)/float64(arm.Calls) < 0.2 {
				score -= 10
			}
		}
		if score > bestScore {
			best, bestScore = c, score
		}
	}
	return best, false
}

// ===================== 反馈（防伪造） =====================

// rtRecordOutcome 记录一次路由结果。role 非 admin 权重 ×0.1（安全评审附加意见 D）。
func rtRecordOutcome(backend string, ok bool, latency time.Duration, role string) {
	rtMu.Lock()
	arm, exists := rtSt.Arms[backend]
	if !exists {
		arm = &rtArm{}
		rtSt.Arms[backend] = arm
	}
	weight := 1.0
	if role != "admin" {
		weight = 0.1 // 防伪造：非 admin 反馈降权
	}
	var rew float64
	if ok {
		rew = 1.0 / (1.0 + latency.Seconds())
	} else {
		rew = -1.0
	}
	arm.Calls++
	if ok {
		arm.Successes++
		arm.AvgLatMs = (arm.AvgLatMs*float64(arm.Successes-1) + float64(latency.Milliseconds())) / float64(arm.Successes)
	} else {
		arm.Failures++
	}
	arm.RewSum += rew * weight
	rtMu.Unlock()
	rtPersistSoon()
}

var rtPersistPending atomic.Bool

func rtPersistSoon() {
	if !rtPersistPending.CompareAndSwap(false, true) {
		return
	}
	time.AfterFunc(1500*time.Millisecond, func() {
		rtPersistPending.Store(false)
		rtSave()
	})
}

// rtSave 原子写回 state/router.json（先释放锁再落盘，避免阻塞路由热路径）。
func rtSave() {
	rtMu.Lock()
	b, err := json.MarshalIndent(rtSt, "", "  ")
	rtMu.Unlock()
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(rtStateFile), 0o755); err != nil {
		return
	}
	tmp := rtStateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, rtStateFile)
}

// ===================== chat 链路集成 =====================

// routeChatSmart 两阶段路由包装：handleChat 的调用入口。
// 仅当静态路由命中"自动选择"分支且多后端可达时，叠加 bandit 决策；
// 显式指定 backend 前缀（lmstudio/ xxx）的请求完全走静态，不做探索。
// v3.0.5：可选 trace 参数（变长，省略时行为与 v3.0.4 完全一致）——用于
// 观测层透传 trace_id 至后端出站请求，纯观测不改路由逻辑。
func routeChatSmart(model string, msgs []Message, role string, trace ...string) (string, string, bool, error) {
	return routeChatSmartT(model, msgs, role, nil, trace...)
}

// routeChatSmartEx v3.3.0：routeChatSmartT 的富参数版（透传 tools/tool_choice）
func routeChatSmartEx(model string, msgs []Message, role string, pref []string, opts ChatOpts, trace ...string) (string, string, bool, error) {
	content, backend, explored, err := routeChatSmartTOpts(model, msgs, role, pref, opts, trace...)
	return content, backend, explored, err
}

// routeChatSmartT v3.0.4 [MT_ROUTER]：在 routeChatSmart 基础上叠加租户/组路由偏好。
// pref 为空（Rule A：无配置值）时取全集，行为与 routeChatSmart 完全一致。
// v3.0.5：命名返回值 + defer 观测埋点（路由分布/后端耗时/trace span），
// 覆盖全部 return 路径；判定逻辑与 v3.0.4 逐行一致。
func routeChatSmartT(model string, msgs []Message, role string, pref []string, trace ...string) (content string, backend string, explored bool, err error) {
	return routeChatSmartTOpts(model, msgs, role, pref, ChatOpts{}, trace...)
}

// routeChatSmartTOpts v3.3.0：带 ChatOpts 的实现体（tools 透传给 routeChatEx）
func routeChatSmartTOpts(model string, msgs []Message, role string, pref []string, opts ChatOpts, trace ...string) (content string, backend string, explored bool, err error) {
	res, explored, err := routeChatSmartRich(model, msgs, role, pref, opts, trace...)
	return res.Content, res.Backend, explored, err
}

// routeChatSmartRich v5.0：与 routeChatSmartTOpts 同一套判定，但把完整 ChatResult
// （含 usage 与 tool_calls）返回给调用方——智能体循环必须拿到 tool_calls 才能回灌。
func routeChatSmartRich(model string, msgs []Message, role string, pref []string, opts ChatOpts, trace ...string) (res ChatResult, explored bool, err error) {
	obsTr := ""
	if len(trace) > 0 {
		obsTr = trace[0]
	}
	obsStart := time.Now()
	defer func() {
		obsRecordRoute(obsTr, res.Backend, err == nil, time.Since(obsStart))
	}()
	isAuto := model == "" || model == "auto" || model == "local" || model == "cloud-default"
	if !rtEnabled() || !isAuto {
		r, rerr := routeChatEx(model, msgs, opts, trace...)
		return r, false, rerr
	}
	cands := filterCandidatesByPref(rtCandidates(), pref)
	if len(cands) == 0 {
		r, rerr := routeChatEx(model, msgs, opts, trace...)
		rtRecordOutcome(r.Backend, rerr == nil, time.Since(obsStart), role)
		return r, false, rerr
	}
	pick, exp := cands[0], false
	if len(cands) > 1 {
		pick, exp = rtPick(cands)
	}
	if pick == "" {
		r, rerr := routeChatEx(model, msgs, opts, trace...)
		return r, false, rerr
	}
	pol := effectiveModelPolicy(model, msgs)
	obsStageByTrace(obsTr, "policy", pol.Mode+"/"+pol.LatencyClass)
	var attempts []chatAttempt
	policyModel := model
	primary := pick
	var routeErr error
	if spec, ok := providerSpec(pick); ok && spec.Kind == "cloud" {
		attempts, policyModel, routeErr = providerAutoAttempts(pick, model, msgs, obsTr)
	} else {
		attempts = append(attempts, localBackendAttempt(pick, model, msgs, obsTr))
		for _, c := range cands {
			if c == pick || c == "cloud" {
				continue
			}
			if _, isProvider := providerSpec(c); isProvider {
				continue
			}
			if chatBackendByName(c) != nil {
				attempts = append(attempts, localBackendAttempt(c, model, msgs, obsTr))
			}
		}
	}
	start := time.Now()
	res, err = routeChatExecWithPolicy(policyModel, msgs, opts, obsTr, pol, attempts, primary, routeErr)
	rtRecordOutcome(res.Backend, err == nil, time.Since(start), role)
	if exp {
		obsRecordExplore()
		auditLog("ROUTER_EXPLORE", "system", fmt.Sprintf("ε-greedy 探索：%s（ε=%.3f）", res.Backend, rtCurrentEpsilon()))
	}
	return res, exp, err
}

func rtCurrentEpsilon() float64 {
	rtMu.Lock()
	defer rtMu.Unlock()
	return rtSt.Epsilon
}

// ===================== 管理端点 =====================

// handleRouterStatus 路由决策透明化（UI 评分榜/动态防护可视化数据源，admin）
func handleRouterStatus(w http.ResponseWriter, r *http.Request) {
	rtMu.Lock()
	st := rtState{
		Arms:      map[string]*rtArm{},
		Decisions: rtSt.Decisions,
		Epsilon:   rtSt.Epsilon,
	}
	for k, v := range rtSt.Arms {
		cp := *v
		st.Arms[k] = &cp
	}
	rtMu.Unlock()
	kernel.WriteJSON(w, map[string]interface{}{
		"enabled":    rtEnabled(),
		"epsilon":    st.Epsilon,
		"decisions":  st.Decisions,
		"candidates": rtCandidates(),
		"arms":       st.Arms,
		"policy":     "两阶段：静态规则优先，bandit 仅优化自动分支；非 admin 反馈权重 ×0.1（防伪造）",
	})
}
