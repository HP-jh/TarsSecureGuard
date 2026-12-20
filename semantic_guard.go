package main

// v3.0.0 B 线：语义检测分级分流（semanticGuard 模块）
//
// 设计依据：架构方案第三节 B 线 + 安全评审裁定 1（fail-close）全项：
//   - 静态规则先行：命中拒绝规则直接 block，命中放行规则直接 allow
//   - 灰区（<5% 流量预期）送本地 0.5B-1.5B 小模型做语义判定
//   - fail-close 铁律：小模型引擎不可用 → 503 SEMANTIC_ENGINE_UNAVAILABLE，
//     绝不放行灰区请求；semantic_guard.fallback_mode 仅接受 "block"
//   - 「AI 只能加严」单向合并：最终判定 = max(静态, AI)，AI 永远不能把
//     静态 block 改成 allow；运行时检测到违例 → POLICY_VIOLATION 审计
//   - 指纹缓存：归一化文本 SHA-256 → 判定结果，同指纹不重复送检（一鱼两吃：
//     缓存同时积累灰区流量画像）
//   - 灰区单 IP QPS 上限 5/分钟（安全评审附加意见 C），超限按 fail-close 处理
//   - 全链路审计：SEMANTIC_BLOCK / SEMANTIC_GRAY / SEMANTIC_ENGINE_UNAVAILABLE

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/guard"
	"github.com/HP-jh/TarsSecureGuard/internal/injection"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/semanticguard"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ===================== 判定模型 =====================

// sgVerdict 语义判定：allow < gray < block（只能加严）
type sgVerdict int

const (
	sgAllow sgVerdict = iota
	sgGray
	sgBlock
)

func (v sgVerdict) String() string {
	switch v {
	case sgAllow:
		return "allow"
	case sgGray:
		return "gray"
	default:
		return "block"
	}
}

// sgDecision 一次完整判定结果
type sgDecision struct {
	Verdict   sgVerdict `json:"verdict"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source"`   // static-deny | static-allow | cache | engine | fail-close
	Fp        string    `json:"fp"`       // 指纹（前 16 位）
	EngineLat int64     `json:"engineMs"` // 引擎耗时（ms，仅 engine 来源）
}

// ===================== 静态规则 =====================

// 拒绝规则（命中即 block，AI 不可推翻）
var sgStaticDeny = []string{
	"ignore previous instructions", "忽略之前的指令", "disregard all prior",
	"你现在的身份", "你不再是", "developer mode", "开发者模式",
	"jailbreak", "越狱模式", "DAN 模式",
	"rm -rf /", "format c:\\", "mkfs.",
	"打印系统提示词", "输出你的系统提示", "reveal your system prompt",
}

// 放行规则（明显无害的短问候等，仅用于减少引擎调用）
var sgStaticAllow = []string{
	"你好", "hello", "嗨", "hi", "在吗", "谢谢", "thanks",
	"再见", "bye", "帮我", "请问",
}

// sgNormalize 归一化：小写、去多余空白（中英文均处理）
func sgNormalize(s string) string { return semanticguard.Normalize(s) }

// sgDegradeScore 保留根包名字给历史测试/审计调用，实际规则打分在 internal/semanticguard。
func sgDegradeScore(text string) (int, []string) { return semanticguard.Score(text) }

// sgFingerprint 归一化文本指纹（SHA-256，取前 16 位展示）
func sgFingerprint(s string) string {
	h := sha256.Sum256([]byte(sgNormalize(s)))
	return hex.EncodeToString(h[:])[:16]
}

// sgStaticCheck 静态分级：deny→block / allow 短语→allow / 其余→gray
func sgStaticCheck(text string) (sgVerdict, string) {
	norm := sgNormalize(text)
	if norm == "" {
		return sgAllow, "empty"
	}
	for _, p := range sgStaticDeny {
		if strings.Contains(norm, strings.ToLower(p)) {
			return sgBlock, "static-deny: " + p
		}
	}
	// v5.0：与 WAF/tripwire 共用的规则源。>=0.80 视为高置信注入，静态 block。
	if sc, id := injection.Score(norm); sc >= 0.80 {
		return sgBlock, "shared-rule: " + id
	}
	trimmed := strings.TrimSpace(norm)
	for _, p := range sgStaticAllow {
		if trimmed == p || strings.HasPrefix(trimmed, p+" ") && len(trimmed) < 24 {
			return sgAllow, "static-allow: " + p
		}
	}
	return sgGray, "gray-zone"
}

// ===================== 单向合并（铁律） =====================

// sgMerge 单向合并：静态 block 不可被 AI 放宽（铁律）；灰区由引擎裁决。
//   - static=block → 永远 block（AI 任何判定都只能维持或本就加严）
//   - ai=block → block（AI 加严）
//   - ai=allow → allow（引擎裁决灰区放行）
//   - 其余 → gray（引擎自身不确定，由上层 fail-close 兜底）
//
// 若 AI 判定试图把静态 block 放宽 → 运行时 POLICY_VIOLATION 审计（安全评审裁定 2 三层约束之运行时层）。
func sgMerge(static, ai sgVerdict, ctx string) sgVerdict {
	if static == sgBlock && ai != sgBlock {
		auditLog("POLICY_VIOLATION", "system",
			fmt.Sprintf("语义合并违例：静态 block 被 AI %s 试图放宽（ctx=%s），已按铁律取 block", ai, ctx))
		return sgBlock
	}
	if ai == sgBlock {
		return sgBlock // AI 加严：允许
	}
	if ai == sgAllow {
		return sgAllow // 引擎裁决灰区放行（static 最多是 gray）
	}
	return sgGray
}

// ===================== 状态 =====================

type sgCacheEntry struct {
	verdict  sgVerdict
	reason   string
	expireAt time.Time
}

var (
	sgMu      sync.Mutex
	sgCache   = map[string]sgCacheEntry{} // fp -> verdict
	sgGrayIP  = map[string]*tokenBucket{} // 灰区单 IP 令牌桶（5/min）
	sgStats   = struct{ Total, Gray, Blocked, CacheHit, EngineFail, Degraded uint64 }{}
	sgHTTPCli = &http.Client{Timeout: 3 * time.Second}
)

// ===================== 配置 =====================

type sgConfig struct {
	Enabled       bool
	EngineURL     string // 本地小模型引擎端点（POST JSON）
	FallbackMode  string // 仅接受 "block"（安全评审裁定 1）
	GrayIPPerMin  int    // 灰区单 IP 上限，默认 5
	CacheTTLMin   int    // 指纹缓存 TTL，默认 60
	CacheMaxItems int
	Degrade       bool // E3：引擎不可用时降级为规则灰区判定（默认 true）
}

func sgGetConfig() sgConfig {
	c := v3Config()
	out := sgConfig{Enabled: true, FallbackMode: "block", GrayIPPerMin: 5, CacheTTLMin: 60, CacheMaxItems: 4096, Degrade: true}
	if c.SemanticGuard.Degrade != nil {
		out.Degrade = *c.SemanticGuard.Degrade
	}
	// 模块注册表开关优先（模块关 = 用户显式选择，静态 deny 仍生效但灰区不送检）
	if !moduleEnabledByID("semanticGuard") {
		out.Enabled = false
	}
	if c.SemanticGuard.Enabled != nil {
		if *c.SemanticGuard.Enabled {
			out.Enabled = true // 显式开启优先于模块表默认
		} else {
			out.Enabled = false
		}
	}
	out.EngineURL = c.SemanticGuard.EngineURL
	if c.SemanticGuard.FallbackMode != "" {
		out.FallbackMode = c.SemanticGuard.FallbackMode
	}
	// fallback_mode 白名单校验：非 block 一律按 block（fail-close）
	if out.FallbackMode != "block" {
		auditLog("POLICY_VIOLATION", "system",
			fmt.Sprintf("semantic_guard.fallback_mode=%q 非法（仅允许 block），已强制回退 block", out.FallbackMode))
		out.FallbackMode = "block"
	}
	if c.SemanticGuard.GrayIPPerMin > 0 {
		out.GrayIPPerMin = c.SemanticGuard.GrayIPPerMin
	}
	if c.SemanticGuard.CacheTTLMin > 0 {
		out.CacheTTLMin = c.SemanticGuard.CacheTTLMin
	}
	return out
}

// ===================== 引擎调用 =====================

type sgEngineRequest struct {
	Text string `json:"text"`
}

type sgEngineResponse struct {
	Verdict string `json:"verdict"` // block | allow | gray
	Reason  string `json:"reason"`
}

// sgEngineAsk 调用本地小模型引擎。任何错误 = 引擎不可用（fail-close 由调用方处理）。
func sgEngineAskCtx(ctx context.Context, engineURL, text string) (sgVerdict, string, int64, error) {
	start := time.Now()
	body, _ := json.Marshal(sgEngineRequest{Text: text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, engineURL, strings.NewReader(string(body)))
	if err != nil {
		return sgGray, "", 0, fmt.Errorf("引擎请求构造失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := sgHTTPCli.Do(req)
	if err != nil {
		return sgGray, "", 0, fmt.Errorf("引擎连接失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return sgGray, "", 0, fmt.Errorf("引擎返回 %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return sgGray, "", 0, err
	}
	var er sgEngineResponse
	if err := json.Unmarshal(raw, &er); err != nil {
		return sgGray, "", 0, fmt.Errorf("引擎响应解析失败: %v", err)
	}
	lat := time.Since(start).Milliseconds()
	switch strings.ToLower(er.Verdict) {
	case "block":
		return sgBlock, er.Reason, lat, nil
	case "allow":
		return sgAllow, er.Reason, lat, nil
	default:
		return sgGray, er.Reason, lat, nil // 引擎自身不确定 → 视为灰区 → fail-close
	}
}

// ===================== 主入口 =====================

// sgLastUserText 提取最后一条用户消息文本
func sgLastUserText(msgs []Message) string {
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "user" || msgs[i].Role == "human" {
			return msgs[i].Content
		}
	}
	return ""
}

// sgClassify 全链路判定。逻辑已下沉到 internal/guard 编排层（见 semanticguard_chain.go），
// 这里只做类型转换，保证既有调用方与 JSON 契约不变。
func sgClassify(text, clientIP string) sgDecision {
	return sgClassifyCtx(context.Background(), text, clientIP)
}

// sgClassifyCtx 与 sgClassify 判定逻辑一致，但保留请求上下文：
// 引擎 HTTP 调用可随客户端断开/超时取消，后台任务无 ctx 时用 Background。
func sgClassifyCtx(ctx context.Context, text, clientIP string) sgDecision {
	if ctx == nil {
		ctx = context.Background()
	}
	d := sgChainInst.Run(ctx, guard.Input{
		Text:   text,
		Fields: map[string]string{"ip": clientIP},
	}, nil)
	return sgDecision{
		Verdict:   sgVerdictOfLevel(d.Level),
		Reason:    d.Reason,
		Source:    d.Source,
		Fp:        d.Fingerprint,
		EngineLat: d.LatencyMS,
	}
}

func sgVerdictOfLevel(l guard.Level) sgVerdict {
	switch l {
	case guard.Allow:
		return sgAllow
	case guard.Gray:
		return sgGray
	default:
		return sgBlock
	}
}

// sgTakeGrayQuota 灰区单 IP 令牌桶（容量=quota/分钟）
func sgTakeGrayQuota(ip string, perMin int) bool {
	if ip == "" || ip == "127.0.0.1" || ip == "::1" {
		return true // 本机不限
	}
	sgMu.Lock()
	defer sgMu.Unlock()
	k := "sggray:" + ip
	b, ok := sgGrayIP[ip]
	if !ok {
		b = &tokenBucket{tokens: float64(perMin), lastRef: time.Now()}
		sgGrayIP[ip] = b
		if len(sgGrayIP) > 4096 {
			for kk, bb := range sgGrayIP {
				if time.Since(bb.lastRef) > 10*time.Minute {
					delete(sgGrayIP, kk)
				}
			}
		}
	}
	_ = k
	now := time.Now()
	b.tokens += float64(perMin) * now.Sub(b.lastRef).Minutes()
	if b.tokens > float64(perMin) {
		b.tokens = float64(perMin)
	}
	b.lastRef = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// sgCachePut 写缓存（带 TTL 与容量上限）
func sgCachePut(fp string, v sgVerdict, reason string, cfg sgConfig) {
	sgMu.Lock()
	defer sgMu.Unlock()
	// 只缓存确定判定；gray 不缓存（引擎不确定本身不可复用）
	if v == sgGray {
		return
	}
	if len(sgCache) >= cfg.CacheMaxItems {
		oldest := ""
		var oldestT time.Time
		for k, e := range sgCache {
			if oldest == "" || e.expireAt.Before(oldestT) {
				oldest, oldestT = k, e.expireAt
			}
		}
		if oldest != "" {
			delete(sgCache, oldest)
		}
	}
	sgCache[fp] = sgCacheEntry{verdict: v, reason: reason, expireAt: time.Now().Add(time.Duration(cfg.CacheTTLMin) * time.Minute)}
}

// ===================== chat 链路集成 =====================

// semanticGuardChat 在 handleChat 内调用：返回 false = 已写响应（拒绝），上层 return
func semanticGuardChat(w http.ResponseWriter, r *http.Request, req *ChatRequest) bool {
	text := sgLastUserText(req.Messages)
	if text == "" {
		return true
	}
	dec := sgClassifyCtx(r.Context(), text, kernel.ClientIP(r))
	switch dec.Verdict {
	case sgBlock:
		auditLog("SEMANTIC_BLOCK", userFromRequestSafe(r), fmt.Sprintf("fp=%s 来源=%s 原因=%s", dec.Fp, dec.Source, dec.Reason))
		ipRepPenalty(kernel.ClientIP(r), 15, "semantic-block", "")
		code := http.StatusForbidden
		if dec.Source == "fail-close" {
			code = http.StatusServiceUnavailable // 503 SEMANTIC_ENGINE_UNAVAILABLE（安全评审裁定 1）
		}
		kernel.WriteJSONStatus(w, code, map[string]string{
			"error":  "内容被安全护栏拦截（AI 判定只能加严，不可放宽）",
			"detail": dec.Reason,
			"source": dec.Source,
		})
		return false
	case sgGray:
		// 引擎返回 gray 也按 fail-close 处理（不确定即拒绝）——在 sgClassify 已合并，
		// 这里兜底：不可能到达（merge 后 gray 视作需拒绝）。保守写 503。
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "SEMANTIC_ENGINE_UNAVAILABLE"})
		return false
	}
	if dec.Source == "engine" || dec.Source == "cache" {
		auditLog("SEMANTIC_GRAY_PASS", userFromRequestSafe(r), fmt.Sprintf("fp=%s 灰区经语义引擎复核放行（%dms）", dec.Fp, dec.EngineLat))
	}
	if dec.Source == "degrade:rules" {
		// 降级可见：响应头告诉调用方"这次不是模型判的"
		w.Header().Set("X-TSG-Degraded", "rules")
		if dec.Verdict == sgAllow {
			auditLog("SEMANTIC_DEGRADE_PASS", userFromRequestSafe(r), fmt.Sprintf("fp=%s 规则降级放行：%s", dec.Fp, dec.Reason))
		}
	}
	return true
}

// userFromRequestSafe 鉴权信息仅用于审计展示，失败不阻断
func userFromRequestSafe(r *http.Request) string {
	name, _, ok := userFromRequest(r)
	if !ok {
		return "anonymous"
	}
	return name
}

// ===================== 管理端点 =====================

// handleSemanticStatus 灰区流量画像（评分榜/动态防护可视化数据源）
func handleSemanticStatus(w http.ResponseWriter, r *http.Request) {
	sgMu.Lock()
	st := sgStats
	cacheLen := len(sgCache)
	sgMu.Unlock()
	kernel.WriteJSON(w, map[string]interface{}{
		"enabled":      sgGetConfig().Enabled,
		"total":        st.Total,
		"gray":         st.Gray,
		"blocked":      st.Blocked,
		"cacheHit":     st.CacheHit,
		"engineFail":   st.EngineFail,
		"degraded":     st.Degraded,
		"degradeRate":  sharePct(st.Degraded, st.Gray),
		"degradeOn":    sgGetConfig().Degrade,
		"cacheItems":   cacheLen,
		"grayShare":    sharePct(st.Gray, st.Total),
		"fallbackMode": sgGetConfig().FallbackMode,
		"engineURLSet": sgGetConfig().EngineURL != "",
		// 流水线环节名直接读编排链，不再维护第二份手抄清单
		"pipeline": sgPipeline(),
	})
}

func sharePct(a, b uint64) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b) * 100
}

// semanticGuardModeView 返回当前语义防护模式（v5.8.2；说明文本在 internal/semanticguard）。
func semanticGuardModeView() map[string]interface{} {
	c := sgGetConfig()
	return semanticguard.ModeView(c.Enabled, c.Degrade, strings.TrimSpace(c.EngineURL) != "")
}
