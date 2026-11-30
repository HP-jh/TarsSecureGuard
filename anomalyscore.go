package main

// anomalyscore.go v5.5.8：动态防护的风险打分。
//
// 现状：影子规则（dyna.runShadowPipeline）命中一条就只写一条 SHADOW_HIT 审计，
// 没有"累计"概念——扫描器每条规则打一次，跟正常用户误触一次，看起来一样。
//
// 这一版补的是 OWASP CRS 那套 anomaly scoring 的最小可用版：单条规则只加分，
// 分数按半衰期衰减，累计到阈值才升级处置（challenge → ban）。这样做的理由是
// 把"一次误报"和"持续攻击"分开：误报只加几分，很快衰减归零；扫描器每条规则
// 都踩，分数才会堆上去。规则本身还有熔断：一条规则短时间狂命中说明它可能误杀，
// 先停用 15 分钟，避免把整段正常流量打成攻击者。
//
// 默认只观察不拦（DynadefConfig.AnomalyBlock=false）：动态防护已默认开启，
// 直接上拦截等于把线上流量交给新规则做实验。要拦必须在配置里显式打开。

import (
	"fmt"
	"math"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

const (
	anomalyHalfLife    = 10 * time.Minute // 分数半衰期：误报会自己过期
	anomalyChallengeAt = 40.0             // 到这一档给 challenge（不是直接拦）
	anomalyBanAt       = 80.0             // 到这一档才封禁
	anomalyRuleLimit   = 300              // 单规则 60 秒内命中上限，超过即熔断
	anomalyRuleWindow  = time.Minute
	anomalyRuleCool    = 15 * time.Minute
	anomalyMaxClients  = 4096 // 内存上限：按分数淘汰，防被打爆内存
)

type anomalyClient struct {
	score   float64
	updated time.Time
	hits    map[string]int
}

type anomalyRuleState struct {
	hits      int
	window    time.Time
	disabled  time.Time // 非零且在冷却期内 = 熔断中
	lastAlert time.Time
}

type anomalyTracker struct {
	mu      sync.Mutex
	clients map[string]*anomalyClient
	rules   map[string]*anomalyRuleState
	now     func() time.Time
}

func newAnomalyTracker() *anomalyTracker {
	return &anomalyTracker{
		clients: make(map[string]*anomalyClient),
		rules:   make(map[string]*anomalyRuleState),
		now:     time.Now,
	}
}

var anomaly = newAnomalyTracker()

// anomalyWeight 单条规则的权重：注入类更贵，扫描器特征便宜。
func anomalyWeight(ruleID string) float64 {
	switch ruleID {
	case "shadow-sqli":
		return 12
	case "shadow-xss":
		return 10
	}
	if len(ruleID) > 6 && ruleID[:6] == "scan-" {
		return 3
	}
	return 5
}

// observe 记一次规则命中，返回当前档位："" / "challenge" / "ban"。
func (t *anomalyTracker) observe(ip, ruleID string) string {
	if ip == "" || ruleID == "" {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()

	// 规则熔断：短时间内狂命中 = 规则本身可疑，停 15 分钟只记不判
	rs := t.rules[ruleID]
	if rs == nil {
		rs = &anomalyRuleState{window: now}
		t.rules[ruleID] = rs
	}
	if !rs.disabled.IsZero() && now.Sub(rs.disabled) < anomalyRuleCool {
		return ""
	}
	if rs.disabled.IsZero() && now.Sub(rs.window) > anomalyRuleWindow {
		rs.hits, rs.window = 0, now
	}
	rs.hits++
	if rs.disabled.IsZero() && rs.hits > anomalyRuleLimit {
		rs.disabled = now
		auditLog("ANOMALY_RULE_TRIPPED", "system",
			fmt.Sprintf("规则 %s 在 %s 内命中 %d 次，熔断 %s（疑似误杀，先停用再人工确认）",
				ruleID, anomalyRuleWindow, rs.hits, anomalyRuleCool))
		return ""
	}
	if !rs.disabled.IsZero() {
		return ""
	}

	c := t.clients[ip]
	if c == nil {
		t.evictLocked(now)
		c = &anomalyClient{updated: now, hits: make(map[string]int)}
		t.clients[ip] = c
	}
	// 半衰期衰减：分数随"多久没再命中"指数下降
	if dt := now.Sub(c.updated); dt > 0 {
		c.score *= math.Pow(0.5, dt.Seconds()/anomalyHalfLife.Seconds())
	}
	c.updated = now
	c.score += anomalyWeight(ruleID)
	c.hits[ruleID]++

	switch {
	case c.score >= anomalyBanAt:
		return "ban"
	case c.score >= anomalyChallengeAt:
		return "challenge"
	}
	return ""
}

// evictLocked 按"分数低 + 最久没更新"淘汰，把内存钉在 anomalyMaxClients 以内。
func (t *anomalyTracker) evictLocked(now time.Time) {
	if len(t.clients) < anomalyMaxClients {
		return
	}
	// 先让所有分数按当前时间衰减一次，淘汰才有可比性
	for _, c := range t.clients {
		if dt := now.Sub(c.updated); dt > 0 {
			c.score *= math.Pow(0.5, dt.Seconds()/anomalyHalfLife.Seconds())
			c.updated = now
		}
	}
	victim := ""
	low := math.Inf(1)
	for ip, c := range t.clients {
		if c.score < low {
			victim, low = ip, c.score
		}
	}
	if victim != "" {
		delete(t.clients, victim)
	}
}

func (t *anomalyTracker) score(ip string) float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.clients[ip]
	if c == nil {
		return 0
	}
	if dt := t.now().Sub(c.updated); dt > 0 {
		c.score *= math.Pow(0.5, dt.Seconds()/anomalyHalfLife.Seconds())
		c.updated = t.now()
	}
	return c.score
}

func (t *anomalyTracker) ruleDisabled(ruleID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	rs := t.rules[ruleID]
	if rs == nil || rs.disabled.IsZero() {
		return false
	}
	return t.now().Sub(rs.disabled) < anomalyRuleCool
}

// reset 仅供测试与配置热重载。
func (t *anomalyTracker) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clients = make(map[string]*anomalyClient)
	t.rules = make(map[string]*anomalyRuleState)
}

type anomalyIPView struct {
	IP    string  `json:"ip"`
	Score float64 `json:"score"`
	Hits  int     `json:"hits"`
	Top   string  `json:"top_rule"`
}

type anomalyRuleView struct {
	Rule     string `json:"rule"`
	Hits     int    `json:"hits_1m"`
	Disabled bool   `json:"disabled"`
}

// snapshot 给管理面：分数最高的 IP + 当前熔断中的规则。
func (t *anomalyTracker) snapshot(limit int) ([]anomalyIPView, []anomalyRuleView) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	ips := make([]anomalyIPView, 0, len(t.clients))
	for ip, c := range t.clients {
		if dt := now.Sub(c.updated); dt > 0 {
			c.score *= math.Pow(0.5, dt.Seconds()/anomalyHalfLife.Seconds())
			c.updated = now
		}
		top, topN := "", 0
		total := 0
		for r, n := range c.hits {
			total += n
			if n > topN {
				top, topN = r, n
			}
		}
		ips = append(ips, anomalyIPView{IP: ip, Score: math.Round(c.score*10) / 10, Hits: total, Top: top})
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Score > ips[j].Score })
	if len(ips) > limit {
		ips = ips[:limit]
	}
	rules := make([]anomalyRuleView, 0, len(t.rules))
	for id, rs := range t.rules {
		disabled := !rs.disabled.IsZero() && now.Sub(rs.disabled) < anomalyRuleCool
		rules = append(rules, anomalyRuleView{Rule: id, Hits: rs.hits, Disabled: disabled})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Hits > rules[j].Hits })
	return ips, rules
}

// handleAnomalyStatus GET /api/admin/security/anomaly：动态防护打分面板。
func handleAnomalyStatus(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	ips, rules := anomaly.snapshot(10)
	kernel.WriteJSON(w, map[string]interface{}{
		"thresholds": map[string]float64{"challenge": anomalyChallengeAt, "ban": anomalyBanAt},
		"halfLife":   anomalyHalfLife.String(),
		"clients":    ips,
		"rules":      rules,
		"enforce":    dyna != nil && dyna.cfg.AnomalyBlock,
	})
}

// anomalyRank 档位排序，便于在一次请求的多条命中里取最高档。
func anomalyRank(level string) int {
	switch level {
	case "ban":
		return 2
	case "challenge":
		return 1
	}
	return 0
}
