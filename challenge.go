package main

// challenge.go —— v5.5 L1：中信号命中的"人工确认一档"。
//
// 要解决的矛盾：字段级扫描能抓出 /api/search 里的 "' OR 1=1"，但这条也可能是
// 用户在学 SQL。直接 403 是误杀，直接放行是漏洞。
//
// 所以给第三档：challenge。
//   第一次命中 → 403 + 一次性令牌（X-TSG-Challenge）
//   客户端带上 X-TSG-Confirm: <token> 重试 → 放行一次，审计 WAF_CHALLENGE_PASS
//   令牌 60 秒、只能用一次、绑定 IP + 路径 + 命中规则；换 IP/换路径/换规则都不认。
//
// 误判的代价从"用户被拦死"降成"客户端多点一次"；攻击者拿不到静默通过——
// 他仍然要为每一次放行付一次显式确认，且全部进审计。
//
// 边界：只有"字段级扫描"命中才可 challenge（reason 以 "字段 " 开头）。
// 路径穿越、扫描器 UA、chat 注入、IP 封禁这些高信号命中一律直接拦，不给确认机会。

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

const (
	challengeTTL     = 60 * time.Second
	challengeMaxLive = 4096
)

type challengeRec struct {
	ip   string
	path string
	rule string
	exp  time.Time
}

var (
	challengeMu   sync.Mutex
	challengeLive = map[string]challengeRec{}
)

// challengeEnabled 默认开启；显式 false 才关（关掉即回到"字段命中直接 403"）。
func challengeEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if cfg.Security.ChallengeEnabled == nil {
		return true
	}
	return *cfg.Security.ChallengeEnabled
}

// shadowFieldsEnabled 字段层影子模式：只记录不阻断（nil=关）。
func shadowFieldsEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if cfg.Security.ShadowFields == nil {
		return false
	}
	return *cfg.Security.ShadowFields
}

// challengeEligible 只有字段级扫描的中信号命中可以走确认档。
func challengeEligible(reason string) bool {
	if !challengeEnabled() {
		return false
	}
	if !strings.HasPrefix(reason, "字段 ") {
		return false
	}
	// 编码绕过是"已经确认是攻击"的复合结论，不给第二次机会
	if strings.Contains(reason, "编码绕过") {
		return false
	}
	// 取字段名（嵌套键取最后一段），必须确实是可疑键才允许确认
	sep := strings.Index(reason, ": ")
	if sep < 0 {
		return false
	}
	key := reason[len("字段 "):sep]
	if i := strings.LastIndex(key, "."); i >= 0 {
		key = key[i+1:]
	}
	if !wafSuspiciousKey[strings.ToLower(key)] {
		return false
	}
	for _, r := range []string{"SQL 注入", "XSS", "命令注入", "模板注入", "路径穿越"} {
		if strings.HasSuffix(reason, r) {
			return true
		}
	}
	return false
}

// challengeIssue 签发一次性令牌。表满/随机失败返回空串（调用方按"直接拦"处理，fail-closed）。
func challengeIssue(ip, path, rule string) string {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	tok := base64.RawURLEncoding.EncodeToString(b)

	challengeMu.Lock()
	defer challengeMu.Unlock()
	now := time.Now()
	// 惰性清理：过期即删
	for k, v := range challengeLive {
		if now.After(v.exp) {
			delete(challengeLive, k)
		}
	}
	if len(challengeLive) >= challengeMaxLive {
		return ""
	}
	challengeLive[tok] = challengeRec{ip: ip, path: path, rule: rule, exp: now.Add(challengeTTL)}
	return tok
}

// challengeVerify 校验并消费令牌。成功即失效（重放拿不到第二次放行）。
func challengeVerify(tok, ip, path, rule string) bool {
	if tok == "" {
		return false
	}
	challengeMu.Lock()
	defer challengeMu.Unlock()
	rec, ok := challengeLive[tok]
	if !ok {
		return false
	}
	delete(challengeLive, tok)
	if time.Now().After(rec.exp) {
		return false
	}
	return rec.ip == ip && rec.path == path && rec.rule == rule
}

// writeChallenge 返回 403 + 一次性确认令牌。
func writeChallenge(w http.ResponseWriter, reason, tok string) {
	w.Header().Set("X-TSG-Challenge", tok)
	w.Header().Set("X-TSG-Challenge-TTL", "60")
	kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{
		"error":         "blocked by WAF: " + reason,
		"challenge":     tok,
		"confirmHeader": "X-TSG-Confirm",
		"hint":          "命中疑似攻击特征；确认是本人操作请带 X-TSG-Confirm 头重试一次（60 秒内有效，仅一次，全程审计）",
	})
}

// challengeSweepForTest 仅供测试：清空内存表。
func challengeSweepForTest() {
	challengeMu.Lock()
	defer challengeMu.Unlock()
	challengeLive = map[string]challengeRec{}
}
