package main

// challenge_test.go —— v5.5 确认档的契约。
//
// 这档存在的意义是"不误杀"，所以测试重点不在"能放行"，而在
// "放行必须是一次性的、绑上下文的、有期限的"——否则它就变成了后门。

import (
	"testing"
	"time"
)

func TestChallengeOneShot(t *testing.T) {
	challengeSweepForTest()
	tok := challengeIssue("10.0.0.1", "/api/search", "字段 q: SQL 注入")
	if tok == "" {
		t.Fatal("应签发令牌")
	}
	if !challengeVerify(tok, "10.0.0.1", "/api/search", "字段 q: SQL 注入") {
		t.Fatal("同上下文应通过")
	}
	// 第二次：一次性，必须失效
	if challengeVerify(tok, "10.0.0.1", "/api/search", "字段 q: SQL 注入") {
		t.Fatal("令牌必须一次性，重放不得再放行")
	}
}

func TestChallengeBinding(t *testing.T) {
	challengeSweepForTest()
	tok := challengeIssue("10.0.0.1", "/api/search", "字段 q: XSS")
	if challengeVerify(tok, "10.0.0.2", "/api/search", "字段 q: XSS") {
		t.Fatal("换 IP 不得通过")
	}
	challengeSweepForTest()
	tok = challengeIssue("10.0.0.1", "/api/search", "字段 q: XSS")
	if challengeVerify(tok, "10.0.0.1", "/api/admin/x", "字段 q: XSS") {
		t.Fatal("换路径不得通过")
	}
	challengeSweepForTest()
	tok = challengeIssue("10.0.0.1", "/api/search", "字段 q: XSS")
	if challengeVerify(tok, "10.0.0.1", "/api/search", "字段 q: SQL 注入") {
		t.Fatal("换规则不得通过")
	}
}

func TestChallengeExpiry(t *testing.T) {
	challengeSweepForTest()
	tok := challengeIssue("10.0.0.1", "/api/search", "字段 q: XSS")
	challengeMu.Lock()
	rec := challengeLive[tok]
	rec.exp = time.Now().Add(-time.Second)
	challengeLive[tok] = rec
	challengeMu.Unlock()
	if challengeVerify(tok, "10.0.0.1", "/api/search", "字段 q: XSS") {
		t.Fatal("过期令牌不得通过")
	}
}

func TestChallengeEligibility(t *testing.T) {
	cfgMu.Lock()
	cfg.Security.ChallengeEnabled = nil
	cfgMu.Unlock()
	defer func() {
		cfgMu.Lock()
		cfg.Security.ChallengeEnabled = nil
		cfgMu.Unlock()
	}()

	yes := []string{
		"字段 q: SQL 注入",
		"字段 cmd: 命令注入",
		"字段 path: 路径穿越",
		"字段 q: 模板注入",
		"字段 q: XSS",
	}
	for _, r := range yes {
		if !challengeEligible(r) {
			t.Errorf("%q 应可确认", r)
		}
	}
	no := []string{
		"路径穿越", // 非字段级（URL 层），直接拦
		"敏感路径探测: /.env",
		"扫描器 User-Agent: sqlmap",
		"请求频率超限",
		"字段 q: 编码绕过/base64/XSS", // 复合结论：已经确认是编码攻击，不给第二次机会
		"字段 name: SQL 注入",       // 不存在的键也不会出现，但防御性写死
	}
	for _, r := range no {
		if challengeEligible(r) {
			t.Errorf("%q 不应可确认", r)
		}
	}

	off := false
	cfgMu.Lock()
	cfg.Security.ChallengeEnabled = &off
	cfgMu.Unlock()
	if challengeEligible("字段 q: SQL 注入") {
		t.Fatal("显式关闭后不应签发确认")
	}
}
