package main

// IP 信誉评分测试（v5.5.62）。
//
// 这一层是"自动封禁"的唯一依据，判错两个方向都很难受：
// 分数没封住 = 攻击者一直打；NAT 后面几十个人共用一个出口 IP 被误封 = 正常用户全挂。
// 所以测试重点不是"能扣分"，而是三条不变量：
//   1. 地板与白名单/环回豁免；
//   2. 404 突发每分钟只扣一次（防一次扫描算多次）；
//   3. 单条 WAF 规则重复命中不能直接封（NAT 误伤防护），要多规则或跨时间窗。

import (
	"testing"
	"time"
)

func ipRepTestSetup(t *testing.T) {
	t.Helper()
	cfgMu.Lock()
	oldPol := cfg.Security.Firewall.Policy
	oldKey := cfg.Security.APIKey
	cfg.Security.Firewall.Policy = fwPolicyPassive // 测试不碰真实防火墙
	cfg.Security.APIKey = m1TestKey
	cfgMu.Unlock()

	ipRepMu.Lock()
	ipRepTable = map[string]*ipRepEntry{}
	ipRepMu.Unlock()

	v3cfgMu.Lock()
	oldV3 := v3cfg
	v3cfg = V3Config{}
	v3cfgMu.Unlock()

	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Security.Firewall.Policy = oldPol
		cfg.Security.APIKey = oldKey
		cfgMu.Unlock()
		v3cfgMu.Lock()
		v3cfg = oldV3
		v3cfgMu.Unlock()
		ipRepMu.Lock()
		ipRepTable = map[string]*ipRepEntry{}
		ipRepMu.Unlock()
	})
}

func TestIPRepStartsFullAndDeducts(t *testing.T) {
	ipRepTestSetup(t)
	const ip = "198.51.100.7"
	if got := ipRepScore(ip); got != 100 {
		t.Fatalf("无记录应为 100，实际 %v", got)
	}
	ipRepPenalty(ip, 30, "waf", "sql-injection")
	if got := ipRepScore(ip); got != 70 {
		t.Fatalf("扣 30 后应为 70，实际 %v", got)
	}
	ipRepPenalty(ip, 15, "rate-limit", "")
	if got := ipRepScore(ip); got != 55 {
		t.Fatalf("再扣 15 后应为 55，实际 %v", got)
	}
}

func TestIPRepFloorAtZero(t *testing.T) {
	ipRepTestSetup(t)
	const ip = "198.51.100.8"
	for i := 0; i < 10; i++ {
		ipRepPenalty(ip, 40, "abuse", "")
	}
	if got := ipRepScore(ip); got < 0 {
		t.Fatalf("分数跌到负数：%v（应封底 0）", got)
	}
}

func TestIPRepLoopbackAndWhitelistExempt(t *testing.T) {
	ipRepTestSetup(t)
	for _, ip := range []string{"127.0.0.1", "::1", ""} {
		ipRepPenalty(ip, 50, "waf", "x")
		if got := ipRepScore(ip); got != 100 {
			t.Errorf("%q 不应被扣分，实际 %v（本机流量被扣分会把自己封了）", ip, got)
		}
	}

	on := true
	v3cfgMu.Lock()
	v3cfg.IPReputation.Enabled = &on
	v3cfg.IPReputation.Whitelist = []string{"203.0.113.99"}
	v3cfgMu.Unlock()
	ipRepPenalty("203.0.113.99", 50, "waf", "x")
	if got := ipRepScore("203.0.113.99"); got != 100 {
		t.Fatalf("白名单 IP 被扣分：%v", got)
	}
}

func TestIPRepDisabledNoPenalty(t *testing.T) {
	ipRepTestSetup(t)
	off := false
	v3cfgMu.Lock()
	v3cfg.IPReputation.Enabled = &off
	v3cfgMu.Unlock()
	ipRepPenalty("198.51.100.9", 50, "waf", "x")
	if got := ipRepScore("198.51.100.9"); got != 100 {
		t.Fatalf("总开关关闭后仍在扣分：%v", got)
	}
}

// 扫描型 404：每分钟至多扣一次，否则一次目录扫描能瞬间把分数打光。
func TestIPRepScan404Debounced(t *testing.T) {
	ipRepTestSetup(t)
	const ip = "198.51.100.10"
	for i := 0; i < 5; i++ {
		ipRepPenalty(ip, 10, "scan404", "")
	}
	if got := ipRepScore(ip); got != 90 {
		t.Fatalf("5 次 404 突发扣到了 %v（应只扣一次=90）", got)
	}
}

// 单条 WAF 规则重复命中 + 60 秒内，不得触发封禁（NAT/误报防护）。
// 用 BannedAt 作为观察点：封禁路径会经 firewallBanIP → markIPBanned 之外，
// 这里直接盯"分数已低于 40 但未标记封禁"这个组合。
func TestIPRepSingleRuleRepeatedDoesNotBan(t *testing.T) {
	ipRepTestSetup(t)
	const ip = "198.51.100.11"
	for i := 0; i < 8; i++ {
		ipRepPenalty(ip, 10, "waf", "sqli")
	}
	if got := ipRepScore(ip); got >= 40 {
		t.Fatalf("前置条件不成立：分数应低于 40，实际 %v", got)
	}
	ipRepMu.Lock()
	banned := !ipRepTable[ip].BannedAt.IsZero()
	ipRepMu.Unlock()
	if banned {
		t.Fatal("单规则重复命中就封禁（NAT 后面的正常用户会被一起封掉）")
	}
}

// 多规则命中（≥2 种）允许封禁——这是"真的在被扫"的信号。
func TestIPRepDiverseRulesAllowsBan(t *testing.T) {
	ipRepTestSetup(t)
	const ip = "198.51.100.12"
	ipRepPenalty(ip, 20, "waf", "sqli")
	ipRepPenalty(ip, 20, "waf", "xss")
	ipRepPenalty(ip, 25, "waf", "path-traversal")
	if got := ipRepScore(ip); got >= 40 {
		t.Fatalf("前置条件不成立：%v", got)
	}
	// 封禁副作用在 passive 档是 no-op，这里验的是"多样性计数已建立"，
	// 即后续真实封禁不会被 canBan 拦掉。
	ipRepMu.Lock()
	n := len(ipRepTable[ip].wafRules)
	ipRepMu.Unlock()
	if n < 2 {
		t.Fatalf("规则多样性统计失效：%d（封禁判定会永远放不出）", n)
	}
}

// 每小时回升 2 分，且不会超过 100。
func TestIPRepHourlyRecovery(t *testing.T) {
	ipRepTestSetup(t)
	const ip = "198.51.100.13"
	ipRepPenalty(ip, 30, "waf", "x")
	ipRepMu.Lock()
	ipRepTable[ip].LastPenalty = time.Now().Add(-90 * time.Minute)
	ipRepMu.Unlock()
	ipRepTick()
	if got := ipRepScore(ip); got != 72 {
		t.Fatalf("1.5 小时后应回升到 72，实际 %v", got)
	}
	ipRepMu.Lock()
	ipRepTable[ip].Score = 99
	ipRepTable[ip].LastPenalty = time.Now().Add(-2 * time.Hour)
	ipRepMu.Unlock()
	ipRepTick()
	if got := ipRepScore(ip); got != 100 {
		t.Fatalf("回升应封顶 100，实际 %v", got)
	}
}

// 24 小时无新扣分的已封禁条目自动恢复到 60 并清标记。
func TestIPRepAutoRecoverAfter24h(t *testing.T) {
	ipRepTestSetup(t)
	const ip = "198.51.100.14"
	ipRepPenalty(ip, 70, "abuse", "")
	ipRepMu.Lock()
	ipRepTable[ip].BannedAt = time.Now().Add(-25 * time.Hour)
	ipRepTable[ip].LastPenalty = time.Now().Add(-25 * time.Hour)
	ipRepMu.Unlock()
	ipRepTick()
	if got := ipRepScore(ip); got != 60 {
		t.Fatalf("24h 无新扣分应恢复到 60，实际 %v", got)
	}
	ipRepMu.Lock()
	banned := !ipRepTable[ip].BannedAt.IsZero()
	ipRepMu.Unlock()
	if banned {
		t.Fatal("自动恢复后仍带封禁标记（下次扣分会直接再封）")
	}
}

// 管理员解封：分数复位、标记清空、来源计数清空。
func TestIPRepUnbanResetsState(t *testing.T) {
	ipRepTestSetup(t)
	const ip = "198.51.100.15"
	ipRepPenalty(ip, 80, "abuse", "")
	ipRepMu.Lock()
	ipRepTable[ip].BannedAt = time.Now()
	ipRepMu.Unlock()
	if !ipRepUnban("admin", ip) {
		t.Fatal("解封应成功")
	}
	if got := ipRepScore(ip); got != 100 {
		t.Fatalf("解封后应为 100，实际 %v", got)
	}
	ipRepMu.Lock()
	e := ipRepTable[ip]
	leaked := !e.BannedAt.IsZero() || len(e.distinctSrcs) != 0 || len(e.wafRules) != 0
	ipRepMu.Unlock()
	if leaked {
		t.Fatal("解封没有清空封禁/来源/规则痕迹（下次扣分会立刻再封）")
	}
}
