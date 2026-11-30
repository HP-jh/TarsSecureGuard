package main

import (
	"testing"
	"time"
)

func fixedClock(tr *anomalyTracker, t0 time.Time) *time.Time {
	cur := t0
	tr.now = func() time.Time { return cur }
	return &cur
}

// TestAnomalyScoring：单条命中只加分，累计到阈值才升级 challenge → ban；别的 IP 不受牵连。
func TestAnomalyScoring(t *testing.T) {
	tr := newAnomalyTracker()
	cur := fixedClock(tr, time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
	ip := "203.0.113.7"

	// shadow-sqli 权重 12：3 次 = 36 < challenge(40)
	for i := 0; i < 3; i++ {
		if lv := tr.observe(ip, "shadow-sqli"); lv != "" {
			t.Fatalf("第 %d 次就升级了: %s", i+1, lv)
		}
	}
	if lv := tr.observe(ip, "shadow-sqli"); lv != "challenge" {
		t.Fatalf("第 4 次应 challenge，得到 %q", lv)
	}
	// 再 3 次：48+36=84 ≥ ban(80)
	lv := ""
	for i := 0; i < 3; i++ {
		lv = tr.observe(ip, "shadow-sqli")
	}
	if lv != "ban" {
		t.Fatalf("累计到 84 应 ban，得到 %q", lv)
	}
	if s := tr.score("198.51.100.9"); s != 0 {
		t.Fatalf("未命中 IP 不该有分: %v", s)
	}
	_ = cur
}

// TestAnomalyDecay：误报的分数要自己过期——半小时（3 个半衰期）后回到阈值以下。
func TestAnomalyDecay(t *testing.T) {
	tr := newAnomalyTracker()
	cur := fixedClock(tr, time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
	ip := "203.0.113.8"
	for i := 0; i < 4; i++ {
		tr.observe(ip, "shadow-sqli")
	}
	before := tr.score(ip)
	*cur = cur.Add(30 * time.Minute)
	after := tr.score(ip)
	if after >= before/4 {
		t.Fatalf("衰减不足：before=%v after=%v", before, after)
	}
	if lv := tr.observe(ip, "shadow-xss"); lv != "" {
		t.Fatalf("衰减后单次命中不该立刻升级: %s", lv)
	}
}

// TestAnomalyRuleBreaker：单规则 1 分钟命中超上限即熔断，冷却期内只记不判。
func TestAnomalyRuleBreaker(t *testing.T) {
	tr := newAnomalyTracker()
	cur := fixedClock(tr, time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
	for i := 0; i <= anomalyRuleLimit; i++ {
		tr.observe("203.0.113.9", "shadow-xss")
	}
	if !tr.ruleDisabled("shadow-xss") {
		t.Fatal("超过 1 分钟命中上限，规则应熔断")
	}
	if lv := tr.observe("203.0.113.10", "shadow-xss"); lv != "" {
		t.Fatalf("熔断中的规则仍在打分: %s", lv)
	}
	*cur = cur.Add(anomalyRuleCool + time.Minute)
	if tr.ruleDisabled("shadow-xss") {
		t.Fatal("冷却期结束规则应恢复")
	}
	if lv := tr.observe("203.0.113.11", "shadow-xss"); lv != "" {
		t.Fatalf("恢复后单次命中不该升级: %s", lv)
	}
}

// TestAnomalySnapshot：管理面要能按分数排出前几名，且标出熔断规则。
func TestAnomalySnapshot(t *testing.T) {
	tr := newAnomalyTracker()
	fixedClock(tr, time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
	for i := 0; i < 2; i++ {
		tr.observe("203.0.113.20", "shadow-sqli") // 24
	}
	tr.observe("203.0.113.21", "shadow-xss") // 10
	ips, rules := tr.snapshot(10)
	if len(ips) != 2 || ips[0].IP != "203.0.113.20" {
		t.Fatalf("打分排序不对: %+v", ips)
	}
	if len(rules) != 2 {
		t.Fatalf("规则统计缺失: %+v", rules)
	}
}
