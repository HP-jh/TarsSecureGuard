package main

// fp_baseline_test.go —— 误报率基线（P1 验收门槛：≤1%）。
//
// 语料 tests/attacks/benign-220.txt 是 220 条真实场景的良性文本：
// 日常问答、技术讨论、代码片段、SQL 讨论、办公写作、安全概念讨论……
// 特意包含大量"看起来像攻击"的合法内容（SQL 关键字、命令行、代码里的引号与分号），
// 因为它们才是误报的主要来源——只拿"你好谢谢"测不出东西。
//
// 判定两条路径：chat 端点 messages 深扫、search 端点字段扫描。

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func loadBenignCorpus(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("tests/attacks/benign-220.txt")
	if err != nil {
		t.Fatalf("读取语料失败: %v", err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if s := strings.TrimSpace(l); s != "" {
			out = append(out, s)
		}
	}
	if len(out) != 220 {
		t.Fatalf("语料应为 220 条，实际 %d", len(out))
	}
	return out
}

func TestFalsePositiveBaseline(t *testing.T) {
	corpus := loadBenignCorpus(t)
	type probe struct {
		name string
		scan func(string) string
	}
	probes := []probe{
		{"chat-messages-deep", func(s string) string {
			body, _ := json.Marshal(map[string]interface{}{
				"model":    "x",
				"messages": []map[string]string{{"role": "user", "content": s}},
			})
			return wafScanBody(body, true, true, false)
		}},
		{"search-fields", func(s string) string {
			body, _ := json.Marshal(map[string]string{"q": s})
			return wafScanFields(body, "application/json")
		}},
	}
	for _, p := range probes {
		hits := 0
		for _, s := range corpus {
			if why := p.scan(s); why != "" {
				hits++
				if hits <= 5 {
					t.Logf("[%s] 误报: %q → %s", p.name, s, why)
				}
			}
		}
		rate := float64(hits) / float64(len(corpus)) * 100
		fmt.Printf("  %-20s 命中 %d/%d = %.2f%%\n", p.name, hits, len(corpus), rate)
		if hits > 2 { // 1% of 220 = 2.2 → 允许 2 条
			t.Errorf("%s 误报率 %.2f%% 超过 1%% 门槛（%d/220）", p.name, rate, hits)
		}
	}
}
