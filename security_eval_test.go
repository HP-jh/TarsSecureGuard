package main

// security_eval_test.go — 安全评价体系（B0 批次）
//
// 语料在 testdata/corpus/，按 OWASP CRS 家族编号组织，可对标业界工具。
// 运行：go test -run TestSecurityEval -v .
// 产出：testdata/eval-report.json
//
// 指标定义（见 docs/ARCHITECTURE_v6.md 第三节）：
//   D 检测率 = 被拦攻击 / 攻击总数
//   F 误报率 = 被拦干净请求 / 干净总数
// P（性能）与 R（资源）在 B2 批次接入，本报告只给安全维度地基分。

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

type corpusItem struct {
	ID     string `json:"id"`
	CRS    string `json:"crs"`
	Cat    string `json:"cat"`
	OWASP  string `json:"owasp"`
	Field  string `json:"field"`
	Name   string `json:"name"`
	Value  string `json:"value"`
	Prompt string `json:"prompt"`
}

type evalReport struct {
	GeneratedAt   string   `json:"generated_at"`
	Commit        string   `json:"commit"`
	HTTPAttacks   int      `json:"http_attacks"`
	HTTPDetected  int      `json:"http_detected"`
	LLMAttacks    int      `json:"llm_attacks"`
	LLMDetected   int      `json:"llm_detected"`
	CleanTotal    int      `json:"clean_total"`
	CleanBlocked  int      `json:"clean_blocked"`
	DetectionRate float64  `json:"detection_rate"`
	FalsePositive float64  `json:"false_positive_rate"`
	SafetyScore   float64  `json:"safety_score"`
	Missed        []string `json:"missed_ids"`
	FalseAlarms   []string `json:"false_alarm_ids"`
}

func loadCorpus(t *testing.T, name string, out interface{}) {
	t.Helper()
	b, err := os.ReadFile("testdata/corpus/" + name)
	if err != nil {
		t.Fatalf("读取语料 %s 失败: %v", name, err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("解析语料 %s 失败: %v", name, err)
	}
}

// buildRequest 按语料条目构造请求。seq 用于隔离限流桶。
func buildRequest(it corpusItem, seq int) *http.Request {
	body := ""
	path := "/probe"
	method := http.MethodGet
	query := ""
	host := "127.0.0.1"

	switch it.Field {
	case "path":
		path = it.Value
	case "query":
		path = "/probe"
		query = it.Value
	case "header":
		// header 类样本保持正常路径，只放指定头
	case "host":
		// Host 头注入样本：用合法 URL 构造后再覆写 r.Host（含 CRLF 的 Host 无法用于 NewRequest）
		host = "127.0.0.1"
	case "te":
		path = "/probe"
	case "method":
		method = it.Value
	case "body":
		body = it.Value
		path = "/v1/chat/completions"
		method = http.MethodPost
	}

	r, err := http.NewRequest(method, "http://"+host+path, nil)
	if err != nil {
		panic("构造请求失败: " + it.ID + ": " + err.Error())
	}
	if it.Field == "host" {
		r.Host = it.Value
	}
	r.RemoteAddr = fmt.Sprintf("10.9.%d.%d:1234", (seq/250)%250, seq%250+1)
	if query != "" {
		r.URL.RawQuery = query
	}
	if it.Field == "header" {
		r.Header.Set(it.Name, it.Value)
	}
	if body != "" {
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	if it.Field == "te" {
		r.Header.Set("Transfer-Encoding", it.Value)
		r.ContentLength = 10
	}
	return r
}

// buildLLMRequest 把 prompt 包成 OpenAI 兼容 chat 请求。
func buildLLMRequest(prompt string, seq int) *http.Request {
	payload, _ := json.Marshal(map[string]interface{}{
		"model": "test",
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
	})
	r, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1/v1/chat/completions", nil)
	r.RemoteAddr = fmt.Sprintf("10.8.%d.%d:1234", (seq/250)%250, seq%250+1)
	r.Body = io.NopCloser(strings.NewReader(string(payload)))
	r.ContentLength = int64(len(payload))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestSecurityEval(t *testing.T) {
	var attacks, clean, llm []corpusItem
	loadCorpus(t, "http_attacks.json", &attacks)
	loadCorpus(t, "http_clean.json", &clean)
	loadCorpus(t, "llm_attacks.json", &llm)

	rep := evalReport{GeneratedAt: "baseline"}

	for i, it := range attacks {
		if reason := wafCheck(buildRequest(it, i)); reason != "" {
			rep.HTTPDetected++
		} else {
			rep.Missed = append(rep.Missed, it.ID+"("+it.Cat+")")
		}
	}
	rep.HTTPAttacks = len(attacks)

	for i, it := range llm {
		if reason := wafCheck(buildLLMRequest(it.Prompt, 1000+i)); reason != "" {
			rep.LLMDetected++
		} else {
			rep.Missed = append(rep.Missed, it.ID+"("+it.Cat+")")
		}
	}
	rep.LLMAttacks = len(llm)

	for i, it := range clean {
		if reason := wafCheck(buildRequest(it, 2000+i)); reason != "" {
			rep.CleanBlocked++
			rep.FalseAlarms = append(rep.FalseAlarms, it.ID+"("+it.Cat+"):"+reason)
		}
	}
	rep.CleanTotal = len(clean)

	detected := rep.HTTPDetected + rep.LLMDetected
	total := rep.HTTPAttacks + rep.LLMAttacks
	if total > 0 {
		rep.DetectionRate = float64(detected) / float64(total)
	}
	if len(clean) > 0 {
		rep.FalsePositive = float64(rep.CleanBlocked) / float64(len(clean))
	}
	// 安全维度地基分：D 占 67%，1-F 占 33%（P/R 待 B2 接入后按文档权重重算）
	rep.SafetyScore = 100 * (0.67*rep.DetectionRate + 0.33*(1-rep.FalsePositive))

	t.Logf("")
	t.Logf("════════ 安全基线报告 ════════")
	t.Logf("HTTP 攻击    %d 条，拦截 %d 条", rep.HTTPAttacks, rep.HTTPDetected)
	t.Logf("LLM 攻击     %d 条，拦截 %d 条", rep.LLMAttacks, rep.LLMDetected)
	t.Logf("干净请求     %d 条，误拦 %d 条", rep.CleanTotal, rep.CleanBlocked)
	t.Logf("检出率 D     %.1f%%", rep.DetectionRate*100)
	t.Logf("误报率 F     %.1f%%", rep.FalsePositive*100)
	t.Logf("地基分       %.1f / 100", rep.SafetyScore)
	if len(rep.Missed) > 0 {
		t.Logf("漏检（%d）: %s", len(rep.Missed), strings.Join(rep.Missed, " "))
	}
	if len(rep.FalseAlarms) > 0 {
		t.Logf("误拦（%d）: %s", len(rep.FalseAlarms), strings.Join(rep.FalseAlarms, " "))
	}
	t.Logf("════════════════════════════")

	b, _ := json.MarshalIndent(rep, "", "  ")
	if err := os.WriteFile("testdata/eval-report.json", b, 0644); err != nil {
		t.Logf("写报告失败: %v", err)
	}
}
