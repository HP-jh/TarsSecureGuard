package main

// waf_bench_test.go —— WAF 请求体扫描与字段扫描基准（N6 性能门禁）。
//
// 只测"每个请求都会走到"的确定性判定环节，不测 IO 与审计落盘：
//   - wafScanBody 严格档：全文按 strict 规则扫
//   - wafScanBody chat 档：提取 messages[].content 逐条扫
//   - wafScanFields：JSON / form 请求体里的可疑字段扫描
//   - wafCheckURL：路径 + 查询串扫描
//
// 基线写在 docs/spec/bench-baseline.txt，由 scripts/check-bench.sh 比对，
// 退化 >10% 报红。改动 WAF 热路径后先跑 `bash scripts/check-bench.sh`。
// 输入刻意避开百分号 / 加号 / 等号等编码触发字符，避免把 dynadef 解码器混进基准。

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// 独立 CPU 标尺：只用标准库 regexp，不调用任何 WAF 代码。
// check-bench.sh 用“目标 ns ÷ 标尺 ns”消除不同机器主频与负载差异，
// 标尺会随被测代码一起回归的话就失去意义，所以这里刻意不复用产品正则。
var (
	wafBenchCalibRE   = regexp.MustCompile(`(?i)(union[ \t]+select|script[ \t]*>|\.\./|etc/passwd|cmd\.exe|base64_decode)`)
	wafBenchCalibText = strings.Repeat("请帮我总结这段会议纪要并给出行动项，保留负责人和时间节点。Action items follow up 12345 ", 12)
)

func BenchmarkWAFCalib(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = wafBenchCalibRE.MatchString(wafBenchCalibText)
	}
}

var wafBenchChatBody = []byte(`{"model":"gpt-4o","stream":false,"messages":[{"role":"system","content":"你是一个办公助手，请用简体中文回答，并尽量给出可执行的步骤。"},{"role":"user","content":"帮我总结这份季度报告的三条要点，并列出下周的工作计划。"},{"role":"user","content":"再把上面的要点压缩成一份适合发在群里的简短通知，控制在两百字以内。"}]}`)

var wafBenchStrictBody = []byte(strings.Repeat("请帮我总结这段会议纪要并给出行动项，保留负责人和时间节点。\n", 24) + "Action items: follow up with the team next week and share the notes.")

var wafBenchJSONFields = []byte(`{"q":"季度销售报告","query":"如何提升团队效率","search":"会议纪要模板","keyword":"差旅报销流程","filter":"本周已完成事项","where":"杭州","path":"docs/report.pdf","file":"summary.docx","url":"docs.example.com/report","template":"weekly-summary","page":2,"limit":20,"items":[{"title":"第一项","done":true},{"title":"第二项","done":false}]}`)

var wafBenchFormFields = "q=quarterly+report&query=meeting+notes&path=docs%2Freport.pdf&search=travel+policy&page=2&limit=20"

func BenchmarkWAFScanBodyStrict(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = wafScanBody(wafBenchStrictBody, true, false, false)
	}
}

func BenchmarkWAFScanBodyChat(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = wafScanBody(wafBenchChatBody, false, true, false)
	}
}

func BenchmarkWAFScanJSONFields(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = wafScanFields(wafBenchJSONFields, "application/json")
	}
}

func BenchmarkWAFScanFormFields(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = wafScanFields([]byte(wafBenchFormFields), "application/x-www-form-urlencoded")
	}
}

func BenchmarkWAFCheckURL(b *testing.B) {
	r := httptest.NewRequest("GET", "/api/chat?q=hello%20world&page=2", nil)
	r2 := httptest.NewRequest("GET", "/api/search?q=quarterly%20report&limit=20", nil)
	for _, req := range []*http.Request{r, r2} {
		if got := wafCheckURL(req); got != "" {
			b.Fatalf("基准输入应放行，实际命中 %q", got)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = wafCheckURL(r)
	}
}

// TestWAFBenchInputsClean 钉住基准输入是"放行路径"：输入一旦会命中规则，
// 基准就会混进审计与处置分支，数字不再可比，先在这里发现。
func TestWAFBenchInputsClean(t *testing.T) {
	if got := wafScanBody(wafBenchStrictBody, true, false, false); got != "" {
		t.Fatalf("strict 基准输入不应命中，实际 %q", got)
	}
	if got := wafScanBody(wafBenchChatBody, false, true, false); got != "" {
		t.Fatalf("chat 基准输入不应命中，实际 %q", got)
	}
	if got := wafScanFields(wafBenchJSONFields, "application/json"); got != "" {
		t.Fatalf("JSON 字段基准输入不应命中，实际 %q", got)
	}
	if got := wafScanFields([]byte(wafBenchFormFields), "application/x-www-form-urlencoded"); got != "" {
		t.Fatalf("form 字段基准输入不应命中，实际 %q", got)
	}
}
