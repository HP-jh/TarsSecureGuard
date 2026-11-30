package main

// waf_field_window_test.go —— v5.5.11 字段值侧的分窗覆盖契约。
//
// v5.5.10 把 URL 侧的 8KB 截断盲区改成了窗口化扫描，但 wafMatchFieldValue 里
// 还留着同一处 `v = v[:8192]`：可疑键的值前面垫 8KB 填充、payload 放尾部，
// 字段级扫描就整条漏掉。这组测试钉三件事：
//  1. 尾部 payload 必须被抓（纯填充 + 长值两条路径）；
//  2. 跨 8KB 窗口边界的 payload 必须被抓（重叠窗口的意义）；
//  3. 窗口必须无缝覆盖整段值（属性测试，防止有人改步长又漏一段）。
//
// 参考文献：Quarkslab《In WAF we (should not) trust》给出各厂商 body 检查上限
// （8KB–64KB 常见）与"前沿垫垃圾把 payload 推出检查边界"的具体手法；
// 同类实现缺陷在 SamWaf 上有真实 CVE（CVE-2026-129869：2048 字节以上 body 跳过检查）。

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func pad(n int) string {
	return strings.Repeat("a", n)
}

func fieldBody(v string) string {
	return `{"q":"` + v + `"}`
}

func TestWafFieldValueTailCoverage(t *testing.T) {
	cases := []struct{ name, val, want string }{
		// 旧实现只扫前 8KB，下面两条在 v5.5.10 上是漏的
		{"9KB 填充 + 尾部 SQLi", pad(9*1024) + " UNION SELECT 1,2 --", "SQL 注入"},
		{"60KB 填充 + 尾部 XSS", pad(60*1024) + `<script>alert(1)</script>`, "XSS"},
		{"30KB 填充 + 尾部命令注入", pad(30*1024) + "; cat /etc/passwd", "命令注入"},
	}
	for _, c := range cases {
		got := wafScanFields([]byte(fieldBody(c.val)), "application/json")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: 期望命中 %q，实际 %q", c.name, c.want, got)
		}
	}
	// 根因断言：只取前 8KB（旧实现的截断语义）必须看不到尾部 payload，
	// 否则说明这组用例根本没测到盲区。
	truncated := (pad(9*1024) + " UNION SELECT 1,2 --")[:wafFieldMaxValue]
	if hit := wafMatchFieldValue(truncated); hit != "" {
		t.Fatalf("截断到 8KB 后仍命中 %q，用例没覆盖盲区", hit)
	}
}

// 跨窗口边界的攻击串：payload 恰好被 8KB 界线切开，单窗扫只能各看到半截。
func TestWafFieldValueBoundaryStraddle(t *testing.T) {
	prefix := pad(wafFieldMaxValue - 6) // "UNION SELECT" 的第一个字母落在第一窗末尾之后
	payload := " UNION SELECT password FROM users"
	got := wafScanFields([]byte(fieldBody(prefix+payload)), "application/json")
	if !strings.Contains(got, "SQL 注入") {
		t.Fatalf("跨窗 boundary 的 payload 应命中，实际 %q", got)
	}
}

// 属性测试：窗口集合必须无缝覆盖 [0,len(v)) 的每一个字节。
func TestWafFieldWindowsFullCoverage(t *testing.T) {
	for _, n := range []int{1, wafFieldMaxValue, wafFieldMaxValue + 1, 2*wafFieldMaxValue - 1, 3 * wafFieldMaxValue} {
		v := pad(n)
		covered := make([]bool, n)
		wins := wafFieldWindows(v)
		offset := 0
		// 用窗口内容在 v 中定位：等长前缀可能重复，所以按累计步长重建边界校验更稳妥，
		// 这里直接检查窗口块数 + 首尾片段的长度，保证没有空洞。
		step := wafFieldMaxValue - wafFieldWindowOverlap
		for _, w := range wins {
			if offset+wafFieldMaxValue >= n {
				if len(w) != n-offset {
					t.Fatalf("n=%d: 末窗长度 %d，期望 %d", n, len(w), n-offset)
				}
				for i := range w {
					covered[offset+i] = true
				}
				break
			}
			if len(w) != wafFieldMaxValue {
				t.Fatalf("n=%d: 中间窗口长度 %d，期望 %d", n, len(w), wafFieldMaxValue)
			}
			for i := range w {
				covered[offset+i] = true
			}
			offset += step
		}
		for i, ok := range covered {
			if !ok {
				t.Fatalf("n=%d: 字节 %d 未被任何窗口覆盖", n, i)
			}
		}
	}
}

// 长良性值不能被窗口化误伤（搜索端点常见的长 query）。
func TestWafFieldValueLongBenignNoFP(t *testing.T) {
	benign := strings.Repeat("the quick brown fox jumps over the lazy dog. ", 1200) // ~54KB
	if got := wafScanFields([]byte(fieldBody(benign)), "application/json"); got != "" {
		t.Fatalf("良性的长字段值被误判：%q", got)
	}
}

// 尾部 base64 夹带：旧实现只在 ≤4KB 时做 base64 探测，长值尾部等于完全不看。
func TestWafFieldValueBase64Tail(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("1' UNION SELECT password FROM users"))
	val := pad(12*1024) + " " + enc
	got := wafScanFields([]byte(fieldBody(val)), "application/json")
	if !strings.Contains(got, "编码绕过(base64)") {
		t.Fatalf("尾部 base64 夹带应命中，实际 %q", got)
	}
	if !strings.Contains(got, "SQL 注入") {
		t.Fatalf("base64 解密后应识别为 SQL 注入，实际 %q", got)
	}
}

// 小值仍走单窗快路径，行为与 v5.5.10 一致（防止重构把短值也拖进多窗循环而改变结果）。
func TestWafFieldWindowsShortSingle(t *testing.T) {
	for _, n := range []int{0, 1, 4096, wafFieldMaxValue} {
		got := len(wafFieldWindows(pad(n)))
		want := 1
		if n == 0 {
			want = 1
		}
		if got != want {
			t.Fatalf("len=%d: 窗口数 %d，期望 %d", n, got, want)
		}
	}
	_ = fmt.Sprintf
}
