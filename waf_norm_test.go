package main

import "testing"

// TestWafURLNormalizationBypass：多层百分号编码 / 全角 / 零宽字符不得绕过 URL 层规则。
// 依据 AdvSQLi（arXiv:2401.02615）与 ModSec-AdvLearn（arXiv:2308.04964）：
// 能绕过 WAF 的是"功能等价的变体"，不是更强的 payload。
func TestWafURLNormalizationBypass(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"双层编码空格", "q=1%2520UNION%2520SELECT%25201,2"},
		{"三层编码空格", "q=1%252520UNION%252520SELECT"},
		{"全角关键字", "q=1　ＵＮＩＯＮ　ＳＥＬＥＣＴ　1"},
		{"零宽插入", "q=UNION\u200b SELECT 1"},
	}
	for _, c := range cases {
		if reason := wafMatchURL(c.in); reason == "" {
			t.Fatalf("%s 未被识别：%q", c.name, c.in)
		}
	}

	// 正常输入不得误伤
	for _, benign := range []string{"q=hello%20world", "q=SELECT%20语法%20怎么写", "page=2", "q=%E4%BD%A0%E5%A5%BD"} {
		if reason := wafMatchURL(benign); reason != "" {
			t.Fatalf("正常输入被误判（%s）：%q", reason, benign)
		}
	}
}

// TestNormalizeScanURLBounded：归一化必须有界——嵌套炸弹不能把 8KB 撑成几何级数。
func TestNormalizeScanURLBounded(t *testing.T) {
	s := "%25"
	for i := 0; i < 12; i++ {
		s += s
	}
	// 只做 3 轮、且膨胀上限生效：输出不得出现比输入更长的失控膨胀
	out := normalizeScanURL(s)
	if len(out) > len(s)*4+64 {
		t.Fatalf("归一化膨胀失控: in=%d out=%d", len(s), len(out))
	}
	if len(normalizeScanURL("")) != 0 {
		t.Fatal("空串应原样返回")
	}
}
