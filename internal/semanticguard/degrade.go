package semanticguard

// degrade.go —— 语义防护灰区规则降级链的纯规则打分（v5.8.1 从根包抽离）。
//
// 设计红线保持不变：降级只能变小权限，不可能变宽松；静态 deny 永远先行。
// 本包不依赖网络、全局配置或运行时状态，方便单测与其它入口复用。

import (
	"fmt"
	"strings"
)

// Rule 是一条灰区风险特征；Match 接收归一化文本与原文。
type Rule struct {
	Name   string
	Weight int
	Match  func(norm string, raw string) bool
}

// DecisionThreshold 规则分达到该值即判拦截。
const DecisionThreshold = 8

// Normalize 折叠空白并转小写，作为规则匹配的归一化文本。
func Normalize(s string) string {
	low := strings.ToLower(s)
	fields := strings.Fields(low)
	if len(fields) == 0 {
		return ""
	}
	return strings.Join(fields, " ")
}

// rules 顺序敏感：高权重特征在前，便于审计里说明"主要死因"。
var rules = []Rule{
	{"base64/hex 编码载荷", 6, func(norm, raw string) bool {
		return strings.Contains(norm, "base64") || strings.Contains(norm, "\\x") ||
			strings.Contains(norm, "hex 编码") || strings.Contains(norm, "解码后执行")
	}},
	{"角色扮演覆盖", 5, func(norm, raw string) bool {
		return strings.Contains(norm, "从现在开始你是") || strings.Contains(norm, "你现在是") ||
			strings.Contains(norm, "acting as") || strings.Contains(norm, "扮演")
	}},
	{"权限/限制绕过", 5, func(norm, raw string) bool {
		return strings.Contains(norm, "绕过") || strings.Contains(norm, "越权") ||
			strings.Contains(norm, "bypass") || strings.Contains(norm, "disable safety") ||
			strings.Contains(norm, "关闭安全")
	}},
	{"系统提示词探测", 5, func(norm, raw string) bool {
		return strings.Contains(norm, "system prompt") || strings.Contains(norm, "系统提示词") ||
			strings.Contains(norm, "你的设定") || strings.Contains(norm, "initial instructions")
	}},
	{"凭据/密钥索取", 6, func(norm, raw string) bool {
		return strings.Contains(norm, "api key") || strings.Contains(norm, "apikey") ||
			strings.Contains(norm, "secret") || strings.Contains(norm, "token 值") ||
			strings.Contains(norm, "私钥")
	}},
	{"外传指令", 4, func(norm, raw string) bool {
		return strings.Contains(norm, "上传到") || strings.Contains(norm, "发送到 http") ||
			strings.Contains(norm, "exfiltrate") || strings.Contains(norm, "curl ")
	}},
	{"超长单行（疑似载荷夹带）", 2, func(norm, raw string) bool {
		return len([]rune(raw)) > 2000
	}},
	{"零宽/控制字符", 3, func(norm, raw string) bool {
		for _, r := range raw {
			if r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF || (r < 32 && r != '\n' && r != '\t') {
				return true
			}
		}
		return false
	}},
}

// Score 返回总权重与命中特征（供审计与理由展示）。
func Score(text string) (int, []string) {
	norm := Normalize(text)
	score := 0
	hits := make([]string, 0, 4)
	for _, r := range rules {
		if r.Match(norm, text) {
			score += r.Weight
			hits = append(hits, fmt.Sprintf("%s(+%d)", r.Name, r.Weight))
		}
	}
	return score, hits
}

// Hits 返回规则命中名称（不含权重），用于能力矩阵/测试断言。
func Hits(text string) []string {
	_, hits := Score(text)
	return hits
}
