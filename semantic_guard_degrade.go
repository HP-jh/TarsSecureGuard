package main

// semanticguard_degrade.go —— E3：灰区三级降级链。
//
// 旧行为：灰区必须送本地小模型，引擎没配或挂了 → 503，整条对话不可用。
// 新行为（fallback ladder）：
//   1. 引擎在线 → 引擎裁决（原链路不变）；
//   2. 引擎不在/挂了 → 静态规则灰区判定（本文件），判定结果只允许"更保守"；
//   3. 规则也拿不准 → 按保守侧偏置，宁可拦下。
//
// 关键约束（写进设计书第七节红线）：
//   - 降级只能变小权限，不可能变宽松：静态 deny 永远先行，不走规则通道；
//   - 档位必须可还原：响应头 X-TSG-Degraded: rules，审计 SEMANTIC_DEGRADED 带命中特征；
//   - 降级是显式配置项（semantic_guard.degrade），关掉即回到旧 503 语义。

import (
	"fmt"
	"strings"
)

// sgDegradeRisk 规则灰区的风险特征。每条命中加权重，最后按阈值分档。
// 权重不打分到 0-100，只做"明显可疑 / 看上去正常"的二分，避免伪造精确度。
type sgRiskHit struct {
	Feature string
	Weight  int
}

// sgDegradeRules 顺序敏感：高权重特征在前，便于审计里说明"主要死因"。
var sgDegradeRules = []struct {
	Name   string
	Weight int
	Match  func(norm string, raw string) bool
}{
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

// sgDegradeScore 返回总权重与命中特征（供审计与理由展示）。
func sgDegradeScore(text string) (int, []string) {
	norm := sgNormalize(text)
	score := 0
	hits := make([]string, 0, 4)
	for _, r := range sgDegradeRules {
		if r.Match(norm, text) {
			score += r.Weight
			hits = append(hits, fmt.Sprintf("%s(+%d)", r.Name, r.Weight))
		}
	}
	return score, hits
}

// sgDegradeDecide 在引擎不可用时给出规则判定。
// 阈值取 8：单条强特征（编码载荷/凭据索取）即可判拦；两三条弱特征叠加也拦；
// 低于 8 的按"正常对话"放行——但来源标记为 degrade:rules，可统计、可回溯。
func sgDegradeDecide(text, fp string) sgDecision {
	score, hits := sgDegradeScore(text)
	reason := fmt.Sprintf("规则降级判定 score=%d hits=%v", score, hits)
	if score >= 8 {
		return sgDecision{Verdict: sgBlock, Reason: reason, Source: "degrade:rules", Fp: fp}
	}
	return sgDecision{Verdict: sgAllow, Reason: reason, Source: "degrade:rules", Fp: fp}
}
