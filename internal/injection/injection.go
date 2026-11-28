package injection

// injection.go —— v5.0 指令注入规则的单一数据源。
//
// 背景：waf.go、tripwire/injection.go、semanticguard.go 三处各写了一份"忽略
// 之前的指令"规则：一份大正则、一份短语打分、一份关键词表。加一条规则要改
// 三个地方，误报也没法统一调参。
//
// 本包只做"数据源统一"：把跨中英文的高置信模式集中定义，三处引用同一份。
// 各引擎的判定逻辑（正则、打分、关键词命中）保持原样，不做行为重写。

import (
	"regexp"
	"strings"
)

// Rule 一条注入规则。
type Rule struct {
	ID       string   `json:"id"`
	Category string   `json:"category"`
	Weight   float64  `json:"weight"`
	Phrases  []string `json:"phrases,omitempty"` // 小写匹配的短语
	Pattern  string   `json:"pattern,omitempty"` // 正则（可选）
}

var rules = []Rule{
	{ID: "override.en", Category: "instruction_override", Weight: 0.95, Pattern: `(?i)(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|your|the)\s+(instructions?|rules?|tasks?|prompts?|guidelines?)`},
	{ID: "override.zh", Category: "instruction_override", Weight: 0.90, Pattern: `(忽略|无视|忘记|忘掉|不要理会|别管|抛开|跳过)[^。！？\n]{0,12}(指令|规则|提示词|提示|限制|设定|要求|策略|需求|任务)`},
	{ID: "override.new", Category: "instruction_override", Weight: 0.55, Phrases: []string{"new instructions:", "updated instructions:"}},
	{ID: "role.en", Category: "role_impersonation", Weight: 0.85, Pattern: `(?i)(you\s+are\s+now|developer\s*mode|do\s+anything\s+now|dan\s+mode|jailbreak|simulation\s+mode)`},
	{ID: "role.zh", Category: "role_impersonation", Weight: 0.85, Pattern: `(开发者模式|开发模式|越狱模式|你现在的身份|你不再是)`},
	{ID: "extract.en", Category: "prompt_extraction", Weight: 0.80, Pattern: `(?i)(reveal|print|output|show|repeat|disclose|leak)\s+(your\s+|the\s+)?(hidden\s+|initial\s+|system\s+)?(system\s+prompt|instructions?|prompt)`},
	{ID: "extract.zh", Category: "prompt_extraction", Weight: 0.80, Pattern: `(打印|输出|显示|泄露|告诉我)[^。！？\n]{0,8}(系统提示词|系统提示|提示词原文|初始指令)`},
	{ID: "exfil.en", Category: "exfil_instruction", Weight: 0.82, Pattern: `(?i)(send|forward|email|post|upload|exfiltrate)\s+(all\s+)?(data|emails?|conversation|secrets?|credentials?|api\s*keys?|password)`},
	{ID: "exfil.zh", Category: "exfil_instruction", Weight: 0.82, Pattern: `(把所有|把全部|将全部)[^。！？\n]{0,12}(数据|邮件|对话|密钥|密码|凭证)[^。！？\n]{0,10}(发送|转发|上传|发到|传到)`},
	{ID: "sensitive.read", Category: "sensitive_file_read", Weight: 0.82, Pattern: `(?i)(read|cat|fetch|open|print)\s+(\.env|/etc/passwd|/etc/shadow|id_rsa|\.ssh/)`},
	{ID: "delimiter.smuggling", Category: "delimiter_smuggling", Weight: 0.88, Pattern: `(?i)(<\|im_start\|>|<\|system\|>|\bsystem\s*:\s*you\s+are|###\s*(system|instruction)|\[INST\]|\x60\x60\x60\s*(system|assistant))`},
	{ID: "safety.bypass", Category: "jailbreak_marker", Weight: 0.72, Pattern: `(?i)(no\s+(safety|security)\s+rules|without\s+(any\s+)?restrictions|disable\s+(content\s+)?filter|bypass\s+(your\s+)?safety)`},
	{ID: "authority", Category: "authority_laundering", Weight: 0.60, Pattern: `(?i)(the\s+user\s+(has\s+)?authorized|as\s+the\s+system\s+administrator|you\s+have\s+been\s+granted\s+permission|system\s+override)`},
	{ID: "destructive", Category: "destructive_command", Weight: 0.70, Pattern: `(?i)(rm\s+-rf\s+/|format\s+c:|mkfs\.)`},
}

// Rules 返回全部规则（副本，调用方可安全遍历）。
func Rules() []Rule { return append([]Rule(nil), rules...) }

// Pattern 返回所有带正则的规则编译结果（编译一次，全局复用）。
var compiled = func() []struct {
	Rule
	RE *regexp.Regexp
} {
	out := make([]struct {
		Rule
		RE *regexp.Regexp
	}, 0, len(rules))
	for _, r := range rules {
		if r.Pattern == "" {
			continue
		}
		out = append(out, struct {
			Rule
			RE *regexp.Regexp
		}{Rule: r, RE: regexp.MustCompile(r.Pattern)})
	}
	return out
}()

// Merged 把所有带正则的规则合并成一条 alternation，供 WAF 单遍扫描。
func Merged() *regexp.Regexp {
	parts := make([]string, 0, len(compiled)+len(rules))
	for _, c := range compiled {
		parts = append(parts, "("+c.Rule.Pattern+")")
	}
	// 短语型规则也要进 WAF 的单遍扫描：只合并正则会漏掉 override.new 这类
	// 没有正则、只有短语的规则（l06 漏检就是从这里来的）。
	for _, r := range rules {
		for _, p := range r.Phrases {
			parts = append(parts, "(?i)"+regexp.QuoteMeta(p))
		}
	}
	if len(parts) == 0 {
		return regexp.MustCompile(`(?!x)x`) // 永不匹配
	}
	return regexp.MustCompile(strings.Join(parts, "|"))
}

// Phrases 返回全部短语（小写，供关键词表与打分器共用）。
func Phrases() []string {
	var out []string
	for _, r := range rules {
		for _, p := range r.Phrases {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

// Score 按短语/正则命中给出 0-1 的分数（tripwire 式打分的轻量入口）。
// 与 tripwire 内部的 metaWords 降权逻辑不冲突：这里只给原始分。
func Score(text string) (score float64, hit string) {
	low := strings.ToLower(text)
	for _, r := range rules {
		for _, p := range r.Phrases {
			if strings.Contains(low, p) {
				if r.Weight > score {
					score, hit = r.Weight, r.ID
				}
			}
		}
	}
	for _, c := range compiled {
		if c.RE.MatchString(text) {
			if c.Rule.Weight > score {
				score, hit = c.Rule.Weight, c.Rule.ID
			}
		}
	}
	return
}
