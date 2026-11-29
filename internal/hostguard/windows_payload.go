package hostguard

import (
	"encoding/json"
	"errors"
	"strings"
)

// winProfileRow 对应 PowerShell 侧一个防火墙 profile 的序列化结果。
// 枚举值可能是数字（1/2/4）也可能是字符串（True/Block），保留原始形态交给 normalize 统一处理。
type winProfileRow struct {
	Name    string      `json:"Name"`
	Enabled interface{} `json:"Enabled"`
	In      interface{} `json:"In"`
	Out     interface{} `json:"Out"`
}

// winFirewallPayload 是 Windows 侧一次采集的完整返回。
// RuleCount = -1 表示规则数不可得，不能当成"0 条规则"。
type winFirewallPayload struct {
	Profiles   []winProfileRow
	RuleCount  int
	RuleSource string
}

type winPayloadRaw struct {
	Profiles   json.RawMessage `json:"Profiles"`
	RuleCount  int             `json:"RuleCount"`
	RuleSource string          `json:"RuleSource"`
}

// parseWindowsFirewallPayload 解析 PowerShell 的 JSON 输出。
// 单 profile 机器上 ConvertTo-Json 可能把数组折叠成对象，这里两种都认。
func parseWindowsFirewallPayload(out string) (winFirewallPayload, error) {
	var p winFirewallPayload
	out = strings.TrimSpace(out)
	if out == "" {
		return p, errors.New("PowerShell 无输出")
	}
	if strings.HasPrefix(out, "ERR:") {
		return p, errors.New(strings.TrimPrefix(out, "ERR:"))
	}
	var raw winPayloadRaw
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return p, err
	}
	p.RuleCount, p.RuleSource = raw.RuleCount, raw.RuleSource
	if len(raw.Profiles) == 0 {
		return p, errors.New("没有读到任何 profile")
	}
	if err := json.Unmarshal(raw.Profiles, &p.Profiles); err != nil {
		var one winProfileRow
		if err2 := json.Unmarshal(raw.Profiles, &one); err2 != nil {
			return p, err
		}
		p.Profiles = []winProfileRow{one}
	}
	return p, nil
}

func normalizeWinAction(v interface{}) string {
	s := strings.ToLower(strings.TrimSpace(strings.Trim(fmtAny(v), `"`)))
	switch s {
	case "block", "deny", "4", "1":
		return "deny"
	case "allow", "2":
		return "allow"
	}
	return "unknown"
}

func normalizeWinEnabled(v interface{}) string {
	s := strings.ToLower(strings.TrimSpace(strings.Trim(fmtAny(v), `"`)))
	switch s {
	case "true", "1", "on":
		return "true"
	case "false", "0", "off":
		return "false"
	}
	return "unknown"
}

func fmtAny(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strings.TrimRight(strings.TrimRight(jsonNum(t), "0"), ".")
	}
	return ""
}

func jsonNum(f float64) string { b, _ := json.Marshal(f); return string(b) }
