package agentbridge

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
)

// ParseHeadlessOutput 对外暴露解析器，方便插件/测试复用。
func ParseHeadlessOutput(runtime, stdout string) (string, []Event) {
	return parseOutput(runtime, stdout)
}

func parseOutput(runtime, stdout string) (string, []Event) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return "", nil
	}
	if runtime != "codex" && runtime != "opencode" {
		return trimmed, nil
	}
	var events []Event
	var parts []string
	sawJSON := false
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		sawJSON = true
		typ := stringField(obj, "type")
		ev := Event{Type: typ}
		if runtime == "codex" {
			switch typ {
			case "item.completed":
				if item, ok := obj["item"].(map[string]interface{}); ok {
					it := stringField(item, "type")
					if it == "agent_message" || it == "message" {
						text := firstString(item, "text", "content", "message")
						ev.Text = text
						if text != "" {
							parts = append(parts, text)
						}
					} else if it != "" {
						ev.Type = "item.completed/" + it
					}
				}
			case "turn.failed", "error":
				msg := nestedErrorText(obj)
				ev.Text = msg
			}
		} else {
			text := extractEventText(obj)
			if text != "" {
				ev.Text = text
				parts = append(parts, text)
			}
		}
		if len(events) < 200 && ev.Type != "" {
			events = append(events, ev)
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, "\n"), events
	}
	if sawJSON {
		// JSONL 里没有已知文本字段时，退回原文便于外部诊断，不吞输出。
		return trimmed, events
	}
	return trimmed, events
}

func stringField(m map[string]interface{}, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func firstString(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v := stringField(m, k); strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func nestedErrorText(obj map[string]interface{}) string {
	for _, k := range []string{"error", "message"} {
		if s, ok := obj[k].(string); ok {
			return s
		}
		if sub, ok := obj[k].(map[string]interface{}); ok {
			if s := firstString(sub, "message", "error", "detail"); s != "" {
				return s
			}
		}
	}
	return ""
}

// extractEventText 从 OpenCode 等无头事件里提取文本片段，兼容嵌套 part/properties。
func extractEventText(v interface{}) string {
	switch node := v.(type) {
	case string:
		return node
	case map[string]interface{}:
		for _, k := range []string{"part", "properties"} {
			if sub, ok := node[k].(map[string]interface{}); ok {
				if t := firstString(sub, "text", "content", "output"); t != "" {
					return t
				}
				if nested := extractEventText(sub); nested != "" {
					return nested
				}
			}
		}
		typ := strings.ToLower(stringField(node, "type"))
		if strings.Contains(typ, "text") || strings.Contains(typ, "message") || strings.Contains(typ, "result") || strings.Contains(typ, "assistant") {
			if t := firstString(node, "text", "content", "output", "result"); t != "" {
				return t
			}
		}
		if typ == "error" {
			return nestedErrorText(node)
		}
		if arr, ok := node["result"].(map[string]interface{}); ok {
			return extractEventText(arr)
		}
	}
	return ""
}

// limitedBuf 带上限的并发安全 buffer。
type limitedBuf struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (b *limitedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remain := b.max - b.buf.Len()
	if remain <= 0 {
		b.overflow = true
		return len(p), nil
	}
	if len(p) > remain {
		b.overflow = true
		_, _ = b.buf.Write(p[:remain])
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
