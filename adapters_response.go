package main

import (
	"encoding/json"
	"strconv"
	"strings"
)

// parseOpenAIContent 从 OpenAI 兼容响应提取回复文本
func parseOpenAIContent(data []byte) (string, bool) {
	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		return string(data), true // 非 JSON：整体作为文本返回（与既有行为一致）
	}
	if choices, ok := result["choices"].([]interface{}); ok && len(choices) > 0 {
		if choice, ok := choices[0].(map[string]interface{}); ok {
			if msg, ok := choice["message"].(map[string]interface{}); ok {
				if content, ok := msg["content"].(string); ok {
					return content, true
				}
			}
		}
	}
	return string(data), true
}

// parseAnthropicContent 从 Anthropic /v1/messages 响应提取回复文本
func parseAnthropicContent(data []byte) (string, bool) {
	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(data, &result); err != nil || len(result.Content) == 0 {
		return "", false
	}
	var sb strings.Builder
	for _, c := range result.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	return sb.String(), true
}

// parseGeminiContent 从 generateContent 响应提取回复文本
func parseGeminiContent(data []byte) (string, bool) {
	var result struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(data, &result); err != nil || len(result.Candidates) == 0 {
		return "", false
	}
	var sb strings.Builder
	for _, p := range result.Candidates[0].Content.Parts {
		sb.WriteString(p.Text)
	}
	return sb.String(), true
}

// parseOpenAIFull v3.3.0：openai-compat 富解析——内容 + usage + tool_calls。
// 与 parseOpenAIContent 语义兼容：解析不出任何字段时 content 返回原文。
func parseOpenAIFull(data []byte) (content string, usage Usage, toolCalls []ToolCall) {
	var result struct {
		Choices []struct {
			Message struct {
				Content   string     `json:"content"`
				ToolCalls []ToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			TotalTokens      int64 `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		content = string(data)
		return content, usage, nil
	}
	if len(result.Choices) > 0 {
		content = result.Choices[0].Message.Content
		for i := range result.Choices[0].Message.ToolCalls {
			tc := result.Choices[0].Message.ToolCalls[i]
			if tc.Type == "" {
				tc.Type = "function"
			}
			toolCalls = append(toolCalls, tc)
		}
	}
	if result.Usage != nil {
		usage = Usage{
			PromptTokens:     result.Usage.PromptTokens,
			CompletionTokens: result.Usage.CompletionTokens,
			TotalTokens:      result.Usage.TotalTokens,
		}
		if usage.TotalTokens == 0 {
			usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
		}
	}
	if content == "" && usage.TotalTokens == 0 && len(toolCalls) == 0 {
		// JSON 但非 openai 结构：整包文本（与 parseOpenAIContent 兜底一致）
		content = string(data)
	}
	return content, usage, toolCalls
}

// parseAnthropicUsage v3.3.0：anthropic usage（input/output tokens）
func parseAnthropicUsage(data []byte) Usage {
	var result struct {
		Usage struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(data, &result)
	return Usage{
		PromptTokens:     result.Usage.InputTokens,
		CompletionTokens: result.Usage.OutputTokens,
		TotalTokens:      result.Usage.InputTokens + result.Usage.OutputTokens,
	}
}

// parseGeminiUsage v3.3.0：gemini usageMetadata
func parseGeminiUsage(data []byte) Usage {
	var result struct {
		UsageMetadata struct {
			PromptTokenCount     int64 `json:"promptTokenCount"`
			CandidatesTokenCount int64 `json:"candidatesTokenCount"`
			TotalTokenCount      int64 `json:"totalTokenCount"`
		} `json:"usageMetadata"`
	}
	_ = json.Unmarshal(data, &result)
	return Usage{
		PromptTokens:     result.UsageMetadata.PromptTokenCount,
		CompletionTokens: result.UsageMetadata.CandidatesTokenCount,
		TotalTokens:      result.UsageMetadata.TotalTokenCount,
	}
}

// extractJSONPath 点路径取值（a.b.0.c）；叶子为字符串返回其值，
// 其它类型返回 JSON 序列化文本
func extractJSONPath(data []byte, path string) (string, bool) {
	if path == "" {
		return "", false
	}
	var cur interface{}
	if err := json.Unmarshal(data, &cur); err != nil {
		return "", false
	}
	for _, seg := range strings.Split(path, ".") {
		switch node := cur.(type) {
		case map[string]interface{}:
			v, ok := node[seg]
			if !ok {
				return "", false
			}
			cur = v
		case []interface{}:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return "", false
			}
			cur = node[idx]
		default:
			return "", false
		}
	}
	switch leaf := cur.(type) {
	case string:
		return leaf, true
	default:
		b, err := json.Marshal(leaf)
		if err != nil {
			return "", false
		}
		return string(b), true
	}
}
