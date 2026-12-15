package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

// buildRequestBody 协议适配主入口：构建目标协议请求体（带适配缓存）。
// buildRequestBody v3.3.0：协议分发（+opts 透传 tools；custom 协议由调用方构建，
// 本函数跳过——custom 模板与 provider 绑定，不进协议适配缓存）。
// 适配缓存键包含 tools 哈希，避免同消息不同 tools 的响应串缓存。
func buildRequestBody(protocol, model string, msgs []Message, opts ChatOpts) ([]byte, error) {
	key := adaptKey(protocol, model, msgs)
	if len(opts.Tools) > 0 {
		h := sha256.Sum256(opts.Tools)
		key += fmt.Sprintf(":t%x", h[:8])
	}
	if body, ok := adaptCacheGet(key); ok {
		return body, nil
	}
	var body []byte
	var err error
	switch protocol {
	case "anthropic":
		body, err = buildAnthropicBody(model, msgs)
	case "gemini":
		body, err = buildGeminiBody(model, msgs)
	case "custom":
		return nil, fmt.Errorf("custom 协议需经 buildCustomBody（模板与 provider 绑定）")
	default: // openai-compat
		body, err = buildOpenAIBodyEx(model, msgs, opts)
	}
	if err != nil {
		return nil, err
	}
	adaptCachePut(key, body)
	return body, nil
}

// openAIMessages v3.3.0：按 OpenAI 格式重建消息列表——
// 纯文本消息保持 {"role","content"} 字符串形态（与历史完全一致，字节级不变）；
// 带图片的消息展开为多模态 content 数组（text + image_url 部件）。
func openAIMessages(msgs []Message) []interface{} {
	out := make([]interface{}, 0, len(msgs))
	for _, m := range msgs {
		if len(m.Images) == 0 {
			out = append(out, map[string]interface{}{"role": m.Role, "content": m.Content})
			continue
		}
		parts := []interface{}{}
		if m.Content != "" {
			parts = append(parts, map[string]interface{}{"type": "text", "text": m.Content})
		}
		for _, u := range m.Images {
			parts = append(parts, map[string]interface{}{
				"type":      "image_url",
				"image_url": map[string]string{"url": u},
			})
		}
		out = append(out, map[string]interface{}{"role": m.Role, "content": parts})
	}
	return out
}

func buildOpenAIBody(model string, msgs []Message) ([]byte, error) {
	return buildOpenAIBodyEx(model, msgs, ChatOpts{})
}

// buildOpenAIBodyEx v3.3.0：多模态 content 数组 + tools/tool_choice 透传
func buildOpenAIBodyEx(model string, msgs []Message, opts ChatOpts) ([]byte, error) {
	body := map[string]interface{}{
		"model":      model,
		"messages":   openAIMessages(msgs),
		"max_tokens": 2048,
		"stream":     false,
	}
	if len(opts.Tools) > 0 && string(opts.Tools) != "null" {
		// v3.4.0：出站 tools schema 瘦身（剔除默认值/空容器字段，减少冗余 token）
		body["tools"] = json.RawMessage(slimToolsSchema(opts.Tools))
	}
	if len(opts.ToolChoice) > 0 && string(opts.ToolChoice) != "null" {
		body["tool_choice"] = json.RawMessage(opts.ToolChoice)
	}
	return json.Marshal(body)
}

func buildAnthropicBody(model string, msgs []Message) ([]byte, error) {
	// system 消息合并进顶层 system 字段；其余保持顺序
	var sysParts []string
	type anthroMsg struct {
		role   string
		blocks []interface{} // 非 nil = 多模态消息（v3.3.0）
	}
	var chat []anthroMsg
	for _, m := range msgs {
		if m.Role == "system" {
			sysParts = append(sysParts, m.Content)
			continue
		}
		role := m.Role
		if role != "user" && role != "assistant" {
			role = "user"
		}
		if len(m.Images) > 0 {
			// v3.3.0 多模态：anthropic content blocks（text + image）
			blocks := []interface{}{}
			if m.Content != "" {
				blocks = append(blocks, map[string]interface{}{"type": "text", "text": m.Content})
			}
			for _, u := range m.Images {
				if src, ok := anthropicImageSource(u); ok {
					blocks = append(blocks, map[string]interface{}{"type": "image", "source": src})
				}
			}
			chat = append(chat, anthroMsg{role: role, blocks: blocks})
			continue
		}
		chat = append(chat, anthroMsg{role: role, blocks: []interface{}{map[string]interface{}{"type": "text", "text": m.Content}}})
	}
	if len(chat) == 0 {
		chat = []anthroMsg{{role: "user", blocks: []interface{}{map[string]interface{}{"type": "text", "text": ""}}}}
	}
	msgsOut := make([]interface{}, 0, len(chat))
	for _, m := range chat {
		msgsOut = append(msgsOut, map[string]interface{}{"role": m.role, "content": m.blocks})
	}
	body := map[string]interface{}{
		"model":      model,
		"max_tokens": 2048,
		"messages":   msgsOut,
	}
	if len(sysParts) > 0 {
		body["system"] = strings.Join(sysParts, "\n\n")
	}
	return json.Marshal(body)
}

// anthropicImageSource v3.3.0：URL → anthropic image source 对象。
// data:URL → base64 内联；http(s):// → url 引用（由 anthropic 侧拉取）。
// 其它格式返回 ok=false（该图跳过，不影响文本与其余图片）。
func anthropicImageSource(u string) (map[string]interface{}, bool) {
	if strings.HasPrefix(u, "data:") {
		mime, data, ok := splitDataURL(u)
		if !ok {
			return nil, false
		}
		return map[string]interface{}{
			"type": "base64", "media_type": mime, "data": data,
		}, true
	}
	if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		return map[string]interface{}{"type": "url", "url": u}, true
	}
	return nil, false
}

func buildGeminiBody(model string, msgs []Message) ([]byte, error) {
	var sysParts []string
	contents := []map[string]interface{}{}
	for _, m := range msgs {
		if m.Role == "system" {
			sysParts = append(sysParts, m.Content)
			continue
		}
		role := "user"
		if m.Role == "assistant" {
			role = "model"
		}
		if len(m.Images) > 0 {
			// v3.3.0 多模态：data:URL → inline_data；http(s):// → file_data
			parts := []interface{}{}
			if m.Content != "" {
				parts = append(parts, map[string]interface{}{"text": m.Content})
			}
			for _, u := range m.Images {
				if p, ok := geminiImagePart(u); ok {
					parts = append(parts, p)
				}
			}
			contents = append(contents, map[string]interface{}{"role": role, "parts": parts})
			continue
		}
		contents = append(contents, map[string]interface{}{
			"role":  role,
			"parts": []map[string]string{{"text": m.Content}},
		})
	}
	if len(contents) == 0 {
		contents = []map[string]interface{}{{"role": "user", "parts": []map[string]string{{"text": ""}}}}
	}
	body := map[string]interface{}{"contents": contents}
	if len(sysParts) > 0 {
		body["systemInstruction"] = map[string]interface{}{
			"parts": []map[string]string{{"text": strings.Join(sysParts, "\n\n")}},
		}
	}
	return json.Marshal(body)
}

// splitDataURL v3.3.0：拆 data:URL → (mime, base64 数据)。格式不符返回 ok=false。
func splitDataURL(u string) (mime, data string, ok bool) {
	if !strings.HasPrefix(u, "data:") {
		return "", "", false
	}
	rest := strings.TrimPrefix(u, "data:")
	i := strings.Index(rest, ",")
	if i < 0 {
		return "", "", false
	}
	meta := rest[:i]
	data = rest[i+1:]
	mime = strings.TrimSpace(strings.Split(meta, ";")[0])
	if mime == "" || !strings.Contains(mime, "/") {
		mime = "image/png"
	}
	return mime, data, true
}

// geminiImagePart v3.3.0：URL → gemini part 对象
func geminiImagePart(u string) (map[string]interface{}, bool) {
	if strings.HasPrefix(u, "data:") {
		mime, data, ok := splitDataURL(u)
		if !ok {
			return nil, false
		}
		return map[string]interface{}{"inline_data": map[string]string{"mime_type": mime, "data": data}}, true
	}
	if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		return map[string]interface{}{"file_data": map[string]string{"file_uri": u}}, true
	}
	return nil, false
}
