package main

// v4.10.1 Protocol Translator — Multi-Protocol Passthrough
// Kingdom 7 层归位：界·Domain = gateway / 门·Phylum = routing / 纲·Class = protocol-translator
//
// 借鉴 LLMux routes/v1/{anthropic,gemini,openai}.rs 思路（AGPL-3.0 隔离，Go 自研实现）：
// - 原生支持 OpenAI / Anthropic / Gemini 三种协议透传
// - 现有 /v1/chat/completions = OpenAI 兼容（保持不变）
// - 新增 /v1/messages = Anthropic Messages API
// - 新增 /v1beta/models/{model}:generateContent = Gemini GenerateContent API
// - 透传设计：body 原样转发，只改 auth header 和 model 字段

import (
	"encoding/json"
	"errors"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"io"
	"net/http"
	"strings"
)

// ===================== Anthropic Protocol =====================

// AnthropicMessageRequest Anthropic Messages API 请求体（透传子集）
type AnthropicMessageRequest struct {
	Model       string          `json:"model"`
	Messages    []AnthropicMsg  `json:"messages"`
	MaxTokens   int             `json:"max_tokens,omitempty"`
	System      string          `json:"system,omitempty"`
	Stream      bool            `json:"stream,omitempty"`
	Temperature float64         `json:"temperature,omitempty"`
	Tools       json.RawMessage `json:"tools,omitempty"`
	ToolChoice  json.RawMessage `json:"tool_choice,omitempty"`
}

type AnthropicMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// AnthropicMessageResponse 简化响应（只取 content）
type AnthropicMessageResponse struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Usage struct {
		InputTokens              int64 `json:"input_tokens"`
		OutputTokens             int64 `json:"output_tokens"`
		CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
		CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
	} `json:"usage"`
	StopReason string `json:"stop_reason"`
}

// handleV1AnthropicMessages POST /v1/messages — Anthropic 原生协议透传
func handleV1AnthropicMessages(w http.ResponseWriter, r *http.Request) {
	// stylecheck:allow-method 协议翻译端点：错误体沿用 OpenAI 兼容形状
	if r.Method != http.MethodPost {
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": map[string]string{"message": "Method not allowed"}})
		return
	}
	if shouldThrottle() {
		writeOpenAIError(w, http.StatusTooManyRequests, "当前失败率触发降载（chainopt），请稍后重试", "")
		return
	}
	var req AnthropicMessageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{"error": map[string]string{"message": "Invalid request"}})
		return
	}
	if req.Model == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{"error": map[string]string{"message": "model required"}})
		return
	}
	if !prepareAnthropicSecurity(w, r, &req) {
		return
	}
	id, _ := identityFromRequest(r)

	// 别名展开
	model, forcedPID, _ := expandModelAlias(req.Model)
	req.Model = model

	if req.Stream {
		out, err := executeAnthropicStream(r.Context(), w, r, req, forcedPID, id.Tenant, traceFromReq(r))
		if err != nil {
			recordOptFail()
			if out.wrote || errors.Is(err, errStreamBlocked) {
				return
			}
			writeOpenAIError(w, http.StatusServiceUnavailable, err.Error(), "")
			return
		}
		recordOptSuccess()
		return
	}
	result, content, _, err := executeAnthropicProtocol(r.Context(), req, forcedPID, id.Tenant, traceFromReq(r))
	if err != nil {
		recordOptFail()
		writeOpenAIError(w, http.StatusServiceUnavailable, err.Error(), "")
		return
	}
	recordOptSuccess()
	if content == "" {
		if s, ok := result["content"].(string); ok {
			content = s
		}
	}
	if content != "" {
		if !guardChatOutbound(w, r, content) {
			return
		}
	}
	kernel.WriteJSON(w, result)
}

// prepareAnthropicSecurity 把 Anthropic 消息转换为内部消息后复用统一入站安全链，
// 再把脱敏后的 content 写回请求。context/agent 注入在透传入口不启用，因此
// 消息数量保持不变；长度异常时保持原请求（安全判定已通过）。
func prepareAnthropicSecurity(w http.ResponseWriter, r *http.Request, req *AnthropicMessageRequest) bool {
	msgs := make([]Message, 0, len(req.Messages)+1)
	hasSystem := req.System != ""
	if hasSystem {
		msgs = append(msgs, Message{Role: "system", Content: req.System})
	}
	for _, m := range req.Messages {
		msgs = append(msgs, Message{Role: m.Role, Content: m.Content})
	}
	if len(msgs) == 0 {
		return true
	}
	cr := ChatRequest{Model: req.Model, Messages: msgs}
	if _, ok := prepareChatSecurity(w, r, &cr); !ok {
		return false
	}
	if len(cr.Messages) != len(msgs) {
		return true
	}
	idx := 0
	if hasSystem {
		req.System = cr.Messages[0].Content
		idx = 1
	}
	for i := range req.Messages {
		req.Messages[i].Content = cr.Messages[idx+i].Content
	}
	return true
}

// ===================== Gemini Protocol =====================

// GeminiGenerateRequest Gemini generateContent 请求体
type GeminiGenerateRequest struct {
	Contents []GeminiContent `json:"contents"`
	// 保留其他字段透传
}

type GeminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []GeminiPart `json:"parts"`
}

type GeminiPart struct {
	Text string `json:"text,omitempty"`
}

// handleV1BetaGeminiGenerate POST /v1beta/models/{model}:generateContent
func handleV1BetaGeminiGenerate(w http.ResponseWriter, r *http.Request) {
	// stylecheck:allow-method 协议翻译端点：错误体沿用 OpenAI 兼容形状
	if r.Method != http.MethodPost {
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": map[string]string{"message": "Method not allowed"}})
		return
	}
	if shouldThrottle() {
		writeOpenAIError(w, http.StatusTooManyRequests, "当前失败率触发降载（chainopt），请稍后重试", "")
		return
	}
	// 从路径提取模型名：/v1beta/models/{model}:generateContent
	path := r.URL.Path
	isStream := strings.HasSuffix(strings.TrimSuffix(path, "/"), ":streamGenerateContent")
	model := extractGeminiModelFromPath(path)
	if model == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{"error": map[string]string{"message": "model not found in path"}})
		return
	}

	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{"error": map[string]string{"message": "Invalid request"}})
		return
	}
	var okGuard bool
	bodyBytes, okGuard = prepareGeminiSecurity(w, r, bodyBytes)
	if !okGuard {
		return
	}
	id, _ := identityFromRequest(r)

	// 别名展开
	model, forcedPID, _ := expandModelAlias(model)
	if isStream {
		out, serr := executeGeminiStream(r.Context(), w, r, model, forcedPID, bodyBytes, id.Tenant, traceFromReq(r))
		if serr != nil {
			recordOptFail()
			if out.wrote || errors.Is(serr, errStreamBlocked) {
				return
			}
			writeOpenAIError(w, http.StatusServiceUnavailable, serr.Error(), "")
			return
		}
		recordOptSuccess()
		return
	}

	result, replyText, _, err := executeGeminiProtocol(r.Context(), model, forcedPID, bodyBytes, id.Tenant, traceFromReq(r))
	if err != nil {
		recordOptFail()
		writeOpenAIError(w, http.StatusServiceUnavailable, err.Error(), "")
		return
	}
	recordOptSuccess()
	if replyText != "" {
		if !guardChatOutbound(w, r, replyText) {
			return
		}
	}
	kernel.WriteJSON(w, result)
}

// prepareGeminiSecurity 对 Gemini 请求做统一入站安全链：先在不改变请求结构
// 的前提下对每个 text 部件做 PII 脱敏，再把拼出的消息交给 tripwire/语义护栏。
// 仅当原文确有脱敏变化时才重新序列化，避免丢失 generationConfig 等透传字段。
func prepareGeminiSecurity(w http.ResponseWriter, r *http.Request, body []byte) ([]byte, bool) {
	var root map[string]interface{}
	if err := json.Unmarshal(body, &root); err != nil {
		return body, true // 不可解析 body 保持原样透传（外层 WAF/限额仍生效）
	}
	contents, _ := root["contents"].([]interface{})
	if len(contents) == 0 {
		return body, true
	}
	msgs := make([]Message, 0, len(contents))
	changed := false
	for _, ci := range contents {
		cm, _ := ci.(map[string]interface{})
		role, _ := cm["role"].(string)
		switch role {
		case "", "user":
			role = "user"
		case "model", "assistant":
			role = "assistant"
		}
		parts, _ := cm["parts"].([]interface{})
		texts := make([]string, 0, len(parts))
		for _, pi := range parts {
			pm, _ := pi.(map[string]interface{})
			txt, ok := pm["text"].(string)
			if !ok {
				continue
			}
			texts = append(texts, txt)
			if masked := maskPII(txt); masked != txt {
				pm["text"] = masked
				changed = true
			}
		}
		msgs = append(msgs, Message{Role: role, Content: strings.Join(texts, "\n")})
	}
	cr := ChatRequest{Messages: msgs}
	if _, ok := prepareChatSecurity(w, r, &cr); !ok {
		return body, false
	}
	if !changed {
		return body, true
	}
	if b, err := json.Marshal(root); err == nil {
		return b, true
	}
	return body, true
}

// geminiResponseText 提取 Gemini 响应里的候选文本，供出站 tripwire 扫描。
func geminiResponseText(m map[string]interface{}) string {
	var b strings.Builder
	if raw, ok := m["raw"].(string); ok {
		b.WriteString(raw)
	}
	cands, _ := m["candidates"].([]interface{})
	for _, ci := range cands {
		cm, _ := ci.(map[string]interface{})
		content, _ := cm["content"].(map[string]interface{})
		parts, _ := content["parts"].([]interface{})
		for _, pi := range parts {
			pm, _ := pi.(map[string]interface{})
			if txt, ok := pm["text"].(string); ok {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(txt)
			}
		}
	}
	return b.String()
}

// ===================== Helpers =====================

func extractGeminiModelFromPath(path string) string {
	// /v1beta/models/{model}:generateContent
	prefix := "/v1beta/models/"
	if !strings.HasPrefix(path, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(path, prefix)
	idx := strings.Index(rest, ":")
	if idx > 0 {
		return rest[:idx]
	}
	return rest
}

// findProviderByProtocol 按协议类型查找第一个启用的 provider
func findProviderByProtocol(protocol string) (ProviderSpec, bool) {
	preg.mu.RLock()
	defer preg.mu.RUnlock()
	for _, id := range preg.order {
		s := preg.specs[id]
		if !providerEnabled(s) {
			continue
		}
		if s.Protocol == protocol {
			return s, true
		}
	}
	return ProviderSpec{}, false
}
