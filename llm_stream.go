package main

// llm_stream.go —— v5.5.97 真实 SSE 流式基础层。
//
// 负责：SSE 编码/刷新、出站 tripwire 增量守卫、上游 OpenAI/Anthropic/Gemini/Ollama
// 四类流式响应到 OpenAI chunk 的归一，以及 provider 流式请求构造。
// 关键约束：只有上游返回 200 后才写响应头；上游在写头前失败可回退下一候选。

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/tripwire"
)

var (
	errStreamBlocked             = errors.New("出站内容触发渗漏检测（tripwire outbound），已阻断")
	errProviderStreamUnsupported = errors.New("provider 协议不支持流式")
	errProviderDisabled          = errors.New("provider 已禁用")
	errProviderCircuitOpen       = errors.New("provider 熔断中")
	errProviderMissingKey        = errors.New("provider 未配置密钥")
	errUpstreamHTTP              = errors.New("upstream")
	errUpstreamProvider          = errors.New("上游")
)

type streamOutboundGuard struct {
	buf strings.Builder
}

func (g *streamOutboundGuard) text() string { return g.buf.String() }

func (g *streamOutboundGuard) add(s string) (bool, []tripwire.Finding) {
	if s == "" {
		return false, nil
	}
	g.buf.WriteString(s)
	// 超长流只保留最近 1MB 参与扫描，避免内存无界增长。
	if g.buf.Len() > 1<<20 {
		cur := g.buf.String()
		cur = cur[len(cur)-(1<<20):]
		g.buf.Reset()
		g.buf.WriteString(cur)
	}
	blocked, findings := scanOutbound(g.buf.String(), tripwire.SourceModelOutput)
	return blocked, findings
}

type sseStreamWriter struct {
	w       http.ResponseWriter
	flusher http.Flusher
	wrote   bool
}

func newSSEStreamWriter(w http.ResponseWriter) *sseStreamWriter {
	f, _ := w.(http.Flusher)
	return &sseStreamWriter{w: w, flusher: f}
}

func (s *sseStreamWriter) begin() {
	if s.wrote {
		return
	}
	h := s.w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	s.w.WriteHeader(http.StatusOK)
	s.wrote = true
}

func (s *sseStreamWriter) flush() {
	if s.flusher != nil {
		s.flusher.Flush()
	}
}

func (s *sseStreamWriter) writeRaw(b []byte) error {
	s.begin()
	_, err := s.w.Write(b)
	s.flush()
	return err
}

func (s *sseStreamWriter) writeData(data string) error {
	return s.writeRaw([]byte("data: " + data + "\n\n"))
}

func (s *sseStreamWriter) writeEvent(ev, data string) error {
	return s.writeRaw([]byte("event: " + ev + "\ndata: " + data + "\n\n"))
}

func sseJSON(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// readSSEData 逐事件读取 SSE（支持多行 data、注释与自定义 event）。
func readSSEData(r io.Reader, fn func(event, data string) error) error {
	br := bufio.NewReaderSize(r, 64*1024)
	event := ""
	var dataLines []string
	flush := func() error {
		if len(dataLines) == 0 {
			event = ""
			return nil
		}
		data := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		ev := event
		event = ""
		return fn(ev, data)
	}
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "":
				if ferr := flush(); ferr != nil {
					return ferr
				}
			case strings.HasPrefix(line, "event:"):
				event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				d := strings.TrimPrefix(line, "data:")
				d = strings.TrimPrefix(d, " ")
				dataLines = append(dataLines, d)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if ferr := flush(); ferr != nil {
					return ferr
				}
				return nil
			}
			return err
		}
	}
}

// ===================== 出站阻断与协议错误事件 =====================

func streamBlockResponse(sw *sseStreamWriter, w http.ResponseWriter, r *http.Request, protocol string, findings []tripwire.Finding) error {
	auditLog("TRIPIWIRE_OUTBOUND_BLOCK", userFromRequestSafe(r), fmt.Sprintf("findings=%d", len(findings)))
	if !sw.wrote {
		kernelWriteJSONStatusSafe(w, http.StatusForbidden, map[string]string{
			"error": "响应内容触发渗漏检测（tripwire outbound），已阻断",
		})
		return errStreamBlocked
	}
	msg := "响应内容触发渗漏检测（tripwire outbound），已阻断"
	switch protocol {
	case "anthropic":
		_ = sw.writeEvent("error", sseJSON(map[string]interface{}{
			"type":  "error",
			"error": map[string]string{"type": "tripwire_outbound", "message": msg},
		}))
	case "gemini":
		_ = sw.writeData(sseJSON(map[string]interface{}{
			"error": map[string]interface{}{"code": 403, "message": msg, "status": "PERMISSION_DENIED"},
		}))
	default:
		_ = sw.writeData(sseJSON(map[string]interface{}{
			"error": map[string]string{"type": "tripwire_outbound", "message": msg},
		}))
		_ = sw.writeData("[DONE]")
	}
	return errStreamBlocked
}

func streamErrorEvent(sw *sseStreamWriter, protocol, msg string) {
	if !sw.wrote {
		return
	}
	switch protocol {
	case "anthropic":
		_ = sw.writeEvent("error", sseJSON(map[string]interface{}{
			"type":  "error",
			"error": map[string]string{"type": "upstream_error", "message": msg},
		}))
	case "gemini":
		_ = sw.writeData(sseJSON(map[string]interface{}{
			"error": map[string]interface{}{"code": 502, "message": msg, "status": "UNAVAILABLE"},
		}))
	default:
		_ = sw.writeData(sseJSON(map[string]interface{}{
			"error": map[string]string{"type": "upstream_error", "message": msg},
		}))
		_ = sw.writeData("[DONE]")
	}
}

// ===================== OpenAI 流式输出 =====================

type openAIStreamEncoder struct {
	sw       *sseStreamWriter
	id       string
	model    string
	created  int64
	roleSent bool
	finished bool
}

func newOpenAIStreamEncoder(sw *sseStreamWriter, model string) *openAIStreamEncoder {
	return &openAIStreamEncoder{
		sw:      sw,
		id:      "chatcmpl-tars-" + fmt.Sprintf("%d", time.Now().UnixNano()),
		model:   model,
		created: time.Now().Unix(),
	}
}

func (e *openAIStreamEncoder) writeDelta(delta map[string]interface{}, finish string) error {
	if !e.roleSent {
		if _, ok := delta["role"]; !ok {
			delta["role"] = "assistant"
		}
		e.roleSent = true
	}
	var fr interface{}
	if finish != "" {
		fr = finish
		e.finished = true
	}
	chunk := map[string]interface{}{
		"id":      e.id,
		"object":  "chat.completion.chunk",
		"created": e.created,
		"model":   e.model,
		"choices": []map[string]interface{}{{
			"index":         0,
			"delta":         delta,
			"finish_reason": fr,
		}},
	}
	return e.sw.writeData(sseJSON(chunk))
}

func (e *openAIStreamEncoder) finish(reason string) error {
	if !e.finished {
		if err := e.writeDelta(map[string]interface{}{}, reason); err != nil {
			return err
		}
	}
	return e.sw.writeData("[DONE]")
}

// ===================== 通用流式执行入口 =====================

type streamPumpResult struct {
	content string
	usage   Usage
}

// pumpUpstreamStream 根据上游协议解析并输出；OpenAI 兼容类统一转成 OpenAI chunk。
func pumpUpstreamStream(ctx context.Context, protocol string, body io.Reader, sw *sseStreamWriter, g *streamOutboundGuard,
	w http.ResponseWriter, r *http.Request, enc *openAIStreamEncoder) (streamPumpResult, error) {
	var res streamPumpResult
	var blocked bool
	var findings []tripwire.Finding
	onText := func(txt string) error {
		if txt == "" {
			return nil
		}
		if b, f := g.add(txt); b {
			blocked, findings = true, f
			return errStreamBlocked
		}
		return enc.writeDelta(map[string]interface{}{"content": txt}, "")
	}
	var pumpErr error
	switch protocol {
	case "anthropic":
		pumpErr = pumpAnthropicSSE(body, enc, onText, &res)
	case "gemini":
		pumpErr = pumpGeminiSSE(body, enc, onText, &res)
	case "ollama":
		pumpErr = pumpOllamaNDJSON(body, enc, onText, &res)
	default:
		pumpErr = pumpOpenAISSE(body, enc, onText, &res)
	}
	if errors.Is(pumpErr, errStreamBlocked) || blocked {
		return res, streamBlockResponse(sw, w, r, "openai", findings)
	}
	if pumpErr != nil {
		return res, pumpErr
	}
	reason := "stop"
	if res.usage.TotalTokens == 0 {
		res.usage.CompletionTokens = estimateTokens(res.content)
	}
	if err := enc.finish(reason); err != nil {
		return res, err
	}
	res.content = g.text()
	_ = ctx
	return res, nil
}

func pumpOpenAISSE(body io.Reader, enc *openAIStreamEncoder, onText func(string) error, res *streamPumpResult) error {
	var sawFinish bool
	err := readSSEData(body, func(_ string, data string) error {
		data = strings.TrimSpace(data)
		if data == "" || data == "[DONE]" {
			return nil
		}
		var m map[string]interface{}
		if json.Unmarshal([]byte(data), &m) != nil {
			return nil
		}
		if u, ok := parseUsageMap(m["usage"]); ok {
			res.usage = u
		}
		choices, _ := m["choices"].([]interface{})
		if len(choices) == 0 {
			return nil
		}
		cm, _ := choices[0].(map[string]interface{})
		finish, _ := cm["finish_reason"].(string)
		deltaRaw, _ := cm["delta"].(map[string]interface{})
		if deltaRaw == nil {
			// 某些兼容后端在流里回 full message
			if msg, ok := cm["message"].(map[string]interface{}); ok {
				deltaRaw = map[string]interface{}{}
				if c, ok := msg["content"].(string); ok {
					deltaRaw["content"] = c
				}
			}
		}
		delta := map[string]interface{}{}
		if role, ok := deltaRaw["role"].(string); ok && role != "" {
			delta["role"] = role
		}
		if txt, ok := deltaRaw["content"].(string); ok && txt != "" {
			if err := onText(txt); err != nil {
				return err
			}
			delta["content"] = txt
		}
		if tcs, ok := deltaRaw["tool_calls"]; ok {
			if b, _ := json.Marshal(tcs); len(b) > 0 {
				if blocked, _ := scanOutbound(string(b), tripwire.SourceModelOutput); blocked {
					return errStreamBlocked
				}
			}
			delta["tool_calls"] = tcs
		}
		if len(delta) > 0 || finish != "" {
			if err := enc.writeDelta(delta, finish); err != nil {
				return err
			}
		}
		if finish != "" {
			sawFinish = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	_ = sawFinish
	return nil
}

func pumpAnthropicSSE(body io.Reader, enc *openAIStreamEncoder, onText func(string) error, res *streamPumpResult) error {
	finalReason := "stop"
	err := readSSEData(body, func(event, data string) error {
		data = strings.TrimSpace(data)
		if data == "" {
			return nil
		}
		var m map[string]interface{}
		if json.Unmarshal([]byte(data), &m) != nil {
			return nil
		}
		typ, _ := m["type"].(string)
		if typ == "" {
			typ = event
		}
		switch typ {
		case "message_start":
			if msg, ok := m["message"].(map[string]interface{}); ok {
				if u, ok := msg["usage"].(map[string]interface{}); ok {
					res.usage.PromptTokens = int64FromAny(u["input_tokens"])
				}
			}
		case "content_block_delta":
			if delta, ok := m["delta"].(map[string]interface{}); ok {
				if txt, ok := delta["text"].(string); ok && txt != "" {
					return onText(txt)
				}
			}
		case "message_delta":
			if delta, ok := m["delta"].(map[string]interface{}); ok {
				if sr, ok := delta["stop_reason"].(string); ok {
					finalReason = anthropicStopReason(sr)
				}
			}
			if u, ok := m["usage"].(map[string]interface{}); ok {
				res.usage.CompletionTokens = int64FromAny(u["output_tokens"])
			}
		case "error":
			msg := "上游 Anthropic 流错误"
			if e, ok := m["error"].(map[string]interface{}); ok {
				if s, ok := e["message"].(string); ok && s != "" {
					msg = s
				}
			}
			return errors.New(msg)
		}
		return nil
	})
	if err == nil {
		res.usage.TotalTokens = res.usage.PromptTokens + res.usage.CompletionTokens
		_ = enc.writeDelta(map[string]interface{}{}, finalReason)
	}
	return err
}

func anthropicStopReason(s string) string {
	switch s {
	case "end_turn", "stop_sequence", "":
		return "stop"
	case "max_tokens":
		return "length"
	case "tool_use":
		return "tool_calls"
	}
	return "stop"
}

func pumpGeminiSSE(body io.Reader, enc *openAIStreamEncoder, onText func(string) error, res *streamPumpResult) error {
	finish := "stop"
	err := readSSEData(body, func(_ string, data string) error {
		data = strings.TrimSpace(data)
		if data == "" || data == "[DONE]" {
			return nil
		}
		var m map[string]interface{}
		if json.Unmarshal([]byte(data), &m) != nil {
			return nil
		}
		if um, ok := m["usageMetadata"].(map[string]interface{}); ok {
			res.usage.PromptTokens = int64FromAny(um["promptTokenCount"])
			res.usage.CompletionTokens = int64FromAny(um["candidatesTokenCount"])
		}
		cands, _ := m["candidates"].([]interface{})
		if len(cands) == 0 {
			return nil
		}
		cm, _ := cands[0].(map[string]interface{})
		if fr, ok := cm["finishReason"].(string); ok && fr != "" {
			finish = geminiFinishReason(fr)
		}
		content, _ := cm["content"].(map[string]interface{})
		parts, _ := content["parts"].([]interface{})
		for _, pi := range parts {
			pm, _ := pi.(map[string]interface{})
			if txt, ok := pm["text"].(string); ok && txt != "" {
				if err := onText(txt); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err == nil {
		res.usage.TotalTokens = res.usage.PromptTokens + res.usage.CompletionTokens
		_ = enc.writeDelta(map[string]interface{}{}, finish)
	}
	return err
}

func geminiFinishReason(s string) string {
	switch strings.ToUpper(s) {
	case "MAX_TOKENS":
		return "length"
	case "STOP", "":
		return "stop"
	}
	return "stop"
}

func pumpOllamaNDJSON(body io.Reader, enc *openAIStreamEncoder, onText func(string) error, res *streamPumpResult) error {
	br := bufio.NewReaderSize(body, 64*1024)
	for {
		line, err := br.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			var m map[string]interface{}
			if json.Unmarshal([]byte(line), &m) == nil {
				if msg, ok := m["message"].(map[string]interface{}); ok {
					if txt, ok := msg["content"].(string); ok && txt != "" {
						if werr := onText(txt); werr != nil {
							return werr
						}
					}
				}
				if v, ok := m["prompt_eval_count"].(float64); ok {
					res.usage.PromptTokens = int64(v)
				}
				if v, ok := m["eval_count"].(float64); ok {
					res.usage.CompletionTokens = int64(v)
				}
				if done, _ := m["done"].(bool); done {
					res.usage.TotalTokens = res.usage.PromptTokens + res.usage.CompletionTokens
					_ = enc.writeDelta(map[string]interface{}{}, "stop")
					return nil
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func int64FromAny(v interface{}) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

func parseUsageMap(v interface{}) (Usage, bool) {
	m, _ := v.(map[string]interface{})
	if len(m) == 0 {
		return Usage{}, false
	}
	u := Usage{
		PromptTokens:     int64FromAny(m["prompt_tokens"]),
		CompletionTokens: int64FromAny(m["completion_tokens"]),
		TotalTokens:      int64FromAny(m["total_tokens"]),
	}
	if u.TotalTokens == 0 {
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
	}
	return u, u.TotalTokens > 0 || u.PromptTokens > 0 || u.CompletionTokens > 0
}

// ===================== Provider 流式请求 =====================

type chatStreamOutcome struct {
	wrote   bool
	content string
	usage   Usage
}

func providerRequestBody(spec ProviderSpec, model string, msgs []Message, opts ChatOpts, protocol string) ([]byte, error) {
	switch protocol {
	case "anthropic":
		raw, err := buildAnthropicBody(model, msgs)
		if err != nil {
			return nil, err
		}
		var m map[string]interface{}
		if json.Unmarshal(raw, &m) != nil {
			return nil, errors.New("构造 anthropic 请求体失败")
		}
		m["stream"] = true
		return json.Marshal(m)
	case "gemini":
		return buildGeminiBody(model, msgs)
	case "ollama":
		om := make([]map[string]string, 0, len(msgs))
		for _, m := range msgs {
			om = append(om, map[string]string{"role": m.Role, "content": m.Content})
		}
		return json.Marshal(map[string]interface{}{
			"model":    model,
			"messages": om,
			"stream":   true,
		})
	default:
		body := map[string]interface{}{
			"model":      model,
			"messages":   openAIMessages(msgs),
			"max_tokens": 2048,
			"stream":     true,
		}
		if len(opts.Tools) > 0 && string(opts.Tools) != "null" {
			body["tools"] = json.RawMessage(opts.Tools)
		}
		if len(opts.ToolChoice) > 0 && string(opts.ToolChoice) != "null" {
			body["tool_choice"] = json.RawMessage(opts.ToolChoice)
		}
		return json.Marshal(body)
	}
}

// streamProviderHTTP 发送流式上游请求，成功 200 后写 SSE。
func streamProviderHTTP(ctx context.Context, w http.ResponseWriter, r *http.Request, spec ProviderSpec, model string,
	msgs []Message, opts ChatOpts, trace string) (chatStreamOutcome, error) {
	return streamProviderHTTPWithKey(ctx, w, r, spec, model, msgs, opts, trace, "")
}

func streamProviderHTTPWithKey(ctx context.Context, w http.ResponseWriter, r *http.Request, spec ProviderSpec, model string,
	msgs []Message, opts ChatOpts, trace, keyOverride string) (chatStreamOutcome, error) {
	var out chatStreamOutcome
	protocol := spec.Protocol
	if protocol == "" {
		protocol = "openai-compat"
	}
	if protocol == "custom" {
		return out, fmt.Errorf("%w: provider %s 的 custom 协议", errProviderStreamUnsupported, spec.ID)
	}
	if spec.Kind == "cloud" {
		if !moduleEnabledByID("cloudModels") {
			return out, errCloudModelsOff()
		}
	}
	if !providerEnabled(spec) {
		return out, fmt.Errorf("%w: provider %s（config providers.%s.enabled=false）", errProviderDisabled, spec.ID, spec.ID)
	}
	if !cbAllow(spec.ID) {
		return out, fmt.Errorf("%w: provider %s（连续失败，冷却后自动恢复）", errProviderCircuitOpen, spec.ID)
	}
	key, hasKey := providerAPIKey(spec)
	if keyOverride != "" {
		key, hasKey = keyOverride, true
	}
	if spec.Kind == "cloud" && !hasKey {
		return out, fmt.Errorf("%w: provider %s（config.json providers.%s.apiKey 或环境变量 %s）", errProviderMissingKey, spec.ID, spec.ID, spec.KeyEnv)
	}
	endpoint := providerChatEndpoint(spec, model)
	if protocol == "gemini" {
		ep := providerChatEndpoint(spec, model)
		ep = strings.Replace(ep, ":generateContent", ":streamGenerateContent", 1)
		if strings.Contains(ep, ":streamGenerateContent") && !strings.Contains(ep, "alt=sse") {
			if strings.Contains(ep, "?") {
				ep += "&alt=sse"
			} else {
				ep += "?alt=sse"
			}
		}
		endpoint = ep
	}
	body, err := providerRequestBody(spec, model, msgs, opts, protocol)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	switch protocol {
	case "anthropic":
		if hasKey {
			req.Header.Set("x-api-key", key)
		}
		req.Header.Set("anthropic-version", "2023-06-01")
	case "gemini":
		if hasKey {
			req.Header.Set("x-goog-api-key", key)
		}
	default:
		if hasKey {
			req.Header.Set("Authorization", "Bearer "+key)
		}
	}
	traceHeaderForward(req, trace)
	obsStart := time.Now()
	resp, err := httpClientLong.Do(req)
	if err != nil {
		obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), 0)
		cbRecord(spec.ID, false)
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := readLLMResponse(resp.Body)
		obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), resp.StatusCode)
		cbRecord(spec.ID, false)
		return out, fmt.Errorf("%w %s: %s", errUpstreamProvider, spec.ID, upstreamErrorDetail(data))
	}
	cbRecord(spec.ID, true)
	sw := newSSEStreamWriter(w)
	enc := newOpenAIStreamEncoder(sw, model)
	guard := &streamOutboundGuard{}
	// 非 SSE 兼容响应（上游忽略 stream:true）转成单块流。
	if protocol == "openai-compat" || protocol == "" {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if ct != "" && !strings.Contains(ct, "text/event-stream") {
			data, rerr := readLLMResponse(resp.Body)
			if rerr != nil {
				obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), resp.StatusCode)
				return out, rerr
			}
			var m map[string]interface{}
			if json.Unmarshal(data, &m) == nil {
				content, usage, _ := parseOpenAIFull(data)
				var textToGuard string
				if content != "" {
					textToGuard = content
				} else {
					textToGuard = string(data)
				}
				if blocked, findings := guard.add(textToGuard); blocked {
					err = streamBlockResponse(sw, w, r, "openai", findings)
					out.wrote = sw.wrote
					obsRecordBackend(trace, spec.ID, true, time.Since(obsStart).Milliseconds(), resp.StatusCode)
					return out, err
				}
				if err = enc.writeDelta(map[string]interface{}{"content": content}, ""); err == nil {
					err = enc.finish(finishReasonFromUsage(usage))
				}
				out = chatStreamOutcome{wrote: sw.wrote, content: content, usage: usage}
				obsRecordBackend(trace, spec.ID, err == nil, time.Since(obsStart).Milliseconds(), resp.StatusCode)
				return out, err
			}
			// 非 JSON 裸文本
			text := string(data)
			if blocked, findings := guard.add(text); blocked {
				err = streamBlockResponse(sw, w, r, "openai", findings)
				out.wrote = sw.wrote
				return out, err
			}
			if err = enc.writeDelta(map[string]interface{}{"content": text}, ""); err == nil {
				err = enc.finish("stop")
			}
			out = chatStreamOutcome{wrote: sw.wrote, content: text}
			obsRecordBackend(trace, spec.ID, err == nil, time.Since(obsStart).Milliseconds(), resp.StatusCode)
			return out, err
		}
	}
	pumpProtocol := "openai"
	switch protocol {
	case "anthropic":
		pumpProtocol = "anthropic"
	case "gemini":
		pumpProtocol = "gemini"
	case "ollama":
		pumpProtocol = "ollama"
	}
	pr, perr := pumpUpstreamStream(ctx, pumpProtocol, resp.Body, sw, guard, w, r, enc)
	out = chatStreamOutcome{wrote: sw.wrote, content: pr.content, usage: pr.usage}
	if perr != nil {
		if !errors.Is(perr, errStreamBlocked) {
			streamErrorEvent(sw, "openai", perr.Error())
		}
		obsRecordBackend(trace, spec.ID, errors.Is(perr, errStreamBlocked), time.Since(obsStart).Milliseconds(), resp.StatusCode)
		return out, perr
	}
	obsRecordBackend(trace, spec.ID, true, time.Since(obsStart).Milliseconds(), resp.StatusCode)
	return out, nil
}

func finishReasonFromUsage(u Usage) string {
	_ = u
	return "stop"
}

func kernelWriteJSONStatusSafe(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
