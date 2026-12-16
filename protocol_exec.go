package main

// protocol_exec.go —— v5.5.95 /v1/messages 与 Gemini 透传统一执行层：
// 熔断（cbAllow/cbRecord）+ 观测 + 同协议多 provider 回退 + 模型策略超时/重试/兜底 +
// 非流式响应缓存 + 原生 SSE 流式透传（带出站 tripwire 扫描）。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ===================== 候选与策略 =====================

type protocolTarget struct {
	spec  ProviderSpec
	model string
}

func protocolProviderCandidates(protocol, forcedPID string) []ProviderSpec {
	ensureProviderRegistry()
	if forcedPID != "" {
		if spec, ok := providerSpec(forcedPID); ok {
			return []ProviderSpec{spec}
		}
		return nil
	}
	var ready, other []ProviderSpec
	preferred := ""
	switch protocol {
	case "anthropic":
		preferred = "anthropic"
	case "gemini":
		preferred = "google-gemini"
	}
	seen := map[string]bool{}
	add := func(spec ProviderSpec) {
		if seen[spec.ID] {
			return
		}
		seen[spec.ID] = true
		if ok, _ := providerReady(spec); ok {
			ready = append(ready, spec)
		} else {
			other = append(other, spec)
		}
	}
	if preferred != "" {
		if spec, ok := providerSpec(preferred); ok && providerEnabled(spec) && spec.Protocol == protocol {
			add(spec)
		}
	}
	for _, id := range registryOrder() {
		spec, ok := providerSpec(id)
		if !ok || !providerEnabled(spec) || spec.Protocol != protocol {
			continue
		}
		add(spec)
	}
	if len(ready) > 0 {
		return ready
	}
	if len(other) > 0 {
		return other
	}
	return nil
}

func protocolMsgsForAnthropic(req AnthropicMessageRequest) []Message {
	msgs := make([]Message, 0, len(req.Messages)+1)
	if req.System != "" {
		msgs = append(msgs, Message{Role: "system", Content: req.System})
	}
	for _, m := range req.Messages {
		msgs = append(msgs, Message{Role: m.Role, Content: m.Content})
	}
	return msgs
}

func protocolMsgsForGemini(body []byte) []Message {
	var root map[string]interface{}
	if json.Unmarshal(body, &root) != nil {
		return nil
	}
	contents, _ := root["contents"].([]interface{})
	msgs := make([]Message, 0, len(contents))
	for _, ci := range contents {
		cm, _ := ci.(map[string]interface{})
		role, _ := cm["role"].(string)
		if role == "model" || role == "assistant" {
			role = "assistant"
		} else {
			role = "user"
		}
		parts, _ := cm["parts"].([]interface{})
		var b strings.Builder
		for _, pi := range parts {
			pm, _ := pi.(map[string]interface{})
			if txt, ok := pm["text"].(string); ok {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(txt)
			}
		}
		msgs = append(msgs, Message{Role: role, Content: b.String()})
	}
	return msgs
}

func protocolHasToolsAnthropic(req AnthropicMessageRequest) bool {
	s := strings.TrimSpace(string(req.Tools))
	return s != "" && s != "null" && s != "[]"
}

func protocolHasToolsGemini(body []byte) bool {
	var root map[string]interface{}
	if json.Unmarshal(body, &root) != nil {
		return false
	}
	t, ok := root["tools"]
	if !ok || t == nil {
		return false
	}
	if arr, ok := t.([]interface{}); ok {
		return len(arr) > 0
	}
	return true
}

func protocolTargets(model string, forcedPID string, protocol string, fallback string) []protocolTarget {
	var out []protocolTarget
	seen := map[string]bool{}
	add := func(m string) {
		for _, sp := range protocolProviderCandidates(protocol, forcedPID) {
			key := sp.ID + "\x00" + m
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, protocolTarget{spec: sp, model: m})
		}
	}
	add(model)
	if fallback != "" && fallback != model {
		if forcedPID != "" {
			// 兜底模型不继承强制 provider 前缀，按同协议可用 provider 展开。
			for _, sp := range protocolProviderCandidates(protocol, "") {
				key := sp.ID + "\x00" + fallback
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, protocolTarget{spec: sp, model: fallback})
			}
		} else {
			add(fallback)
		}
	}
	return out
}

// ===================== 通用出站检查 =====================

func protocolPrepareOutbound(ctx context.Context, spec ProviderSpec) (key string, hasKey bool, err error) {
	if !providerEnabled(spec) {
		return "", false, fmt.Errorf("%w: provider %s（config providers.%s.enabled=false）", errProviderDisabled, spec.ID, spec.ID)
	}
	if !cbAllow(spec.ID) {
		return "", false, fmt.Errorf("%w: provider %s（连续失败，冷却后自动恢复）", errProviderCircuitOpen, spec.ID)
	}
	key, hasKey = providerAPIKey(spec)
	if spec.Kind == "cloud" && !hasKey {
		return "", false, fmt.Errorf("%w: provider %s（config.json providers.%s.apiKey 或环境变量 %s）", errProviderMissingKey, spec.ID, spec.ID, spec.KeyEnv)
	}
	if spec.Kind == "cloud" && !moduleEnabledByID("cloudModels") {
		return "", false, errCloudModelsOff()
	}
	_ = ctx
	return key, hasKey, nil
}

func protocolAnthropicEndpoint(spec ProviderSpec) string {
	base, _ := providerEffectiveURL(spec)
	base = strings.TrimSuffix(base, "/")
	if !strings.HasSuffix(base, "/v1") {
		base += "/v1"
	}
	return base + "/messages"
}

func protocolGeminiEndpoint(spec ProviderSpec, model string, stream bool) string {
	base, _ := providerEffectiveURL(spec)
	base = strings.TrimSuffix(base, "/")
	action := ":generateContent"
	if stream {
		action = ":streamGenerateContent?alt=sse"
	}
	return base + "/v1beta/models/" + model + action
}

func protocolSetAuth(req *http.Request, spec ProviderSpec, key string, hasKey bool) {
	endpoint := req.URL.String()
	switch spec.Protocol {
	case "anthropic":
		req.Header.Set("anthropic-version", "2023-06-01")
		if hasKey {
			req.Header.Set("x-api-key", key)
		}
	case "gemini":
		if hasKey {
			if strings.Contains(endpoint, "generativelanguage.googleapis.com") {
				q := req.URL.Query()
				q.Set("key", key)
				req.URL.RawQuery = q.Encode()
			} else {
				req.Header.Set("Authorization", "Bearer "+key)
			}
			req.Header.Set("x-goog-api-key", key)
		}
	default:
		if hasKey {
			req.Header.Set("Authorization", "Bearer "+key)
		}
	}
}

func protocolCacheLookup(tenant, protocol, model string, msgs []Message, hasTools bool, pol GatewayPolicySnapshot) ([]byte, bool) {
	if !v32RespCacheEnabled() || hasTools || !policyCacheEnabled(pol) {
		return nil, false
	}
	tk := tenant
	if tk == "" {
		tk = "-"
	}
	ck := respCacheKey(tk, "protocol-"+protocol, model, msgs)
	if v, ok := respCacheGet(ck); ok {
		return []byte(v), true
	}
	return nil, false
}

func protocolCacheStore(tenant, protocol, model string, msgs []Message, hasTools bool, pol GatewayPolicySnapshot, raw []byte) {
	if !v32RespCacheEnabled() || hasTools || !policyCacheEnabled(pol) || len(raw) == 0 {
		return
	}
	tk := tenant
	if tk == "" {
		tk = "-"
	}
	ck := respCacheKey(tk, "protocol-"+protocol, model, msgs)
	respCachePut(ck, string(raw))
}

// ===================== Anthropic 非流式执行 =====================

func anthropicBodyFor(model string, req AnthropicMessageRequest, stream bool) ([]byte, error) {
	cp := req
	cp.Model = model
	cp.Stream = stream
	return json.Marshal(cp)
}

func anthropicResponseFromRaw(raw []byte, model string) (map[string]interface{}, string, error) {
	var anthResp AnthropicMessageResponse
	if err := json.Unmarshal(raw, &anthResp); err != nil {
		var rawMap map[string]interface{}
		if json.Unmarshal(raw, &rawMap) == nil {
			return rawMap, "", nil
		}
		return nil, "", fmt.Errorf("解析 Anthropic 响应失败: %w", err)
	}
	content := ""
	for _, c := range anthResp.Content {
		if c.Type == "text" {
			content += c.Text
		}
	}
	return map[string]interface{}{
		"id":      "msg_" + fmt.Sprintf("%d", time.Now().Unix()),
		"type":    "message",
		"role":    "assistant",
		"model":   model,
		"content": content,
		"usage": map[string]interface{}{
			"input_tokens":                anthResp.Usage.InputTokens,
			"output_tokens":               anthResp.Usage.OutputTokens,
			"cache_read_input_tokens":     anthResp.Usage.CacheReadInputTokens,
			"cache_creation_input_tokens": anthResp.Usage.CacheCreationInputTokens,
		},
		"stop_reason": anthResp.StopReason,
	}, content, nil
}

func anthropicProtocolAttempt(ctx context.Context, spec ProviderSpec, model string, req AnthropicMessageRequest,
	msgs []Message, tenant string, pol GatewayPolicySnapshot, trace string, hasTools bool) (map[string]interface{}, string, string, error) {
	if raw, ok := protocolCacheLookup(tenant, "anthropic", model, msgs, hasTools, pol); ok {
		m, txt, err := anthropicResponseFromRaw(raw, model)
		return m, txt, spec.ID, err
	}
	key, hasKey, err := protocolPrepareOutbound(ctx, spec)
	if err != nil {
		return nil, "", spec.ID, err
	}
	body, err := anthropicBodyFor(model, req, false)
	if err != nil {
		return nil, "", spec.ID, err
	}
	endpoint := protocolAnthropicEndpoint(spec)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		cbRecord(spec.ID, false)
		return nil, "", spec.ID, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	protocolSetAuth(hreq, spec, key, hasKey)
	traceHeaderForward(hreq, trace)
	obsStart := time.Now()
	resp, err := httpClientLong.Do(hreq)
	if err != nil {
		obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), 0)
		cbRecord(spec.ID, false)
		return nil, "", spec.ID, err
	}
	defer resp.Body.Close()
	raw, readErr := readLLMResponse(resp.Body)
	statusOK := resp.StatusCode == http.StatusOK && readErr == nil
	obsRecordBackend(trace, spec.ID, statusOK, time.Since(obsStart).Milliseconds(), resp.StatusCode)
	cbRecord(spec.ID, statusOK)
	if readErr != nil {
		return nil, "", spec.ID, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", spec.ID, fmt.Errorf("%w %d: %s", errUpstreamHTTP, resp.StatusCode, upstreamErrorDetail(raw))
	}
	protocolCacheStore(tenant, "anthropic", model, msgs, hasTools, pol, raw)
	m, txt, perr := anthropicResponseFromRaw(raw, model)
	if perr != nil {
		return nil, "", spec.ID, perr
	}
	return m, txt, spec.ID, nil
}

// executeAnthropicProtocol 统一熔断/缓存/重试/兜底执行。
func executeAnthropicProtocol(ctx context.Context, req AnthropicMessageRequest, forcedPID, tenant, trace string) (map[string]interface{}, string, string, error) {
	msgs := protocolMsgsForAnthropic(req)
	pol := effectiveModelPolicy(req.Model, msgs)
	targets := protocolTargets(req.Model, forcedPID, "anthropic", pol.FallbackModel)
	if len(targets) == 0 {
		return nil, "", "", errors.New("Anthropic provider not configured")
	}
	maxAttempts := pol.MaxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if len(targets) > maxAttempts {
		targets = targets[:maxAttempts]
	}
	hasTools := protocolHasToolsAnthropic(req)
	var lastErr error
	lastBackend := targets[0].spec.ID
	for _, t := range targets {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		tryCtx, cancel := context.WithTimeout(ctx, policyTimeout(pol))
		m, txt, backend, err := anthropicProtocolAttempt(tryCtx, t.spec, t.model, req, msgs, tenant, pol, trace, hasTools)
		cancel()
		if backend != "" {
			lastBackend = backend
		}
		if err == nil {
			return m, txt, backend, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("Anthropic 协议请求失败")
	}
	return nil, "", lastBackend, lastErr
}

// ===================== Gemini 非流式执行 =====================

func geminiResponseFromRaw(raw []byte) (map[string]interface{}, string) {
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return map[string]interface{}{"raw": string(raw)}, ""
	}
	return m, geminiResponseText(m)
}

func geminiProtocolAttempt(ctx context.Context, spec ProviderSpec, model string, bodyBytes []byte,
	msgs []Message, tenant string, pol GatewayPolicySnapshot, trace string, hasTools bool) (map[string]interface{}, string, string, error) {
	if raw, ok := protocolCacheLookup(tenant, "gemini", model, msgs, hasTools, pol); ok {
		m, txt := geminiResponseFromRaw(raw)
		return m, txt, spec.ID, nil
	}
	key, hasKey, err := protocolPrepareOutbound(ctx, spec)
	if err != nil {
		return nil, "", spec.ID, err
	}
	endpoint := protocolGeminiEndpoint(spec, model, false)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		cbRecord(spec.ID, false)
		return nil, "", spec.ID, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	protocolSetAuth(hreq, spec, key, hasKey)
	traceHeaderForward(hreq, trace)
	obsStart := time.Now()
	resp, err := httpClientLong.Do(hreq)
	if err != nil {
		obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), 0)
		cbRecord(spec.ID, false)
		return nil, "", spec.ID, err
	}
	defer resp.Body.Close()
	raw, readErr := readLLMResponse(resp.Body)
	statusOK := resp.StatusCode == http.StatusOK && readErr == nil
	obsRecordBackend(trace, spec.ID, statusOK, time.Since(obsStart).Milliseconds(), resp.StatusCode)
	cbRecord(spec.ID, statusOK)
	if readErr != nil {
		return nil, "", spec.ID, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", spec.ID, fmt.Errorf("%w %d: %s", errUpstreamHTTP, resp.StatusCode, upstreamErrorDetail(raw))
	}
	protocolCacheStore(tenant, "gemini", model, msgs, hasTools, pol, raw)
	m, txt := geminiResponseFromRaw(raw)
	return m, txt, spec.ID, nil
}

func executeGeminiProtocol(ctx context.Context, model, forcedPID string, bodyBytes []byte, tenant, trace string) (map[string]interface{}, string, string, error) {
	msgs := protocolMsgsForGemini(bodyBytes)
	pol := effectiveModelPolicy(model, msgs)
	targets := protocolTargets(model, forcedPID, "gemini", pol.FallbackModel)
	if len(targets) == 0 {
		return nil, "", "", errors.New("Gemini provider not configured")
	}
	maxAttempts := pol.MaxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if len(targets) > maxAttempts {
		targets = targets[:maxAttempts]
	}
	hasTools := protocolHasToolsGemini(bodyBytes)
	var lastErr error
	lastBackend := targets[0].spec.ID
	for _, t := range targets {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		tryCtx, cancel := context.WithTimeout(ctx, policyTimeout(pol))
		m, txt, backend, err := geminiProtocolAttempt(tryCtx, t.spec, t.model, bodyBytes, msgs, tenant, pol, trace, hasTools)
		cancel()
		if backend != "" {
			lastBackend = backend
		}
		if err == nil {
			return m, txt, backend, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("Gemini 协议请求失败")
	}
	return nil, "", lastBackend, lastErr
}

// ===================== 原生 SSE 流式（Anthropic / Gemini） =====================

func streamAnthropicSSE(ctx context.Context, spec ProviderSpec, model string, req AnthropicMessageRequest,
	w http.ResponseWriter, r *http.Request, trace string) (chatStreamOutcome, error) {
	var out chatStreamOutcome
	key, hasKey, err := protocolPrepareOutbound(ctx, spec)
	if err != nil {
		return out, err
	}
	body, err := anthropicBodyFor(model, req, true)
	if err != nil {
		return out, err
	}
	endpoint := protocolAnthropicEndpoint(spec)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("Accept", "text/event-stream")
	protocolSetAuth(hreq, spec, key, hasKey)
	traceHeaderForward(hreq, trace)
	obsStart := time.Now()
	resp, err := httpClientLong.Do(hreq)
	if err != nil {
		obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), 0)
		cbRecord(spec.ID, false)
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := readLLMResponse(resp.Body)
		obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), resp.StatusCode)
		cbRecord(spec.ID, false)
		return out, fmt.Errorf("%w %d: %s", errUpstreamHTTP, resp.StatusCode, upstreamErrorDetail(raw))
	}
	cbRecord(spec.ID, true)
	sw := newSSEStreamWriter(w)
	guard := &streamOutboundGuard{}
	var usage Usage
	upstreamErr := readSSEData(resp.Body, func(ev, data string) error {
		var m map[string]interface{}
		_ = json.Unmarshal([]byte(data), &m)
		typ, _ := m["type"].(string)
		if typ == "" {
			typ = ev
		}
		switch typ {
		case "content_block_delta":
			if delta, ok := m["delta"].(map[string]interface{}); ok {
				if txt, ok := delta["text"].(string); ok && txt != "" {
					if blocked, findings := guard.add(txt); blocked {
						return streamBlockResponse(sw, w, r, "anthropic", findings)
					}
				}
			}
		case "message_start":
			if msg, ok := m["message"].(map[string]interface{}); ok {
				if u, ok := msg["usage"].(map[string]interface{}); ok {
					usage.PromptTokens = int64FromAny(u["input_tokens"])
				}
			}
		case "message_delta":
			if u, ok := m["usage"].(map[string]interface{}); ok {
				usage.CompletionTokens = int64FromAny(u["output_tokens"])
			}
		case "error":
			// 上游自身流错误：原样转发，结束。
			if ev == "" {
				_ = sw.writeData(data)
			} else {
				_ = sw.writeEvent(ev, data)
			}
			return nil
		}
		if ev == "" {
			return sw.writeData(data)
		}
		return sw.writeEvent(ev, data)
	})
	out = chatStreamOutcome{wrote: sw.wrote, content: guard.text(), usage: usage}
	if upstreamErr != nil {
		if !errors.Is(upstreamErr, errStreamBlocked) {
			streamErrorEvent(sw, "anthropic", upstreamErr.Error())
		}
		obsRecordBackend(trace, spec.ID, errors.Is(upstreamErr, errStreamBlocked), time.Since(obsStart).Milliseconds(), resp.StatusCode)
		return out, upstreamErr
	}
	obsRecordBackend(trace, spec.ID, true, time.Since(obsStart).Milliseconds(), resp.StatusCode)
	return out, nil
}

// executeAnthropicStream 统一候选回退（写头前失败才切换下一候选）。
func executeAnthropicStream(ctx context.Context, w http.ResponseWriter, r *http.Request, req AnthropicMessageRequest, forcedPID, tenant, trace string) (chatStreamOutcome, error) {
	msgs := protocolMsgsForAnthropic(req)
	pol := effectiveModelPolicy(req.Model, msgs)
	targets := protocolTargets(req.Model, forcedPID, "anthropic", pol.FallbackModel)
	if len(targets) == 0 {
		return chatStreamOutcome{}, errors.New("Anthropic provider not configured")
	}
	maxAttempts := pol.MaxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if len(targets) > maxAttempts {
		targets = targets[:maxAttempts]
	}
	var lastErr error
	var lastOut chatStreamOutcome
	_ = tenant
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		tryCtx, cancel := context.WithTimeout(ctx, policyStreamTimeout(pol))
		out, err := streamAnthropicSSE(tryCtx, t.spec, t.model, req, w, r, trace)
		cancel()
		if err == nil {
			return out, nil
		}
		lastOut, lastErr = out, err
		if out.wrote || errors.Is(err, errStreamBlocked) || ctx.Err() != nil {
			return out, err
		}
	}
	if lastErr == nil {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
		} else {
			lastErr = errors.New("Anthropic 流式请求失败")
		}
	}
	return lastOut, lastErr
}

func streamGeminiSSE(ctx context.Context, spec ProviderSpec, model string, bodyBytes []byte,
	w http.ResponseWriter, r *http.Request, trace string) (chatStreamOutcome, error) {
	var out chatStreamOutcome
	key, hasKey, err := protocolPrepareOutbound(ctx, spec)
	if err != nil {
		return out, err
	}
	endpoint := protocolGeminiEndpoint(spec, model, true)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return out, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("Accept", "text/event-stream")
	protocolSetAuth(hreq, spec, key, hasKey)
	traceHeaderForward(hreq, trace)
	obsStart := time.Now()
	resp, err := httpClientLong.Do(hreq)
	if err != nil {
		obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), 0)
		cbRecord(spec.ID, false)
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := readLLMResponse(resp.Body)
		obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), resp.StatusCode)
		cbRecord(spec.ID, false)
		return out, fmt.Errorf("%w %d: %s", errUpstreamHTTP, resp.StatusCode, upstreamErrorDetail(raw))
	}
	cbRecord(spec.ID, true)
	sw := newSSEStreamWriter(w)
	guard := &streamOutboundGuard{}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	var upstreamErr error
	if ct != "" && !strings.Contains(ct, "text/event-stream") {
		raw, rerr := readLLMResponse(resp.Body)
		if rerr != nil {
			upstreamErr = rerr
		} else {
			var items []interface{}
			if err := json.Unmarshal(raw, &items); err == nil {
				for _, it := range items {
					b, _ := json.Marshal(it)
					m, _ := it.(map[string]interface{})
					txt := geminiResponseText(m)
					if blocked, findings := guard.add(txt); blocked {
						upstreamErr = streamBlockResponse(sw, w, r, "gemini", findings)
						break
					}
					if werr := sw.writeData(string(b)); werr != nil {
						upstreamErr = werr
						break
					}
				}
			} else {
				m, txt := geminiResponseFromRaw(raw)
				if blocked, findings := guard.add(txt); blocked {
					upstreamErr = streamBlockResponse(sw, w, r, "gemini", findings)
				} else {
					upstreamErr = sw.writeData(sseJSON(m))
				}
			}
		}
	} else {
		upstreamErr = readSSEData(resp.Body, func(ev, data string) error {
			var m map[string]interface{}
			_ = json.Unmarshal([]byte(data), &m)
			txt := geminiResponseText(m)
			if blocked, findings := guard.add(txt); blocked {
				return streamBlockResponse(sw, w, r, "gemini", findings)
			}
			if ev == "" {
				return sw.writeData(data)
			}
			return sw.writeEvent(ev, data)
		})
	}
	out = chatStreamOutcome{wrote: sw.wrote, content: guard.text()}
	if upstreamErr != nil {
		if !errors.Is(upstreamErr, errStreamBlocked) {
			streamErrorEvent(sw, "gemini", upstreamErr.Error())
		}
		obsRecordBackend(trace, spec.ID, errors.Is(upstreamErr, errStreamBlocked), time.Since(obsStart).Milliseconds(), resp.StatusCode)
		return out, upstreamErr
	}
	obsRecordBackend(trace, spec.ID, true, time.Since(obsStart).Milliseconds(), resp.StatusCode)
	return out, nil
}

func executeGeminiStream(ctx context.Context, w http.ResponseWriter, r *http.Request, model, forcedPID string, bodyBytes []byte, tenant, trace string) (chatStreamOutcome, error) {
	msgs := protocolMsgsForGemini(bodyBytes)
	pol := effectiveModelPolicy(model, msgs)
	targets := protocolTargets(model, forcedPID, "gemini", pol.FallbackModel)
	if len(targets) == 0 {
		return chatStreamOutcome{}, errors.New("Gemini provider not configured")
	}
	maxAttempts := pol.MaxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if len(targets) > maxAttempts {
		targets = targets[:maxAttempts]
	}
	var lastErr error
	var lastOut chatStreamOutcome
	_ = tenant
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		tryCtx, cancel := context.WithTimeout(ctx, policyStreamTimeout(pol))
		out, err := streamGeminiSSE(tryCtx, t.spec, t.model, bodyBytes, w, r, trace)
		cancel()
		if err == nil {
			return out, nil
		}
		lastOut, lastErr = out, err
		if out.wrote || errors.Is(err, errStreamBlocked) || ctx.Err() != nil {
			return out, err
		}
	}
	if lastErr == nil {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
		} else {
			lastErr = errors.New("Gemini 流式请求失败")
		}
	}
	return lastOut, lastErr
}

// 确保 io 仍被引用（readSSEData 支持流中途 EOF）。
var _ = io.EOF
