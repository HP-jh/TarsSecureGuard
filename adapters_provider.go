package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// callProviderChat 经注册表调用一个 provider（v3.3.0：包装 Full 版，无 tools 路径）。
func callProviderChat(spec ProviderSpec, model string, msgs []Message, tenant, trace string) (string, error) {
	content, _, _, err := callProviderChatFull(spec, model, msgs, tenant, trace, ChatOpts{})
	return content, err
}

// callProviderChatFull v3.3.0：经注册表调用一个 provider 的富路径——
// 熔断检查 → 响应缓存 → 协议适配（含 custom 模板协议）→ 共享连接池出站 →
// 响应归一（内容 + usage + tool_calls）→ 熔断记录 → 缓存回填。
// tenant 为空串时（如 handleUrgent 等无身份路径）用 "-" 占位。
func callProviderChatFull(spec ProviderSpec, model string, msgs []Message, tenant, trace string, opts ChatOpts) (content string, usage Usage, toolCalls []ToolCall, err error) {
	if !providerEnabled(spec) {
		return "", usage, nil, fmt.Errorf("provider %s 已禁用（config providers.%s.enabled=false）", spec.ID, spec.ID)
	}
	if !cbAllow(spec.ID) {
		return "", usage, nil, fmt.Errorf("provider %s 熔断中（连续失败，冷却后自动恢复；详见 /api/admin/v32/providers）", spec.ID)
	}
	key, hasKey := providerAPIKey(spec)
	if spec.Kind == "cloud" && !hasKey {
		return "", usage, nil, fmt.Errorf("provider %s 未配置密钥（config.json providers.%s.apiKey 或环境变量 %s）", spec.ID, spec.ID, spec.KeyEnv)
	}

	// v3.3.0：custom 协议必须带模板定义
	if spec.Protocol == "custom" && spec.Custom == nil {
		return "", usage, nil, fmt.Errorf("provider %s 声明 custom 协议但缺少 custom 模板定义", spec.ID)
	}

	// 响应缓存命中 → 直接返回（不再出站）；tools 请求不进缓存（结果含函数调用，
	// 缓存整段文本会丢 tool_calls 语义）
	tenantKey := tenant
	if tenantKey == "" {
		tenantKey = "-"
	}
	ck := respCacheKey(tenantKey, spec.ID, model, msgs)
	if len(opts.Tools) > 0 {
		ck += ":tools"
	}
	cacheable := v32RespCacheEnabled() && len(opts.Tools) == 0 && policyCacheEnabled(opts.Policy)
	if cacheable {
		if v, ok := respCacheGet(ck); ok {
			return v, usage, nil, nil
		}
	}

	if spec.Protocol == "custom" {
		content, usage, err = callCustomProvider(spec, model, msgs, key, trace, opts.reqCtx())
		if err != nil {
			cbRecord(spec.ID, false)
			return "", usage, nil, err
		}
		if cacheable {
			respCachePut(ck, content)
		}
		return content, usage, nil, nil
	}

	body, err := buildRequestBody(spec.Protocol, model, msgs, opts)
	if err != nil {
		cbRecord(spec.ID, false)
		return "", usage, nil, err
	}
	endpoint := providerChatEndpoint(spec, model)
	req, err := http.NewRequestWithContext(opts.reqCtx(), http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		cbRecord(spec.ID, false)
		return "", usage, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	switch spec.Protocol {
	case "anthropic":
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
	case "gemini":
		req.Header.Set("x-goog-api-key", key)
	default:
		if hasKey {
			req.Header.Set("Authorization", "Bearer "+key)
		}
	}
	traceHeaderForward(req, trace)

	obsStart := time.Now()
	resp, err := httpClientLong.Do(req)
	backendLabel := spec.ID
	if err != nil {
		obsRecordBackend(trace, backendLabel, false, time.Since(obsStart).Milliseconds(), 0)
		cbRecord(spec.ID, false)
		return "", usage, nil, err
	}
	defer resp.Body.Close()
	data, readErr := readLLMResponse(resp.Body)
	ok := resp.StatusCode == 200 && readErr == nil
	obsRecordBackend(trace, backendLabel, ok, time.Since(obsStart).Milliseconds(), resp.StatusCode)
	cbRecord(spec.ID, ok)
	if readErr != nil {
		return "", usage, nil, readErr
	}
	if resp.StatusCode != 200 {
		return "", usage, nil, fmt.Errorf("上游 %s: %s", spec.ID, upstreamErrorDetail(data))
	}

	switch spec.Protocol {
	case "anthropic":
		if c, okp := parseAnthropicContent(data); okp {
			content = c
		} else {
			content = string(data)
		}
		usage = parseAnthropicUsage(data)
	case "gemini":
		if c, okp := parseGeminiContent(data); okp {
			content = c
		} else {
			content = string(data)
		}
		usage = parseGeminiUsage(data)
	default:
		var tcs []ToolCall
		content, usage, tcs = parseOpenAIFull(data)
		// 无结构化结果时 parseOpenAIFull 会把整包当文本；usage 全 0 时不误报
		toolCalls = tcs
	}
	if cacheable {
		respCachePut(ck, content)
	}
	return content, usage, toolCalls, nil
}

// callCustomProvider v3.3.0：custom 协议出站——任意 HTTP 后端模板化接入。
// 模板占位符（值替换，非注入执行）：
//
//	{{.Key}} {{.Model}} {{.System}} {{.User}} {{.Prompt}}={{.User}}
//	{{.MessagesJSON}}  消息数组 [{role,content}] 的 JSON 串
//
// headers 值同样支持占位符展开（典型：Authorization: Bearer {{.Key}}）。
func callCustomProvider(spec ProviderSpec, model string, msgs []Message, key, trace string, ctx context.Context) (string, Usage, error) {
	c := spec.Custom
	method := strings.ToUpper(strings.TrimSpace(c.Method))
	if method == "" {
		method = http.MethodPost
	}
	// 汇总模板上下文
	var system, user string
	for _, m := range msgs {
		if m.Role == "system" {
			system += m.Content + "\n"
		}
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "user" {
			user = msgs[i].Content
			break
		}
	}
	msgsJSON, _ := json.Marshal(msgs)
	ctxVals := map[string]string{
		"Key":          key,
		"Model":        model,
		"System":       strings.TrimSuffix(system, "\n"),
		"User":         user,
		"Prompt":       user,
		"MessagesJSON": string(msgsJSON),
		"Trace":        trace,
	}
	bodyBytes, err := buildCustomBody(c.Body, ctxVals)
	if err != nil {
		return "", Usage{}, err
	}
	base, _ := providerEffectiveURL(spec)
	endpoint := strings.TrimSuffix(base, "/") + c.Path
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", Usage{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.Headers {
		req.Header.Set(k, expandTemplate(v, ctxVals))
	}
	traceHeaderForward(req, trace)
	obsStart := time.Now()
	resp, err := httpClientLong.Do(req)
	if err != nil {
		obsRecordBackend(trace, spec.ID, false, time.Since(obsStart).Milliseconds(), 0)
		return "", Usage{}, err
	}
	defer resp.Body.Close()
	data, readErr := readLLMResponse(resp.Body)
	ok := resp.StatusCode == 200 && readErr == nil
	obsRecordBackend(trace, spec.ID, ok, time.Since(obsStart).Milliseconds(), resp.StatusCode)
	if readErr != nil {
		return "", Usage{}, readErr
	}
	if !ok {
		return "", Usage{}, fmt.Errorf("上游 %s: %s", spec.ID, upstreamErrorDetail(data))
	}
	content, ok := extractJSONPath(data, c.ResponsePath)
	if !ok {
		return "", Usage{}, fmt.Errorf("provider %s：responsePath %q 未命中响应结构", spec.ID, c.ResponsePath)
	}
	return content, Usage{}, nil
}

// buildCustomBody 递归展开模板值（map / slice / string 均支持）
func buildCustomBody(tpl interface{}, vals map[string]string) ([]byte, error) {
	expanded := expandValue(tpl, vals)
	return json.Marshal(expanded)
}

func expandValue(v interface{}, vals map[string]string) interface{} {
	switch t := v.(type) {
	case string:
		return expandTemplate(t, vals)
	case map[string]interface{}:
		out := map[string]interface{}{}
		for k, vv := range t {
			out[k] = expandValue(vv, vals)
		}
		return out
	case []interface{}:
		out := make([]interface{}, 0, len(t))
		for _, vv := range t {
			out = append(out, expandValue(vv, vals))
		}
		return out
	default:
		return v
	}
}

func expandTemplate(s string, vals map[string]string) string {
	for k, v := range vals {
		s = strings.ReplaceAll(s, "{{."+k+"}}", v)
	}
	return s
}
