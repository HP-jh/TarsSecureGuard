package main

// chat_stream_exec.go —— v5.5.96 聊天入口真实 SSE 执行与候选回退。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type chatStreamAttempt struct {
	label string
	run   func(ctx context.Context, w http.ResponseWriter, r *http.Request, opts ChatOpts) (chatStreamOutcome, error)
}

func streamProviderAttempt(spec ProviderSpec, model string, msgs []Message, trace string) chatStreamAttempt {
	return chatStreamAttempt{
		label: spec.ID,
		run: func(ctx context.Context, w http.ResponseWriter, r *http.Request, opts ChatOpts) (chatStreamOutcome, error) {
			return streamProviderHTTP(ctx, w, r, spec, model, msgs, opts, trace)
		},
	}
}

func localStreamAttempt(backend, target string, msgs []Message, trace string) chatStreamAttempt {
	return chatStreamAttempt{
		label: backend,
		run: func(ctx context.Context, w http.ResponseWriter, r *http.Request, opts ChatOpts) (chatStreamOutcome, error) {
			if !moduleEnabledByID("localModels") {
				return chatStreamOutcome{}, errLocalModelsOff()
			}
			spec := ProviderSpec{ID: "local-" + backend, Kind: "local", Protocol: "openai-compat"}
			switch backend {
			case "llama":
				if running, _ := modelState(); !running {
					if err := startLocalModel(target); err != nil {
						return chatStreamOutcome{}, err
					}
				}
				ep, err := directChatEndpoint()
				if err != nil {
					return chatStreamOutcome{}, err
				}
				spec.BaseURL, spec.ChatPath = ep, ""
			case "lmstudio":
				spec.BaseURL, spec.ChatPath = lmStudioBase+"/v1/chat/completions", ""
			case "ollama":
				spec.Protocol = "ollama"
				spec.BaseURL, spec.ChatPath = ollamaBase, "/api/chat"
			default:
				return chatStreamOutcome{}, fmt.Errorf("%w: %s", errUnknownProvider, backend)
			}
			return streamProviderHTTPWithKey(ctx, w, r, spec, target, msgs, opts, trace, "")
		},
	}
}

func legacyCloudStreamAttempt(cc CloudCfg, model string, msgs []Message, trace string) chatStreamAttempt {
	return chatStreamAttempt{
		label: "cloud",
		run: func(ctx context.Context, w http.ResponseWriter, r *http.Request, opts ChatOpts) (chatStreamOutcome, error) {
			spec := ProviderSpec{
				ID:       "legacy-" + cc.Name,
				Kind:     "cloud",
				Protocol: "openai-compat",
				BaseURL:  strings.TrimSuffix(cc.BaseURL, "/"),
				ChatPath: "/chat/completions",
				Models:   cc.Models,
			}
			return streamProviderHTTPWithKey(ctx, w, r, spec, model, msgs, opts, trace, cc.APIKey)
		},
	}
}

func buildChatStreamAttempts(model string, msgs []Message, opts ChatOpts, trace string) ([]chatStreamAttempt, string, error) {
	rt := decideChatRoute(model, liveProbe{})
	if rt.err != nil {
		return nil, rt.backend, rt.err
	}
	var attempts []chatStreamAttempt
	if rt.provider {
		spec, ok := providerSpec(rt.backend)
		if !ok {
			return nil, rt.backend, fmt.Errorf("%w: %s", errUnknownProvider, rt.backend)
		}
		for _, sp := range providersForModel(rt.target, spec.ID) {
			sp := sp
			attempts = append(attempts, streamProviderAttempt(sp, rt.target, msgs, trace))
		}
		return attempts, rt.backend, nil
	}
	switch rt.backend {
	case "cloud":
		if !moduleEnabledByID("cloudModels") {
			return nil, rt.backend, errCloudModelsOff()
		}
		primaryID := ""
		if spec, ok := findCloudProviderByModel(rt.target); ok {
			primaryID = spec.ID
		}
		for _, sp := range providersForModel(rt.target, primaryID) {
			sp := sp
			attempts = append(attempts, streamProviderAttempt(sp, rt.target, msgs, trace))
		}
		for _, cc := range allCloudCfgs() {
			for _, mdl := range cc.Models {
				if mdl == rt.target {
					attempts = append(attempts, legacyCloudStreamAttempt(cc, rt.target, msgs, trace))
					break
				}
			}
		}
		if len(attempts) == 0 {
			return nil, rt.backend, fmt.Errorf("%w（%s）", errCloudModelUnconfigured, rt.target)
		}
		return attempts, rt.backend, nil
	default:
		if chatBackendByName(rt.backend) != nil && rt.backend != "cloud" {
			attempts = append(attempts, localStreamAttempt(rt.backend, rt.target, msgs, trace))
			return attempts, rt.backend, nil
		}
		for _, cc := range allCloudCfgs() {
			for _, mdl := range cc.Models {
				if mdl == rt.target {
					attempts = append(attempts, legacyCloudStreamAttempt(cc, rt.target, msgs, trace))
					break
				}
			}
		}
		if len(attempts) > 0 {
			return attempts, rt.backend, nil
		}
		return nil, rt.backend, errNoCloudBackend
	}
}

// routeChatStreamOpenAI 按模型策略尝试流式候选；只在上游成功写出前才回退。
func routeChatStreamOpenAI(w http.ResponseWriter, r *http.Request, requestModel string, msgs []Message, opts ChatOpts, trace string) (chatStreamOutcome, error) {
	model, _, _ := expandModelAlias(requestModel)
	pol := effectiveModelPolicy(model, msgs)
	attempts, primary, routeErr := buildChatStreamAttempts(model, msgs, opts, trace)
	if pol.FallbackModel != "" && pol.FallbackModel != model {
		if fb, _, err := buildChatStreamAttempts(pol.FallbackModel, msgs, opts, trace); err == nil {
			attempts = append(attempts, fb...)
		}
	}
	maxAttempts := pol.MaxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if len(attempts) > maxAttempts {
		attempts = attempts[:maxAttempts]
	}
	if len(attempts) == 0 {
		if routeErr != nil {
			return chatStreamOutcome{}, routeErr
		}
		return chatStreamOutcome{}, fmt.Errorf("%w: %s", errNoChatAttempt, model)
	}
	baseCtx := opts.reqCtx()
	var lastErr error
	var lastOut chatStreamOutcome
	start := time.Now()
	for i, at := range attempts {
		if baseCtx.Err() != nil {
			break
		}
		ctx, cancel := context.WithTimeout(baseCtx, policyStreamTimeout(pol))
		aopts := opts
		aopts.Ctx = ctx
		aopts.Policy = pol
		out, err := at.run(ctx, w, r, aopts)
		cancel()
		if err == nil {
			_ = i
			_ = start
			_ = primary
			return out, nil
		}
		lastOut, lastErr = out, err
		if out.wrote || errors.Is(err, errStreamBlocked) || baseCtx.Err() != nil {
			return out, err
		}
	}
	if lastErr == nil {
		if routeErr != nil {
			lastErr = routeErr
		} else if baseCtx.Err() != nil {
			lastErr = baseCtx.Err()
		} else {
			lastErr = errors.New("流式请求失败")
		}
	}
	return lastOut, lastErr
}
