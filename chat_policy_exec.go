package main

// chat_policy_exec.go —— v5.5.95 模型策略驱动的聊天执行层。
//
// 在原有 routeChatEx 决策之上加三件事：
//   1. 生成候选执行列表（同模型多 provider → legacy cloud → 可选兜底模型）；
//   2. 每次尝试套用 effectiveModelPolicy 的超时上下文，最多 1+MaxRetries 次；
//   3. 缓存/重试参数随 ChatOpts.Policy 下传到 provider 调用。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

type chatAttempt struct {
	label string
	run   func(ctx context.Context, opts ChatOpts) (ChatResult, error)
}

func providerListsModel(spec ProviderSpec, model string) bool {
	for _, m := range providerEffectiveModels(spec) {
		if m == model {
			return true
		}
	}
	return false
}

// providersForModel 返回可服务该模型的云端 provider（主 provider 必含，其他要求 ready）。
func providersForModel(model, primaryID string) []ProviderSpec {
	ensureProviderRegistry()
	var out []ProviderSpec
	seen := map[string]bool{}
	if primaryID != "" {
		if spec, ok := providerSpec(primaryID); ok {
			out = append(out, spec)
			seen[primaryID] = true
		}
	}
	for _, pid := range registryOrder() {
		if seen[pid] {
			continue
		}
		spec, ok := providerSpec(pid)
		if !ok || !providerEnabled(spec) || spec.Kind != "cloud" {
			continue
		}
		if !providerListsModel(spec, model) {
			continue
		}
		if ready, _ := providerReady(spec); !ready {
			continue
		}
		out = append(out, spec)
		seen[pid] = true
	}
	return out
}

func providerAttempt(spec ProviderSpec, model string, msgs []Message, trace string) chatAttempt {
	return chatAttempt{
		label: spec.ID,
		run: func(ctx context.Context, opts ChatOpts) (ChatResult, error) {
			content, usage, toolCalls, err := callProviderChatFull(spec, model, msgs, opts.Tenant, trace, opts)
			return ChatResult{Content: content, Backend: spec.ID, Usage: usage, ToolCalls: toolCalls}, err
		},
	}
}

// localBackendAttempt 为 bandit 选中的本地后端构造单次尝试。
func localBackendAttempt(backend, model string, msgs []Message, trace string) chatAttempt {
	b := chatBackendByName(backend)
	return chatAttempt{
		label: backend,
		run: func(ctx context.Context, opts ChatOpts) (ChatResult, error) {
			if b == nil {
				return ChatResult{Backend: backend}, fmt.Errorf("%w: %s", errUnknownProvider, backend)
			}
			target := model
			if target == "" || target == "auto" || target == "local" || target == "cloud-default" {
				if backend == "llama" {
					if running, cur := modelState(); running {
						target = cur
					} else {
						target = ""
					}
				} else {
					target = ""
				}
			}
			res, err := b.Chat(target, msgs, opts, trace)
			if res.Backend == "" {
				res.Backend = backend
			}
			return res, err
		},
	}
}

// providerAutoAttempts 为 bandit 选中的云端 provider 构造候选（含同模型其他 ready provider）。
func providerAutoAttempts(pid, model string, msgs []Message, trace string) ([]chatAttempt, string, error) {
	spec, ok := providerSpec(pid)
	if !ok {
		return nil, pid, fmt.Errorf("%w: %s", errUnknownProvider, pid)
	}
	models := providerEffectiveModels(spec)
	if len(models) == 0 {
		return nil, pid, fmt.Errorf("%w（%s）", errProviderNoModel, pid)
	}
	target := models[0]
	var attempts []chatAttempt
	for _, sp := range providersForModel(target, spec.ID) {
		sp := sp
		attempts = append(attempts, providerAttempt(sp, target, msgs, trace))
	}
	return attempts, target, nil
}

// buildChatAttempts 把一次模型路由展开成有序候选列表，不在内部发请求。
func buildChatAttempts(model string, msgs []Message, opts ChatOpts, trace string) ([]chatAttempt, string, error) {
	rt := decideChatRoute(model, liveProbe{})
	if rt.err != nil {
		return nil, rt.backend, rt.err
	}
	var attempts []chatAttempt
	if rt.provider {
		spec, ok := providerSpec(rt.backend)
		if !ok {
			return nil, rt.backend, fmt.Errorf("%w: %s", errUnknownProvider, rt.backend)
		}
		if !moduleEnabledByID("cloudModels") && spec.Kind == "cloud" {
			return nil, rt.backend, errCloudModelsOff()
		}
		for _, sp := range providersForModel(rt.target, spec.ID) {
			sp := sp
			attempts = append(attempts, providerAttempt(sp, rt.target, msgs, trace))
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
			attempts = append(attempts, providerAttempt(sp, rt.target, msgs, trace))
		}
		for _, cc := range allCloudCfgs() {
			cc := cc
			for _, mdl := range cc.Models {
				if mdl != rt.target {
					continue
				}
				mdl := mdl
				attempts = append(attempts, chatAttempt{
					label: cc.Name,
					run: func(ctx context.Context, opts ChatOpts) (ChatResult, error) {
						return callOpenAICompatibleEx(strings.TrimSuffix(cc.BaseURL, "/")+"/chat/completions", cc.APIKey, mdl, msgs, opts, trace)
					},
				})
				break
			}
		}
		if len(attempts) == 0 {
			return nil, rt.backend, fmt.Errorf("%w（%s）", errCloudModelUnconfigured, rt.target)
		}
		return attempts, rt.backend, nil
	default:
		if b := chatBackendByName(rt.backend); b != nil {
			attempts = append(attempts, chatAttempt{
				label: b.Name(),
				run: func(ctx context.Context, opts ChatOpts) (ChatResult, error) {
					res, err := b.Chat(rt.target, msgs, opts, trace)
					if res.Backend == "" {
						res.Backend = b.Name()
					}
					return res, err
				},
			})
			return attempts, rt.backend, nil
		}
		for _, cc := range allCloudCfgs() {
			cc := cc
			for _, mdl := range cc.Models {
				if mdl != rt.target {
					continue
				}
				mdl := mdl
				attempts = append(attempts, chatAttempt{
					label: "cloud",
					run: func(ctx context.Context, opts ChatOpts) (ChatResult, error) {
						return callOpenAICompatibleEx(strings.TrimSuffix(cc.BaseURL, "/")+"/chat/completions", cc.APIKey, mdl, msgs, opts, trace)
					},
				})
				break
			}
		}
		if len(attempts) > 0 {
			return attempts, rt.backend, nil
		}
		return nil, rt.backend, errNoCloudBackend
	}
}

var (
	errUnknownProvider        = errors.New("provider 不存在")
	errNoChatAttempt          = errors.New("没有可用的聊天候选")
	errProviderNoModel        = errors.New("provider 未配置模型")
	errCloudModelUnconfigured = errors.New("云端模型未配置")
	errNoCloudBackend         = errors.New("无可用云端后端")
)

// routeChatExecWithPolicy 统一执行候选回退与每次尝试超时。
func routeChatExecWithPolicy(model string, msgs []Message, opts ChatOpts, trace string, pol GatewayPolicySnapshot,
	attempts []chatAttempt, primaryBackend string, routeErr error) (ChatResult, error) {
	baseCtx := opts.reqCtx()
	maxAttempts := pol.MaxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	all := append([]chatAttempt(nil), attempts...)
	if pol.FallbackModel != "" && pol.FallbackModel != model {
		if fb, _, err := buildChatAttempts(pol.FallbackModel, msgs, opts, trace); err == nil {
			all = append(all, fb...)
		}
	}
	if len(all) == 0 {
		if routeErr != nil {
			return ChatResult{Backend: primaryBackend}, routeErr
		}
		return ChatResult{Backend: primaryBackend}, fmt.Errorf("%w: %s", errNoChatAttempt, model)
	}
	if len(all) > maxAttempts {
		all = all[:maxAttempts]
	}
	var lastRes ChatResult
	var lastErr error
	for i, at := range all {
		if baseCtx.Err() != nil {
			break
		}
		tryCtx, cancel := context.WithTimeout(baseCtx, policyTimeout(pol))
		tryOpts := opts
		tryOpts.Ctx = tryCtx
		tryOpts.Policy = pol
		start := time.Now()
		res, err := at.run(tryCtx, tryOpts)
		cancel()
		if err == nil {
			if res.Backend == "" {
				res.Backend = at.label
			}
			return res, nil
		}
		lastErr = err
		lastRes = res
		if res.Backend == "" {
			lastRes.Backend = at.label
		}
		if i == 0 && primaryBackend != "" && lastRes.Backend == primaryBackend {
			lastRes.Backend = primaryBackend
		}
		_ = start
	}
	if lastErr == nil {
		if routeErr != nil {
			lastErr = routeErr
		} else {
			lastErr = baseCtx.Err()
			if lastErr == nil {
				lastErr = errors.New("聊天请求已取消")
			}
		}
	}
	if lastRes.Backend == "" {
		lastRes.Backend = primaryBackend
	}
	return lastRes, lastErr
}

// defaultStreamTimeout 没有显式请求上下文时用于流式尝试。
func defaultStreamTimeout(pol GatewayPolicySnapshot) time.Duration {
	return policyStreamTimeout(pol)
}
