package main

// chatroute.go v4.3.2：出站聊天路由的「探测 → 决策 → 执行」分层。
//
// 改造前：routeChatEx 一个函数里混着三层，每层都直接摸包级全局
// （modelState / lmsReachable / findGGUFFile / moduleEnabledByID），
// 结果是任何一条分支都无法单独测试——500 个测试函数里没有一条覆盖路由决策。
//
// 改造后：
//   - chatRouteProbe：探测能力接口。生产实现 liveProbe 读全局，测试注入假值。
//   - decideChatRoute：纯决策函数。给定模型名 + 探测结果，返回确定的路由，
//     不碰任何全局态 → 可表驱动穷举分支。
//   - ChatBackend：执行层接口。每个后端口一个实现 → 可 mock、可替换、可观测。
//
// 兼容性承诺：外层行为（选哪个后端、错误文案、返回的 ChatResult.Backend）
// 与改造前逐字一致，差异只在「代码形状」。

import (
	"fmt"
	"strings"
)

// ===================== 探测层 =====================

// chatRouteProbe 路由决策所需的运行时探测能力。
// 抽出这层的意义：决策逻辑从此不依赖全局，能被穷举测试。
type chatRouteProbe interface {
	LocalModelState() (running bool, current string)
	LMSReachable() bool
	OllamaReachable() bool
	GGUFExists(model string) bool
	IsCloudModel(model string) bool
	SplitProviderModel(model string) (pid, rest string, ok bool)
}

// liveProbe 生产实现：转调既有全局函数，行为与改造前一致
type liveProbe struct{}

func (liveProbe) LocalModelState() (bool, string) { return modelState() }
func (liveProbe) LMSReachable() bool              { return lmsReachable() }
func (liveProbe) OllamaReachable() bool           { return ollamaReachable() }
func (liveProbe) GGUFExists(m string) bool        { return findGGUFFile(m) != "" }
func (liveProbe) IsCloudModel(m string) bool      { return isCloudModel(m) }
func (liveProbe) SplitProviderModel(m string) (string, string, bool) {
	return splitProviderModel(m)
}

// ===================== 决策层 =====================

// chatRoute 一次路由决策的结果
type chatRoute struct {
	backend  string // llama | lmstudio | ollama | cloud | <providerID>
	target   string // 传给后端的具体模型名（lmstudio/ollama 可为空）
	provider bool   // true = 走 provider 注册表直连（backend 是 providerID）
	err      error  // 决策失败原因（此时 backend 仅用于错误标签）
}

// decideChatRoute 纯决策：与全局态无关，输入探测结果，输出路由。
// 分支顺序、优先级、错误文案与改造前的 routeChatEx 完全一致。
func decideChatRoute(model string, p chatRouteProbe) chatRoute {
	res := chatRoute{backend: "llama", target: model}

	switch {
	case strings.HasPrefix(model, "lmstudio/"):
		res.backend = "lmstudio"
		res.target = strings.TrimPrefix(model, "lmstudio/")

	case strings.HasPrefix(model, "ollama/"):
		res.backend = "ollama"
		res.target = strings.TrimPrefix(model, "ollama/")

	case model == "" || model == "auto" || model == "local" || model == "cloud-default":
		// 未指定模型：优先已运行本地模型，其次 LM Studio / Ollama
		switch running, cur := p.LocalModelState(); {
		case running:
			res.backend, res.target = "llama", cur
		case p.LMSReachable():
			res.backend, res.target = "lmstudio", ""
		case p.OllamaReachable():
			res.backend, res.target = "ollama", ""
		default:
			res.err = fmt.Errorf("无可用后端：请先启动本地模型，或启动 LM Studio / Ollama")
		}

	default:
		// v3.2.0 provider-registry 显式路由优先："providerId/model"
		if pid, rest, ok := p.SplitProviderModel(model); ok {
			res.backend, res.target, res.provider = pid, rest, true
			return res
		}
		switch {
		case p.GGUFExists(model):
			res.backend, res.target = "llama", model
		case p.IsCloudModel(model):
			res.backend, res.target = "cloud", model
		case p.LMSReachable():
			res.backend, res.target = "lmstudio", model
		case p.OllamaReachable():
			res.backend, res.target = "ollama", model
		default:
			// 最后兜底：当前已加载模型的文件存在，就用它
			if _, cur := p.LocalModelState(); p.GGUFExists(cur) {
				res.backend, res.target = "llama", cur
			} else {
				res.err = fmt.Errorf("暂时找不到模型「%s」。请检查名称拼写是否正确，或先在「模型」页面添加该模型。", model)
			}
		}
	}
	return res
}

// ===================== 执行层 =====================

// ChatBackend 一个可替换的出站聊天后端。
// Name 返回低基数标签（观测/审计用，绝不含路径或密钥）。
type ChatBackend interface {
	Name() string
	Chat(target string, msgs []Message, opts ChatOpts, trace string) (ChatResult, error)
}

// errLocalModelsOff / errCloudModelsOff 模块关闭的统一提示（原实现文案）
func errLocalModelsOff() error {
	return fmt.Errorf("本地模型已关闭。如需使用，请在「模块」页面开启「本地模型」开关。")
}

func errCloudModelsOff() error {
	return fmt.Errorf("云端模型已关闭。如需使用，请在「模块」页面开启「云端模型」开关。")
}

// llamaBackend 本地 GGUF（llama-server 直连层，可切 native / grpc-sidecar）
type llamaBackend struct{}

func (llamaBackend) Name() string { return "llama" }

func (llamaBackend) Chat(target string, msgs []Message, opts ChatOpts, trace string) (ChatResult, error) {
	res := ChatResult{Backend: "llama"}
	if !moduleEnabledByID("localModels") {
		return res, errLocalModelsOff()
	}
	if running, _ := modelState(); !running {
		if err := startLocalModel(target); err != nil {
			return res, err
		}
	}
	// v2.0.0 直连层切换点：direct.transport = native | grpc-sidecar（不可用自动回落）
	ep, err := directChatEndpoint()
	if err != nil {
		return res, err
	}
	return callOpenAICompatibleEx(ep, "", target, msgs, opts, trace)
}

// lmstudioBackend LM Studio（OpenAI 兼容，固定端口 1234）
type lmstudioBackend struct{}

func (lmstudioBackend) Name() string { return "lmstudio" }

func (lmstudioBackend) Chat(target string, msgs []Message, opts ChatOpts, trace string) (ChatResult, error) {
	res := ChatResult{Backend: "lmstudio"}
	if !moduleEnabledByID("localModels") {
		return res, errLocalModelsOff()
	}
	return callOpenAICompatibleEx(lmStudioBase+"/v1/chat/completions", "", target, msgs, opts, trace)
}

// ollamaBackend Ollama（自有协议，固定端口 11434）
type ollamaBackend struct{}

func (ollamaBackend) Name() string { return "ollama" }

func (ollamaBackend) Chat(target string, msgs []Message, opts ChatOpts, trace string) (ChatResult, error) {
	res := ChatResult{Backend: "ollama"}
	if !moduleEnabledByID("localModels") {
		return res, errLocalModelsOff()
	}
	return callOllamaChatEx(target, msgs, trace, opts.reqCtx())
}

// cloudBackend 云端：provider 注册表命中优先，未命中回落 legacy cloud 配置
type cloudBackend struct{}

func (cloudBackend) Name() string { return "cloud" }

func (cloudBackend) Chat(target string, msgs []Message, opts ChatOpts, trace string) (ChatResult, error) {
	if !moduleEnabledByID("cloudModels") {
		return ChatResult{Backend: "cloud"}, errCloudModelsOff()
	}
	if spec, ok := findCloudProviderByModel(target); ok {
		content, usage, toolCalls, err := callProviderChatFull(spec, target, msgs, opts.Tenant, trace, opts)
		return ChatResult{Content: content, Backend: spec.ID, Usage: usage, ToolCalls: toolCalls}, err
	}
	return callCloudChatEx(target, msgs, opts, trace)
}

// chatBackends 后端注册表（加一个后端 = 加一个实现 + 这里一行，不动 routeChatEx）
var chatBackends = map[string]ChatBackend{
	"llama":    llamaBackend{},
	"lmstudio": lmstudioBackend{},
	"ollama":   ollamaBackend{},
	"cloud":    cloudBackend{},
}

// chatBackendByName 取后端实现（未注册返回 nil）
func chatBackendByName(name string) ChatBackend {
	return chatBackends[name]
}
