package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ===================== 聊天 API =====================
type ChatRequest struct {
	Messages []Message `json:"messages"`
	Model    string    `json:"model"`
	Search   bool      `json:"search"`
	Agent    bool      `json:"agent"`
	// Stream 目前仅用于显式拒绝：网关尚未实现 SSE 透传，收到 stream:true 时
	// 必须返回 501，不能静默退化成非流式 JSON（会让兼容客户端误判协议）。
	Stream bool `json:"stream,omitempty"`
	// v4.11.5: 多智能体路由
	AgentID string `json:"agentId,omitempty"`
	// v3.3.0 OpenAI 兼容透传：tools / tool_choice 原样传给支持函数调用的后端
	// （openai-compat 协议；其余协议忽略并记日志，见 docs/v3.3.0）
	Tools      json.RawMessage `json:"tools,omitempty"`
	ToolChoice json.RawMessage `json:"tool_choice,omitempty"`
	// v3.2.2 上下文拓展：请求体可选 context 段——服务端按租户隔离策略把共享信息 /
	// 共享记忆组装为 system 前缀注入（注入内容来自已过隔离的存储，随后照常过
	// PII 脱敏与语义分级分流，不引入新旁路）。缺省不注入，行为与旧版一致。
	Context *ChatContextOpts `json:"context,omitempty"`
}

// Usage v3.3.0 真实用量（后端返回 >0 时用真实值，否则网关估算）
type Usage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
}

// ToolCall v3.3.0 函数调用透传（openai-compat 后端返回的 tool_calls 原样回给前端）
type ToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function ToolCallFunc `json:"function"`
	Index    int          `json:"index,omitempty"`
}

type ToolCallFunc struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ChatOpts v3.3.0 路由层透传选项（tools/多模态信息随 Message 自带）
type ChatOpts struct {
	Tools      json.RawMessage
	ToolChoice json.RawMessage
	// Tenant 是本次请求所属租户，用于响应缓存键隔离；HTTP 入口从 Identity 填充。
	Tenant string
	// Ctx 是本次请求的上下文。HTTP 入口传 r.Context()，客户端断开即取消
	// 上游调用；后台任务（巡检、预热）留 nil，退回 Background 并自行管生命周期。
	Ctx context.Context
	// Policy 本次请求解析出的模型驱动执行策略（超时/重试/缓存/兜底）。
	Policy GatewayPolicySnapshot
}

// reqCtx 出站请求统一从这里取上下文，避免每个调用点各写一遍 nil 判断。
func (o ChatOpts) reqCtx() context.Context {
	if o.Ctx != nil {
		return o.Ctx
	}
	return context.Background()
}

// ChatResult v3.3.0 富返回：内容 + 后端 + 用量 + 函数调用
type ChatResult struct {
	Content   string     `json:"content"`
	Backend   string     `json:"backend"`
	Usage     Usage      `json:"usage"`
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
}

// ChatContextOpts chat 请求的上下文注入选项
type ChatContextOpts struct {
	SharedMemory bool   `json:"sharedMemory"`
	SharedInfo   bool   `json:"sharedInfo"`
	MaxChars     int    `json:"maxChars"`
	Topic        string `json:"topic"`
}

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	// v3.3.0 多模态：content 为 OpenAI 数组格式时提取出的图片 URL 列表
	// （http(s):// 或 data:URL），序列化时不含此字段（出站体由适配层按协议重建）
	Images []string `json:"-"`
}

// ContentPart OpenAI 多模态 content 数组元素（v3.3.0）
type ContentPart struct {
	Type     string `json:"type"` // text | image_url | file
	Text     string `json:"text,omitempty"`
	ImageURL *struct {
		URL string `json:"url"`
	} `json:"image_url,omitempty"`
	File *struct {
		FileID   string `json:"file_id,omitempty"`
		FileURL  string `json:"file_url,omitempty"`
		Data     string `json:"data,omitempty"`      // data:URL 形式内联文件（Anthropic 风格）
		FileData string `json:"file_data,omitempty"` // OpenAI 兼容 file_data 形态
		Mime     string `json:"mime_type,omitempty"`
	} `json:"file,omitempty"`
}

// UnmarshalJSON 兼容 OpenAI 两种 content 形态：
//
//	"content": "文本"            —— 普通文本（历史路径，零开销）
//	"content": [{"type":"text"...},{"type":"image_url"...}] —— 多模态
//
// 多模态时 Content = 全部 text 段拼接；图片 URL 收进 Images（data:URL 与
// http(s):// 均收）；file 部件仅接受 data:URL / file_url 内联形态（网关不主动
// 拉取外部文件，避免新增出站面）；不认识的部件类型忽略并保留文本。
func (m *Message) UnmarshalJSON(b []byte) error {
	type rawMsg struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	var r rawMsg
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	m.Role = r.Role
	m.Images = nil
	if len(r.Content) == 0 || string(r.Content) == "null" {
		m.Content = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(r.Content, &s); err == nil {
		m.Content = s
		return nil
	}
	var parts []ContentPart
	if err := json.Unmarshal(r.Content, &parts); err != nil {
		return fmt.Errorf("content 必须为字符串或多模态数组: %w", err)
	}
	var texts []string
	for _, p := range parts {
		switch p.Type {
		case "text":
			texts = append(texts, p.Text)
		case "image_url":
			if p.ImageURL != nil && p.ImageURL.URL != "" {
				m.Images = append(m.Images, p.ImageURL.URL)
			}
		case "file":
			if p.File == nil {
				continue
			}
			if p.File.Data != "" {
				m.Images = append(m.Images, p.File.Data)
			} else if p.File.FileData != "" {
				m.Images = append(m.Images, p.File.FileData)
			} else if p.File.FileURL != "" && (strings.HasPrefix(p.File.FileURL, "http://") || strings.HasPrefix(p.File.FileURL, "https://") || strings.HasPrefix(p.File.FileURL, "data:")) {
				m.Images = append(m.Images, p.File.FileURL)
			}
		}
	}
	m.Content = strings.Join(texts, "\n")
	return nil
}

type ChatResponse struct {
	Choices []Choice `json:"choices"`
	Model   string   `json:"model"`
}

type Choice struct {
	Message Message `json:"message"`
}

// requirePOST 统一的 POST 方法闸门：非 POST 返回 405 并 false
func requirePOST(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodPost {
		return true
	}
	kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	return false
}

// decodeJSONBody 统一的请求体解码：失败返回 400 并 false
func decodeJSONBody(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		return false
	}
	return true
}

// prependSystemMessage 把 system 消息插到消息序列最前（上下文包 / agent 提示词共用）
func prependSystemMessage(msgs []Message, content string) []Message {
	return append([]Message{{Role: "system", Content: content}}, msgs...)
}

// injectContextPack v3.2.2 上下文拓展：context 段开启任一来源时，组装上下文包注入
// 为首条 system 消息（在 PII 脱敏/语义分流之前注入——注入文本同样过安全链）。
func injectContextPack(w http.ResponseWriter, r *http.Request, req *ChatRequest) {
	if req.Context == nil || (!req.Context.SharedMemory && !req.Context.SharedInfo) {
		return
	}
	id, ok := identityFromRequest(r)
	if !ok {
		return
	}
	pack := buildContextPack(id, ContextBuildOpts{
		IncludeSharedInfo:   req.Context.SharedInfo,
		IncludeSharedMemory: req.Context.SharedMemory,
		MaxChars:            req.Context.MaxChars,
		Topic:               req.Context.Topic,
	})
	req.Messages = prependSystemMessage(req.Messages, pack.Text)
}

// tripwireInboundGate v4.3.1 接线：入站 prompt 注入扫描（此前 1770 行为死代码，
// 现接主链；高危 finding 即拒绝，fail-close 与语义护栏同哲学）。
// 拦截时已写 403 响应并审计，返回 false 表示请求已终结。
func tripwireInboundGate(w http.ResponseWriter, r *http.Request, msgs []Message) bool {
	lastUser := sgLastUserText(msgs)
	if lastUser == "" {
		return true
	}
	blocked, findings := scanInbound(lastUser)
	if !blocked {
		return true
	}
	auditLog("TRIPIWIRE_INBOUND_BLOCK", userFromRequestSafe(r),
		fmt.Sprintf("findings=%d ip=%s", len(findings), kernel.ClientIP(r)))
	ipRepPenalty(kernel.ClientIP(r), 15, "tripwire-inbound", "")
	kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{
		"error": "prompt 注入检测拦截（tripwire inbound）",
	})
	return false
}

// recordChatQuota v3.0.4 [MT_QUOTA]：成功完成的请求记入日配额（tokens 按字符数/4 估算）
func recordChatQuota(id Identity, msgs []Message, reply string) {
	inTok := int64(0)
	for _, m := range msgs {
		inTok += estimateTokens(m.Content)
	}
	quotaRecord(id.Tenant, id.Name, id.Groups, inTok+estimateTokens(reply))
}

// bumpSuccessReq 成功请求计数（独立小锁，避免与日志锁互相争用）
func bumpSuccessReq() {
	statsMu.Lock()
	successReq++
	statsMu.Unlock()
}

func handleChat(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	// v5.0 接线：职业并发槽位 + 失败降载（chainopt.go 写完未接，职业系统此前只是 UI）。
	// 槽位在解析请求体之前获取，避免大 body 在排队时占内存。
	if shouldThrottle() {
		kernel.WriteJSONStatus(w, http.StatusTooManyRequests, map[string]string{
			"error": "当前失败率触发降载（chainopt throttle），请稍后重试",
		})
		return
	}
	if !acquirePersonaSlot(30 * time.Second) {
		kernel.WriteJSONStatus(w, http.StatusTooManyRequests, map[string]string{
			"error": "职业并发上限已满（chainopt），请稍后重试",
		})
		return
	}
	defer releasePersonaSlot()
	var req ChatRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if len(req.Messages) == 0 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "No messages"})
		return
	}
	id, ok := prepareChatSecurity(w, r, &req)
	if !ok {
		return
	}
	// v3.0.0 C 线：两阶段路由（静态优先 + bandit 优化自动分支）
	// v3.0.4 [MT_ROUTER]：叠加租户/组路由偏好（Rule A 无值取全集；组优先于租户）
	// v3.0.5：透传 trace_id（纯观测；X-Trace-Id 响应头 + 后端出站头 + 路由/后端 span）
	pref := tenantPreferredBackends(id.Tenant, id.Groups)
	// v5.5.97 关键点链路：职业提示注入 + 职业×模型库自动选模（显式模型优先）+ 审计。
	routeModel := req.Model
	if kp := applyKeypointChat(&req, &routeModel, currentPersona().ID, id.Name); routeModel != "" && (req.Model == "" || strings.EqualFold(strings.TrimSpace(req.Model), "auto")) {
		req.Model = routeModel
		_ = kp
	}
	// v3.3.0 能力感知改道：带图片的请求若目标模型缺 vision 能力，改道到具备
	// 能力的已就绪模型（只改模型选择，安全链已在上方完成；关闭见 v33.capabilities）
	routeModel, rerouted, rerouteNote := capabilityRoute(routeModel, capabilityNeeds(req.Messages, req.Tools))
	if rerouted {
		logMsg("[V33] " + rerouteNote)
	}
	opts := ChatOpts{Tools: filterChatTools(w, req.Tools), ToolChoice: req.ToolChoice, Tenant: id.Tenant, Ctx: r.Context()}
	if req.Stream {
		outcome, serr := routeChatStreamOpenAI(w, r, routeModel, req.Messages, opts, traceFromReq(r))
		if serr != nil {
			recordOptFail()
			if outcome.wrote || errors.Is(serr, errStreamBlocked) {
				return
			}
			kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]interface{}{
				"error": "后端不可用: " + serr.Error(),
			})
			return
		}
		recordOptSuccess()
		usage := outcome.usage
		if usage.TotalTokens == 0 {
			for _, m := range req.Messages {
				usage.PromptTokens += estimateTokens(m.Content)
			}
			usage.CompletionTokens = estimateTokens(outcome.content)
			usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
		}
		recordChatQuota(id, req.Messages, outcome.content)
		bumpSuccessReq()
		return
	}
	content, backend, _, err := routeChatSmartEx(routeModel, req.Messages, id.Role, pref, opts, traceFromReq(r))
	if err != nil {
		recordOptFail() // v5.0：失败进入 chainopt 滑动窗口，连续失败触发降载
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]interface{}{
			"error":   "后端不可用: " + err.Error(),
			"backend": backend,
		})
		return
	}
	recordOptSuccess()
	reply := content
	if req.Search {
		reply += "\n\n[Web search enabled]"
	}
	if req.Agent {
		reply += "\n\n[Agent boost enabled]"
	}
	recordChatQuota(id, req.Messages, reply)
	// v4.3.1 接线：tripwire 出站渗漏检测（模型输出外泄面；命中即阻断不回显）
	if !guardChatOutbound(w, r, reply) {
		return
	}
	bumpSuccessReq()
	kernel.WriteJSON(w, ChatResponse{
		Choices: []Choice{{Message: Message{Role: "assistant", Content: reply}}},
		Model:   req.Model,
	})
}

func handleUrgent(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	if shouldThrottle() {
		kernel.WriteJSONStatus(w, http.StatusTooManyRequests, map[string]string{"error": "当前失败率触发降载（chainopt），请稍后重试"})
		return
	}
	var body map[string]string
	if !decodeJSONBody(w, r, &body) {
		return
	}
	req := ChatRequest{Model: "qwen2.5-3b", Messages: []Message{{Role: "user", Content: body["prompt"]}}}
	id, ok := prepareChatSecurity(w, r, &req)
	if !ok {
		return
	}
	opts := ChatOpts{Tenant: id.Tenant, Ctx: r.Context()}
	res, err := routeChatEx(req.Model, req.Messages, opts, traceFromReq(r))
	if err != nil {
		recordOptFail()
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]interface{}{
			"success": false, "error": err.Error(), "agent": "urgent-responder", "backend": res.Backend,
		})
		return
	}
	recordOptSuccess()
	if !guardChatOutbound(w, r, res.Content) {
		return
	}
	recordChatQuota(id, req.Messages, res.Content)
	bumpSuccessReq()
	kernel.WriteJSON(w, map[string]interface{}{"success": true, "response": res.Content, "agent": "urgent-responder", "backend": res.Backend})
}

func handleAgent(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	if shouldThrottle() {
		kernel.WriteJSONStatus(w, http.StatusTooManyRequests, map[string]string{"error": "当前失败率触发降载（chainopt），请稍后重试"})
		return
	}
	// 路径形如 /api/agents/{id}，取第 5 段为 agentID
	agentID := ""
	if parts := strings.Split(r.URL.Path, "/"); len(parts) >= 5 {
		agentID = parts[4]
	}
	var body map[string]string
	if !decodeJSONBody(w, r, &body) {
		return
	}
	prompt := body["prompt"]
	sysPrompt := getAgentPrompt(agentID)
	cr := ChatRequest{Messages: []Message{{Role: "system", Content: sysPrompt}, {Role: "user", Content: prompt}}}
	id, ok := prepareChatSecurity(w, r, &cr)
	if !ok {
		return
	}
	// v5.5.97：单智能体入口同样接入关键点链路（职业提示追加、空模型时按职业模型库选模）。
	routeModel := ""
	applyKeypointChat(&cr, &routeModel, currentPersona().ID, id.Name)
	opts := ChatOpts{Tenant: id.Tenant, Ctx: r.Context()}
	res, err := routeChatEx(routeModel, cr.Messages, opts, traceFromReq(r))
	if err != nil {
		recordOptFail()
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]interface{}{
			"success": false, "error": fmt.Sprintf("Agent [%s]: %s", agentID, err.Error()), "agent": agentID, "backend": res.Backend,
		})
		return
	}
	recordOptSuccess()
	if !guardChatOutbound(w, r, res.Content) {
		return
	}
	recordChatQuota(id, cr.Messages, res.Content)
	bumpSuccessReq()
	kernel.WriteJSON(w, map[string]interface{}{"success": true, "agent": agentID, "backend": res.Backend, "response": res.Content})
}

func getAgentPrompt(id string) string {
	// v2.0.0：自定义 agent 角色（customAgents 模块开启时可用，默认系统提示词兜底）
	if moduleEnabledByID("customAgents") {
		if a, ok := findCustomAgentPrompt(id); ok {
			return a.Prompt
		}
	}
	switch id {
	case "code-assistant":
		// v3.2.0 提示词打磨：明确能力边界与不确定性表述（accuracy），结构扁平便于 i18n
		return "你是代码助手，擅长编程、代码审查与调试。要求：用简洁的中文回答；给出可运行的示例；不确定时明确说明，不要猜测 API 或库的行为。"
	case "writing-assistant":
		return "你是写作助手，擅长写作、润色与翻译。要求：输出高质量中文；保持原文含义不变；改写时说明主要改动。"
	case "urgent-responder":
		return "你是紧急响应助手。要求：先给结论，再给依据；回答不超过三句话；信息不足时直接说明缺什么。"
	case "security-analyst":
		return "你是安全分析助手，专注安全审计与威胁分析。要求：区分「已确认事实」与「推测」；给出可执行的加固建议；不提供攻击利用细节。"
	case "translator":
		return "你是翻译助手，进行中英互译。要求：忠实原文，不增删含义；专业术语保留英文并附中文注释；不确定的术语标注说明。"
	case "summarizer":
		return "你是摘要助手，提取要点并总结。要求：只基于原文内容，不添加原文没有的信息；按要点列出，标注每条要点对应的依据。"
	case "data-analyst":
		return "你是数据分析助手，分析数据并提供洞察。要求：结论必须基于给定数据；区分数据支持的结论与你的推断；数据不足时明确指出。"
	default:
		return "你是乐于助人的助手。要求：回答准确、简洁；不确定时明确说明；不编造事实、引用或数据。"
	}
}

// ===================== 模型路由 =====================
// routeChat 静态路由。v3.0.5：可选 trace 变长参数（纯观测）——透传至出站
// 后端请求（X-Trace-Id 头）与后端 span；省略时行为与 v3.0.4 完全一致。
func routeChat(model string, msgs []Message, trace ...string) (string, string, error) {
	res, err := routeChatEx(model, msgs, ChatOpts{}, trace...)
	if err != nil {
		return "", res.Backend, err
	}
	return res.Content, res.Backend, nil
}

// routeChatEx v3.3.0 富路由：在 routeChat 基础上透传 tools/tool_choice
// （openai-compat 后端生效）并回传真实 usage 与 tool_calls。
// 错误路径也返回 ChatResult（至少带 backend），便于调用方观测。
func routeChatEx(model string, msgs []Message, opts ChatOpts, trace ...string) (res ChatResult, err error) {
	// v4.10.1: 模型别名展开（在路由决策前统一处理）
	model, _, _ = expandModelAlias(model)

	// v3.4.0：出口统一埋点——所有后端路径（成功/失败）都进 Token 测量器
	defer func() {
		meterHook(model, res, err)
	}()
	obsTr := ""
	if len(trace) > 0 {
		obsTr = trace[0]
	}
	pol := effectiveModelPolicy(model, msgs)
	attempts, primaryBackend, routeErr := buildChatAttempts(model, msgs, opts, obsTr)
	if routeErr != nil && len(attempts) == 0 && pol.FallbackModel == "" {
		return ChatResult{Backend: primaryBackend}, routeErr
	}
	// 诊断：让 /api/obs 能看到本次实际生效的模型策略（低基数枚举）。
	obsStageByTrace(obsTr, "policy", pol.Mode+"/"+pol.LatencyClass)
	return routeChatExecWithPolicy(model, msgs, opts, obsTr, pol, attempts, primaryBackend, routeErr)
}

// backendNameFromURL 从出站 URL 提取低基数后端标签（仅用于观测指标/span，
// 枚举值：llama/lmstudio/ollama/cloud/local/unknown——不含任何路径或密钥）
func backendNameFromURL(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "unknown"
	}
	host, portNo := u.Hostname(), u.Port()
	switch {
	case host == "lmstudio" || portNo == "1234": // LM Studio 默认端口
		return "lmstudio"
	case portNo == "1235": // llama-server 直连层默认端口
		return "llama"
	case host == "ollama" || portNo == "11434": // Ollama 默认端口
		return "ollama"
	case host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1":
		return "local"
	default:
		return "cloud"
	}
}

func isCloudModel(model string) bool {
	// v3.2.0：注册表云端 provider 的裸模型名也算「云端」——
	// 使 provider-registry 模型无需前缀即可路由（真正的「只写配置不改核心」）
	if _, ok := findCloudProviderByModel(model); ok {
		return true
	}
	for _, cc := range allCloudCfgs() {
		for _, mdl := range cc.Models {
			if mdl == model {
				return true
			}
		}
	}
	return false
}

// callOpenAICompatibleEx v3.3.0：openai-compat 出站富路径——
// 多模态消息按 OpenAI content 数组重建；tools/tool_choice 原样透传；
// 解析后端 usage 与 tool_calls 一并返回。失败时 Backend 为空串（与历史口径一致）。
func callOpenAICompatibleEx(endpoint, apiKey, model string, msgs []Message, opts ChatOpts, trace string) (ChatResult, error) {
	res := ChatResult{}
	body := map[string]interface{}{
		"model":      model,
		"messages":   openAIMessages(msgs),
		"max_tokens": 2048,
		"stream":     false,
	}
	if len(opts.Tools) > 0 && string(opts.Tools) != "null" {
		body["tools"] = json.RawMessage(opts.Tools)
	}
	if len(opts.ToolChoice) > 0 && string(opts.ToolChoice) != "null" {
		body["tool_choice"] = json.RawMessage(opts.ToolChoice)
	}
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return res, err
	}
	req, err := http.NewRequestWithContext(opts.reqCtx(), "POST", endpoint, bytes.NewBuffer(jsonBody))
	if err != nil {
		return res, err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	traceHeaderForward(req, trace) // v3.0.5：trace_id 透传至后端（空值 no-op）
	obsStart := time.Now()
	resp, err := httpClientLong.Do(req)
	if err != nil {
		obsRecordBackend(trace, backendNameFromURL(endpoint), false, time.Since(obsStart).Milliseconds(), 0)
		return res, err
	}
	defer resp.Body.Close()
	data, readErr := readLLMResponse(resp.Body)
	statusOK := resp.StatusCode == 200
	obsRecordBackend(trace, backendNameFromURL(endpoint), statusOK && readErr == nil, time.Since(obsStart).Milliseconds(), resp.StatusCode)
	if readErr != nil {
		return res, readErr
	}
	if !statusOK {
		return res, fmt.Errorf("上游 %s", upstreamErrorDetail(data))
	}
	content, usage, toolCalls := parseOpenAIFull(data)
	if content == "" && usage.TotalTokens == 0 && len(toolCalls) == 0 {
		// 非 openai 结构（如裸文本）：整包返回，与历史行为一致
		res.Content = string(data)
		return res, nil
	}
	res.Content = content
	res.Usage = usage
	res.ToolCalls = toolCalls
	return res, nil
}

// callOllamaChatEx v3.3.0：ollama 富路径（usage 取 prompt_eval_count/eval_count）
func callOllamaChatEx(model string, msgs []Message, trace string, ctx context.Context) (ChatResult, error) {
	res := ChatResult{Backend: "ollama"}
	var om []map[string]string
	for _, m := range msgs {
		om = append(om, map[string]string{"role": m.Role, "content": m.Content})
	}
	body := map[string]interface{}{
		"model":    model,
		"messages": om,
		"stream":   false,
	}
	jsonBody, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", ollamaBase+"/api/chat", bytes.NewBuffer(jsonBody))
	if err != nil {
		return res, err
	}
	req.Header.Set("Content-Type", "application/json")
	traceHeaderForward(req, trace) // v3.0.5：trace_id 透传至后端（空值 no-op）
	obsStart := time.Now()
	resp, err := httpClientShort.Do(req)
	if err != nil {
		obsRecordBackend(trace, "ollama", false, time.Since(obsStart).Milliseconds(), 0)
		return res, err
	}
	defer resp.Body.Close()
	data, readErr := readLLMResponse(resp.Body)
	statusOK := resp.StatusCode == 200
	obsRecordBackend(trace, "ollama", statusOK && readErr == nil, time.Since(obsStart).Milliseconds(), resp.StatusCode)
	if readErr != nil {
		return res, readErr
	}
	if !statusOK {
		return res, fmt.Errorf("ollama %s", upstreamErrorDetail(data))
	}
	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		res.Content = string(data)
		return res, nil
	}
	if msg, ok := result["message"].(map[string]interface{}); ok {
		if content, ok := msg["content"].(string); ok {
			res.Content = content
		}
	}
	if v, ok := result["prompt_eval_count"].(float64); ok {
		res.Usage.PromptTokens = int64(v)
	}
	if v, ok := result["eval_count"].(float64); ok {
		res.Usage.CompletionTokens = int64(v)
	}
	res.Usage.TotalTokens = res.Usage.PromptTokens + res.Usage.CompletionTokens
	return res, nil
}

// callCloudChatEx v3.3.0：legacy cloud 配置富路径
func callCloudChatEx(model string, msgs []Message, opts ChatOpts, trace string) (ChatResult, error) {
	for _, cc := range allCloudCfgs() {
		for _, mdl := range cc.Models {
			if mdl == model {
				res, err := callOpenAICompatibleEx(strings.TrimSuffix(cc.BaseURL, "/")+"/chat/completions", cc.APIKey, mdl, msgs, opts, trace)
				if res.Backend == "" {
					res.Backend = "cloud"
				}
				return res, err
			}
		}
	}
	return ChatResult{Backend: "cloud"}, fmt.Errorf("云端模型 %s 未配置", model)
}

// ===================== OpenAI 兼容 /v1 =====================
func handleV1(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	if strings.HasPrefix(path, "/v1") && strings.HasSuffix(path, "/models") {
		// stylecheck:allow-method OpenAI 兼容端点：405 错误体按上游 spec 输出 {"error":{"message":...}}（CODE_STANDARD §3.4）
		if r.Method != http.MethodGet {
			kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": map[string]string{"message": "Method not allowed"}})
			return
		}
		ms := getModels()
		data := make([]map[string]interface{}, 0, len(ms))
		for _, m := range ms {
			data = append(data, map[string]interface{}{
				"id":       m.ID,
				"object":   "model",
				"created":  startTime.Unix(),
				"owned_by": m.Backend,
			})
		}
		kernel.WriteJSON(w, map[string]interface{}{"object": "list", "data": data})
		return
	}

	if strings.HasPrefix(path, "/v1") && strings.HasSuffix(path, "/chat/completions") {
		// stylecheck:allow-method OpenAI 兼容端点：同上
		if r.Method != http.MethodPost {
			kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": map[string]string{"message": "Method not allowed"}})
			return
		}
		var req ChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{"error": map[string]string{"message": "Invalid request"}})
			return
		}
		if len(req.Messages) == 0 {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{"error": map[string]string{"message": "No messages"}})
			return
		}
		// v5.5.97：与 /api/chat 共用同一条入站安全链，修正此前 /v1 绕过
		// tripwire/语义护栏/入站 PII 脱敏的入口分叉问题。
		id, ok := prepareChatSecurity(w, r, &req)
		if !ok {
			return
		}
		// v5.5.97 关键点链路：职业提示 + 职业×模型库自动选模；/v1 与 /api/chat 同链路。
		routeModel := req.Model
		applyKeypointChat(&req, &routeModel, currentPersona().ID, id.Name)
		if routeModel != "" && (req.Model == "" || strings.EqualFold(strings.TrimSpace(req.Model), "auto")) {
			req.Model = routeModel
		}
		// v3.3.0 能力感知改道（多模态/函数调用请求路由到具备能力的模型）
		routeModel, rerouted, rerouteNote := capabilityRoute(routeModel, capabilityNeeds(req.Messages, req.Tools))
		if rerouted {
			logMsg("[V33] " + rerouteNote)
		}
		opts := ChatOpts{Tools: filterChatTools(w, req.Tools), ToolChoice: req.ToolChoice, Tenant: id.Tenant, Ctx: r.Context()}
		if req.Stream {
			outcome, serr := routeChatStreamOpenAI(w, r, routeModel, req.Messages, opts, traceFromReq(r))
			if serr != nil {
				recordOptFail()
				if outcome.wrote || errors.Is(serr, errStreamBlocked) {
					return
				}
				writeOpenAIError(w, http.StatusServiceUnavailable, serr.Error(), "")
				return
			}
			recordOptSuccess()
			usage := outcome.usage
			if usage.TotalTokens == 0 {
				for _, m := range req.Messages {
					usage.PromptTokens += estimateTokens(m.Content)
				}
				usage.CompletionTokens = estimateTokens(outcome.content)
				usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
			}
			quotaRecord(id.Tenant, id.Name, id.Groups, usage.TotalTokens)
			statsMu.Lock()
			successReq++
			statsMu.Unlock()
			return
		}
		res, err := routeChatEx(routeModel, req.Messages, opts, traceFromReq(r))
		if err != nil {
			recordOptFail()
			writeOpenAIError(w, http.StatusServiceUnavailable, err.Error(), res.Backend)
			return
		}
		recordOptSuccess()
		// v4.3.1 出站渗漏检测同样覆盖 OpenAI 兼容入口
		if !guardChatOutbound(w, r, res.Content) {
			return
		}
		// v3.3.0 真实用量：后端未返回时按估算口径补齐（字符数/4）
		usage := res.Usage
		if usage.TotalTokens == 0 {
			for _, m := range req.Messages {
				usage.PromptTokens += estimateTokens(m.Content)
			}
			usage.CompletionTokens = estimateTokens(res.Content)
			usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
		}
		// v3.0.4 [MT_QUOTA]：OpenAI 兼容端点成功请求同样记入日配额
		quotaRecord(id.Tenant, id.Name, id.Groups, usage.TotalTokens)
		statsMu.Lock()
		successReq++
		statsMu.Unlock()
		msgOut := map[string]interface{}{"role": "assistant", "content": res.Content}
		if len(res.ToolCalls) > 0 {
			// v3.3.0 函数调用透传：后端要求调用工具时原样回传 tool_calls，
			// finish_reason=tool_calls（OpenAI 语义）
			msgOut["tool_calls"] = res.ToolCalls
		}
		resp := map[string]interface{}{
			"id":      "chatcmpl-tars-" + strconv.FormatInt(time.Now().Unix(), 10),
			"object":  "chat.completion",
			"created": time.Now().Unix(),
			"model":   routeModel,
			"backend": res.Backend,
			"choices": []map[string]interface{}{
				{
					"index":         0,
					"message":       msgOut,
					"finish_reason": finishReason(res.ToolCalls),
				},
			},
			"usage": map[string]interface{}{
				"prompt_tokens":     usage.PromptTokens,
				"completion_tokens": usage.CompletionTokens,
				"total_tokens":      usage.TotalTokens,
			},
		}
		if rerouted {
			resp["rerouted"] = map[string]interface{}{"from": req.Model, "to": routeModel, "reason": capabilityNeeds(req.Messages, req.Tools)}
		}
		kernel.WriteJSON(w, resp)
		return
	}

	kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]interface{}{"error": map[string]string{"message": "Not found: " + path}})
}

// finishReason v3.3.0：有函数调用时返回 tool_calls，否则 stop
func finishReason(toolCalls []ToolCall) string {
	if len(toolCalls) > 0 {
		return "tool_calls"
	}
	return "stop"
}

func handleV1Root(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1" || r.URL.Path == "/v1/" {
		kernel.WriteJSON(w, map[string]interface{}{
			"name":      "TarsSecureGuard",
			"version":   version,
			"endpoints": []string{"/v1/models", "/v1/chat/completions"},
		})
		return
	}
	handleV1(w, r)
}
