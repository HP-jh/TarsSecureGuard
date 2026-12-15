package main

// ===================== v3.2.0 协议适配层（Protocol Adapters）=====================
//
// 四类协议的「请求构建 / 响应归一」适配器：
//   openai-compat  —— 既有主力路径（绝大多数 provider）
//   anthropic      —— /v1/messages，系统提示词走独立 system 字段
//   gemini         —— generateContent，role=model、x-goog-api-key 头
//   ollama         —— /api/chat 原生（既有实现复用）
//
// 两级缓存（均带命中率指标，config v32.responseCache 可调）：
//   ① 协议适配缓存：messages → 目标协议请求体（JSON 序列化）按内容哈希缓存，
//      避免重复格式转换与序列化开销；
//   ② 响应缓存：完整请求（tenant + provider + model + messages）→ 响应文本，
//      TTL 内直接命中（默认 300s / 1024 条 / LRU 淘汰）。
//      —— key 含租户标识，杜绝跨租户命中；缓存值仅为模型输出文本，不含密钥；
//      —— 配置热重载时全量失效（v32CacheInvalidate）。
//
// 安全不变量：适配层只做格式转换；WAF / PII 脱敏 / 语义分级在进入适配层之前
// 已由 handleChat 链路完成，缓存命中的响应同样来自「已过安全链」的出站结果。

// 拆分索引（N3，纯移动，行为不变）：
//   adapters_request.go  —— 请求构建（OpenAI/Anthropic/Gemini 多模态、custom 模板）
//   adapters_response.go —— 响应解析（内容/usage/tool_calls、JSONPath）
//   adapters_cache.go    —— 协议适配缓存与响应缓存（分片 LRU、指标、失效）
//   adapters_provider.go —— provider 出站调用（熔断、缓存、HTTP、归一）
