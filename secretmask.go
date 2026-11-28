package main

// secretmask.go —— R3 优化项：凭证运行时解析与结构化脱敏。
//
// 要解决的问题（调研结论，见飞书规范 R3）：模型只应看到工具结果，
// 永远看不到 API key。旧实现 sanitizedConfig 是逐字段硬编码的
// （openai/deepseek/search/security/users 五处），每加一个 provider、
// 一个 OAuth 账户、一个 MCP 服务器的 env 引用，就会漏一处。
//
// 本文件提供三层防线：
//  1. 结构层：按 key 名模式递归脱敏任意 JSON 树（新字段自动覆盖）；
//  2. 值层：收集当前生效的真实密钥值，在任意文本/JSON 里出现即替换为 ***
//     （防上游回显、防错误信息带出）；
//  3. 审计层：auditLog 落盘前过一遍值层清洗（防审计泄漏）。
//
// 边界：只处理长度 >= 8 的值，避免把 "true"/"1" 这类短串误当密钥打码；
// 不做任何密钥的持久化或转发。

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"
)

// secretKeyRe 命中"键名像密钥"的字段。刻意收窄，避免 monkey/keyboard 这类误伤：
// 要求词边界前半段为分隔符或开头。
var secretKeyRe = regexp.MustCompile(`(?i)(^|[._\-])(api[_-]?key|apikeys|token|secret|password|passwd|credential|credentials|authorization|private[_-]?key|access[_-]?key)$`)

// isSecretKeyName 判断某个 JSON 字段名是否承载密钥。
func isSecretKeyName(k string) bool {
	if k == "" {
		return false
	}
	// 直接规则：末尾为这些词即视为密钥字段
	lower := strings.ToLower(k)
	switch lower {
	case "apikey", "api_key", "apikeys", "token", "secret", "password", "passwd",
		"credential", "credentials", "authorization", "authorizationheader",
		"privatekey", "private_key", "accesskey", "access_key":
		return true
	}
	return secretKeyRe.MatchString(lower)
}

var (
	secValMu     sync.RWMutex
	secVals      []string // 当前生效的真实密钥值（>=8 字符，去重）
	secValsBuilt time.Time
)

// collectSecretValues 从运行配置里枚举所有真实密钥值，供值层清洗使用。
// 只在配置重载/首次调用时重建，缓存 30 秒，避免每次请求遍历。
func collectSecretValues() []string {
	secValMu.RLock()
	if time.Since(secValsBuilt) < 30*time.Second && secVals != nil {
		v := secVals
		secValMu.RUnlock()
		return v
	}
	secValMu.RUnlock()

	secValMu.Lock()
	defer secValMu.Unlock()
	if time.Since(secValsBuilt) < 30*time.Second && secVals != nil {
		return secVals
	}

	cfgMu.RLock()
	b, _ := json.Marshal(cfg)
	cfgMu.RUnlock()

	var tree interface{}
	out := []string{}
	if json.Unmarshal(b, &tree) == nil {
		walkSecrets(tree, "", &out)
	}
	// 去重 + 过滤过短值（"on"/"1"/"true" 不算密钥）
	seen := map[string]bool{}
	v := make([]string, 0, len(out))
	for _, s := range out {
		if len(s) < 8 || seen[s] {
			continue
		}
		seen[s] = true
		v = append(v, s)
	}
	secVals = v
	secValsBuilt = time.Now()
	return v
}

// walkSecrets 递归收集 map 中"键名像密钥"的字符串值。
func walkSecrets(node interface{}, key string, out *[]string) {
	switch n := node.(type) {
	case map[string]interface{}:
		for k, v := range n {
			walkSecrets(v, k, out)
		}
	case []interface{}:
		for _, v := range n {
			walkSecrets(v, key, out)
		}
	case string:
		if isSecretKeyName(key) && n != "" {
			*out = append(*out, n)
		}
	}
}

// maskSecretsInTree 递归脱敏任意 JSON 树：键名像密钥的字符串值替换为 ***。
// 返回新树，不修改入参。
func maskSecretsInTree(node interface{}) interface{} {
	switch n := node.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(n))
		for k, v := range n {
			if s, ok := v.(string); ok && s != "" && isSecretKeyName(k) {
				out[k] = "***"
				continue
			}
			out[k] = maskSecretsInTree(v)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(n))
		for i, v := range n {
			out[i] = maskSecretsInTree(v)
		}
		return out
	default:
		return node
	}
}

// scrubSecretValues 值层清洗：把文本中出现的真实密钥值替换为 ***。
// 用于上游响应回显、错误信息、审计落盘。
func scrubSecretValues(s string) string {
	if s == "" {
		return s
	}
	for _, v := range collectSecretValues() {
		if v != "" && strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, "***")
		}
	}
	return s
}

// scrubJSONSecrets 对任意 JSON 可序列化对象做两层清洗后返回字符串。
// 用于工具结果、错误体等"要交给模型看"的出口。
func scrubJSONSecrets(v interface{}) string {
	b, err := json.Marshal(maskSecretsInTree(v))
	if err != nil {
		return scrubSecretValues("")
	}
	return scrubSecretValues(string(b))
}

// scrubDS 对任意工具结果做双层清洗：键名像密钥的字段整体打码，
// 字符串值中的真实密钥值替换为 ***。返回新结构，不改入参。
// 这是"模型只看到工具结果、看不到 token"的执行点守卫。
func scrubDS(v interface{}) interface{} {
	switch n := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(n))
		for k, val := range n {
			if str, ok := val.(string); ok && str != "" && isSecretKeyName(k) {
				out[k] = "***"
				continue
			}
			out[k] = scrubDS(val)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(n))
		for i, val := range n {
			out[i] = scrubDS(val)
		}
		return out
	case string:
		return scrubSecretValues(n)
	default:
		return v
	}
}
