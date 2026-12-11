// Package secret 提供凭证的三层脱敏（结构层 / 值层 / 出口守卫）。
//
// 独立包的理由：这三层被路由、工具、审计、错误体等多个子系统共用，
// 且不依赖任何业务配置结构——配置只以"序列化后的 JSON 字节"注入，
// 所以它可以单独 `go build ./internal/secret`，也能被传感器档复用。
//
// 边界：只处理长度 >= 8 的密钥值，避免把 "true"/"1" 误打码；
// 不做任何密钥持久化或外发。
package secret

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"
)

// keyRe 命中"键名像密钥"的字段。刻意收窄，避免 monkey/keyboard 这类误伤。
var keyRe = regexp.MustCompile(`(?i)(^|[._\-])(api[_-]?key|apikeys|token|secret|password|passwd|credential|credentials|authorization|private[_-]?key|access[_-]?key)$`)

// IsKeyName 判断某个 JSON 字段名是否承载密钥。
func IsKeyName(k string) bool {
	if k == "" {
		return false
	}
	lower := strings.ToLower(k)
	switch lower {
	case "apikey", "api_key", "apikeys", "token", "secret", "password", "passwd",
		"credential", "credentials", "authorization", "authorizationheader",
		"privatekey", "private_key", "accesskey", "access_key":
		return true
	}
	return keyRe.MatchString(lower)
}

var (
	valMu     sync.RWMutex
	vals      []string
	valsBuilt time.Time
	source    func() []byte // 由调用方注入：返回当前配置的 JSON 快照
)

// SetSource 注入配置快照来源，注入即失效缓存。
// 传 nil 表示没有可枚举的配置（值层只剩结构层与出口守卫生效）。
func SetSource(f func() []byte) {
	valMu.Lock()
	source = f
	vals = nil
	valsBuilt = time.Time{}
	valMu.Unlock()
}

// Invalidate 配置变更后主动清缓存（不必等 30 秒）。
func Invalidate() {
	valMu.Lock()
	vals = nil
	valsBuilt = time.Time{}
	valMu.Unlock()
}

// SetValuesForTest 仅测试用：固定值层结果（避免依赖配置快照）。
func SetValuesForTest(v []string) {
	valMu.Lock()
	vals = append([]string(nil), v...)
	valsBuilt = time.Now()
	valMu.Unlock()
}

// ResetValuesForTest 仅测试用：清空缓存，回到"按配置快照采集"。
func ResetValuesForTest() {
	valMu.Lock()
	vals = nil
	valsBuilt = time.Time{}
	valMu.Unlock()
}

// Values 枚举当前生效的真实密钥值，供值层清洗使用；缓存 30 秒。
func Values() []string {
	valMu.RLock()
	if vals != nil && time.Since(valsBuilt) < 30*time.Second {
		v := vals
		valMu.RUnlock()
		return v
	}
	valMu.RUnlock()

	// 取到快照来源就放锁，绝不在持 valMu 时调用 source()。
	// 死锁（v5.5.81 实测，saveConfig 与审计脱敏并发时必现）：
	//   saveConfig 持 cfgMu 写锁 → Invalidate() 求 valMu；
	//   auditLog → Values() 持 valMu → source() 求 cfgMu 读锁。
	// 两条路径锁序相反，一次就是永久挂死，所以这里必须"先拿引用、出锁再调用"。
	valMu.RLock()
	src := source
	valMu.RUnlock()

	var tree interface{}
	out := []string{}
	if src != nil {
		if b := src(); len(b) > 0 && json.Unmarshal(b, &tree) == nil {
			walk(tree, "", &out)
		}
	}
	seen := map[string]bool{}
	v := make([]string, 0, len(out))
	for _, s := range out {
		if len(s) < 8 || seen[s] {
			continue
		}
		seen[s] = true
		v = append(v, s)
	}
	valMu.Lock()
	// 竞态下别人可能刚填好，直接用它的，省一次重复计算
	if vals != nil && time.Since(valsBuilt) < 30*time.Second {
		cached := vals
		valMu.Unlock()
		return cached
	}
	vals = v
	valsBuilt = time.Now()
	valMu.Unlock()
	return v
}

// walk 递归收集 map 中"键名像密钥"的字符串值。
func walk(node interface{}, key string, out *[]string) {
	switch n := node.(type) {
	case map[string]interface{}:
		for k, v := range n {
			walk(v, k, out)
		}
	case []interface{}:
		for _, v := range n {
			walk(v, key, out)
		}
	case string:
		if IsKeyName(key) && n != "" {
			*out = append(*out, n)
		}
	}
}

// MaskTree 递归脱敏任意 JSON 树：键名像密钥的字符串值替换为 ***。
// 返回新树，不修改入参。
func MaskTree(node interface{}) interface{} {
	switch n := node.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(n))
		for k, v := range n {
			if s, ok := v.(string); ok && s != "" && IsKeyName(k) {
				out[k] = "***"
				continue
			}
			out[k] = MaskTree(v)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(n))
		for i, v := range n {
			out[i] = MaskTree(v)
		}
		return out
	default:
		return node
	}
}

// ScrubValues 值层清洗：把文本中出现的真实密钥值替换为 ***。
func ScrubValues(s string) string {
	if s == "" {
		return s
	}
	for _, v := range Values() {
		if v != "" && strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, "***")
		}
	}
	return s
}

// ScrubJSON 对任意 JSON 可序列化对象做两层清洗后返回字符串。
func ScrubJSON(v interface{}) string {
	b, err := json.Marshal(MaskTree(v))
	if err != nil {
		return ""
	}
	return ScrubValues(string(b))
}

// Scrub 对任意结构做双层清洗：键名像密钥的字段整体打码，字符串值中的
// 真实密钥值替换为 ***。返回新结构，不改入参。
// 这是"模型只看到工具结果、看不到 token"的执行点守卫。
func Scrub(v interface{}) interface{} {
	switch n := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(n))
		for k, val := range n {
			if str, ok := val.(string); ok && str != "" && IsKeyName(k) {
				out[k] = "***"
				continue
			}
			out[k] = Scrub(val)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(n))
		for i, val := range n {
			out[i] = Scrub(val)
		}
		return out
	case string:
		return ScrubValues(n)
	default:
		return v
	}
}
