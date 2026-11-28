package main

// secretmask.go —— 根包薄壳：把脱敏实现委托给 internal/secret。
//
// 三层防线（结构层 / 值层 / 出口守卫）已抽成独立包，可单独编译、可被
// 传感器档复用；本文件只做两件事：
//  1. 注入配置快照来源（值层要靠它枚举真实密钥）；
//  2. 保留旧的函数名，让既有调用点与测试一行都不用改。
//
// 要防的问题：模型只应看到工具结果，永远看不到 API key。旧实现是按字段
// 硬编码白名单，每加一个 provider 就漏一处；现在按 key 名模式递归覆盖。
// 边界：只处理长度 >= 8 的值，不做任何密钥持久化或外发。

import (
	"encoding/json"

	"github.com/HP-jh/TarsSecureGuard/internal/secret"
)

func init() {
	// 配置快照来源：调用时才序列化，init 期 cfg 尚未加载也没关系
	secret.SetSource(func() []byte {
		cfgMu.RLock()
		defer cfgMu.RUnlock()
		b, err := json.Marshal(cfg)
		if err != nil {
			return nil
		}
		return b
	})
}

// isSecretKeyName 判断某个 JSON 字段名是否承载密钥。
func isSecretKeyName(k string) bool { return secret.IsKeyName(k) }

// invalidateSecretCache 配置重载/落盘后清掉值层缓存。
func invalidateSecretCache() { secret.Invalidate() }

// setSecretValuesForTest 仅测试用：固定值层结果。
func setSecretValuesForTest(v ...string) { secret.SetValuesForTest(v) }

// resetSecretValuesForTest 仅测试用：清空值层缓存。
func resetSecretValuesForTest() { secret.ResetValuesForTest() }

// collectSecretValues 供测试与内部调用：当前生效的真实密钥值。
func collectSecretValues() []string { return secret.Values() }

// maskSecretsInTree 结构层：递归把键名像密钥的字符串值打码。
func maskSecretsInTree(node interface{}) interface{} { return secret.MaskTree(node) }

// scrubSecretValues 值层：文本里出现的真实密钥值替换为 ***。
func scrubSecretValues(s string) string { return secret.ScrubValues(s) }

// scrubJSONSecrets 对任意对象做两层清洗后返回 JSON 字符串。
func scrubJSONSecrets(v interface{}) string { return secret.ScrubJSON(v) }

// scrubDS 出口守卫：工具结果交给模型前的统一清洗点。
func scrubDS(v interface{}) interface{} { return secret.Scrub(v) }
