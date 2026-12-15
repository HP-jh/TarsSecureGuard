package main

import (
	"bytes"
)

// structuralJSONKeys 是"机器要照着原样复算"的字段：内容被改一个字节，
// 签名/校验就永久不成立。脱敏对它们必须让路。
//
// 起因（v5.5.83）：Mesh 能力卡的 endpoint 被 IPv4 规则打成 ****:9443，
// 卡一过 HTTP 就验不过签，对端 join 直接报 card_signature 不匹配——
// 看起来像伪造，实际是自家过滤器改写了签名载荷。
var structuralJSONKeys = map[string]bool{
	"endpoint":    true,
	"pubkey":      true,
	"sig":         true,
	"signature":   true,
	"hash":        true,
	"payloadhash": true,
	"checksum":    true,
	"sha256":      true,
	"digest":      true,
	"fingerprint": true,
	"mac":         true,
	"nonce":       true,
	"nodeid":      true,
	"agentid":     true,
	"cardid":      true,
	"docid":       true,
	"entryid":     true,
	"id":          true,
}

// maskPIIJSON 只对 JSON 文本里的「字符串取值」做 PII 脱敏：
// 数字、布尔、键名、结构字段原样保留。
//
// 为什么必须这么改：v5.5.83 之前 response 层是直接把整段 JSON 当纯文本喂给 maskPII，
// 而信用卡规则是 `\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`（分隔符可省略），
// 于是任何 16 位连续数字都会被吃掉，实测：
//
//	{"score":3.3333333333333335}      -> {"score":3.****}        // 小数尾数 16 位
//	{"latencyMs":1234567890123456}    -> {"latencyMs":****}      // 毫秒时间戳
//
// 两种结果都不是合法 JSON，客户端直接解析失败。API 契约被一个"安全功能"悄悄改坏，
// 是比 PII 泄漏更隐蔽的问题：前端只会报"读取失败"，没人会想到脱敏层。
func maskPIIJSON(body []byte) []byte {
	if len(body) == 0 || !jsonStringsMayContainPII(body) {
		return body
	}
	out := bytes.NewBuffer(make([]byte, 0, len(body)+16))
	inString := false
	escaped := false
	changed := false
	lastStructural := false
	stringStart := -1
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !inString {
			out.WriteByte(c)
			if c == '"' {
				inString = true
				escaped = false
				stringStart = i + 1
			}
			continue
		}
		// 字符串内部：只跟踪转义，收尾引号处直接切原始字节，避免每个值都做一次 String()/Buffer 拷贝。
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c != '"' {
			continue
		}
		inString = false
		raw := body[stringStart:i]
		switch {
		case isJSONKey(body, i):
			// 键名不动：脱敏 key 会让客户端拿不到字段
			out.Write(raw)
			lastStructural = isStructuralJSONKey(raw)
		case lastStructural:
			// 结构字段：签名/校验要照原样复算，改了就等于伪造
			out.Write(raw)
		case bytesMayContainPII(raw):
			rawStr := string(raw)
			masked := maskPII(rawStr)
			if masked != rawStr {
				changed = true
			}
			out.WriteString(masked)
		default:
			out.Write(raw)
		}
		out.WriteByte('"')
	}
	if inString || !changed {
		// 不完整的 JSON（截断/非 JSON 流）或没有命中任何 PII：原样退回。
		return body
	}
	return out.Bytes()
}

// isStructuralJSONKey 在结构字段表里按 ASCII 大小写不敏感查键名。
// 最长结构键 11 字节，栈上缓冲转小写后查表，避免每个键分配字符串。
func isStructuralJSONKey(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 32 {
		return false
	}
	var buf [32]byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	return structuralJSONKeys[string(buf[:len(raw)])]
}

// bytesMayContainPII 与 mayContainPII 同口径，供 JSON 扫描直接筛 []byte，避免分配。
func bytesMayContainPII(b []byte) bool {
	for _, c := range b {
		if (c >= '0' && c <= '9') || c == '@' {
			return true
		}
	}
	return false
}

// jsonStringsMayContainPII 先扫一遍：所有字符串取值都不含数字/@ 时，六条 PII 规则
// 不可能命中，直接原样返回 body（零分配）；键名有数字也不影响这个保守判断。
func jsonStringsMayContainPII(body []byte) bool {
	inString := false
	escaped := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !inString {
			if c == '"' {
				inString = true
				escaped = false
			}
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if (c >= '0' && c <= '9') || c == '@' {
			return true
		}
	}
	return false
}

// isJSONKey 判断刚在 end 处收尾的字符串是否是对象的键（其后第一个非空白字符是冒号）。
func isJSONKey(body []byte, end int) bool {
	for i := end + 1; i < len(body); i++ {
		switch body[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case ':':
			return true
		default:
			return false
		}
	}
	return false
}
