package main

// pii_response.go —— 响应流出 PII 脱敏（v5.5.84 从 waf.go 拆出）。
//
// 拆分理由：waf.go 已经 1,316 行，里面混了两件事——"扫描请求并判定"与
// "改写响应体"。两者的失败模式、测试面、性能预算都不同，先按最清晰的边界
// 把响应侧整体搬走，行为零改动（stages_order_test + 攻击回归为护栏）。

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// ===================== v4.31.0 敏感数据自动脱敏（PII 实时检测+替换）=====================

// piiMaskLevel 读取配置中的脱敏强度（full | partial | hash）
func piiMaskLevel() string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	lvl := cfg.Security.PIIMaskLevel
	if lvl == "" {
		return "full"
	}
	if lvl != "full" && lvl != "partial" && lvl != "hash" {
		return "full"
	}
	return lvl
}

// piiMaskEnabled 读取配置中的响应脱敏开关
func piiMaskEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Security.PIIMaskEnabled
}

// piiMaskFunc 脱敏替换函数签名
type piiMaskFunc func(string) string

// piiMaskRule 单条 PII 规则：正则 + 按强度定制的替换函数
var piiMaskRules = []struct {
	name string
	re   *regexp.Regexp
	full piiMaskFunc
	part piiMaskFunc
	hash piiMaskFunc
}{
	{
		name: "信用卡",
		re:   regexp.MustCompile(`\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string { return "****" },
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "SSN",
		re:   regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string { return "***-**-****" },
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "邮箱",
		re:   regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string {
			at := strings.Index(s, "@")
			if at > 0 {
				return s[:1] + "****@" + s[at+1:]
			}
			return "****"
		},
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "中国大陆手机号",
		re:   regexp.MustCompile(`\b1[3-9]\d{9}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string {
			if len(s) >= 7 {
				return s[:3] + "****" + s[len(s)-4:]
			}
			return "****"
		},
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "中国大陆身份证号",
		re:   regexp.MustCompile(`\b\d{17}[\dXx]\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string {
			if len(s) >= 14 {
				return s[:3] + "***********" + s[len(s)-4:]
			}
			return "****"
		},
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "IPv4 地址",
		re:   regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string {
			parts := strings.Split(s, ".")
			if len(parts) == 4 {
				return parts[0] + "." + parts[1] + ".****." + parts[3]
			}
			return "****"
		},
		hash: func(s string) string { return hashPrefix8(s) },
	},
}

// hashPrefix8 对输入做 SHA-256 并取前 8 位十六进制（hash 模式用）
func hashPrefix8(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:8]
}

// mayContainPII 快速预筛：六条规则要么需要数字（卡号/SSN/手机号/身份证/IPv4），
// 要么需要 '@'（邮箱）。两者都没有的普通文本直接跳过 6 轮正则，结果不变。
func mayContainPII(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || c == '@' {
			return true
		}
	}
	return false
}

// maskPII 对输入文本中的 PII 按配置强度进行脱敏替换
// v4.31.0：扩展 6 类 PII（信用卡/SSN/邮箱/手机号/身份证号/IPv4），支持 3 档强度
func maskPII(s string) string {
	if !mayContainPII(s) {
		return s
	}
	lvl := piiMaskLevel()
	for _, rule := range piiMaskRules {
		var fn piiMaskFunc
		switch lvl {
		case "partial":
			fn = rule.part
		case "hash":
			fn = rule.hash
		default:
			fn = rule.full
		}
		s = rule.re.ReplaceAllStringFunc(s, fn)
	}
	return s
}

// maskPIIInMessages 对聊天消息数组中的 content 进行 PII 脱敏。
// v4.3.1 修复：原实现重建 Message 时丢弃了 Images 字段——脱敏后多模态图片
// 全部丢失，vision 能力改道（capabilityNeeds）也随之失效。现保留 Images。
func maskPIIInMessages(msgs []Message) []Message {
	out := make([]Message, len(msgs))
	for i, m := range msgs {
		out[i] = Message{Role: m.Role, Content: maskPII(m.Content), Images: m.Images}
	}
	return out
}

// ===================== 响应流出脱敏中间件 =====================

// piiResponseWriter 包装 ResponseWriter，在 flush 时对 JSON 响应体自动脱敏 PII
type piiResponseWriter struct {
	http.ResponseWriter
	buf         bytes.Buffer
	status      int
	wroteHeader bool
	passThrough bool // Flush 后进入直通模式（SSE 流式响应不再缓冲）
	acceptGzip  bool // v5.1：客户端接受 gzip 时压缩大响应，绕开本机安全软件对大包的截断
}

// gzip 按需压缩大响应：Writer 初始化会分配数百 KB 压缩状态，复用池避免每响应重建。
// Reset 会保留 NewWriterLevel 设定的 BestSpeed 压缩级别。
var (
	gzipWriterPool = sync.Pool{New: func() any {
		zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return zw
	}}
	gzipBufferPool = sync.Pool{New: func() any { return &bytes.Buffer{} }}
)

func (w *piiResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
}

func (w *piiResponseWriter) Write(b []byte) (int, error) {
	if w.passThrough {
		// 直通模式：缓冲已在首次 Flush 排空，后续字节直达底层（SSE 增量事件）
		if !w.wroteHeader {
			w.WriteHeader(http.StatusOK)
		}
		return w.ResponseWriter.Write(b)
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.buf.Write(b)
}

// Flush 实现 http.Flusher：首次调用把缓冲区排空并切换直通模式。
// 修复点：此前本类型未实现 Flusher，SSE（text/event-stream）经由 PII 脱敏层
// 时被无限缓冲，客户端永远收不到增量事件（历史审计遗留缺陷）。
func (w *piiResponseWriter) Flush() {
	if w.passThrough {
		if f, ok := w.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
		return
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.buf.Len() > 0 {
		w.ResponseWriter.Write(w.buf.Bytes())
		w.buf.Reset()
	}
	w.passThrough = true
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// flush 将缓存的响应体写出；若 Content-Type 为 JSON 且脱敏开启，则对 body 脱敏后输出
func (w *piiResponseWriter) flush() {
	body := w.buf.Bytes()
	ct := w.Header().Get("Content-Type")
	// v5.5.83：需要"逐字节原样送达"的响应（签名载荷、能力卡、验签材料）由处理器
	// 显式声明 X-TSG-Mask: off 跳过脱敏。脱敏对这类内容是破坏而不是保护。
	skipMask := strings.EqualFold(strings.TrimSpace(w.Header().Get("X-TSG-Mask")), "off")
	w.Header().Del("X-TSG-Mask")
	if strings.Contains(ct, "application/json") && piiMaskEnabled() && !skipMask {
		// v5.5.83：以前是整段当纯文本脱敏，16 位连续数字（毫秒时间戳、float 尾数）
		// 会被信用卡规则吃掉，直接产出非法 JSON。改成只脱敏字符串取值。
		body = maskPIIJSON(body)
		// 若已设置 Content-Length，同步修正（避免客户端截断或等待）
		if cl := w.Header().Get("Content-Length"); cl != "" {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	// 直通模式：数据已经随 Flush 写出，这里只补终态（不重复输出响应体）
	if w.passThrough {
		return
	}
	// v5.1：大于 1KB 的非流式响应按需 gzip。部分 Windows 安全软件会在大响应体上
	// 卡住读取（表现为 HTTP 200 只收到约 3.3KB 后连接挂起），压缩后通常降到 2KB 内。
	if w.acceptGzip && len(body) > 1024 && w.Header().Get("Content-Encoding") == "" {
		gz := gzipBufferPool.Get().(*bytes.Buffer)
		gz.Reset()
		zw := gzipWriterPool.Get().(*gzip.Writer)
		zw.Reset(gz)
		_, werr := zw.Write(body)
		cerr := zw.Close()
		if werr == nil && cerr == nil {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Vary", "Accept-Encoding")
			w.Header().Del("Content-Length")
			w.ResponseWriter.WriteHeader(w.status)
			_, _ = w.ResponseWriter.Write(gz.Bytes())
			gzipWriterPool.Put(zw)
			gzipBufferPool.Put(gz)
			return
		}
		gzipWriterPool.Put(zw)
		gzipBufferPool.Put(gz)
	}
	w.ResponseWriter.WriteHeader(w.status)
	w.ResponseWriter.Write(body)
}
