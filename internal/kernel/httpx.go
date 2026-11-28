// Package kernel 存放跨模块共享的基础设施：HTTP 响应、请求元信息、文本清洗。
//
// 这一层不依赖任何业务包，是全仓依赖图的最底层（DAG 的根）。
// 任何 internal 包都可以 import kernel，kernel 不得 import 其它 internal 包。
package kernel

import (
	"encoding/json"
	"net"
	"net/http"
)

// WriteJSON 以 UTF-8 JSON 写出响应体，不改变状态码。
func WriteJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(data)
}

// WriteJSONStatus 先写状态码再写 JSON 体。
func WriteJSONStatus(w http.ResponseWriter, code int, data interface{}) {
	w.WriteHeader(code)
	WriteJSON(w, data)
}

// RequireMethod 统一的方法校验：放行返回 true，否则写 405 JSON 并返回 false。
func RequireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed: " + method})
	return false
}

// ClientIP 从 RemoteAddr 取出主机部分；解析失败时原样返回。
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
