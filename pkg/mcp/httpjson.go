package mcp

import (
	"encoding/json"
	"net/http"
)

// writeJSONError 是 pkg/mcp HTTP 边界的统一错误出口。
//
// http.Error 会强制把 Content-Type 写成 text/plain，即使 body 是 JSON；
// 客户端按 JSON 解析时拿不到结构化错误。这里固定 application/json，并
// 用 Encoder 转义消息中的引号/换行，避免手工拼 JSON 产生注入式坏报文。
func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
