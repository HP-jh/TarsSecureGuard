package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// TestPIIResponseWriterFlushSSE：验证 SSE 流式响应不再被缓冲到请求结束（历史缺陷修复）。
func TestPIIResponseWriterFlushSSE(t *testing.T) {
	rec := httptest.NewRecorder()
	sw := &piiResponseWriter{ResponseWriter: rec}
	sw.Write([]byte("data: chunk-1\n\n"))
	sw.Flush() // SSE 心跳点
	if !strings.Contains(rec.Body.String(), "chunk-1") {
		t.Fatalf("Flush 后第一段必须已到达客户端，得到 %q", rec.Body.String())
	}
	sw.Write([]byte("data: chunk-2\n\n"))
	sw.Flush()
	if !strings.Contains(rec.Body.String(), "chunk-2") {
		t.Fatalf("直通模式下第二段必须直达底层")
	}
	if !rec.Flushed {
		t.Fatal("底层必须收到 Flush 信号")
	}
	// 末尾 flush() 不得重复输出
	sw.flush()
	body := rec.Body.String()
	if strings.Count(body, "chunk-1") != 1 {
		t.Fatalf("终态 flush 重复输出响应体: %q", body)
	}
}

// TestPIIResponseWriterJSONMaskingUntouched：JSON 脱敏路径必须保持原行为。
func TestPIIResponseWriterJSONMaskingUntouched(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	sw := &piiResponseWriter{ResponseWriter: rec}
	sw.Write([]byte(`{"phone":"13800138000"}`))
	sw.flush()
	// maskPII 在 flush 时对 JSON 生效；此处只验证缓冲路径没有被 Flush 改动破坏
	if rec.Body.Len() == 0 {
		t.Fatal("JSON 路径必须仍有响应体")
	}
}
