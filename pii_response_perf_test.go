package main

// pii_response_perf_test.go —— 响应压缩与脱敏热路径的回归与基准。
//
// 覆盖：gzip Writer 池化后多次响应互不串数据、并发安全；PII 快速预筛
// 不改变脱敏结果。基准用于对比压缩池化与零分配快路径前后的差异。

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

var piiPerfBenchJSON = []byte(`{"ok":true,"model":"gpt-4o","choices":[{"message":{"role":"assistant","content":"` +
	strings.Repeat("这是一段普通的回复内容，用于测试响应路径的性能表现，不包含敏感个人信息。", 40) +
	`"}}],"usage":{"prompt_tokens":123,"completion_tokens":456,"total_tokens":579}}`)

func benchPIIWriter(b *testing.B, mask bool) {
	old := cfg.Security.PIIMaskEnabled
	cfg.Security.PIIMaskEnabled = mask
	defer func() { cfg.Security.PIIMaskEnabled = old }()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		sw := &piiResponseWriter{ResponseWriter: rec, acceptGzip: true}
		sw.Header().Set("Content-Type", "application/json")
		_, _ = sw.Write(piiPerfBenchJSON)
		sw.flush()
		_ = rec.Body.Len()
	}
}

func BenchmarkPIIResponseWriterGzipNoMask(b *testing.B) { benchPIIWriter(b, false) }
func BenchmarkPIIResponseWriterGzipWithMask(b *testing.B) {
	benchPIIWriter(b, true)
}

func BenchmarkMaskPIIJSONBenign(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = maskPIIJSON(piiPerfBenchJSON)
	}
}

func BenchmarkMaskPIIBenign(b *testing.B) {
	s := strings.Repeat("这是一段普通的回复内容，不包含任何敏感个人信息，只是普通文本。", 20)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = maskPII(s)
	}
}

func decodeGzipBody(raw []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

func gunzipBody(t *testing.T, raw []byte) []byte {
	t.Helper()
	out, err := decodeGzipBody(raw)
	if err != nil {
		t.Fatalf("gzip 解压失败: %v", err)
	}
	return out
}

func TestPIIResponseGzipPoolReuse(t *testing.T) {
	cfgMu.Lock()
	oldMask := cfg.Security.PIIMaskEnabled
	cfg.Security.PIIMaskEnabled = false
	cfgMu.Unlock()
	defer func() {
		cfgMu.Lock()
		cfg.Security.PIIMaskEnabled = oldMask
		cfgMu.Unlock()
	}()

	bodyA := []byte(`{"msg":"` + strings.Repeat("alpha-response-body-", 90) + `","n":1}`)
	bodyB := []byte(`{"msg":"` + strings.Repeat("beta-different-body-", 90) + `","n":2}`)
	for _, want := range [][]byte{bodyA, bodyB, bodyA} {
		rec := httptest.NewRecorder()
		sw := &piiResponseWriter{ResponseWriter: rec, acceptGzip: true}
		sw.Header().Set("Content-Type", "application/json")
		_, _ = sw.Write(want)
		sw.flush()
		if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", got)
		}
		if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
			t.Fatalf("缺少 Vary: Accept-Encoding，实际 %q", rec.Header().Get("Vary"))
		}
		if got := gunzipBody(t, rec.Body.Bytes()); !bytes.Equal(got, want) {
			t.Fatalf("gzip 往返内容不一致：got %q want %q", got, want)
		}
	}
}

func TestPIIResponseGzipPoolConcurrent(t *testing.T) {
	cfgMu.Lock()
	oldMask := cfg.Security.PIIMaskEnabled
	cfg.Security.PIIMaskEnabled = false
	cfgMu.Unlock()
	defer func() {
		cfgMu.Lock()
		cfg.Security.PIIMaskEnabled = oldMask
		cfgMu.Unlock()
	}()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			want := []byte(`{"g":` + string(rune('0'+g)) + `,"msg":"` + strings.Repeat("concurrent-gzip-body-", 80) + `"}`)
			for i := 0; i < 20; i++ {
				rec := httptest.NewRecorder()
				sw := &piiResponseWriter{ResponseWriter: rec, acceptGzip: true}
				sw.Header().Set("Content-Type", "application/json")
				_, _ = sw.Write(want)
				sw.flush()
				got, err := decodeGzipBody(rec.Body.Bytes())
				if err != nil {
					t.Errorf("并发 gzip 解压失败: %v", err)
					return
				}
				if !bytes.Equal(got, want) {
					t.Errorf("并发 gzip 内容损坏: got %q want %q", got, want)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestPIIMaskFastPathEquivalence(t *testing.T) {
	cfgMu.Lock()
	oldLevel := cfg.Security.PIIMaskLevel
	cfg.Security.PIIMaskLevel = "full"
	cfgMu.Unlock()
	defer func() {
		cfgMu.Lock()
		cfg.Security.PIIMaskLevel = oldLevel
		cfgMu.Unlock()
	}()

	benign := "这里没有任何数字或 at 符号，应该原样返回。"
	if got := maskPII(benign); got != benign {
		t.Fatalf("纯文本被改写：%q", got)
	}
	if got := string(maskPIIJSON([]byte(`{"msg":"纯中文响应，无敏感信息","n":1234567890123456}`))); !strings.Contains(got, "1234567890123456") {
		t.Fatalf("JSON 数字字段被误改：%s", got)
	}
	if got := maskPII("手机号 13800138000 测试"); got != "手机号 **** 测试" {
		t.Fatalf("手机号脱敏结果改变：%q", got)
	}
}
