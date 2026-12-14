package main

// v5.5.84：ChatOpts.Ctx 必须真的作用到出站请求。
// 只把 ctx 存进结构体、出站仍用 http.NewRequest 的话，客户端断开后
// 上游调用还会跑满超时，白烧 token——这条测试用"取消后多久返回"来抓。

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestChatOptsContextCancelsOutbound(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := callOpenAICompatibleEx(srv.URL, "", "m", []Message{{Role: "user", Content: "hi"}}, ChatOpts{Ctx: ctx}, "")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("上下文已取消，出站调用不应成功")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("取消后 %v 才返回：ctx 没有传到 http.Request", elapsed)
	}
}

func TestChatOptsNilContextStillWorks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()

	res, err := callOpenAICompatibleEx(srv.URL, "", "m", []Message{{Role: "user", Content: "hi"}}, ChatOpts{}, "")
	if err != nil {
		t.Fatalf("nil Ctx 应退回 Background，实际报错: %v", err)
	}
	if res.Content != "ok" {
		t.Fatalf("content=%q", res.Content)
	}
}
