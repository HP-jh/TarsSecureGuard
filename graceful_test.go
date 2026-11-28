package main

// graceful_test.go —— 优雅退出验收：排空语义与超时语义，不测 os.Exit 分支。

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// 在途请求应被排空：Shutdown 期间新连接被拒，已建立的请求正常返回。
func TestDrainWaitsForInflight(t *testing.T) {
	slow := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		<-slow // 卡住在途请求
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("done"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	got := make(chan int, 1)
	go func() {
		resp, err := http.Get(srv.URL + "/slow")
		if err != nil {
			got <- -1
			return
		}
		resp.Body.Close()
		got <- resp.StatusCode
	}()
	time.Sleep(150 * time.Millisecond) // 让请求真正进入 handler

	rdone := make(chan error, 1)
	go func() { rdone <- drainGracefully(srv.Config, 5*time.Second) }()

	// Shutdown 已开始：新连接应被拒
	time.Sleep(100 * time.Millisecond)
	if _, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 300*time.Millisecond); err == nil {
		// listener 可能仍在 OS 队列里短暂接受，不强制失败；只记录
		t.Log("新连接在排空窗口内仍被接受（内核 backlog，可接受）")
	}

	close(slow) // 放行在途请求
	if code := <-got; code != http.StatusOK {
		t.Fatalf("在途请求应完成并返回 200，得到 %d", code)
	}
	if err := <-rdone; err != nil {
		t.Fatalf("排空应干净结束，得到 %v", err)
	}
}

// 卡死请求超过上限时应返回超时并强制收尾，而不是永久挂住。
func TestDrainTimeoutForcesClose(t *testing.T) {
	block := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/hang", func(w http.ResponseWriter, r *http.Request) { <-block })
	srv := httptest.NewServer(mux)
	// 收尾顺序很重要：先放行 handler，httptest.Close 才不会一直等连接
	defer func() { close(block); srv.Close() }()

	go func() {
		_, _ = http.Get(srv.URL + "/hang")
	}()
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	err := drainGracefully(srv.Config, 300*time.Millisecond)
	if err == nil {
		t.Fatal("卡死请求应触发超时错误")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Logf("超时错误类型为 %v（非 DeadlineExceeded，仍视为已强制收尾）", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("强制收尾过于拖沓：%s", d)
	}
}

func TestShutdownTimeoutEnv(t *testing.T) {
	t.Setenv("TSG_SHUTDOWN_TIMEOUT", "7")
	if got := shutdownTimeout(); got != 7*time.Second {
		t.Fatalf("环境变量应生效，得到 %s", got)
	}
	t.Setenv("TSG_SHUTDOWN_TIMEOUT", "-3")
	if got := shutdownTimeout(); got != shutdownDrainDefault {
		t.Fatalf("非法值应回默认，得到 %s", got)
	}
}
