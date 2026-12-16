package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

func sidecarTransportName(m *sidecarModule) string {
	if strings.HasPrefix(m.Addr, "unix:") {
		return "unix domain socket"
	}
	return "127.0.0.1 回环 + token"
}

func sidecarPrepareAddr(m *sidecarModule) error {
	if runtime.GOOS == "windows" {
		// 预占一个回环端口（listen :0 取号后立即释放，模块绑定；本地回环竞态可忽略）
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		addr := l.Addr().String()
		l.Close()
		m.Addr = "tcp:" + addr
		m.SockPath = ""
		return nil
	}
	sockDir := filepath.Join(filepath.Dir(configPath), "state", "sidecar")
	if err := os.MkdirAll(sockDir, 0o755); err != nil {
		return err
	}
	abs, err := filepath.Abs(filepath.Join(sockDir, m.ID+".sock"))
	if err != nil {
		return err
	}
	os.Remove(abs) // 清理陈旧 socket
	m.SockPath = abs
	m.Addr = "unix:" + abs
	return nil
}

func sidecarHTTPClient(m *sidecarModule) *http.Client {
	tr := &http.Transport{MaxIdleConns: 8, MaxIdleConnsPerHost: 4, IdleConnTimeout: 60 * time.Second}
	if strings.HasPrefix(m.Addr, "unix:") {
		sock := strings.TrimPrefix(m.Addr, "unix:")
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}
	}
	return &http.Client{Transport: tr}
}

// sidecarCall 生命周期调用（token 头由 transport 上层注入）
func sidecarCall(m *sidecarModule, method, path string, body []byte, timeout time.Duration) (int, []byte, error) {
	hubMu.Lock()
	c := m.httpc
	hubMu.Unlock()
	if c == nil {
		return 0, nil, errors.New("客户端未初始化")
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	// 每请求独立 context 超时：绝不修改共享 http.Client.Timeout，避免并发调用互相串超时/竞态。
	ctx, cancel := context.WithTimeout(hubCtxActive(), timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://sidecar"+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-TSG-Token", m.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("读取 sidecar 响应失败: %w", err)
	}
	if len(b) > 1<<20 {
		return resp.StatusCode, nil, errors.New("sidecar 响应超过 1MB 上限")
	}
	return resp.StatusCode, b, nil
}

// sidecarEnv 最小环境：模块只拿到身份/端点/token 与运行时必需的基础变量，
// 网关自身的 API Key 环境变量（TARS_*_KEY 等）绝不透传
func sidecarEnv(m *sidecarModule) []string {
	transport := "tcp"
	if strings.HasPrefix(m.Addr, "unix:") {
		transport = "unix"
	}
	return platform.MinimalEnv(
		"TSG_SIDECAR_ID="+m.ID,
		"TSG_SIDECAR_TRANSPORT="+transport,
		"TSG_SIDECAR_ADDR="+strings.TrimPrefix(m.Addr, transport+":"),
		"TSG_SIDECAR_TOKEN="+m.Token,
	)
}
