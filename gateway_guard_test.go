package main

// gateway_guard_test.go v4.3.2：gatewayMiddleware 九判定点回归锁。
//
// 目的：重构/接线任何安全模块之前，先把「该拦 vs 不该拦」的既有行为固化成表。
// 每个判定点一组正反用例——改坏一处立刻红灯，不用等端到端发现。
//
// 判定点顺序（与 gatewayMiddleware 实现顺序一致）：
//   0 蜜罐路径     → 200 假数据，业务 handler 不执行
//   1 IP 封禁      → 403
//   2 WAF          → 403（路径穿越 / 扫描器 UA / 异常方法）
//   3 CORS 预检    → 受信 204 / 非受信 403
//   4 鉴权         → 无密钥 401 / 公开路由免鉴权
//   5 RBAC         → readonly 访问写端点 403
//   6 全放行       → 合法 admin 密钥 200
//
// 注意：这些状态是包级全局，不使用 t.Parallel。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// guardSnapshot 保存并恢复中间件依赖的全局可变状态
type guardSnapshot struct {
	dyna   *DynadefEngine
	users  []User
	apiKey string
	mode   string
	banned map[string]time.Time
	rlHits map[string]*rlEntry
	ipRep  map[string]*ipRepEntry
}

func snapshotGuardState() guardSnapshot {
	cfgMu.RLock()
	s := guardSnapshot{
		dyna:   dyna,
		users:  cfg.Users,
		apiKey: cfg.Security.APIKey,
		mode:   cfg.Security.Mode,
	}
	cfgMu.RUnlock()

	banMu.Lock()
	s.banned = make(map[string]time.Time, len(bannedIP))
	for k, v := range bannedIP {
		s.banned[k] = v
	}
	banMu.Unlock()

	rlMu.Lock()
	s.rlHits = rlHits
	rlHits = map[string]*rlEntry{}
	rlMu.Unlock()

	ipRepMu.Lock()
	s.ipRep = ipRepTable
	ipRepTable = map[string]*ipRepEntry{}
	ipRepMu.Unlock()

	return s
}

func (s guardSnapshot) restore() {
	cfgMu.Lock()
	dyna = s.dyna
	cfg.Users = s.users
	cfg.Security.APIKey = s.apiKey
	cfg.Security.Mode = s.mode
	cfgMu.Unlock()

	banMu.Lock()
	bannedIP = s.banned
	banMu.Unlock()

	rlMu.Lock()
	rlHits = s.rlHits
	rlMu.Unlock()

	ipRepMu.Lock()
	ipRepTable = s.ipRep
	ipRepMu.Unlock()
}

// guardProbe 一次请求的结果快照
type guardProbe struct {
	code       int
	handlerHit bool // 业务 handler 是否被执行
	body       string
}

// guardDo 用给定 mux 走完整 gatewayMiddleware，记录结果
func guardDo(t *testing.T, mux *http.ServeMux, req *http.Request, calls *int) guardProbe {
	t.Helper()
	before := *calls
	rec := httptest.NewRecorder()
	gatewayMiddleware(mux).ServeHTTP(rec, req)
	return guardProbe{
		code:       rec.Code,
		handlerHit: *calls > before,
		body:       rec.Body.String(),
	}
}

// guardReq 构造带指定 IP 的请求（每个用例用独立 IP，避免限流窗口互相影响）
func guardReq(method, path, ip, body string) *http.Request {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	r.RemoteAddr = ip + ":12345"
	return r
}

// ===================== 判定点 0：蜜罐 =====================

func TestGuard_HoneypotReturnsFakeData(t *testing.T) {
	snap := snapshotGuardState()
	defer snap.restore()

	// 独立构造 dyna（sync.Once 已可能被其它测试消费，直接赋值最稳）
	cfgMu.Lock()
	dyna = &DynadefEngine{
		cfg: DynadefConfig{
			Enabled:        true,
			HoneypotRoutes: []string{"/wp-login.php"},
			HoneypotDelay:  0, // 测试不等待
		},
		shadowHits:    map[string]*int64{},
		shadowFPs:     map[string]*int64{},
		honeyTokenSet: map[string]bool{},
	}
	cfgMu.Unlock()

	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { calls++ })

	p := guardDo(t, mux, guardReq("GET", "/wp-login.php", "198.51.100.10", ""), &calls)
	if p.code != http.StatusOK {
		t.Fatalf("蜜罐应返回 200 假数据，实际 %d", p.code)
	}
	if p.handlerHit {
		t.Fatal("蜜罐路径不得进入业务 handler（应被中间件截断）")
	}
}

// ===================== 判定点 1：IP 封禁 =====================

func TestGuard_BannedIPRejected(t *testing.T) {
	snap := snapshotGuardState()
	defer snap.restore()

	cfgMu.Lock()
	dyna = nil // 关闭蜜罐/影子，隔离本判定点
	cfg.Security.APIKey = "test-admin-key"
	cfg.Users = nil
	cfgMu.Unlock()

	const ip = "198.51.100.20"
	banMu.Lock()
	bannedIP[ip] = time.Now().Add(10 * time.Minute)
	banMu.Unlock()

	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) { calls++ })

	p := guardDo(t, mux, guardReq("GET", "/api/status", ip, ""), &calls)
	if p.code != http.StatusForbidden {
		t.Fatalf("封禁 IP 应 403，实际 %d", p.code)
	}
	if p.handlerHit {
		t.Fatal("封禁 IP 不得进入业务 handler")
	}
}

// ===================== 判定点 2：WAF =====================

func TestGuard_WAFBlocks(t *testing.T) {
	snap := snapshotGuardState()
	defer snap.restore()

	cfgMu.Lock()
	dyna = nil
	cfg.Security.APIKey = "test-admin-key"
	cfg.Users = nil
	cfg.Security.Mode = "normal"
	cfgMu.Unlock()

	cases := []struct {
		name string
		req  *http.Request
	}{
		{"路径穿越", guardReq("GET", "/files?p=..%2f..%2fetc%2fpasswd", "198.51.100.31", "")},
		{"扫描器UA", func() *http.Request {
			r := guardReq("GET", "/api/status", "198.51.100.32", "")
			r.Header.Set("User-Agent", "sqlmap/1.7.2#stable")
			return r
		}()},
		{"异常方法", guardReq("PATCH", "/api/status", "198.51.100.33", "")},
		{"Host头注入", func() *http.Request {
			r := guardReq("GET", "/api/status", "198.51.100.34", "")
			r.Host = "evil.example\r\nX-Injected: 1"
			return r
		}()},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { calls++ })
			p := guardDo(t, mux, c.req, &calls)
			if p.code != http.StatusForbidden {
				t.Fatalf("%s 应被 WAF 拦为 403，实际 %d", c.name, p.code)
			}
			if p.handlerHit {
				t.Fatalf("%s 命中后不得进入业务 handler", c.name)
			}
		})
	}
}

// ===================== 判定点 3：CORS 预检 =====================

func TestGuard_CORSPreflight(t *testing.T) {
	snap := snapshotGuardState()
	defer snap.restore()

	cfgMu.Lock()
	dyna = nil
	cfg.Security.APIKey = "test-admin-key"
	cfg.Users = nil
	cfgMu.Unlock()

	trusted := "http://127.0.0.1:18889"

	// 非受信 origin → 403
	r1 := guardReq("OPTIONS", "/api/status", "198.51.100.41", "")
	r1.Header.Set("Origin", "https://evil.example")
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { calls++ })
	if p := guardDo(t, mux, r1, &calls); p.code != http.StatusForbidden {
		t.Fatalf("非受信 Origin 预检应 403，实际 %d", p.code)
	}

	// 受信 origin → 204
	r2 := guardReq("OPTIONS", "/api/status", "198.51.100.42", "")
	r2.Header.Set("Origin", trusted)
	if p := guardDo(t, mux, r2, &calls); p.code != http.StatusNoContent {
		t.Fatalf("受信 Origin 预检应 204，实际 %d", p.code)
	}
}

// ===================== 判定点 4/5/6：鉴权 + RBAC + 放行 =====================

func TestGuard_AuthAndRBAC(t *testing.T) {
	snap := snapshotGuardState()
	defer snap.restore()

	cfgMu.Lock()
	dyna = nil
	cfg.Security.APIKey = "test-admin-key"
	cfg.Users = []User{{Name: "ro1", APIKey: "test-readonly-key", Role: "readonly", Enabled: true}}
	cfg.Security.Mode = "normal"
	cfgMu.Unlock()

	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { calls++ })

	// 4a 无密钥访问受保护端点 → 401
	if p := guardDo(t, mux, guardReq("GET", "/api/admin/config", "198.51.100.51", ""), &calls); p.code != http.StatusUnauthorized {
		t.Fatalf("无密钥应 401，实际 %d", p.code)
	}

	// 4b 公开路由免鉴权
	if p := guardDo(t, mux, guardReq("GET", "/health", "198.51.100.52", ""), &calls); p.code != http.StatusOK {
		t.Fatalf("公开路由 /health 应 200，实际 %d", p.code)
	}

	// 5 readonly 访问写端点 → 403
	req := guardReq("POST", "/api/admin/config", "198.51.100.53", `{"path":"security.mode","value":"strict"}`)
	req.Header.Set("X-API-Key", "test-readonly-key")
	if p := guardDo(t, mux, req, &calls); p.code != http.StatusForbidden {
		t.Fatalf("readonly 写 admin 端点应 403，实际 %d", p.code)
	}

	// 6 admin 合法密钥 → 放行
	req = guardReq("GET", "/api/status", "198.51.100.54", "")
	req.Header.Set("X-API-Key", "test-admin-key")
	p := guardDo(t, mux, req, &calls)
	if p.code != http.StatusOK {
		t.Fatalf("admin 合法密钥应 200，实际 %d", p.code)
	}
	if !p.handlerHit {
		t.Fatal("放行请求应进入业务 handler")
	}
}

// ===================== 判定点：piiResponseWriter 不吞响应 =====================

func TestGuard_ResponseBodyPassThrough(t *testing.T) {
	snap := snapshotGuardState()
	defer snap.restore()

	cfgMu.Lock()
	dyna = nil
	cfg.Security.APIKey = "test-admin-key"
	cfg.Users = nil
	cfg.Security.PIIMaskEnabled = false // 关闭脱敏，验证原样透传
	cfgMu.Unlock()

	const want = `{"ok":true,"n":42}`
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(want))
	})

	req := guardReq("GET", "/api/status", "198.51.100.61", "")
	req.Header.Set("X-API-Key", "test-admin-key")
	p := guardDo(t, mux, req, &calls)
	if p.code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", p.code)
	}
	if p.body != want {
		t.Fatalf("响应体被改写：want %q got %q", want, p.body)
	}
}
