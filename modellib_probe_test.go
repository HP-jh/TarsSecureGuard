package main

// modellib_probe_test.go —— v5.5.20：本地服务探测必须有界且可缓存。
//
// v5.5.19 引入了"本地 ollama/lmstudio 真探测"，但复用的是 models.go 里
// 无超时的 http.Get：每个 catalog/recommend/plan 请求都会对 localhost 发一次
// 可无限等待的请求。端口被 DROP 时管理面就卡住。这里把三条契约钉住：
//   1. 探测有超时上限，慢服务不能拖住调用方；
//   2. 同一个 provider 在 TTL 内只探一次（失败也缓存，避免反复重试）；
//   3. 不可探测的本地协议不发请求，直接未就绪。

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// 超时上限：慢于 timeout 的服务一律判不可达，且调用方等待时间被 timeout 截断。
func TestProbeBoundedByTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()

	start := time.Now()
	if httpReachable(slow.URL, 20*time.Millisecond) {
		t.Fatalf("慢服务在 20ms 超时下不应判可达")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("探测等待 %v，超出超时上限太多", elapsed)
	}

	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer fast.Close()
	if !httpReachable(fast.URL, 20*time.Millisecond) {
		t.Fatalf("正常响应应判可达")
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	if httpReachable(bad.URL, 20*time.Millisecond) {
		t.Fatalf("503 不应判可达")
	}
}

// TTL 内只探一次：第二次调用直接吃缓存，过期后重新探。
func TestProbeCachedWithinTTL(t *testing.T) {
	resetLocalProbeCache()
	calls := 0
	origFn := probeLocalProviderFn
	origNow := localProbeNow
	t.Cleanup(func() {
		probeLocalProviderFn = origFn
		localProbeNow = origNow
		resetLocalProbeCache()
	})

	clock := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	localProbeNow = func() time.Time { return clock }
	probeLocalProviderFn = func(pid string) bool {
		calls++
		return pid == "ollama"
	}

	if !localProviderLive("ollama") {
		t.Fatal("第一次探测应返回 true")
	}
	if !localProviderLive("ollama") {
		t.Fatal("缓存命中应返回同一个结果（true）")
	}
	if calls != 1 {
		t.Fatalf("TTL 内应只探一次，实际 %d 次", calls)
	}

	clock = clock.Add(localProbeTTL - time.Second)
	if !localProviderLive("ollama") {
		t.Fatal("TTL 内仍应命中缓存并返回 true")
	}
	if calls != 1 {
		t.Fatalf("TTL 边界内不该重探，实际 %d 次", calls)
	}

	clock = clock.Add(2 * time.Second)
	localProviderLive("ollama")
	if calls != 2 {
		t.Fatalf("过期后应重探，实际 %d 次", calls)
	}
}

// 不可探测的本地协议（vllm/llamacpp/localai…）不发请求，直接未就绪。
func TestProbeUnknownLocalNoRequest(t *testing.T) {
	resetLocalProbeCache()
	calls := 0
	origFn := probeLocalProviderFn
	t.Cleanup(func() {
		probeLocalProviderFn = origFn
		resetLocalProbeCache()
	})
	probeLocalProviderFn = func(pid string) bool { calls++; return true }

	for _, pid := range []string{"vllm", "llamacpp", "localai", "xinference", "tgi", "mlc-llm"} {
		if localProviderLive(pid) {
			t.Errorf("%s 不可探测，应判未就绪", pid)
		}
	}
	if calls != 0 {
		t.Errorf("不可探测的协议不该发任何请求，实际 %d 次", calls)
	}
}

// 一次 catalog 构建里，每个本地 provider 只探一次；重复调 catalog 在 TTL 内不再探。
func TestCatalogReusesProbeResult(t *testing.T) {
	resetLocalProbeCache()
	calls := 0
	origFn := probeLocalProviderFn
	t.Cleanup(func() {
		probeLocalProviderFn = origFn
		resetLocalProbeCache()
	})
	probeLocalProviderFn = func(pid string) bool { calls++; return false }

	_ = modelCatalog()
	first := calls
	if first == 0 {
		t.Fatal("首次构建应至少探测一次")
	}
	_ = modelCatalog()
	if calls != first {
		t.Fatalf("第二次构建应命中缓存：第一次 %d 次，第二次累计 %d 次", first, calls)
	}
}
