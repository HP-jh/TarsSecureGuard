package main

// v5.5.41：审计写入签名状态要能"被读出来"。
// v5.5.40 之后密钥在运行中失效只会降级写入并打一条 warn-once 日志，验签接口
// 依旧回 intact=true——历史链确实没断，但"今天新写的条目已经不含 MAC"这件事
// 没有任何对外可见信号。这组用例锁：状态可探测、原因说清、同钥恢复自动回切。

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// verifyWithKey 走一次真实的验签 handler。
func verifyWithKey(t *testing.T, apiKey, query string) string {
	t.Helper()
	resetConfigForTest(t)
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: apiKey, Enabled: true}}
	req := httptest.NewRequest("GET", "/api/admin/audit/verify?"+query, nil)
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()
	handleAuditVerify(w, req)
	if w.Code != 200 {
		t.Fatalf("验签接口应 200，got %d body=%q", w.Code, w.Body.String())
	}
	return w.Body.String()
}

// TestAuditSigningStateHealthy：密钥在位时状态为 hmac，且接口里带着这个字段。
func TestAuditSigningStateHealthy(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	if state, why := auditSigningState(); state != auditSigningHmac || why != "" {
		t.Fatalf("密钥在位应为 hmac，got %s %q", state, why)
	}
	day := time.Now().Format("2006-01-02")
	if body := verifyWithKey(t, "signing-ok-key", "date="+day); !strings.Contains(body, `"signing":"hmac"`) {
		t.Fatalf("响应缺 signing=hmac：%q", body)
	}
}

// TestAuditSigningStateAfterKeyRemoved：密钥被删，探测必须立刻报降级并说明原因。
func TestAuditSigningStateAfterKeyRemoved(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	if err := os.Remove(auditKeyPathVar); err != nil {
		t.Fatal(err)
	}
	state, why := auditSigningState()
	if state != auditSigningDegraded {
		t.Fatalf("密钥已删应为 degraded，got %s", state)
	}
	if !strings.Contains(why, "不存在") {
		t.Fatalf("原因要点明密钥缺失：%q", why)
	}
	day := time.Now().Format("2006-01-02")
	body := verifyWithKey(t, "signing-gone-key", "date="+day)
	if !strings.Contains(body, `"signing":"degraded"`) {
		t.Fatalf("响应未报降级：%q", body)
	}
	if !strings.Contains(body, `"signingReason"`) {
		t.Fatalf("降级必须给原因：%q", body)
	}
}

// TestAuditSigningStateAfterKeyReplaced：换成另一把钥不是"恢复"，不能被当正常。
func TestAuditSigningStateAfterKeyReplaced(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3) // 让进程内缓存住旧钥
	if err := os.WriteFile(auditKeyPathVar, []byte(strings.Repeat("z", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	state, why := auditSigningState()
	if state != auditSigningDegraded {
		t.Fatalf("密钥被换应为 degraded，got %s", state)
	}
	if !strings.Contains(why, "不一致") {
		t.Fatalf("原因要点明密钥已换：%q", why)
	}
}

// TestAuditSigningStateTruncatedKey：长度异常同样是降级，不是"首次启动"。
func TestAuditSigningStateTruncatedKey(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 2)
	if err := os.WriteFile(auditKeyPathVar, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if state, why := auditSigningState(); state != auditSigningDegraded || !strings.Contains(why, "长度异常") {
		t.Fatalf("截断密钥应报长度异常，got %s %q", state, why)
	}
}

// TestAuditSigningRecoversWhenSameKeyRestored：同一把钥放回去，下一次写自动回切。
func TestAuditSigningRecoversWhenSameKeyRestored(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	key, err := os.ReadFile(auditKeyPathVar)
	if err != nil || len(key) != 32 {
		t.Fatalf("读密钥失败: %v len=%d", err, len(key))
	}
	if err := os.Remove(auditKeyPathVar); err != nil {
		t.Fatal(err)
	}
	writeAuditN(t, 1) // 触发降级
	if !auditSigningDegradedFlag.Load() {
		t.Fatal("密钥删除后写入，应置降级标记")
	}
	if state, _ := auditSigningState(); state != auditSigningDegraded {
		t.Fatal("写入降级后探测也应是 degraded")
	}
	if err := os.WriteFile(auditKeyPathVar, key, 0600); err != nil {
		t.Fatal(err)
	}
	writeAuditN(t, 1) // 复核通过 → 回切
	if auditSigningDegradedFlag.Load() {
		t.Fatal("同一把密钥恢复后应清掉降级标记")
	}
	if state, why := auditSigningState(); state != auditSigningHmac || why != "" {
		t.Fatalf("恢复后应为 hmac，got %s %q", state, why)
	}
}
