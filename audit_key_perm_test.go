package main

// v5.5.42：密钥文件权限宽于 0600，等于"同机其他用户能读到密钥"。
// HMAC 链的全部保证是"没有密钥算不出 hash"；密钥可被别人读，这条保证就没了，
// 链本身算得通也不能再宣称 intact。对照组：改回 0600 立刻恢复可信，证明判据
// 只看权限、不是一次性粘住的状态。

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func verifyBody(t *testing.T, apiKey string) string {
	t.Helper()
	resetConfigForTest(t)
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: apiKey, Enabled: true}}
	day := time.Now().Format("2006-01-02")
	req := httptest.NewRequest("GET", "/api/admin/audit/verify?date="+day, nil)
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()
	handleAuditVerify(w, req)
	if w.Code != 200 {
		t.Fatalf("验签接口应 200，got %d body=%q", w.Code, w.Body.String())
	}
	return w.Body.String()
}

// TestAuditKeyPermDefaultIsClean：正常 0600 不报权限问题。
func TestAuditKeyPermDefaultIsClean(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	if issue := auditKeyInsecurePerm(); issue != "" {
		t.Fatalf("0600 不该报权限问题：%s", issue)
	}
	body := verifyBody(t, "perm-clean-key")
	if !strings.Contains(body, `"intact":true`) {
		t.Fatalf("权限正常时链应 intact：%q", body)
	}
	if strings.Contains(body, "keyPermIssue") {
		t.Fatalf("权限正常却报了 keyPermIssue：%q", body)
	}
}

// TestAuditKeyPermWorldReadableFailClosed：0644 必须判不可信，并点明应为 0600。
func TestAuditKeyPermWorldReadableFailClosed(t *testing.T) {
	skipIfNoPOSIXPerm(t)
	auditSandbox(t)
	writeAuditN(t, 3)
	if err := os.Chmod(auditKeyPathVar, 0644); err != nil {
		t.Fatal(err)
	}
	issue := auditKeyInsecurePerm()
	if issue == "" {
		t.Fatal("0644 必须报权限过宽")
	}
	if !strings.Contains(issue, "0600") || !strings.Contains(issue, "已泄露") {
		t.Fatalf("原因要说清应为 0600 且按已泄露处理：%s", issue)
	}
	body := verifyBody(t, "perm-wide-key")
	if strings.Contains(body, `"intact":true`) {
		t.Fatalf("密钥可被其他用户读，不能报 intact=true：%q", body)
	}
	if !strings.Contains(body, `"keyPermIssue"`) {
		t.Fatalf("响应要带 keyPermIssue：%q", body)
	}
}

// TestAuditKeyPermGroupReadableFailClosed：0640（组可读）同样不可信。
func TestAuditKeyPermGroupReadableFailClosed(t *testing.T) {
	skipIfNoPOSIXPerm(t)
	auditSandbox(t)
	writeAuditN(t, 3)
	if err := os.Chmod(auditKeyPathVar, 0640); err != nil {
		t.Fatal(err)
	}
	if issue := auditKeyInsecurePerm(); !strings.Contains(issue, "0640") {
		t.Fatalf("组可读也要报，且带实际权限位：%q", issue)
	}
	body := verifyBody(t, "perm-group-key")
	if strings.Contains(body, `"intact":true`) {
		t.Fatalf("0640 不能报 intact=true：%q", body)
	}
}

// TestAuditKeyPermRestoredTrusted：改回 0600 立刻恢复可信，判据只看当前权限。
func TestAuditKeyPermRestoredTrusted(t *testing.T) {
	skipIfNoPOSIXPerm(t)
	auditSandbox(t)
	writeAuditN(t, 3)
	if err := os.Chmod(auditKeyPathVar, 0666); err != nil {
		t.Fatal(err)
	}
	if body := verifyBody(t, "perm-fix-key"); !strings.Contains(body, `"keyPermIssue"`) {
		t.Fatalf("0666 应报权限问题：%q", body)
	}
	if err := os.Chmod(auditKeyPathVar, 0600); err != nil {
		t.Fatal(err)
	}
	body := verifyBody(t, "perm-back-key")
	if strings.Contains(body, "keyPermIssue") {
		t.Fatalf("改回 0600 后不该再报：%q", body)
	}
	if !strings.Contains(body, `"intact":true`) {
		t.Fatalf("改回 0600 后应恢复 intact：%q", body)
	}
}
