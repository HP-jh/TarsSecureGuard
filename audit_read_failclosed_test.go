// audit_read_failclosed_test.go —— v5.5.30：网关自身读审计文件时，读取中止必须 fail-closed。
//
// 背景：独立验签器（cmd/tsg-audit-verify）一直检查 Scanner.Err()，网关自己的
// auditV2Verify / handleAuditExport 却只看"扫到哪算哪"。后果是同一份证据两个结论：
// 网关说"全链通过"，第三方工具还能往下读；导出则悄悄少一截，拿去做仲裁会被当成
// "当天就这么多"。这里把两条读路径都钉死。

package main

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// appendOversizeLine 在当日审计文件末尾追加一条超过单行上限的行。
// 真实攻击面：审计 detail 由调用方给，写一条超长行就能把后面的验证卡住。
func appendOversizeLine(t *testing.T, path string) {
	t.Helper()
	huge := `{"seq":9999,"detail":"` + strings.Repeat("x", auditV2MaxLineBytes+4096) + `"}`
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		t.Fatalf("打开审计文件: %v", err)
	}
	if _, err := f.WriteString(huge + "\n"); err != nil {
		f.Close()
		t.Fatalf("追加超长行: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("关闭审计文件: %v", err)
	}
}

func TestAuditVerifyFailsClosedOnOversizeLine(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 2)
	appendOversizeLine(t, auditDayFile(d))

	day := time.Now().Format("2006-01-02")
	total, broken, msg := auditV2Verify(day)
	if broken == 0 {
		t.Fatalf("超长行之后的条目未被校验，必须计为断点；total=%d msg=%q", total, msg)
	}
	if !strings.Contains(msg, "读取中止") || !strings.Contains(msg, "未被校验") {
		t.Fatalf("错误说明必须如实讲清'后面没验'，got %q", msg)
	}
	if total != 2 {
		t.Fatalf("断点前已验条目数应为 2，got %d", total)
	}
}

func TestAuditVerifyPassesCleanChain(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	day := time.Now().Format("2006-01-02")
	total, broken, msg := auditV2Verify(day)
	if broken != 0 || total != 3 || msg != "" {
		t.Fatalf("正常链不该报问题：total=%d broken=%d msg=%q", total, broken, msg)
	}
}

func TestAuditExportRefusesIncompleteFile(t *testing.T) {
	d := auditSandbox(t)
	resetConfigForTest(t)
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: "export-test-key", Enabled: true}}
	writeAuditN(t, 2)
	appendOversizeLine(t, auditDayFile(d))

	day := time.Now().Format("2006-01-02")
	req := httptest.NewRequest("GET", "/api/admin/audit/export?date="+day, nil)
	req.Header.Set("X-API-Key", "export-test-key")
	w := httptest.NewRecorder()
	handleAuditExport(w, req)

	if w.Code != 500 {
		t.Fatalf("导出遇到读取中止必须 500，got %d body=%q", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "导出中止") {
		t.Fatalf("错误体应说明导出中止，got %q", w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"seq":1`) {
		t.Fatal("失败时不得返回半截审计内容")
	}
}

func TestAuditExportNormalDay(t *testing.T) {
	auditSandbox(t)
	resetConfigForTest(t)
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: "export-test-key", Enabled: true}}
	writeAuditN(t, 2)

	day := time.Now().Format("2006-01-02")
	req := httptest.NewRequest("GET", "/api/admin/audit/export?date="+day, nil)
	req.Header.Set("X-API-Key", "export-test-key")
	w := httptest.NewRecorder()
	handleAuditExport(w, req)

	if w.Code != 200 {
		t.Fatalf("正常导出应 200，got %d body=%q", w.Code, w.Body.String())
	}
	if n := strings.Count(strings.TrimSpace(w.Body.String()), "\n") + 1; n != 2 {
		t.Fatalf("导出条目数应为 2，got %d", n)
	}
}
