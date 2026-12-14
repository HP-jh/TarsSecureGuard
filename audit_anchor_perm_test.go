package main

// v5.5.43：锚点文件权限宽于 0600，等于"链外证据可被别人改写"。
// 锚点的全部价值是补上链自身看不见的两种篡改：尾部截断与整日删除。
// 别人能写它，这两种篡改就能把证据一起改掉，链照样算得通——所以不能再称 intact。
// 对照组：改回 0600 立刻恢复可信，证明判据只看当前权限、不是一次性粘住的状态。

import (
	"os"
	"strings"
	"testing"
)

// TestAuditAnchorPermDefaultIsClean：正常 0600 不报权限问题，链 intact。
func TestAuditAnchorPermDefaultIsClean(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	if _, err := os.Stat(auditAnchorPath()); err != nil {
		t.Fatalf("夹具应已生成锚点文件：%v", err)
	}
	if issue := auditAnchorInsecurePerm(); issue != "" {
		t.Fatalf("0600 不该报权限问题：%s", issue)
	}
	body := verifyBody(t, "anchor-perm-clean-key")
	if !strings.Contains(body, `"intact":true`) {
		t.Fatalf("权限正常时链应 intact：%q", body)
	}
	if strings.Contains(body, "anchorPermIssue") {
		t.Fatalf("权限正常时不该出现 anchorPermIssue：%q", body)
	}
}

// TestAuditAnchorPermWorldWritableFailClosed：0666 可被任何人替换锚点，必须翻 intact 并报"可写"。
func TestAuditAnchorPermWorldWritableFailClosed(t *testing.T) {
	skipIfNoPOSIXPerm(t)
	auditSandbox(t)
	writeAuditN(t, 3)
	if err := os.Chmod(auditAnchorPath(), 0666); err != nil {
		t.Fatal(err)
	}
	issue := auditAnchorInsecurePerm()
	if !strings.Contains(issue, "0666") || !strings.Contains(issue, "写入或替换") {
		t.Fatalf("0666 必须报可写问题，got %q", issue)
	}
	body := verifyBody(t, "anchor-perm-writable-key")
	if !strings.Contains(body, `"intact":false`) {
		t.Fatalf("锚点可被他人写时不得报 intact：%q", body)
	}
	if !strings.Contains(body, `"anchorPermIssue"`) {
		t.Fatalf("响应应带 anchorPermIssue：%q", body)
	}
	if !strings.Contains(body, `"problem"`) {
		t.Fatalf("problem 应给出同一句原因：%q", body)
	}
}

// TestAuditAnchorPermGroupReadFailClosed：0640 只泄露根哈希不泄露可写，措辞必须区分。
func TestAuditAnchorPermGroupReadFailClosed(t *testing.T) {
	skipIfNoPOSIXPerm(t)
	auditSandbox(t)
	writeAuditN(t, 3)
	if err := os.Chmod(auditAnchorPath(), 0640); err != nil {
		t.Fatal(err)
	}
	issue := auditAnchorInsecurePerm()
	if !strings.Contains(issue, "0640") || !strings.Contains(issue, "可读") {
		t.Fatalf("0640 应按泄露口径报，got %q", issue)
	}
	if strings.Contains(issue, "写入或替换") {
		t.Fatalf("0640 属主以外不可写，不该说可写：%q", issue)
	}
	body := verifyBody(t, "anchor-perm-group-key")
	if !strings.Contains(body, `"intact":false`) {
		t.Fatalf("锚点元信息泄露时不得报 intact：%q", body)
	}
}

// TestAuditAnchorPermRestoredTrusted：改回 0600 立即回到可信，不粘住降级状态。
func TestAuditAnchorPermRestoredTrusted(t *testing.T) {
	skipIfNoPOSIXPerm(t)
	auditSandbox(t)
	writeAuditN(t, 3)
	if err := os.Chmod(auditAnchorPath(), 0644); err != nil {
		t.Fatal(err)
	}
	if body := verifyBody(t, "anchor-perm-restore-key"); !strings.Contains(body, `"intact":false`) {
		t.Fatalf("0644 时应为 false：%q", body)
	}
	if err := os.Chmod(auditAnchorPath(), 0600); err != nil {
		t.Fatal(err)
	}
	if issue := auditAnchorInsecurePerm(); issue != "" {
		t.Fatalf("改回 0600 后不该再报：%s", issue)
	}
	body := verifyBody(t, "anchor-perm-restore-key")
	if !strings.Contains(body, `"intact":true`) {
		t.Fatalf("改回 0600 应立即恢复 intact：%q", body)
	}
}
