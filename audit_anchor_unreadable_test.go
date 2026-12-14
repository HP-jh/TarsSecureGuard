// audit_anchor_unreadable_test.go —— v5.5.34：锚点文件"在但读不了"必须 fail-closed。
// 此前 auditAnchorLoadLocked 用一个 ok=false 同时表示"文件不存在/为空"和"读失败"，
// 验签就只能看到 Exists=false，把"证据不可用"当成"没有锚点"，照样回 intact=true。
// 用目录冒充锚点文件：Open 成功、Stat 有大小、ReadAt 返回 EISDIR，稳定复现读失败。

package main

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// unreadableAnchor 把锚点路径换成一个目录，模拟"文件在但读不了"。
func unreadableAnchor(t *testing.T) {
	t.Helper()
	if err := os.RemoveAll(auditAnchorPathVar); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(auditAnchorPathVar, 0700); err != nil {
		t.Fatal(err)
	}
	resetAuditAnchorIndex()
}

func TestAnchorStatsReportsUnreadableFile(t *testing.T) {
	skipIfNoPOSIXPerm(t)
	auditSandbox(t)
	resetAuditAnchorIndex()
	unreadableAnchor(t)

	st := auditAnchorStats()
	if !st.Exists {
		t.Fatal("锚点路径有东西（只是读不了），Exists 应为 true")
	}
	if st.ReadError == "" {
		t.Fatal("读失败必须落在 ReadError 上，不能静默当成零值")
	}
	if st.anchorEvidenceTrusted() {
		t.Fatal("读不了的锚点文件不能算可信证据")
	}
	if p := st.untrustedProblem(); !strings.Contains(p, "无法读取") {
		t.Fatalf("problem 应说明无法读取：%q", p)
	}
}

// 不存在的文件仍是"旧库没有锚点"，不能因为这次改动误报。
func TestAnchorStatsMissingFileIsNotReadError(t *testing.T) {
	auditSandbox(t)
	resetAuditAnchorIndex()

	st := auditAnchorStats()
	if st.Exists || st.ReadError != "" {
		t.Fatalf("文件不存在时不应报读错误，got %+v", st)
	}
	if !st.anchorEvidenceTrusted() {
		t.Fatal("没有锚点文件（5.5.6 之前）仍属已知状态，不该判不可信")
	}
}

// 接口层：日志链本身完好，但锚点读不了时不能再回 intact=true。
func TestAuditVerifyReportsUnreadableAnchor(t *testing.T) {
	skipIfNoPOSIXPerm(t)
	auditSandbox(t)
	resetConfigForTest(t)
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: "verify-unreadable-key", Enabled: true}}
	writeAuditN(t, 2)
	unreadableAnchor(t)

	day := time.Now().Format("2006-01-02")
	req := httptest.NewRequest("GET", "/api/admin/audit/verify?date="+day, nil)
	req.Header.Set("X-API-Key", "verify-unreadable-key")
	w := httptest.NewRecorder()
	handleAuditVerify(w, req)

	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("验签接口应 200，got %d body=%q", w.Code, body)
	}
	if strings.Contains(body, `"intact":true`) {
		t.Fatalf("锚点读不了却报 intact=true：%q", body)
	}
	if !strings.Contains(body, `"anchorChainOk":false`) {
		t.Fatalf("响应必须显式报 anchorChainOk=false：%q", body)
	}
	if !strings.Contains(body, "无法读取") {
		t.Fatalf("problem 应说明锚点文件无法读取：%q", body)
	}
	if strings.Contains(body, "该日无锚点") {
		t.Fatalf("读不了不等于没有锚点，note 不能误导：%q", body)
	}
}

// 只读检查器也要同口径：锚点读不了时 audit.chain 不能报健康。
func TestAuditChainCheckFailsOnUnreadableAnchor(t *testing.T) {
	skipIfNoPOSIXPerm(t)
	auditSandbox(t)
	writeAuditN(t, 2)
	unreadableAnchor(t)

	if out, err := (agentCheckAdapter{}).Run("audit.chain"); err == nil {
		t.Fatalf("锚点不可读时 audit.chain 应报错，got %q", out)
	}
}
