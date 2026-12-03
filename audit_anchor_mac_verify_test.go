// audit_anchor_mac_verify_test.go —— v5.5.35：锚点自身的 HMAC 进网关验签。
//
// 只校 prev 串联挡不住"重写整条链"：删掉一行后，后续每条的 prev 是明文，
// 攻击者把它改成前一条的 mac，串联就重新连续了；seq/root 也可以照抄。
// 真正钉死锚点内容的是 mac = HMAC(key, day|seq|root|at|prev)。
// 这条校验独立验签器（-key）一直有，网关内置接口直到本轮才补上。

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// tamperLastAnchorAt 改写最后一条锚点的时间戳，但保留 mac 与 prev 串联：
// 串联仍然连续、root 也与日志末条一致，只有 MAC 能发现内容被换过。
// （改 root 会被"末日锚点 root 不符"先抓到，测不出 MAC 这条独立防线。）
func tamperLastAnchorAt(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(auditAnchorPathVar)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var last auditAnchorLine
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatal(err)
	}
	last.At = "2026-12-03T00:00:00Z"
	b, err := json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	lines[len(lines)-1] = string(b)
	writeAnchor(t, auditAnchorPathVar, strings.Join(lines, "\n")+"\n")
}

func TestAnchorMacVerifyTrustsRealChain(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	resetAuditAnchorIndex()

	st := auditAnchorStats()
	if !st.MacChecked {
		t.Fatal("密钥文件在，索引必须真的验过 MAC")
	}
	if st.BadMac != 0 || !st.anchorEvidenceTrusted() {
		t.Fatalf("写侧自产锚点 MAC 必须全对，got bad_mac=%d trusted=%v", st.BadMac, st.anchorEvidenceTrusted())
	}
}

func TestAnchorMacVerifyFlagsRewrittenContent(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	tamperLastAnchorAt(t)
	resetAuditAnchorIndex()

	st := auditAnchorStats()
	if st.ChainBreaks != 0 {
		t.Fatalf("这个现场串联是连续的，断裂数应为 0，got %d", st.ChainBreaks)
	}
	if st.BadMac != 1 || st.FirstBadMacLine != 3 {
		t.Fatalf("最后一行的内容被换过必须报 1 处 MAC 不符且落在第 3 行，got bad_mac=%d first=%d", st.BadMac, st.FirstBadMacLine)
	}
	if st.anchorEvidenceTrusted() {
		t.Fatal("MAC 对不上不能说锚点证据可信")
	}
	if p := st.untrustedProblem(); !strings.Contains(p, "MAC") {
		t.Fatalf("problem 应说明 MAC 不符：%q", p)
	}
}

// 没有密钥就"没法验"，不是"验不过"：旧库/临时现场不该被误判成篡改。
func TestAnchorMacVerifyWithoutKeyDoesNotFlag(t *testing.T) {
	auditSandbox(t)
	body := anchorRaw("2026-12-03", 1, "", "m1") + "\n" +
		anchorRaw("2026-12-03", 2, "m1", "m2") + "\n"
	writeAnchor(t, auditAnchorPathVar, body)
	resetAuditAnchorIndex()

	st := auditAnchorStats()
	if st.MacChecked {
		t.Fatal("密钥文件不存在时不该声称验过 MAC")
	}
	if st.BadMac != 0 || !st.anchorEvidenceTrusted() {
		t.Fatalf("没法验 MAC 不等于验不过，got bad_mac=%d trusted=%v", st.BadMac, st.anchorEvidenceTrusted())
	}
}

// 密钥被换掉：旧锚点全部对不上，索引必须整份重算并如实报出，不能沿用旧结果。
func TestAnchorMacVerifyRescansWhenKeyRotates(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 2)
	if st := auditAnchorStats(); !st.MacChecked || st.BadMac != 0 {
		t.Fatalf("先决条件：当前密钥应能验通，got %+v", st)
	}
	if err := os.WriteFile(auditKeyPathVar, []byte(strings.Repeat("k", 32)), 0600); err != nil {
		t.Fatal(err)
	}

	st := auditAnchorStats()
	if !st.MacChecked {
		t.Fatal("换了密钥仍然是密钥可用状态")
	}
	if st.BadMac != st.Lines || st.BadMac == 0 {
		t.Fatalf("密钥换掉后每条锚点都该对不上，got bad_mac=%d lines=%d", st.BadMac, st.Lines)
	}
	if st.anchorEvidenceTrusted() {
		t.Fatal("MAC 全不符时证据不可信")
	}
}

// 接口层：串联连续、内容被换过的锚点必须让 intact 改判。
func TestAuditVerifyReportsBadAnchorMac(t *testing.T) {
	auditSandbox(t)
	resetConfigForTest(t)
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: "verify-mac-key", Enabled: true}}
	writeAuditN(t, 3)
	tamperLastAnchorAt(t)
	resetAuditAnchorIndex()

	day := time.Now().Format("2006-01-02")
	req := httptest.NewRequest("GET", "/api/admin/audit/verify?date="+day, nil)
	req.Header.Set("X-API-Key", "verify-mac-key")
	w := httptest.NewRecorder()
	handleAuditVerify(w, req)

	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("验签接口应 200，got %d body=%q", w.Code, body)
	}
	if strings.Contains(body, `"intact":true`) {
		t.Fatalf("锚点内容被换过却报 intact=true：%q", body)
	}
	if !strings.Contains(body, `"bad_mac":1`) {
		t.Fatalf("响应要如实报 bad_mac：%q", body)
	}
	if !strings.Contains(body, "MAC") {
		t.Fatalf("problem 应说明 MAC 不符：%q", body)
	}
}
