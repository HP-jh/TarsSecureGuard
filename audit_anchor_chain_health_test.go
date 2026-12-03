// audit_anchor_chain_health_test.go —— v5.5.33：锚点文件自身完不完整，HTTP 验签必须看得见。
//
// 背景：v5.5.22 的增量索引只关心"每日最大 seq / 末日锚点"，解析不了的行默默跳过，
// 锚点之间的 prev 串联根本没看。于是攻击者删掉锚点文件中间一行（或塞一行垃圾）后，
// 末日锚点可能退回更早的一条，`auditV3CheckAnchor` 的"锚点落后属正常窗口"分支
// 会把尾部截断当成正常，HTTP 接口照样回 intact=true。
// 独立验签器（cmd/tsg-audit-verify）一直校 prev 串联，这里让网关内置接口同源。

package main

import (
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// anchorRaw 造一条锚点行，prev/mac 由调用方指定，用来拼"被改过"的锚点文件。
func anchorRaw(day string, seq int, prev, mac string) string {
	return fmt.Sprintf(`{"day":%q,"seq":%d,"root":"r%d","at":"2026-12-03T10:00:00Z","prev":%q,"mac":%q}`,
		day, seq, seq, prev, mac)
}

func anchorHealth(t *testing.T) auditAnchorStat {
	t.Helper()
	resetAuditAnchorIndex()
	return auditAnchorStats()
}

func TestAnchorChainHealthCleanChainTrusted(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)

	st := anchorHealth(t)
	if !st.Exists || st.Lines != 3 {
		t.Fatalf("锚点应有 3 行，got exists=%v lines=%d", st.Exists, st.Lines)
	}
	if st.ChainBreaks != 0 || st.BadLines != 0 || !st.anchorEvidenceTrusted() {
		t.Fatalf("写侧自产的锚点链必须可信，got breaks=%d bad=%d", st.ChainBreaks, st.BadLines)
	}
}

func TestAnchorChainHealthDeletedMiddleRowFlagged(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 4)

	raw, err := os.ReadFile(auditAnchorPathVar)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 4 {
		t.Fatalf("应有 4 条锚点，got %d", len(lines))
	}
	// 删掉第 2 条：第 3 条的 prev 指向它，串联立刻断
	tampered := strings.Join([]string{lines[0], lines[2], lines[3]}, "\n") + "\n"
	writeAnchor(t, auditAnchorPathVar, tampered)

	st := anchorHealth(t)
	if st.ChainBreaks != 1 {
		t.Fatalf("删中间一行必须报 1 处断裂，got %d", st.ChainBreaks)
	}
	if st.FirstBreakLine != 2 {
		t.Fatalf("断裂应落在第 2 个锚点行，got %d", st.FirstBreakLine)
	}
	if st.anchorEvidenceTrusted() {
		t.Fatal("锚点链断过，不能再说证据可信")
	}
}

func TestAnchorChainHealthDeclaredAbortNotTamper(t *testing.T) {
	auditSandbox(t)
	body := anchorRaw("2026-12-03", 1, "", "m1") + "\n" +
		anchorRaw("2026-12-03", 2, "m1", "m2") + "\n" +
		anchorRaw("2026-12-03", 3, "aborted:deadbeef", "m3") + "\n" +
		anchorRaw("2026-12-03", 4, "m3", "m4") + "\n"
	writeAnchor(t, auditAnchorPathVar, body)

	st := anchorHealth(t)
	if st.ChainBreaks != 0 {
		t.Fatalf("写侧声明的中断不是篡改，got breaks=%d", st.ChainBreaks)
	}
	if st.BreaksDeclared != 1 {
		t.Fatalf("应记 1 处声明中断，got %d", st.BreaksDeclared)
	}
	if !st.anchorEvidenceTrusted() {
		t.Fatal("只有声明中断时锚点证据仍应可信")
	}
}

func TestAnchorChainHealthLegacyUnchainedTolerated(t *testing.T) {
	auditSandbox(t)
	// 5.5 早期锚点没有串联：整份文件 prev 都为空，按旧格式容忍，不误报
	body := anchorRaw("2026-11-01", 1, "", "a") + "\n" +
		anchorRaw("2026-11-01", 2, "", "b") + "\n" +
		anchorRaw("2026-11-01", 3, "", "c") + "\n"
	writeAnchor(t, auditAnchorPathVar, body)

	st := anchorHealth(t)
	if st.ChainBreaks != 0 || !st.anchorEvidenceTrusted() {
		t.Fatalf("旧格式未串联文件不该误报，got breaks=%d", st.ChainBreaks)
	}
}

func TestAnchorChainHealthInsertedLegacyLineFlagged(t *testing.T) {
	auditSandbox(t)
	// 新链里插一条"旧格式"行（prev 为空）：一旦出现过串联，空 prev 就算断裂
	body := anchorRaw("2026-12-03", 1, "", "m1") + "\n" +
		anchorRaw("2026-12-03", 2, "m1", "m2") + "\n" +
		anchorRaw("2026-12-03", 3, "", "mx") + "\n" +
		anchorRaw("2026-12-03", 4, "m2", "m4") + "\n"
	writeAnchor(t, auditAnchorPathVar, body)

	st := anchorHealth(t)
	// 插入行本身断了（第 3 行）；它后面那条的 prev 指向真实第 3 条的 mac，也接不上，
	// 于是级联报 2 处——两处都是真断裂，不能只报第一处就收工。
	if st.ChainBreaks != 2 || st.FirstBreakLine != 3 {
		t.Fatalf("插入的旧格式行必须在第 3 行报断裂，got breaks=%d first=%d", st.ChainBreaks, st.FirstBreakLine)
	}
}

func TestAnchorChainHealthBadLineCounted(t *testing.T) {
	auditSandbox(t)
	body := anchorRaw("2026-12-03", 1, "", "m1") + "\n" +
		"{这不是 JSON\n" +
		anchorRaw("2026-12-03", 2, "m1", "m2") + "\n"
	writeAnchor(t, auditAnchorPathVar, body)

	st := anchorHealth(t)
	if st.BadLines != 1 {
		t.Fatalf("坏行应计 1 条，got %d", st.BadLines)
	}
	if st.anchorEvidenceTrusted() {
		t.Fatal("锚点文件里有坏行，证据不可信")
	}
}

func TestAnchorChainHealthOversizeLineCounted(t *testing.T) {
	auditSandbox(t)
	huge := strings.Repeat("x", indexMaxPendingBytes+4096)
	body := anchorRaw("2026-12-03", 1, "", "m1") + "\n" + huge + "\n"
	writeAnchor(t, auditAnchorPathVar, body)

	st := anchorHealth(t)
	if st.BadLines != 1 {
		t.Fatalf("超长垃圾行应计为 1 条坏行，got %d", st.BadLines)
	}
	if st.Lines != 1 {
		t.Fatalf("垃圾行不能算有效锚点行，got %d", st.Lines)
	}
}

// 接口层：锚点被删一行后，链本身仍自洽（锚点 seq=2 对得上日志末条），
// 旧实现会回 intact=true；v5.5.33 必须改判并说明原因。
func TestAuditVerifyReportsUntrustedAnchorFile(t *testing.T) {
	auditSandbox(t)
	resetConfigForTest(t)
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: "verify-anchor-key", Enabled: true}}
	writeAuditN(t, 2)

	raw, err := os.ReadFile(auditAnchorPathVar)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	writeAnchor(t, auditAnchorPathVar, strings.Join(lines[1:], "\n")+"\n")
	resetAuditAnchorIndex()

	day := time.Now().Format("2006-01-02")
	req := httptest.NewRequest("GET", "/api/admin/audit/verify?date="+day, nil)
	req.Header.Set("X-API-Key", "verify-anchor-key")
	w := httptest.NewRecorder()
	handleAuditVerify(w, req)

	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("验签接口应 200，got %d body=%q", w.Code, body)
	}
	if strings.Contains(body, `"intact":true`) {
		t.Fatalf("锚点文件被改过却报 intact=true：%q", body)
	}
	if !strings.Contains(body, `"anchorChainOk":false`) {
		t.Fatalf("响应必须显式报 anchorChainOk=false：%q", body)
	}
	if !strings.Contains(body, "锚点文件自身不完整") {
		t.Fatalf("problem 应说明锚点文件自身不完整：%q", body)
	}
}
