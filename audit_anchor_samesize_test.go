// audit_anchor_samesize_test.go —— v5.5.36：同尺寸原地改写不能靠"重启才发现"。
//
// 增量索引靠 (path, size, 密钥指纹) 判断"文件没变"，可"同尺寸原地改写"根本不改 size：
// 把最后一条锚点的 at（或 root）改掉、总字节数保持不变，缓存就一直拿着旧的解析结果
// 和旧的 MAC 结论。攻击者不必删行、不必改长度，只要进程不重启，验签永远回 intact。
// 这条用"末行原文复核 + mtime"补上——末行被换过就整份重扫，MAC 立刻报不符。

package main

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// tamperLastAnchorAtSameSize 把最后一条锚点 at 的年份首字符 2 改成 3：
// 字节数完全不变，prev 串联与 root 也都不动——只有 MAC 与"末行原文"能发现。
func tamperLastAnchorAtSameSize(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(auditAnchorPathVar)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	mark := `"at":"`
	i := strings.LastIndex(s, mark)
	if i < 0 {
		t.Fatal("锚点行里找不到 at 字段")
	}
	j := i + len(mark)
	if s[j] != '2' {
		t.Fatalf("at 年份应以 2 开头，got %q", s[j:j+1])
	}
	writeAnchor(t, auditAnchorPathVar, s[:j]+"3"+s[j+1:])
	fi, err := os.Stat(auditAnchorPathVar)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != int64(len(raw)) {
		t.Fatalf("夹具必须保持字节数不变：before=%d after=%d", len(raw), fi.Size())
	}
}

// 常驻进程（不重启、不 reset 索引）也必须当场发现末行被改写。
func TestAnchorIndexDetectsSameSizeRewrite(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	resetAuditAnchorIndex()
	if st := auditAnchorStats(); !st.anchorEvidenceTrusted() {
		t.Fatalf("先决条件：干净锚点应可信，got %+v", st)
	}

	tamperLastAnchorAtSameSize(t)

	st := auditAnchorStats() // 故意不 resetAuditAnchorIndex：模拟一直没重启的网关
	if st.BadMac != 1 || st.FirstBadMacLine != 3 {
		t.Fatalf("同尺寸改写必须当场报 1 处 MAC 不符且落在第 3 行，got bad_mac=%d first=%d", st.BadMac, st.FirstBadMacLine)
	}
	if st.anchorEvidenceTrusted() {
		t.Fatal("末行被换过还说锚点证据可信")
	}
}

// mtime 可以被 utimensat/utime 设回去，所以不能只信 mtime：末行原文复核才是兜底。
func TestAnchorIndexDetectsSameSizeRewriteWithMtimeFrozen(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	fi, err := os.Stat(auditAnchorPathVar)
	if err != nil {
		t.Fatal(err)
	}
	frozen := fi.ModTime().Add(-2 * time.Hour)
	if err := os.Chtimes(auditAnchorPathVar, frozen, frozen); err != nil {
		t.Fatal(err)
	}
	resetAuditAnchorIndex()
	if st := auditAnchorStats(); !st.anchorEvidenceTrusted() {
		t.Fatalf("先决条件：干净锚点应可信，got %+v", st)
	}

	// 改写末行后把 mtime 设回同一个值：mtime 这一关被骗过，只剩末行原文能对上
	tamperLastAnchorAtSameSize(t)
	if err := os.Chtimes(auditAnchorPathVar, frozen, frozen); err != nil {
		t.Fatal(err)
	}

	auditAnchorProbeBytes.Store(0)
	st := auditAnchorStats()
	if n := auditAnchorProbeBytes.Load(); n == 0 || n > auditAnchorTailWindow {
		t.Fatalf("末行复核应只读一个尾部窗口，got %d 字节", n)
	}
	if st.BadMac != 1 || st.FirstBadMacLine != 3 {
		t.Fatalf("mtime 被设回也必须发现末行被改写，got bad_mac=%d first=%d", st.BadMac, st.FirstBadMacLine)
	}
	if st.anchorEvidenceTrusted() {
		t.Fatal("末行被换过还说锚点证据可信")
	}
}

// 正常追加不能因为"末行复核"退化成全量扫：复核只读一个尾部窗口，解析只读新增字节。
func TestAnchorIndexAppendProbesOnlyTail(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 2)
	resetAuditAnchorIndex()
	if st := auditAnchorStats(); st.Lines != 2 {
		t.Fatalf("先决条件：应有 2 条锚点，got %d", st.Lines)
	}

	writeAuditN(t, 1)
	auditAnchorProbeBytes.Store(0)
	auditAnchorIndexBytes.Store(0)
	st := auditAnchorStats()
	if st.Lines != 3 {
		t.Fatalf("追加后应有 3 条锚点，got %d", st.Lines)
	}
	if n := auditAnchorProbeBytes.Load(); n > auditAnchorTailWindow {
		t.Fatalf("复核只该读一个尾部窗口，读了 %d 字节", n)
	}
	if n := auditAnchorIndexBytes.Load(); n > 8<<10 {
		t.Fatalf("追加一条只该读新增字节，读了 %d 字节", n)
	}
}

// 改完末行再正常追加一条：增量只会解析新字节，若不复核末行原文，被改的那行就永久隐身。
func TestAnchorIndexDetectsRewriteFollowedByAppend(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	resetAuditAnchorIndex()
	if st := auditAnchorStats(); !st.anchorEvidenceTrusted() {
		t.Fatalf("先决条件：干净锚点应可信，got %+v", st)
	}

	tamperLastAnchorAtSameSize(t)
	writeAuditN(t, 1) // 改完恰好有一次正常追加

	st := auditAnchorStats()
	if st.BadMac != 1 || st.FirstBadMacLine != 3 {
		t.Fatalf("追加前被改的末行必须重算出来，got bad_mac=%d first=%d", st.BadMac, st.FirstBadMacLine)
	}
	if st.anchorEvidenceTrusted() {
		t.Fatal("被改过的锚点仍在文件里，不能说证据可信")
	}
}

// 只是被 touch（mtime 变、内容没变）：允许整份重扫，但不能扫出假阳性。
func TestAnchorIndexTouchStaysTrusted(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	resetAuditAnchorIndex()
	if st := auditAnchorStats(); !st.anchorEvidenceTrusted() {
		t.Fatalf("先决条件：干净锚点应可信，got %+v", st)
	}

	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(auditAnchorPathVar, future, future); err != nil {
		t.Fatal(err)
	}
	st := auditAnchorStats()
	if st.BadMac != 0 || st.BadLines != 0 || st.ChainBreaks != 0 || !st.anchorEvidenceTrusted() {
		t.Fatalf("只改 mtime 不该报任何不可信，got %+v", st)
	}
}

// 接口层：一直活着的网关，第二次请求就要看见同尺寸改写，不必等重启。
func TestAuditVerifyDetectsSameSizeRewriteWithoutRestart(t *testing.T) {
	auditSandbox(t)
	resetConfigForTest(t)
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: "verify-samesize-key", Enabled: true}}
	writeAuditN(t, 3)
	resetAuditAnchorIndex()

	call := func() string {
		day := time.Now().Format("2006-01-02")
		req := httptest.NewRequest("GET", "/api/admin/audit/verify?date="+day, nil)
		req.Header.Set("X-API-Key", "verify-samesize-key")
		w := httptest.NewRecorder()
		handleAuditVerify(w, req)
		if w.Code != 200 {
			t.Fatalf("验签接口应 200，got %d body=%q", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if body := call(); !strings.Contains(body, `"intact":true`) {
		t.Fatalf("先决条件：干净现场应 intact=true，got %q", body)
	}

	tamperLastAnchorAtSameSize(t)

	body := call()
	if strings.Contains(body, `"intact":true`) {
		t.Fatalf("同尺寸改写后不重启也必须改判 intact=false：%q", body)
	}
	if !strings.Contains(body, `"bad_mac":1`) {
		t.Fatalf("响应要如实报 bad_mac：%q", body)
	}
}
