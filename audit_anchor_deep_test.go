// audit_anchor_deep_test.go —— v5.5.37：中段同尺寸改写，deep 复核给确定答案。
//
// v5.5.36 把"末行"堵住了，但增量索引判"没变"只有三条证据：size 没变、mtime 没变、
// 末行原文没变。攻击者改中间某条锚点的 at、字节数不变、再把 mtime 用 utimensat
// 设回原值，末行一字未动——三条证据全对，活着的网关就一直报 intact。
// 这类现场只有真把每条重算一遍才能定论，所以本轮给验签加 deep=1：显式、可计价的
// 整份重扫，用 deep_bytes 报出代价，不塞进默认请求路径。

package main

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// freezeAnchorMtime 把锚点文件的 mtime 钉在一个过去时刻并返回它。
// 真实攻击者可用 utimensat 把 mtime 精确设回原值，测试里必须复现这一点，
// 否则"mtime 变了就重扫"会替我们把中段改写抓掉，测不出增量路径的盲区。
func freezeAnchorMtime(t *testing.T) time.Time {
	t.Helper()
	fi, err := os.Stat(auditAnchorPathVar)
	if err != nil {
		t.Fatal(err)
	}
	frozen := fi.ModTime().Add(-3 * time.Hour)
	if err := os.Chtimes(auditAnchorPathVar, frozen, frozen); err != nil {
		t.Fatal(err)
	}
	return frozen
}

// tamperMidAnchorAtSameSize 改写第 idx 条（1 起）锚点 at 的年份首字符 2→3：
// 只动中间那一行、字节数不变、prev 串联与 root 不动，末行原样保留。
func tamperMidAnchorAtSameSize(t *testing.T, idx int) {
	t.Helper()
	raw, err := os.ReadFile(auditAnchorPathVar)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if idx < 1 || idx > len(lines) {
		t.Fatalf("夹具下标越界：idx=%d lines=%d", idx, len(lines))
	}
	line := lines[idx-1]
	mark := `"at":"`
	i := strings.Index(line, mark)
	if i < 0 {
		t.Fatal("锚点行里找不到 at 字段")
	}
	j := i + len(mark)
	if line[j] != '2' {
		t.Fatalf("at 年份应以 2 开头，got %q", line[j:j+1])
	}
	lines[idx-1] = line[:j] + "3" + line[j+1:]
	out := strings.Join(lines, "\n") + "\n"
	if len(out) != len(raw) {
		t.Fatalf("夹具必须保持字节数不变：before=%d after=%d", len(raw), len(out))
	}
	writeAnchor(t, auditAnchorPathVar, out)
}

// 增量路径对中段同尺寸改写确实无感（记录盲区），deep 一次就抓到。
func TestAnchorIndexDeepCatchesMidFileRewrite(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 4)
	frozen := freezeAnchorMtime(t)
	resetAuditAnchorIndex()
	if st := auditAnchorStats(); !st.anchorEvidenceTrusted() {
		t.Fatalf("先决条件：干净锚点应可信，got %+v", st)
	}

	tamperMidAnchorAtSameSize(t, 2)
	if err := os.Chtimes(auditAnchorPathVar, frozen, frozen); err != nil {
		t.Fatal(err)
	}

	// 盲区：size / mtime / 末行全对，增量索引给不出任何异常
	st := auditAnchorStats()
	if st.BadMac != 0 || !st.anchorEvidenceTrusted() {
		t.Fatalf("中段同尺寸改写在增量路径上本就看不见，若这里报错说明夹具没造对：%+v", st)
	}

	deep := auditAnchorStatsDeep()
	if !deep.DeepChecked {
		t.Fatal("deep 复核必须如实标注 deep_checked=true")
	}
	if deep.BadMac != 1 || deep.FirstBadMacLine != 2 {
		t.Fatalf("整份重扫必须报 1 处 MAC 不符且落在第 2 行，got bad_mac=%d first=%d", deep.BadMac, deep.FirstBadMacLine)
	}
	if deep.anchorEvidenceTrusted() {
		t.Fatal("中段内容被换过还说锚点证据可信")
	}
	if deep.DeepBytes <= 0 || deep.DeepBytes < deep.Bytes {
		t.Fatalf("deep_bytes 应覆盖整份文件：deep_bytes=%d bytes=%d", deep.DeepBytes, deep.Bytes)
	}
	if p := deep.untrustedProblem(); !strings.Contains(p, "MAC") {
		t.Fatalf("problem 应说明 MAC 不符：%q", p)
	}
}

// 干净的锚点上做 deep 不能造假阳性，且重扫后索引继续可用（后续请求仍走增量）。
func TestAnchorIndexDeepStaysTrustedOnCleanFile(t *testing.T) {
	auditSandbox(t)
	writeAuditN(t, 3)
	resetAuditAnchorIndex()
	if st := auditAnchorStats(); !st.anchorEvidenceTrusted() {
		t.Fatalf("先决条件：干净锚点应可信，got %+v", st)
	}

	deep := auditAnchorStatsDeep()
	if !deep.DeepChecked || deep.BadMac != 0 || deep.BadLines != 0 || deep.ChainBreaks != 0 || !deep.anchorEvidenceTrusted() {
		t.Fatalf("干净锚点 deep 复核必须判可信，got %+v", deep)
	}
	if deep.Lines != 3 {
		t.Fatalf("重扫后条数应为 3，got %d", deep.Lines)
	}

	// deep 之后正常追加：仍应是增量（只读新增字节），不能被 deep 搞成每次全量
	writeAuditN(t, 1)
	auditAnchorIndexBytes.Store(0)
	if st := auditAnchorStats(); st.Lines != 4 {
		t.Fatalf("deep 后追加应正常入索引，got lines=%d", st.Lines)
	}
	if n := auditAnchorIndexBytes.Load(); n > 8<<10 {
		t.Fatalf("deep 后追加只该读新增字节，读了 %d 字节", n)
	}
}

// 接口层：不带 deep 仍是 intact（盲区如实存在），带 deep=1 必须改判。
func TestAuditVerifyDeepParamCatchesMidFileRewrite(t *testing.T) {
	auditSandbox(t)
	resetConfigForTest(t)
	cfg.Users = []User{{Name: "root", Role: "global_admin", APIKey: "verify-deep-key", Enabled: true}}
	writeAuditN(t, 4)
	frozen := freezeAnchorMtime(t)
	resetAuditAnchorIndex()

	call := func(query string) string {
		day := time.Now().Format("2006-01-02")
		req := httptest.NewRequest("GET", "/api/admin/audit/verify?date="+day+query, nil)
		req.Header.Set("X-API-Key", "verify-deep-key")
		w := httptest.NewRecorder()
		handleAuditVerify(w, req)
		if w.Code != 200 {
			t.Fatalf("验签接口应 200，got %d body=%q", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if body := call(""); !strings.Contains(body, `"intact":true`) {
		t.Fatalf("先决条件：干净现场应 intact=true，got %q", body)
	}

	tamperMidAnchorAtSameSize(t, 2)
	if err := os.Chtimes(auditAnchorPathVar, frozen, frozen); err != nil {
		t.Fatal(err)
	}

	if body := call(""); !strings.Contains(body, `"intact":true`) {
		t.Fatalf("增量路径本就看不进中段，这里应仍是 intact=true（盲区记录）：%q", body)
	}

	body := call("&deep=1")
	if strings.Contains(body, `"intact":true`) {
		t.Fatalf("deep=1 必须改判 intact=false：%q", body)
	}
	if !strings.Contains(body, `"bad_mac":1`) || !strings.Contains(body, `"deep_checked":true`) {
		t.Fatalf("响应要如实报 bad_mac 与 deep_checked：%q", body)
	}
	if !strings.Contains(body, `"deepCheck":true`) {
		t.Fatalf("响应顶层要标明这次是深度复核：%q", body)
	}
}

// 参数只认明确正值：拼错/留空都按增量走，不悄悄改成全量扫。
func TestAuditDeepWanted(t *testing.T) {
	yes := []string{"1", "true", "TRUE", " yes "}
	for _, v := range yes {
		if !auditDeepWanted(v) {
			t.Fatalf("%q 应判为要深度复核", v)
		}
	}
	no := []string{"", "0", "false", "no", "tru", "deep"}
	for _, v := range no {
		if auditDeepWanted(v) {
			t.Fatalf("%q 不该判为要深度复核", v)
		}
	}
}
