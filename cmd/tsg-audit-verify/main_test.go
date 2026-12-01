package main

// main_test.go 独立验签器的回归测试。
//
// 起因（v5.5.6 留下的回归，v5.5.14 修）：网关给审计条目加了第 12 个字段 alg，
// 本 CLI 的结构体没跟上，规范形少了 `,"alg":"hmac-sha256"`，于是网关自验
// intact=true 的同一条链，CLI 逐行报"非规范形 + hash 不匹配"，把好日志判成篡改。
// 下面第一条用例就是钉这个根因：含 alg 的行必须能算回同一个 hash。
//
// 测试不调用网关代码，只按 docs/AUDIT_CHAIN_SPEC.md 复刻写盘与验签。

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const testDay = "2026-12-01"

// writeChain 按网关规则写一份审计文件，返回最后一条 hash。
// hmacKey 为 nil 时写旧链（alg 缺省），否则写 hmac-sha256 链。
func writeChain(t *testing.T, path string, hmacKey []byte, details []string) string {
	t.Helper()
	prev := genesis
	var buf bytes.Buffer
	for i, d := range details {
		e := entry{
			Seq: i + 1, Ts: "2026-12-01T10:00:0" + string(rune('0'+i)) + "Z",
			Action: "ACCESS_DENIED", Tenant: "acme", User: "system",
			Detail: d, PrevHash: prev,
		}
		if hmacKey != nil {
			e.Alg = "hmac-sha256"
			e.Hash = hashHMAC(e, hmacKey)
		} else {
			e.Hash = hashLegacy(e)
		}
		prev = e.Hash
		buf.WriteString(fullLine(e))
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatalf("写测试审计文件失败: %v", err)
	}
	return prev
}

func writeAnchors(t *testing.T, path string, key []byte, day string, seq int, root string) {
	t.Helper()
	l := anchorLine{Day: day, Seq: seq, Root: root, At: "2026-12-01T10:00:00Z"}
	l.Mac = anchorMac(key, l)
	if err := os.WriteFile(path, []byte(fullLineOfAnchor(t, l)+"\n"), 0600); err != nil {
		t.Fatalf("写锚点失败: %v", err)
	}
}

func fullLineOfAnchor(t *testing.T, l anchorLine) string {
	t.Helper()
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatalf("序列化锚点失败: %v", err)
	}
	return string(b)
}

func hasKind(res dayResult, kind string) bool {
	for _, f := range res.Findings {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

// 根因回归：含 alg 字段的 HMAC 链，给了密钥必须判 INTACT。
func TestAuditVerifyCLIHMACChainIntact(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{7}, 32)
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	head := writeChain(t, f, key, []string{"GET /api/stats", "denied tenant mismatch", "waf block"})

	res := verifyFile(f, testDay, "", key)
	if !res.OK || len(res.Findings) != 0 {
		t.Fatalf("HMAC 链被判问题：ok=%v findings=%+v", res.OK, res.Findings)
	}
	if res.Entries != 3 || res.HeadHash != head {
		t.Fatalf("条目/链头不符：entries=%d head=%s 期望 3/%s", res.Entries, res.HeadHash, head)
	}
}

// 旧链（无 alg）必须继续能验——历史归档不能因为新算法上线就验不了。
func TestAuditVerifyCLILegacyChainStillIntact(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	writeChain(t, f, nil, []string{"legacy a", "legacy b"})

	res := verifyFile(f, testDay, "", nil)
	if !res.OK || len(res.Findings) != 0 {
		t.Fatalf("旧链被判问题：ok=%v findings=%+v", res.OK, res.Findings)
	}
}

// 没密钥 ≠ 篡改：只标 NeedKey，不能给出 TAMPERED 的假警报。
func TestAuditVerifyCLIWithoutKeyIsNotTampering(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	key := bytes.Repeat([]byte{9}, 32)
	writeChain(t, f, key, []string{"x", "y"})

	res := verifyFile(f, testDay, "", nil)
	if !res.NeedKey {
		t.Fatalf("缺密钥时未标记 NeedKey")
	}
	if !res.OK {
		t.Fatalf("缺密钥被误判为篡改：%+v", res.Findings)
	}
	if hasKind(res, "hash") {
		t.Fatalf("缺密钥不应报 hash 不匹配")
	}
}

// 拿错密钥必须报 HMAC 不匹配，不能因为"能算出 64 位十六进制"就放行。
func TestAuditVerifyCLIWrongKeyDetected(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	writeChain(t, f, bytes.Repeat([]byte{1}, 32), []string{"a", "b"})

	res := verifyFile(f, testDay, "", bytes.Repeat([]byte{2}, 32))
	if res.OK || !hasKind(res, "hash") {
		t.Fatalf("换密钥未检出：ok=%v findings=%+v", res.OK, res.Findings)
	}
}

// 改 detail 必须报 hash。
func TestAuditVerifyCLITamperedDetailDetected(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	key := bytes.Repeat([]byte{3}, 32)
	writeChain(t, f, key, []string{"one", "two", "three"})

	raw, err := os.ReadFile(f)
	if err != nil {
		t.Fatalf("读文件失败: %v", err)
	}
	tampered := bytes.Replace(raw, []byte(`"two"`), []byte(`"TWO"`), 1)
	if err := os.WriteFile(f, tampered, 0600); err != nil {
		t.Fatalf("写回失败: %v", err)
	}
	res := verifyFile(f, testDay, "", key)
	if res.OK || !hasKind(res, "hash") {
		t.Fatalf("改内容未检出：ok=%v findings=%+v", res.OK, res.Findings)
	}
}

// 多塞一个字段必须报 canonical（比网关自验更严的那一条）。
func TestAuditVerifyCLIExtraFieldDetected(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	key := bytes.Repeat([]byte{4}, 32)
	writeChain(t, f, key, []string{"only"})

	raw, _ := os.ReadFile(f)
	injected := bytes.Replace(raw, []byte(`"hash":`), []byte(`"note":"x","hash":`), 1)
	if err := os.WriteFile(f, injected, 0600); err != nil {
		t.Fatalf("写回失败: %v", err)
	}
	res := verifyFile(f, testDay, "", key)
	if res.OK || !hasKind(res, "canonical") {
		t.Fatalf("额外字段未检出：ok=%v findings=%+v", res.OK, res.Findings)
	}
}

// 锚点对齐：日志末条 seq/hash 与锚点一致 → ok。
func TestAuditVerifyCLIAnchorMatches(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{5}, 32)
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	head := writeChain(t, f, key, []string{"a", "b", "c"})
	ap := filepath.Join(dir, "audit-anchor.jsonl")
	writeAnchors(t, ap, key, testDay, 3, head)

	res := verifyFile(f, testDay, ap, key)
	if !res.OK || res.Anchor != "ok" {
		t.Fatalf("锚点一致却报错：anchor=%s ok=%v findings=%+v", res.Anchor, res.OK, res.Findings)
	}
}

// 尾部截断：锚点写到 seq=3，日志只剩 2 条 → 必须报 anchor-tail。
// 这是纯哈希链永远看不出来的攻击面，独立验签器必须补上。
func TestAuditVerifyCLIAnchorTailCutDetected(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{6}, 32)
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	head := writeChain(t, f, key, []string{"a", "b", "c"})
	ap := filepath.Join(dir, "audit-anchor.jsonl")
	writeAnchors(t, ap, key, testDay, 3, head)

	raw, _ := os.ReadFile(f)
	lines := bytes.SplitAfter(raw, []byte("\n"))
	if err := os.WriteFile(f, bytes.Join(lines[:2], nil), 0600); err != nil {
		t.Fatalf("截断写回失败: %v", err)
	}
	res := verifyFile(f, testDay, ap, key)
	if res.OK || !hasKind(res, "anchor-tail") || res.Anchor != "tail-cut" {
		t.Fatalf("尾部截断未检出：anchor=%s ok=%v findings=%+v", res.Anchor, res.OK, res.Findings)
	}
}

// 锚点被改写：MAC 不对必须报 anchor-mac。
func TestAuditVerifyCLIAnchorMacDetected(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{8}, 32)
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	head := writeChain(t, f, key, []string{"a"})
	ap := filepath.Join(dir, "audit-anchor.jsonl")
	writeAnchors(t, ap, key, testDay, 1, head)

	raw, _ := os.ReadFile(ap)
	bad := bytes.Replace(raw, []byte(`"mac":"`), []byte(`"mac":"0`), 1)
	if err := os.WriteFile(ap, bad, 0600); err != nil {
		t.Fatalf("写回失败: %v", err)
	}
	res := verifyFile(f, testDay, ap, key)
	if res.OK || !hasKind(res, "anchor-mac") {
		t.Fatalf("锚点 MAC 篡改未检出：ok=%v findings=%+v", res.OK, res.Findings)
	}
}

// 锚点落后于日志（进程在两次检查点之间被杀）→ pending，不判篡改。
func TestAuditVerifyCLIAnchorPendingIsNotTamper(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{10}, 32)
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	head := writeChain(t, f, key, []string{"a", "b", "c"})
	ap := filepath.Join(dir, "audit-anchor.jsonl")
	writeAnchors(t, ap, key, testDay, 2, "deadbeef")

	res := verifyFile(f, testDay, ap, key)
	if !res.OK || res.Anchor != "pending" {
		t.Fatalf("锚点落后被误判：anchor=%s ok=%v findings=%+v", res.Anchor, res.OK, res.Findings)
	}
	_ = head
}

// 与网关 auditAnchorMac 的算法必须逐字节一致（跨实现对齐，不是自说自话）。
func TestAuditVerifyCLIAnchorMacFormula(t *testing.T) {
	key := bytes.Repeat([]byte{11}, 32)
	l := anchorLine{Day: testDay, Seq: 7, Root: "abc", At: "2026-12-01T00:00:00Z", Prev: "def"}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(l.Day + "|7|" + l.Root + "|" + l.At + "|" + l.Prev))
	want := hex.EncodeToString(m.Sum(nil))
	if got := anchorMac(key, l); got != want {
		t.Fatalf("锚点 MAC 公式不一致：got=%s want=%s", got, want)
	}
}

// 整日文件被删：分日链不会断链，只有锚点知道"这一天本来有"。
func TestAuditVerifyCLIMissingDayDetected(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{12}, 32)
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	head := writeChain(t, f, key, []string{"a", "b"})
	ap := filepath.Join(dir, "audit-anchor.jsonl")

	// 锚点里写两天：今天 2 条、昨天 5 条；目录里只留今天。
	l1 := anchorLine{Day: testDay, Seq: 2, Root: head, At: "2026-12-01T10:00:00Z"}
	l1.Mac = anchorMac(key, l1)
	l2 := anchorLine{Day: "2026-11-30", Seq: 5, Root: "cafe", At: "2026-11-30T23:00:00Z", Prev: l1.Mac}
	l2.Mac = anchorMac(key, l2)
	body := fullLineOfAnchor(t, l2) + "\n" + fullLineOfAnchor(t, l1) + "\n"
	if err := os.WriteFile(ap, []byte(body), 0600); err != nil {
		t.Fatalf("写锚点失败: %v", err)
	}

	miss := missingDayResults(ap, map[string]bool{testDay: true})
	if len(miss) != 1 || miss[0].Day != "2026-11-30" || miss[0].Anchor != "missing" {
		t.Fatalf("整日缺失未检出：%+v", miss)
	}
	if !hasKind(miss[0], "anchor-missing-day") {
		t.Fatalf("缺失项 kind 不对：%+v", miss[0].Findings)
	}
	if miss[0].Findings[0].Seq != 5 {
		t.Fatalf("缺失项应报锚点已知条数 5，实际 %d", miss[0].Findings[0].Seq)
	}
}

// 目录齐全时不能凭空报缺失（防误伤正常导出）。
func TestAuditVerifyCLINoMissingDayWhenComplete(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{13}, 32)
	f := filepath.Join(dir, "audit-"+testDay+".jsonl")
	head := writeChain(t, f, key, []string{"a"})
	ap := filepath.Join(dir, "audit-anchor.jsonl")
	writeAnchors(t, ap, key, testDay, 1, head)

	if miss := missingDayResults(ap, map[string]bool{testDay: true}); len(miss) != 0 {
		t.Fatalf("齐全却报缺失：%+v", miss)
	}
}
