package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 审计链 v5.5.6 沙箱：所有路径落在 t.TempDir()，绝不污染仓库工作树。
func auditSandbox(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	auditV2Mu.Lock()
	auditV2Dir = filepath.Join(d, "audit")
	auditV2Day = ""
	auditV2Seq = 0
	auditV2PrevHash = auditV2Genesis
	auditV2File = nil
	auditV2Mu.Unlock()
	if err := os.MkdirAll(auditV2Dir, 0755); err != nil {
		t.Fatal(err)
	}
	auditKeyPathVar = filepath.Join(d, "state", "audit-hmac.key")
	auditAnchorPathVar = filepath.Join(d, "state", "audit-anchor.jsonl")
	auditKeyOnce = sync.Once{}
	auditKeyVal, auditKeyErr = nil, nil
	// v5.5.40：测试默认关掉"运行中复核密钥"的 1 秒节流，让"删钥后下一次写立刻降级"可确定
	auditKeyRecheckEvery = 0
	auditKeyCheckedAt.Store(0)
	auditKeyGoneOnce = sync.Once{}
	// v5.5.41：签名状态是包级原子量，用例之间必须清干净
	auditSigningDegradedFlag.Store(false)
	auditSigningWhy = atomic.Value{}
	auditKeyFpVal = atomic.Value{}
	t.Cleanup(func() {
		auditV2Mu.Lock()
		if auditV2File != nil {
			auditV2File.Close()
			auditV2File = nil
		}
		auditV2Dir = ""
		auditV2Day = ""
		auditV2Mu.Unlock()
		auditKeyPathVar, auditAnchorPathVar = "", ""
		auditKeyOnce = sync.Once{}
		auditKeyVal, auditKeyErr = nil, nil
		auditKeyRecheckEvery = time.Second
		auditKeyCheckedAt.Store(0)
		auditKeyGoneOnce = sync.Once{}
		auditSigningDegradedFlag.Store(false)
		auditSigningWhy = atomic.Value{}
		auditKeyFpVal = atomic.Value{}
	})
	return d
}

func auditDayFile(d string) string {
	return filepath.Join(d, "audit", "audit-"+time.Now().Format("2006-01-02")+".jsonl")
}

func writeAuditN(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		auditV2Write("TEST_EVENT", "*", "", "tester", "127.0.0.1", "detail", "")
	}
}

// TestAuditChainKeyedAndAnchored：新链必须是 HMAC，且尾部截断/整链重算都能被锚点识破。
func TestAuditChainKeyedAndAnchored(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 10)
	day := time.Now().Format("2006-01-02")

	if total, broken, msg := auditV2Verify(day); broken != 0 || total != 10 {
		t.Fatalf("新链自校验失败: total=%d broken=%d %s", total, broken, msg)
	}
	raw, err := os.ReadFile(auditDayFile(d))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"alg":"hmac-sha256"`) {
		t.Fatal("新条目没有带 hmac-sha256 标记")
	}

	// 攻击 1：删尾部 3 条（2026-11-30 审计里的 PoC）
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	trunc := strings.Join(lines[:len(lines)-3], "\n") + "\n"
	if err := os.WriteFile(auditDayFile(d), []byte(trunc), 0640); err != nil {
		t.Fatal(err)
	}
	_, broken, msg := auditV2Verify(day)
	if broken == 0 || !strings.Contains(msg, "截断") {
		t.Fatalf("尾部截断未被识破: broken=%d msg=%s", broken, msg)
	}

	// 攻击 2：改一条记录（hash 不变）→ 必须报 hash 不匹配
	e := AuditV2Entry{}
	if err := json.Unmarshal([]byte(lines[3]), &e); err != nil {
		t.Fatal(err)
	}
	e.Detail = "（改过）"
	bad, _ := json.Marshal(e)
	newLines := append([]string{}, lines...)
	newLines[3] = string(bad)
	if err := os.WriteFile(auditDayFile(d), []byte(strings.Join(newLines, "\n")+"\n"), 0640); err != nil {
		t.Fatal(err)
	}
	_, broken, msg = auditV2Verify(day)
	if broken == 0 {
		t.Fatalf("被改写的记录未被识破（intact）")
	}
}

// TestAuditChainSeqGap：中间删一条 → seq 连续性检查必须报错。
func TestAuditChainSeqGap(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 6)
	raw, _ := os.ReadFile(auditDayFile(d))
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	withGap := append([]string{lines[0], lines[1]}, lines[3:]...) // 去掉第 3 条
	if err := os.WriteFile(auditDayFile(d), []byte(strings.Join(withGap, "\n")+"\n"), 0640); err != nil {
		t.Fatal(err)
	}
	_, broken, msg := auditV2Verify(time.Now().Format("2006-01-02"))
	if broken == 0 {
		t.Fatalf("中间删除未被识破（intact）")
	}
	if !strings.Contains(msg, "prevHash") && !strings.Contains(msg, "seq") {
		t.Fatalf("断点说明不明确: %s", msg)
	}
}

// TestAuditChainLegacyCompat：5.5.6 之前的无密钥旧条目仍按 SHA-256 验，不得误报。
func TestAuditChainLegacyCompat(t *testing.T) {
	d := auditSandbox(t)
	file := auditDayFile(d)
	os.MkdirAll(filepath.Dir(file), 0755)
	prev := auditV2Genesis
	var buf []string
	for i := 1; i <= 3; i++ {
		e := AuditV2Entry{Seq: i, Ts: time.Now().Format(time.RFC3339Nano), Action: "LEGACY", Tenant: "*", User: "system", Detail: "old", PrevHash: prev}
		e.Hash = auditV3HashLegacy(e) // 旧算法：无 Alg 字段
		b, _ := json.Marshal(e)
		buf = append(buf, string(b))
		prev = e.Hash
	}
	if err := os.WriteFile(file, []byte(strings.Join(buf, "\n")+"\n"), 0640); err != nil {
		t.Fatal(err)
	}
	total, broken, msg := auditV2Verify(time.Now().Format("2006-01-02"))
	if broken != 0 || total != 3 {
		t.Fatalf("旧链被误判: total=%d broken=%d %s", total, broken, msg)
	}
	if _, anchored := auditV3AnchorLast(time.Now().Format("2006-01-02")); anchored {
		t.Fatal("旧文件不该有锚点")
	}
}
