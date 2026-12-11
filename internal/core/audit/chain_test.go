package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 这一组钉住链本体的两处"不信任输入"约定：
//   - 调用方预设的 Hash/Alg 一律被覆盖（签名只能由策略产生）；
//   - 损坏文件里的空/短 hash 不能让验签器 panic。

func testHash(e Entry) string {
	e.Hash = ""
	e.Alg = ""
	b, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(append([]byte(e.PrevHash), b...))
	return hex.EncodeToString(sum[:])
}

func newTestChain(t *testing.T) (*Chain, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "audit")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{
		Dir:          func() string { return dir },
		Logf:         func(string) {},
		Sanitize:     func(s string) string { return s },
		HashForWrite: func(e Entry) Entry { e.Hash = testHash(e); return e },
		HashWant:     func(e Entry, _ []byte) string { return testHash(e) },
		Now:          func() time.Time { return time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local) },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, dir
}

func TestAppendOverridesCallerHash(t *testing.T) {
	c, dir := newTestChain(t)
	c.Append(Entry{Action: "PLANTED", Hash: strings.Repeat("a", 64), Alg: "custom"})

	raw, err := os.ReadFile(filepath.Join(dir, "audit-2026-12-12.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var got Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &got); err != nil {
		t.Fatal(err)
	}
	if got.Hash == strings.Repeat("a", 64) || got.Alg == "custom" {
		t.Fatalf("调用方预设的 Hash/Alg 没被覆盖：hash=%s alg=%s", got.Hash, got.Alg)
	}
	if got.Hash != testHash(got) {
		t.Fatal("落盘 hash 不等于按策略重算的结果")
	}
	if n, at, msg := c.Verify("2026-12-12"); n != 1 || at != 0 || msg != "" {
		t.Fatalf("自写自验应通过，got n=%d at=%d msg=%q", n, at, msg)
	}
}

func TestVerifyShortHashNoPanic(t *testing.T) {
	c, dir := newTestChain(t)
	// 损坏行：prevHash 为空（短于 8），旧实现在这里 [:8] 会 panic
	line := `{"seq":1,"action":"X","tenant":"*","user":"system","prevHash":"","hash":""}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit-2026-12-12.jsonl"), []byte(line), 0o640); err != nil {
		t.Fatal(err)
	}
	_, _, msg := c.Verify("2026-12-12")
	if msg == "" {
		t.Fatal("损坏行必须报断链，不能静默通过")
	}
}
