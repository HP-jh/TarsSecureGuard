package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type demoDoc struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

func TestLocalFileStoreRoundTripAndDelete(t *testing.T) {
	dir := t.TempDir()
	var st JSONStore = &LocalFileStore{Dir: dir}
	var got demoDoc
	ok, err := st.Load("index.json", &got)
	if err != nil || ok {
		t.Fatalf("missing key should be (false,nil): ok=%v err=%v", ok, err)
	}
	want := demoDoc{Name: "mcp", N: 42}
	if err := st.Save("index.json", want); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode=%v, want 0600", info.Mode().Perm())
	}
	ok, err = st.Load("index.json", &got)
	if err != nil || !ok || got != want {
		t.Fatalf("roundtrip mismatch: ok=%v err=%v got=%+v", ok, err, got)
	}
	// 覆盖写后内容替换且不留下临时文件
	if err := st.Save("index.json", demoDoc{Name: "v2", N: 7}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.Load("index.json", &got)
	if got.Name != "v2" || got.N != 7 {
		t.Fatalf("overwrite mismatch: %+v", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files leaked: %v", entries)
	}
	if err := st.Delete("index.json"); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("index.json"); err != nil {
		t.Fatalf("delete should be idempotent: %v", err)
	}
}

func TestLocalFileStoreRejectsEscapeAndOversize(t *testing.T) {
	st := &LocalFileStore{Dir: t.TempDir(), MaxBytes: 32}
	var got demoDoc
	for _, key := range []string{"", "../x.json", "/etc/passwd", `a\b`, "..", "."} {
		if _, err := st.resolve(key); !errors.Is(err, ErrStoreKey) {
			t.Fatalf("key %q should be rejected, got %v", key, err)
		}
	}
	if err := st.Save("big.json", demoDoc{Name: "0123456789012345678901234567890123456789"}); !errors.Is(err, ErrStoreTooLarge) {
		t.Fatalf("oversize save should fail with ErrStoreTooLarge, got %v", err)
	}
	if err := st.Save("ok.json", demoDoc{N: 1}); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(st.Dir, "long.json")
	if err := os.WriteFile(long, []byte(`{"name":"`+string(make([]byte, 64))+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load("long.json", &got); !errors.Is(err, ErrStoreTooLarge) {
		t.Fatalf("oversize load should fail with ErrStoreTooLarge, got %v", err)
	}
	var nilStore *LocalFileStore
	if err := nilStore.Save("x.json", got); err == nil {
		t.Fatal("nil store should fail")
	}
}
