package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateVerifyAndTamper(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"tsg-full-linux-amd64", "tsg-full-windows-amd64.exe"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("payload-"+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := Generate(dir, Options{Version: "5.8.1", Commit: "abc123"})
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "v5.8.1" || len(m.Artifacts) != 2 || m.Artifacts[0].Name != "tsg-full-linux-amd64" {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	if m.CGOEnabled || len(m.SmokeChecklist) < 5 {
		t.Fatalf("smoke checklist/cgo flags missing: %+v", m)
	}
	if res := Verify(dir); !res.OK || res.Checked != 2 {
		t.Fatalf("verify should pass: %+v", res)
	}
	// 两次生成逐字节一致（可复现清单）
	b1, _ := os.ReadFile(filepath.Join(dir, "release-manifest.json"))
	if _, err := Generate(dir, Options{Version: "5.8.1", Commit: "abc123"}); err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(filepath.Join(dir, "release-manifest.json"))
	if string(b1) != string(b2) {
		t.Fatal("manifest generation should be deterministic")
	}
	// 篡改产物应被校验器抓到
	if err := os.WriteFile(filepath.Join(dir, "tsg-full-linux-amd64"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := Verify(dir)
	if res.OK || len(res.Errors) == 0 || !strings.Contains(strings.Join(res.Errors, ";"), "sha256") {
		t.Fatalf("tampered artifact should fail verify: %+v", res)
	}
	// 篡改校验和文件同样被抓到
	if _, err := Generate(dir, Options{Version: "5.8.1", Commit: "abc123"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ChecksumFileName), []byte("deadbeef  tsg-full-linux-amd64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := Verify(dir); res.OK {
		t.Fatal("tampered checksum file should fail verify")
	}
}

func TestGenerateRejectsEmptyDir(t *testing.T) {
	if _, err := Generate(t.TempDir(), Options{Version: "1"}); err == nil {
		t.Fatal("empty dir should fail")
	}
}
