package hostguard

// hostguard_pq_test.go：报告双签（Ed25519 + ML-DSA）与后量子私钥加载。

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/keyfile"
	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

func pqReport() Report {
	return Report{Schema: SchemaVersion, GeneratedAt: "2026-12-13T00:00:00Z", Platform: "linux", Listeners: []Listener{}, Findings: []Finding{}}
}

func TestWriteSignedDualRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed, _, err := pqsign.GenerateKey(pqsign.AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	sp, pp, err := WriteSignedDual(path, pqReport(), priv, pqsign.AlgMLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	sb, _ := os.ReadFile(sp)
	pb, _ := os.ReadFile(pp)
	if err := VerifyReportPQ(b, strings.TrimSpace(string(sb)), strings.TrimSpace(string(pb)), pub, true); err != nil {
		t.Fatalf("双签报告应通过: %v", err)
	}
}

func TestPQReportRequiresProof(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := CanonicalJSON(pqReport())
	sig, _, err := SignReport(pqReport(), priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyReportPQ(b, sig, "", pub, false); err != nil {
		t.Fatalf("兼容模式应接受单签: %v", err)
	}
	if err := VerifyReportPQ(b, sig, "", pub, true); !errors.Is(err, pqsign.ErrNoProof) {
		t.Fatalf("严格模式应报 ErrNoProof，实际 %v", err)
	}
}

func TestPQReportDetectsTamper(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed, _, _ := pqsign.GenerateKey(pqsign.AlgMLDSA65)
	sig, pq, _, err := SignReportDual(pqReport(), priv, pqsign.AlgMLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := CanonicalJSON(pqReport())
	b = append(b, ' ')
	if err := VerifyReportPQ(b, sig, pq, pub, true); err == nil {
		t.Fatal("报告被改动必须失败")
	}
}

func TestLoadPQSeedContainerAndRaw(t *testing.T) {
	seed, _, err := pqsign.GenerateKey(pqsign.AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cp := filepath.Join(dir, "pq.bin")
	c := keyfile.Encode(keyfile.AlgMLDSA65, seed, time.Time{})
	if err := os.WriteFile(cp, c, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadPQSeed(cp, pqsign.AlgMLDSA65)
	if err != nil || string(got) != string(seed) {
		t.Fatalf("容器读取失败: %v", err)
	}
	rp := filepath.Join(dir, "pq.raw")
	if err := os.WriteFile(rp, []byte(base64.StdEncoding.EncodeToString(seed)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = LoadPQSeed(rp, pqsign.AlgMLDSA65)
	if err != nil || string(got) != string(seed) {
		t.Fatalf("裸钥 base64 读取失败: %v", err)
	}
}
