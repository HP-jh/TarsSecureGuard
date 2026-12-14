package community

// verifier_pq_test.go：社区包的 Ed25519 + ML-DSA 双签口径。

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

func pqPackage(t *testing.T) (path, edSig, pqJSON string, edPubB64, pqPubB64 string) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "pkg.tar.gz")
	if err := os.WriteFile(p, []byte("community package bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed, pqPub, err := pqsign.GenerateKey(pqsign.AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	edSig, pqJSON, err = SignFileDual(p, priv, pqsign.AlgMLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	return p, edSig, pqJSON, base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(pqPub)
}

func TestCommunitySigDualOK(t *testing.T) {
	p, edSig, pq, edPub, pqPub := pqPackage(t)
	v := NewVerifierWithPQ([]string{edPub}, []string{pqPub}, false, true)
	if err := v.VerifySigDual(p, edSig, pq); err != nil {
		t.Fatalf("双签包应通过: %v", err)
	}
}

func TestCommunitySigDualStrictLegacy(t *testing.T) {
	p, edSig, pq, edPub, _ := pqPackage(t)
	v := NewVerifierWithPQ([]string{edPub}, []string{"x"}, false, true)
	if err := v.VerifySigDual(p, edSig, ""); err == nil {
		t.Fatal("严格模式应拒绝只有 Ed25519 的包")
	}
	compat := NewVerifierWithKeys([]string{edPub}, false)
	if err := compat.VerifySigDual(p, edSig, ""); err != nil {
		t.Fatalf("兼容模式应接受旧包: %v", err)
	}
	_ = pq
}

func TestCommunitySigDualUntrustedPQ(t *testing.T) {
	p, edSig, pq, edPub, _ := pqPackage(t)
	other, _, err := pqsign.GenerateKey(pqsign.AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	_ = other
	v := NewVerifierWithPQ([]string{edPub}, []string{"不是这把"}, false, false)
	if err := v.VerifySigDual(p, edSig, pq); err == nil {
		t.Fatal("PQ 公钥不在白名单必须拒收")
	}
}

func TestCommunitySigDualTampered(t *testing.T) {
	p, edSig, pq, edPub, pqPub := pqPackage(t)
	proof, err := pqsign.Unmarshal([]byte(pq))
	if err != nil {
		t.Fatal(err)
	}
	proof.Sig[0] ^= 0xff
	bad, _ := pqsign.Marshal(proof)
	v := NewVerifierWithPQ([]string{edPub}, []string{pqPub}, false, false)
	if err := v.VerifySigDual(p, edSig, string(bad)); err == nil {
		t.Fatal("被改的证明必须失败")
	}
}

func TestRequirePQBeatsAllowUnsigned(t *testing.T) {
	p, _, _, edPub, pqPub := pqPackage(t)
	v := NewVerifierWithPQ([]string{edPub}, []string{pqPub}, true, true)
	if err := v.VerifySigDual(p, "", ""); err == nil {
		t.Fatal("requirePQ=true 时未签名包不能被 allowUnsigned 放行")
	}
}
