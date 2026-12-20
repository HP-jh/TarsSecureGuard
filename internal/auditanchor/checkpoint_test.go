package auditanchor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crypto/ed25519"
	"crypto/sha256"
)

func testKey() ed25519.PrivateKey {
	sum := sha256.Sum256([]byte("test-audit-key-material-0123456789"))
	return ed25519.NewKeyFromSeed(sum[:])
}

func testBody(day string, seq int, root string) Body {
	return Body{
		Version: Version, Issuer: Issuer, Kind: Kind,
		Day: day, Seq: seq, Root: root, AnchorAt: "2026-12-20T10:00:00Z",
		AnchorMac: "mac-" + root, CreatedAt: "2026-12-20T10:01:00Z",
	}
}

func TestDeriveSignVerifyAndChain(t *testing.T) {
	priv, err := DerivePrivateKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if KeyID(pub) == "" || len(KeyID(pub)) != 16 {
		t.Fatalf("keyId shape wrong: %q", KeyID(pub))
	}
	cp1, err := Sign(priv, testBody("2026-12-20", 1, "root1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(cp1); err != nil {
		t.Fatalf("verify cp1: %v", err)
	}
	d1, _ := Digest(cp1)
	b2 := testBody("2026-12-20", 2, "root2")
	b2.PrevDigest = d1
	cp2, err := Sign(priv, b2)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyNext(cp1, cp2); err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	// 篡改任一字段都应失败
	tampered := cp2
	tampered.Root = "evil"
	if err := Verify(tampered); err == nil {
		t.Fatal("tampered checkpoint should fail verification")
	}
	// 链断裂应被 VerifyNext 抓到
	bad := cp2
	bad.PrevDigest = "00" + bad.PrevDigest[2:]
	badSig, _ := Sign(priv, bad.Body)
	if err := VerifyNext(cp1, badSig); err == nil || !strings.Contains(err.Error(), "chain break") {
		t.Fatalf("broken chain should fail: %v", err)
	}
	// 错误公钥/签名编码
	cp3 := cp1
	cp3.PublicKey = "bad"
	if err := Verify(cp3); err == nil {
		t.Fatal("bad public key should fail")
	}
	cp4 := cp1
	cp4.KeyID = "deadbeefdeadbeef"
	if err := Verify(cp4); err == nil {
		t.Fatal("mismatched keyId should fail")
	}
}

func TestDeriveRejectsShortKey(t *testing.T) {
	if _, err := DerivePrivateKey([]byte("short")); err == nil {
		t.Fatal("short key should fail")
	}
}

func TestJournalAppendLatestCountAndNoFile(t *testing.T) {
	dir := t.TempDir()
	j := &Journal{Path: filepath.Join(dir, "state", "anchors.jsonl")}
	cp, err := j.Latest()
	if err != nil || cp != nil {
		t.Fatalf("missing journal should return nil,nil: %v %v", cp, err)
	}
	if n, err := j.Count(); err != nil || n != 0 {
		t.Fatalf("missing journal count: %d %v", n, err)
	}
	key := testKey()
	c1, _ := Sign(key, testBody("2026-12-20", 1, "r1"))
	c2, _ := Sign(key, testBody("2026-12-20", 2, "r2"))
	if err := j.Append(c1); err != nil {
		t.Fatal(err)
	}
	if err := j.Append(c2); err != nil {
		t.Fatal(err)
	}
	if n, err := j.Count(); err != nil || n != 2 {
		t.Fatalf("count=%d err=%v", n, err)
	}
	got, err := j.Latest()
	if err != nil || got == nil || got.Seq != 2 || got.Root != "r2" {
		t.Fatalf("latest wrong: %+v err=%v", got, err)
	}
	info, err := os.Stat(j.Path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("journal perm: %v %v", info.Mode().Perm(), err)
	}
	var zero Journal
	if err := zero.Append(c1); err == nil {
		t.Fatal("empty path append should fail")
	}
	if FormatSummary(got) == "" || FormatSummary(nil) != "" {
		t.Fatal("FormatSummary behavior wrong")
	}
}
