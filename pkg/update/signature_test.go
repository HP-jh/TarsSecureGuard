package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, base64.StdEncoding.EncodeToString(pub)
}

func writeSums(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "SHA256SUMS-v1.txt")
	if err := os.WriteFile(p, []byte("deadbeef  tsg-v1-linux-amd64\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifyDetachedGood(t *testing.T) {
	_, priv, pubB64 := newTestKey(t)
	sums := writeSums(t)
	sig, err := SignFileDetached(sums, priv)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := VerifyDetachedSums(sums, sig, SigPolicy{TrustedKeys: []string{pubB64}, RequireSignature: true})
	if err != nil || !ok {
		t.Fatalf("good sig should verify: ok=%v err=%v", ok, err)
	}
}

func TestVerifyDetachedTampered(t *testing.T) {
	_, priv, pubB64 := newTestKey(t)
	sums := writeSums(t)
	sig, _ := SignFileDetached(sums, priv)
	if err := os.WriteFile(sums, []byte("cafebabe  tsg-v1-linux-amd64\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyDetachedSums(sums, sig, SigPolicy{TrustedKeys: []string{pubB64}, RequireSignature: true}); ok || err == nil {
		t.Fatal("tampered sums must fail")
	}
}

func TestVerifyDetachedWrongKey(t *testing.T) {
	_, priv, _ := newTestKey(t)
	_, _, otherPub := newTestKey(t)
	sums := writeSums(t)
	sig, _ := SignFileDetached(sums, priv)
	if ok, err := VerifyDetachedSums(sums, sig, SigPolicy{TrustedKeys: []string{otherPub}, RequireSignature: true}); ok || err == nil {
		t.Fatal("wrong anchor must fail")
	}
}

func TestVerifyDetachedPolicyMatrix(t *testing.T) {
	_, _, pubB64 := newTestKey(t)
	sums := writeSums(t)

	// 1) 没签名 + 要求签名 → 拒
	if _, err := VerifyDetachedSums(sums, "", SigPolicy{TrustedKeys: []string{pubB64}, RequireSignature: true}); err == nil {
		t.Fatal("require-sig must reject unsigned")
	}
	// 2) 没签名 + 有锚不强制 → 放行但 verified=false
	ok, err := VerifyDetachedSums(sums, "", SigPolicy{TrustedKeys: []string{pubB64}})
	if ok || err != nil {
		t.Fatalf("compat mode should pass with verified=false: ok=%v err=%v", ok, err)
	}
	// 3) 有签名 + 没锚 → 拒（不猜它可信）
	if _, err := VerifyDetachedSums(sums, "c2ln", SigPolicy{}); err == nil {
		t.Fatal("signed without anchor must reject")
	}
	// 4) 签名编码坏了 → 拒
	if _, err := VerifyDetachedSums(sums, "!!!notbase64", SigPolicy{TrustedKeys: []string{pubB64}, RequireSignature: true}); err == nil {
		t.Fatal("bad encoding must reject")
	}
}

func TestVerifyDetachedKeyRotation(t *testing.T) {
	_, oldPriv, _ := newTestKey(t)
	_, newPriv, newPub := newTestKey(t)
	sums := writeSums(t)
	sig, _ := SignFileDetached(sums, newPriv)
	// 旧锚已失效，新锚已上位：任一匹配即通过
	_, _, oldPub := newTestKey(t)
	ok, err := VerifyDetachedSums(sums, sig, SigPolicy{TrustedKeys: []string{oldPub, newPub}, RequireSignature: true})
	if err != nil || !ok {
		t.Fatalf("rotation: any matching anchor should pass: ok=%v err=%v", ok, err)
	}
	_ = oldPriv
}

func TestFindSigAsset(t *testing.T) {
	rel := &Release{TagName: "v5.0.0", Assets: []Asset{
		{Name: "tsg-v5.0.0-linux-amd64"},
		{Name: "SHA256SUMS-v5.0.0.txt"},
		{Name: "SHA256SUMS-v5.0.0.txt.sig"},
	}}
	if a := FindSigAsset(rel); a == nil || a.Name != "SHA256SUMS-v5.0.0.txt.sig" {
		t.Fatalf("sig asset not found: %+v", a)
	}
	empty := &Release{TagName: "v5.0.0"}
	if a := FindSigAsset(empty); a != nil {
		t.Fatal("expected nil when no sig asset")
	}
}

func TestCheckPopulatesSigURL(t *testing.T) {
	rel := &Release{TagName: "v9.9.9", HTMLURL: "https://example.com/r", Assets: []Asset{
		{Name: "tsg-v9.9.9-linux-amd64", BrowserDownloadURL: "https://example.com/bin"},
		{Name: "SHA256SUMS-v9.9.9.txt", BrowserDownloadURL: "https://example.com/sums"},
		{Name: "SHA256SUMS-v9.9.9.txt.sig", BrowserDownloadURL: "https://example.com/sums.sig"},
	}}
	b, s := FindAsset(rel, "linux", "amd64")
	if b == nil || s == nil {
		t.Fatal("assets not found")
	}
	sa := FindSigAsset(rel)
	if sa == nil || !strings.HasSuffix(sa.BrowserDownloadURL, "sums.sig") {
		t.Fatal("sig url wrong")
	}
}

func TestVerifySHA256ByName(t *testing.T) {
	dir := t.TempDir()
	u := &Updater{ConfigDir: dir, HTTPClient: &http.Client{Timeout: 5 * time.Second}}
	binPath := filepath.Join(dir, ".TarsSecureGuard.tmp")
	if err := os.WriteFile(binPath, []byte("payload"), 0755); err != nil {
		t.Fatal(err)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("payload")))
	// 清单里写的是发布资产名，不是本地临时文件名——这正是旧实现会漏掉的情形
	name := "tsg-v5.0.0-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", hash, name)
	}))
	defer ts.Close()
	if err := u.verifySHA256Named(binPath, ts.URL, "v5.0.0", name); err != nil {
		t.Fatalf("should match by asset name: %v", err)
	}
	// 站点给出别的版本产物名时必须拒
	if err := u.verifySHA256Named(binPath, ts.URL, "v6.0.0", "tsg-v6.0.0-other"); err == nil {
		t.Fatal("mismatched asset name must fail")
	}
}
