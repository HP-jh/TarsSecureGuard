package community

// verifier_test.go —— 验签桩修复的验收：真 Ed25519 校验、fail-closed、密钥轮换。

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func pubB64(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

func TestVerifySigRealSignatureOK(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "pkg.tar.gz", "package-bytes")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig, err := SignFile(p, priv)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifierWithKeys([]string{pubB64(pub)}, false)
	if err := v.VerifySig(p, sig); err != nil {
		t.Fatalf("合法签名应通过: %v", err)
	}
}

func TestVerifySigTamperedOrWrongKey(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "pkg.tar.gz", "package-bytes")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig, _ := SignFile(p, priv)

	// 文件被改：签名必须失效
	writeFile(t, dir, "pkg.tar.gz", "package-bytes-mutated")
	if err := NewVerifierWithKeys([]string{pubB64(pub)}, false).VerifySig(p, sig); err == nil {
		t.Fatal("文件篡改后签名必须失败")
	}

	// 换了信任锚：签名必须失效
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	writeFile(t, dir, "pkg2.tar.gz", "package-bytes")
	sig2, _ := SignFile(filepath.Join(dir, "pkg2.tar.gz"), priv)
	if err := NewVerifierWithKeys([]string{pubB64(otherPub)}, false).VerifySig(filepath.Join(dir, "pkg2.tar.gz"), sig2); err == nil {
		t.Fatal("非信任锚签出的包必须拒收")
	}
}

func TestVerifySigFailClosed(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "pkg.tar.gz", "bytes")

	// 未签名 + 默认配置 → 拒收（旧行为是返回 nil，这是本次修复的核心）
	if err := NewVerifier().VerifySig(p, ""); err == nil {
		t.Fatal("未签名包默认必须拒收")
	}
	// 未签名 + 显式放行 → 通过，但调用方要落审计
	if err := NewVerifierWithKeys(nil, true).VerifySig(p, ""); err != nil {
		t.Fatalf("显式 allowUnsigned 应放行: %v", err)
	}
	// 有签名但无信任锚 → 拒收
	if err := NewVerifier().VerifySig(p, "AAAA"); err == nil {
		t.Fatal("无信任锚时带签名包必须拒收，不能猜")
	}
	// 编码/长度非法 → 拒收
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := NewVerifierWithKeys([]string{pubB64(pub)}, false).VerifySig(p, "not-base64!!"); err == nil {
		t.Fatal("非法编码应拒收")
	}
	if err := NewVerifierWithKeys([]string{pubB64(pub)}, false).VerifySig(p, base64.StdEncoding.EncodeToString([]byte{1, 2, 3})); err == nil {
		t.Fatal("长度不足应拒收")
	}
}

func TestVerifySigKeyRotation(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "pkg.tar.gz", "bytes")
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	sig, _ := SignFile(p, priv2)
	// 两把锚同时在列（轮换窗口）：任一匹配即通过
	if err := NewVerifierWithKeys([]string{pubB64(pub1), pubB64(pub2)}, false).VerifySig(p, sig); err != nil {
		t.Fatalf("轮换期第二把锚应能验过: %v", err)
	}
}

func TestVerifySHA256Strict(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "pkg.tar.gz", "bytes")
	digest, _ := ComputeSHA256(p)
	if err := NewVerifier().VerifySHA256(p, digest); err != nil {
		t.Fatalf("摘要一致应通过: %v", err)
	}
	if err := NewVerifier().VerifySHA256(p, ""); err == nil {
		t.Fatal("缺摘要必须拒收")
	}
	if err := NewVerifier().VerifySHA256(p, "0000"); err == nil {
		t.Fatal("摘要不一致必须拒收")
	}
	// 大小写不敏感（纯大写摘要也应通过）
	up := ""
	for _, c := range digest {
		if c >= 'a' && c <= 'f' {
			up += string(c - 32)
		} else {
			up += string(c)
		}
	}
	if err := NewVerifier().VerifySHA256(p, up); err != nil {
		t.Fatalf("大写摘要应等价: %v", err)
	}
}
