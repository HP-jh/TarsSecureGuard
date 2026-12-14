package main

// loadkey_test.go：独立验签器必须能读网关的密钥容器 v2，同时保留裸钥兼容。

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func encodeKeyContainer(alg byte, payload []byte) []byte {
	header := make([]byte, 28)
	copy(header, "TSGKEY")
	header[6] = 1
	header[7] = alg
	id := sha256.Sum256(payload)
	copy(header[8:16], id[:8])
	for i := 0; i < 4; i++ {
		header[24+i] = byte(len(payload) >> (24 - 8*i))
	}
	body := append(header, payload...)
	sum := sha256.Sum256(body)
	return append(body, sum[:8]...)
}

func TestLoadKeyContainerV2(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	p := filepath.Join(t.TempDir(), "audit-hmac.key")
	if err := os.WriteFile(p, encodeKeyContainer(1, key), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadKey(p)
	if err != nil || string(got) != string(key) {
		t.Fatalf("容器读取失败: %v", err)
	}
}

func TestLoadKeyRawCompat(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	p := filepath.Join(t.TempDir(), "audit-hmac.key")
	if err := os.WriteFile(p, key, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadKey(p)
	if err != nil || string(got) != string(key) {
		t.Fatalf("裸钥兼容失败: %v", err)
	}
}

func TestLoadKeyContainerCorruptRejected(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	raw := encodeKeyContainer(1, key)
	raw[len(raw)-1] ^= 0xff
	p := filepath.Join(t.TempDir(), "audit-hmac.key")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(p); err == nil {
		t.Fatal("校验和被改的容器必须拒收，不能回退裸钥")
	}
}

func TestLoadKeyContainerWrongAlg(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	p := filepath.Join(t.TempDir(), "audit-hmac.key")
	if err := os.WriteFile(p, encodeKeyContainer(2, key), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(p); err == nil {
		t.Fatal("非 hmac-sha256 算法必须拒收")
	}
}

// v5.5.89：与内部 keyfile 同一口径，头部 keyid 必须属于这段载荷。
func TestLoadKeyHeaderKeyIDMismatchRejected(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	raw := encodeKeyContainer(1, key)
	raw[8] ^= 0xff // 改头部 keyid
	sum := sha256.Sum256(raw[:28+len(key)])
	copy(raw[28+len(key):], sum[:8]) // 重算校验和，让完整性检查通过
	p := filepath.Join(t.TempDir(), "audit-hmac.key")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(p); err == nil {
		t.Fatal("头部 keyid 与载荷不符必须拒收")
	}
}
