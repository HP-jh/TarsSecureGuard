package main

// container_cross_test.go：独立验签器的容器解析是"第二实现"，运行时不依赖网关代码，
// 但测试必须拿网关的规范编码器产出的字节喂它，否则两份实现各自演进，
// 边界条件一旦漂移，现场表现就是"网关能写、验签器读不了"。
// 这里只 import 测试用例生成，不改变 loadKey 的生产依赖。

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/keyfile"
)

func TestLoadKeyAcceptsCanonicalEncoder(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	raw := keyfile.Encode(keyfile.AlgHMACSHA256, key, time.Unix(1700000000, 0).UTC())
	p := filepath.Join(t.TempDir(), "audit-hmac.key")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadKey(p)
	if err != nil {
		t.Fatalf("独立验签器读不了规范编码器产物: %v", err)
	}
	if string(got) != string(key) {
		t.Fatal("载荷不一致")
	}
}
