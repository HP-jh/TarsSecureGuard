// audit_key_container_test.go：密钥容器 v2 的审计钥读写口径。
// 锁三件事：新钥写成容器、旧裸钥仍能读、容器损坏时拒绝回退。

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/keyfile"
)

// dirOf 无 build tag 的测试文件共用，不能在 !windows 文件里定义，否则 Windows 编译失败。
func dirOf(p string) string {
	return filepath.Dir(p)
}

func TestAuditKeyGeneratedAsContainer(t *testing.T) {
	auditSandbox(t)
	k, err := auditKey()
	if err != nil || len(k) != 32 {
		t.Fatalf("生成密钥失败: err=%v len=%d", err, len(k))
	}
	b, err := os.ReadFile(auditKeyPathVar)
	if err != nil {
		t.Fatal(err)
	}
	c, derr := keyfile.Decode(b)
	if derr != nil {
		t.Fatalf("新生成的密钥不是容器: %v", derr)
	}
	if c.Alg != keyfile.AlgHMACSHA256 {
		t.Fatalf("容器算法 = %s, want %s", c.Alg, keyfile.AlgHMACSHA256)
	}
	if len(c.Payload) != 32 {
		t.Fatalf("载荷 %d 字节, want 32", len(c.Payload))
	}
	if len(c.KeyIDHex()) != 16 {
		t.Fatalf("key id 异常: %q", c.KeyIDHex())
	}
}

func TestAuditKeyReadsContainerV2(t *testing.T) {
	d := auditSandbox(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if err := os.MkdirAll(dirOf(auditKeyPathVar), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auditKeyPathVar, keyfile.Encode(keyfile.AlgHMACSHA256, key, time.Unix(1700000000, 0)), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := auditKey()
	if err != nil {
		t.Fatalf("容器密钥应能读: %v", err)
	}
	if string(got) != string(key) {
		t.Fatal("取出的密钥与容器载荷不一致")
	}
	if state, why := auditSigningState(); state != auditSigningHmac {
		t.Fatalf("签名状态 = %s (%s), want hmac", state, why)
	}
	auditV2Write("TEST_EVENT", "*", "", "tester", "127.0.0.1", "container-key", "")
	if line := lastAuditLine(t, d); !strings.Contains(line, auditAlgHMAC) {
		t.Fatalf("容器密钥未参与 HMAC 签名: %s", line)
	}
}

func TestAuditKeyRejectsCorruptContainer(t *testing.T) {
	auditSandbox(t)
	key := make([]byte, 32)
	b := keyfile.Encode(keyfile.AlgHMACSHA256, key, time.Now())
	b[len(b)-1] ^= 0xff // 破坏校验和
	if err := os.MkdirAll(dirOf(auditKeyPathVar), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auditKeyPathVar, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := auditKey(); err == nil {
		t.Fatal("损坏容器不应被当成密钥读入")
	}
	if _, ok := auditKeyReadOnly(); ok {
		t.Fatal("只读路径也不应接受损坏容器")
	}
	st, err := os.Stat(auditKeyPathVar)
	if err != nil || st.Size() != int64(len(b)) {
		t.Fatalf("损坏文件被改写了: %v size=%d", err, st.Size())
	}
}

func TestAuditKeyRejectsWrongAlgContainer(t *testing.T) {
	auditSandbox(t)
	key := make([]byte, 32)
	if err := os.MkdirAll(dirOf(auditKeyPathVar), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auditKeyPathVar, keyfile.Encode(keyfile.AlgEd25519, key, time.Now()), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := auditKey()
	if err == nil || !errors.Is(err, errAuditKeyShape) {
		t.Fatalf("算法不符应报 errAuditKeyShape，实际 %v", err)
	}
}
