// mesh_key_container_test.go：mesh 身份私钥的容器 v2 口径。

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/keyfile"
)

func meshKeySandbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TSG_APP_DIR", dir)
	meshKeyMu.Lock()
	meshKey = nil
	meshKeyMu.Unlock()
	t.Cleanup(func() {
		meshKeyMu.Lock()
		meshKey = nil
		meshKeyMu.Unlock()
	})
	return filepath.Join(dir, "state", "mesh-key.bin")
}

func TestKeyfileMeshGenerated(t *testing.T) {
	path := meshKeySandbox(t)
	priv, err := loadMeshKey()
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("生成 mesh 私钥失败: err=%v len=%d", err, len(priv))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, derr := keyfile.Decode(b)
	if derr != nil {
		t.Fatalf("新生成的 mesh 私钥不是容器: %v", derr)
	}
	if c.Alg != keyfile.AlgEd25519 || len(c.Payload) != ed25519.PrivateKeySize {
		t.Fatalf("容器 alg=%s payload=%d", c.Alg, len(c.Payload))
	}
}

func TestKeyfileMeshLegacyRaw(t *testing.T) {
	path := meshKeySandbox(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadMeshKey()
	if err != nil {
		t.Fatalf("旧 64 字节裸钥应能读: %v", err)
	}
	if !bytes.Equal(got, priv) {
		t.Fatal("读出的私钥与裸文件不一致")
	}
	b, _ := os.ReadFile(path)
	if len(b) != ed25519.PrivateKeySize {
		t.Fatal("加载旧格式时不应改写文件")
	}
}

func TestKeyfileMeshSeed(t *testing.T) {
	path := meshKeySandbox(t)
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, keyfile.Encode(keyfile.AlgEd25519, seed, time.Now()), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadMeshKey()
	if err != nil {
		t.Fatalf("32 字节种子容器应能读: %v", err)
	}
	want := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(got, want) {
		t.Fatal("种子展开结果不一致")
	}
}

func TestKeyfileMeshCorruptFile(t *testing.T) {
	path := meshKeySandbox(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMeshKey(); err == nil {
		t.Fatal("无法识别的 mesh 私钥文件不应被覆盖重建")
	}
	b, _ := os.ReadFile(path)
	if string(b) != "short" {
		t.Fatalf("损坏文件被改写: %q", b)
	}
}

func TestKeyfileMeshCorrupt(t *testing.T) {
	path := meshKeySandbox(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b := keyfile.Encode(keyfile.AlgEd25519, priv, time.Now())
	b[len(b)-1] ^= 0xff
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMeshKey(); err == nil {
		t.Fatal("损坏容器不应回退成裸钥")
	}
}
