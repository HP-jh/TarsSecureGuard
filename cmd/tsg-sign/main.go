// tsg-sign：发布侧签名工具（Ed25519）。
//
// 用法：
//
//	tsg-sign keygen [-out ./keys]
//	   生成 id_ed25519 / id_ed25519.pub（私钥 chmod 600）
//	tsg-sign sign -key ./keys/id_ed25519 -file SHA256SUMS-v5.0.0.txt [-out SHA256SUMS-v5.0.0.txt.sig]
//	   对清单文件生成 base64 分离签名
//	tsg-sign verify -pub <base64> -file SHA256SUMS-v5.0.0.txt -sig SHA256SUMS-v5.0.0.txt.sig
//
// 公钥（base64）填进 config.json 的 update.trustedKeys，或编译期用
// -ldflags "-X main.updatePubKey=<base64>" 打进二进制。
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/pkg/update"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	case "verify":
		verify(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `用法:
  tsg-sign keygen [-out ./keys]
  tsg-sign sign   -key ./keys/id_ed25519 -file SHA256SUMS-v5.0.0.txt [-out ...sig]
  tsg-sign verify -pub <base64> -file ... -sig ...`)
	os.Exit(2)
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "./keys", "密钥输出目录")
	_ = fs.Parse(args)
	if err := os.MkdirAll(*out, 0700); err != nil {
		fail(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail(err)
	}
	privPath := filepath.Join(*out, "id_ed25519")
	pubPath := filepath.Join(*out, "id_ed25519.pub")
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})
	if err := os.WriteFile(privPath, privPEM, 0600); err != nil {
		fail(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := os.WriteFile(pubPath, []byte(pubB64+"\n"), 0644); err != nil {
		fail(err)
	}
	fmt.Printf("私钥: %s\n公钥(base64): %s\n", privPath, pubB64)
	fmt.Println("把上面这串公钥填进 config.json 的 update.trustedKeys")
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		if len(blk.Bytes) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("PEM 私钥长度不对: %d", len(blk.Bytes))
		}
		return ed25519.PrivateKey(blk.Bytes), nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(b), nil
	}
	if len(raw) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(raw), nil
	}
	return nil, fmt.Errorf("无法识别私钥格式（需 PEM 或 base64/raw %d 字节）", ed25519.PrivateKeySize)
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "Ed25519 私钥路径")
	file := fs.String("file", "", "待签文件（通常是 SHA256SUMS-<tag>.txt）")
	outPath := fs.String("out", "", "签名输出路径（默认 <file>.sig）")
	_ = fs.Parse(args)
	if *keyPath == "" || *file == "" {
		usage()
	}
	priv, err := loadKey(*keyPath)
	if err != nil {
		fail(err)
	}
	sig, err := update.SignFileDetached(*file, priv)
	if err != nil {
		fail(err)
	}
	if *outPath == "" {
		*outPath = *file + ".sig"
	}
	if err := os.WriteFile(*outPath, []byte(sig+"\n"), 0644); err != nil {
		fail(err)
	}
	fmt.Printf("已签名: %s -> %s\n", *file, *outPath)
}

func verify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pub := fs.String("pub", "", "公钥（base64）")
	file := fs.String("file", "", "清单文件")
	sigPath := fs.String("sig", "", "签名文件")
	_ = fs.Parse(args)
	if *pub == "" || *file == "" || *sigPath == "" {
		usage()
	}
	sigB64, err := os.ReadFile(*sigPath)
	if err != nil {
		fail(err)
	}
	ok, err := update.VerifyDetachedSums(*file, strings.TrimSpace(string(sigB64)), update.SigPolicy{
		TrustedKeys:      []string{*pub},
		RequireSignature: true,
	})
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "验签失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("验签通过")
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "错误:", err)
	os.Exit(1)
}
