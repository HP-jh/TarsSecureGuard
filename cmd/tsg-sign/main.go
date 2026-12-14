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
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/keyfile"
	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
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
  tsg-sign sign   -key ./keys/id_ed25519 [-pq-key ./keys/id_mldsa65] [-pq-alg mldsa65] -file SHA256SUMS-v5.0.0.txt [-out ...sig] [-pq-out ...sig.pq]
  tsg-sign verify -pub <base64> -file ... -sig ... [-pq-sig ...sig.pq] [-pq-pub <base64>]`)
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
	// v5.5.85：同时生成一把 ML-DSA-65 附加签名钥，落盘用密钥容器 v2。
	pqSeed, pqPub, err := pqsign.GenerateKey(pqsign.AlgMLDSA65)
	if err != nil {
		fail(err)
	}
	pqPrivPath := filepath.Join(*out, "id_mldsa65")
	pqPubPath := filepath.Join(*out, "id_mldsa65.pub")
	if err := os.WriteFile(pqPrivPath, keyfile.Encode(keyfile.AlgMLDSA65, pqSeed, time.Now()), 0600); err != nil {
		fail(err)
	}
	pqPubB64 := base64.StdEncoding.EncodeToString(pqPub)
	if err := os.WriteFile(pqPubPath, []byte(pqPubB64+"\n"), 0644); err != nil {
		fail(err)
	}
	fmt.Printf("私钥: %s\n公钥(base64): %s\n", privPath, pubB64)
	fmt.Println("把上面这串公钥填进 config.json 的 update.trustedKeys")
	fmt.Printf("后量子私钥: %s\n后量子公钥(base64): %s\n", pqPrivPath, pqPubB64)
	fmt.Println("把上面这串后量子公钥填进 config.json 的 update.trustedPQKeys（可选，用于钉住）")
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		if len(blk.Bytes) != ed25519.PrivateKeySize {
			return nil, errors.New(fmt.Sprintf("PEM 私钥长度不对: %d", len(blk.Bytes)))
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
	return nil, errors.New(fmt.Sprintf("无法识别私钥格式（需 PEM 或 base64/raw %d 字节）", ed25519.PrivateKeySize))
}

// keyfileAlgFor 把 pqsign 的算法名映射到容器 alg id。
func keyfileAlgFor(alg string) (keyfile.Alg, error) {
	switch alg {
	case pqsign.AlgMLDSA44:
		return keyfile.AlgMLDSA44, nil
	case pqsign.AlgMLDSA65:
		return keyfile.AlgMLDSA65, nil
	case pqsign.AlgMLDSA87:
		return keyfile.AlgMLDSA87, nil
	default:
		return 0, errors.New(fmt.Sprintf("不支持的后量子算法: %q", alg))
	}
}

// loadPQSeed 读取 ML-DSA 种子：优先密钥容器 v2，其次 base64/raw 32 字节。
func loadPQSeed(path, alg string) ([]byte, error) {
	want, err := keyfileAlgFor(alg)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if c, derr := keyfile.Decode(raw); derr == nil {
		if c.Alg != want {
			return nil, errors.New(fmt.Sprintf("后量子私钥容器算法为 %s，期望 %s", c.Alg, want))
		}
		return c.Payload, nil
	} else if !errors.Is(derr, keyfile.ErrNotContainer) {
		return nil, fmt.Errorf("后量子私钥容器损坏: %w", derr)
	}
	trimmed := strings.TrimSpace(string(raw))
	if b, berr := base64.StdEncoding.DecodeString(trimmed); berr == nil && len(b) == 32 {
		return b, nil
	}
	if len(raw) == 32 {
		return raw, nil
	}
	return nil, errors.New("无法识别后量子私钥格式（需容器 v2 或 32 字节种子）")
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "Ed25519 私钥路径")
	file := fs.String("file", "", "待签文件（通常是 SHA256SUMS-<tag>.txt）")
	outPath := fs.String("out", "", "签名输出路径（默认 <file>.sig）")
	pqKeyPath := fs.String("pq-key", "", "ML-DSA 私钥路径（容器 v2 或 32 字节种子；可选）")
	pqAlg := fs.String("pq-alg", pqsign.AlgMLDSA65, "ML-DSA 参数集：mldsa44 / mldsa65 / mldsa87")
	pqOut := fs.String("pq-out", "", "后量子签名输出路径（默认 <out>.pq）")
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
	if *pqKeyPath == "" {
		fmt.Println("未提供 -pq-key：本次只生成 Ed25519 签名（旧客户端兼容）")
		return
	}
	seed, err := loadPQSeed(*pqKeyPath, *pqAlg)
	if err != nil {
		fail(err)
	}
	pqSig, err := update.SignFileDetachedPQ(*file, priv, *pqAlg, seed)
	if err != nil {
		fail(err)
	}
	if *pqOut == "" {
		*pqOut = *outPath + ".pq"
	}
	if err := os.WriteFile(*pqOut, []byte(pqSig+"\n"), 0644); err != nil {
		fail(err)
	}
	fmt.Printf("后量子签名: %s -> %s（%s）\n", *file, *pqOut, *pqAlg)
}

func verify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pub := fs.String("pub", "", "Ed25519 公钥（base64）")
	file := fs.String("file", "", "清单文件")
	sigPath := fs.String("sig", "", "签名文件")
	pqSigPath := fs.String("pq-sig", "", "后量子签名文件（可选）")
	pqPub := fs.String("pq-pub", "", "ML-DSA 公钥（base64，可选；给出则钉住）")
	_ = fs.Parse(args)
	if *pub == "" || *file == "" || *sigPath == "" {
		usage()
	}
	sigB64, err := os.ReadFile(*sigPath)
	if err != nil {
		fail(err)
	}
	pqB64 := ""
	if *pqSigPath != "" {
		b, rerr := os.ReadFile(*pqSigPath)
		if rerr != nil {
			fail(rerr)
		}
		pqB64 = strings.TrimSpace(string(b))
	}
	policy := update.SigPolicy{
		TrustedKeys:      []string{*pub},
		RequireSignature: true,
		RequirePQ:        *pqSigPath != "",
	}
	if *pqPub != "" {
		policy.TrustedPQKeys = []string{*pqPub}
	}
	ok, err := update.VerifyDetachedSumsDual(*file, strings.TrimSpace(string(sigB64)), pqB64, policy)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "验签失败: %v\n", err)
		os.Exit(1)
	}
	if pqB64 != "" {
		fmt.Println("验签通过（Ed25519 + ML-DSA 双签）")
	} else {
		fmt.Println("验签通过（仅 Ed25519）")
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "错误:", err)
	os.Exit(1)
}
