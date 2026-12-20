// Package auditanchor 实现可选审计外部锚定（v5.8.2）。
//
// 本地 SHA-256 链与 HMAC 锚点能发现篡改，但拥有宿主机最高权限的人理论上可以
// 重算整条本地链。可选的 Ed25519 签名检查点把"某时刻的链根"固定下来：
//   - 签名钥由现有审计 HMAC 钥经域分离哈希派生，不新增私钥文件；
//   - 检查点带前一条摘要形成链，可写本地 JSONL 并 POST 到独立日志/时间戳服务；
//   - 默认关闭，不影响本地审计链和旧验签流程。
package auditanchor

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var ErrChainBreak = errors.New("checkpoint chain break")

const (
	Version = 1
	Issuer  = "tarssecureguard"
	Kind    = "audit-anchor-checkpoint"
)

// Body 是检查点被签名的内容（字段顺序固定，序列化即规范字节）。
type Body struct {
	Version    int    `json:"version"`
	Issuer     string `json:"issuer"`
	Kind       string `json:"kind"`
	Day        string `json:"day"`
	Seq        int    `json:"seq"`
	Root       string `json:"root"`
	AnchorAt   string `json:"anchorAt"`
	AnchorMac  string `json:"anchorMac"`
	PrevDigest string `json:"prevDigest,omitempty"`
	CreatedAt  string `json:"createdAt"`
	KeyID      string `json:"keyId"`
}

// Checkpoint 是带公钥与签名的检查点信封。
type Checkpoint struct {
	Body
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
}

// DerivePrivateKey 从 32 字节审计 HMAC 钥派生 Ed25519 私钥（域分离，确定性）。
func DerivePrivateKey(auditKey []byte) (ed25519.PrivateKey, error) {
	if len(auditKey) < 16 {
		return nil, errors.New("audit key too short for anchor key derivation")
	}
	h := sha256.New()
	h.Write([]byte("tarssecureguard/audit-external-anchor/ed25519/v1"))
	h.Write(auditKey)
	seed := h.Sum(nil)
	return ed25519.NewKeyFromSeed(seed), nil
}

// KeyID 返回公钥指纹（sha256 前 16 位 hex）。
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// CanonicalBody 返回被签名的规范字节。
func CanonicalBody(b Body) ([]byte, error) {
	if b.Version != Version || b.Issuer != Issuer || b.Kind != Kind {
		return nil, errors.New("invalid checkpoint header")
	}
	if strings.TrimSpace(b.Day) == "" || b.Seq <= 0 || b.Root == "" {
		return nil, errors.New("checkpoint missing anchor fields")
	}
	return json.Marshal(b)
}

// Sign 对检查点正文签名并返回信封。
func Sign(priv ed25519.PrivateKey, b Body) (Checkpoint, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Checkpoint{}, errors.New("invalid ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	b.Version = Version
	b.Issuer = Issuer
	b.Kind = Kind
	b.KeyID = KeyID(pub)
	msg, err := CanonicalBody(b)
	if err != nil {
		return Checkpoint{}, err
	}
	sig := ed25519.Sign(priv, msg)
	return Checkpoint{
		Body:      b,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// Verify 校验检查点字段与 Ed25519 签名（不联网、不依赖配置）。
func Verify(cp Checkpoint) error {
	msg, err := CanonicalBody(cp.Body)
	if err != nil {
		return err
	}
	pubRaw, err := base64.StdEncoding.DecodeString(cp.PublicKey)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return errors.New("invalid checkpoint public key")
	}
	sig, err := base64.StdEncoding.DecodeString(cp.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid checkpoint signature encoding")
	}
	pub := ed25519.PublicKey(pubRaw)
	if cp.KeyID != KeyID(pub) {
		return errors.New("checkpoint keyId does not match public key")
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("checkpoint signature verification failed")
	}
	return nil
}

// Digest 返回检查点的规范摘要（链式 prevDigest 用）。
func Digest(cp Checkpoint) (string, error) {
	b, err := json.Marshal(cp)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// VerifyNext 校验 cp 接在 prev 之后：prevDigest 必须等于 Digest(prev)。
func VerifyNext(prev Checkpoint, cp Checkpoint) error {
	if err := Verify(cp); err != nil {
		return err
	}
	d, err := Digest(prev)
	if err != nil {
		return err
	}
	if cp.PrevDigest != d {
		return fmt.Errorf("%w: prevDigest=%s want %s", ErrChainBreak, cp.PrevDigest, d)
	}
	return nil
}
