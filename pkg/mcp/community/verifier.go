package community

// verifier.go: SHA256 and detached Ed25519 signature verification for downloaded packages.
//
// 信任模型（v5.0 补强，替代原先的"验签桩"）：
//   - 包必须自带 SHA256；缺失则拒收（不再"没写就跳过"）；
//   - 签名用 Ed25519 分离签名（对文件字节直接签名），base64 编码存于 manifest 的 sig 字段；
//   - 信任锚来自配置 community.trustedKeys（base64 原始公钥，可多把，便于轮换）；
//   - 未签名包默认拒收；确需放行必须显式开启 community.allowUnsigned，并落审计；
//   - 验签失败一律拒收，不做"警告后继续"。

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

// Verifier 包校验器。零值可用，但零值下未签名包会被拒收（fail-closed）。
type Verifier struct {
	// TrustedKeys 允许签名的 Ed25519 公钥（base64 标准编码，可多把）。
	TrustedKeys []string
	// TrustedPQKeys 允许的 ML-DSA 公钥（base64 标准编码，可多把轮换）。
	TrustedPQKeys []string
	// AllowUnsigned 显式放行未签名包（默认 false）。
	AllowUnsigned bool
	// RequirePQ true = 必须带可验证的 ML-DSA 证明（旧单签包拒收）。
	RequirePQ bool
}

// NewVerifier 保持旧签名不变（无信任锚 → 未签名拒收、签名无法验证即报错）。
func NewVerifier() *Verifier { return &Verifier{} }

// NewVerifierWithKeys 带信任锚构造。
func NewVerifierWithKeys(keys []string, allowUnsigned bool) *Verifier {
	return &Verifier{TrustedKeys: keys, AllowUnsigned: allowUnsigned}
}

// NewVerifierWithPQ 同时带 Ed25519 与 ML-DSA 信任锚。
func NewVerifierWithPQ(keys, pqKeys []string, allowUnsigned, requirePQ bool) *Verifier {
	return &Verifier{TrustedKeys: keys, TrustedPQKeys: pqKeys, AllowUnsigned: allowUnsigned, RequirePQ: requirePQ}
}

// VerifySHA256 checks file against expected hex digest. 期望值缺失视为失败。
func (v *Verifier) VerifySHA256(filePath, expected string) error {
	if expected == "" {
		return errors.New("manifest 缺少 sha256，拒收未声明摘要的包")
	}
	got, err := ComputeSHA256(filePath)
	if err != nil {
		return err
	}
	if !equalFoldHex(got, expected) {
		return fmt.Errorf("sha256 mismatch: got %s, want %s", got, expected)
	}
	return nil
}

// equalFoldHex 摘要比较大小写不敏感（十六进制来源不统一是常见坑）。
func equalFoldHex(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'F' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'F' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// VerifySig 校验分离签名（旧口径，不含后量子证明）。
func (v *Verifier) VerifySig(filePath, sigB64 string) error {
	return v.VerifySigDual(filePath, sigB64, "")
}

// VerifySigDual 校验 Ed25519 分离签名与可选的 ML-DSA 证明。
// pqJSON 为空时按 RequirePQ 决定放行或拒收；证明里的 Ed 绑定必须命中同一把信任锚。
func (v *Verifier) VerifySigDual(filePath, sigB64, pqJSON string) error {
	if sigB64 == "" {
		if v.RequirePQ {
			return errors.New("包缺少后量子签名，已拒收（community.requirePQ=true）")
		}
		if v.AllowUnsigned {
			return nil // 配置显式放行（调用方须自行落审计）
		}
		return errors.New("包未签名，已拒收（如确需安装未签名包，请在配置里显式开启 community.allowUnsigned）")
	}
	if len(v.TrustedKeys) == 0 {
		return errors.New("包带签名但未配置信任锚 community.trustedKeys，无法验证，拒收")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("签名编码非法（需 base64 标准编码）: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New(fmt.Sprintf("签名长度 %d，Ed25519 应为 %d", len(sig), ed25519.SignatureSize))
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	var matched ed25519.PublicKey
	lastErr := errors.New("签名与任何信任锚都不匹配")
	for _, k := range v.TrustedKeys {
		pub, derr := decodePublicKey(k)
		if derr != nil {
			lastErr = derr
			continue
		}
		if ed25519.Verify(pub, data, sig) {
			matched = pub
			break
		}
	}
	if matched == nil {
		return lastErr
	}
	if pqJSON == "" {
		if v.RequirePQ {
			return errors.New("包缺少 ML-DSA 证明，已拒收（community.requirePQ=true）")
		}
		return nil
	}
	if len(v.TrustedPQKeys) == 0 {
		return errors.New("包带后量子证明但未配置信任锚 community.trustedPQKeys，拒收")
	}
	proof, err := pqsign.Unmarshal([]byte(pqJSON))
	if err != nil {
		return err
	}
	if !pqKeyAllowed(proof.Pub, v.TrustedPQKeys) {
		return errors.New("后量子公钥不在 community.trustedPQKeys 白名单内，拒收")
	}
	return pqsign.Verify(proof, matched, data)
}

// pqKeyAllowed 比对 base64 或 raw 形式的 ML-DSA 公钥。
func pqKeyAllowed(pub []byte, allowed []string) bool {
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	for _, k := range allowed {
		if k == pubB64 {
			return true
		}
		if b, err := base64.StdEncoding.DecodeString(k); err == nil && string(b) == string(pub) {
			return true
		}
	}
	return false
}

// decodePublicKey 接受 base64（标准或 RawStd）编码的 32 字节 Ed25519 公钥。
func decodePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if rb, rerr := base64.RawStdEncoding.DecodeString(s); rerr == nil {
			b, err = rb, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("信任锚公钥编码非法: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("公钥长度 %d，Ed25519 应为 %d", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// SignFile 生成分离签名（发布侧工具与测试共用；网关自身不持有私钥）。
func SignFile(filePath string, priv ed25519.PrivateKey) (string, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, data)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// SignFileDual 同时生成 Ed25519 分离签名与 ML-DSA JSON 证明。
func SignFileDual(filePath string, priv ed25519.PrivateKey, alg string, seed []byte) (edSig, pqJSON string, err error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", "", err
	}
	proof, err := pqsign.Sign(alg, seed, priv, data)
	if err != nil {
		return "", "", err
	}
	pb, err := pqsign.Marshal(proof)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)), string(pb), nil
}

// ComputeSHA256 returns the hex SHA256 of a file.
func ComputeSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
