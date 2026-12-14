package update

// signature.go —— 发布物签名校验（Ed25519 分离签名覆盖 SHA256SUMS 文件）。
//
// 为什么签"清单"而不是逐个文件签：更新流程本来就是下载二进制 + 清单两份，
// 清单里已有每个二进制的 sha256。签住清单 = 签住了"这批产物是谁发布的"，
// 客户端只需一次验签即可锁住整条链：清单可信 → 清单里的摘要可信 → 二进制可信。
//
// 策略：
//   - 配了 TrustedKeys 且 RequireSignature=true → 没签名直接拒装（fail-closed）；
//   - 配了 Keys 但 Require=false → 有签名必须验过；没签名放行但记审计（兼容期）；
//   - 一把都没配 → 只做 sha256 校验，并在审计里明确标注"未配置签名锚"（降级可见）。

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

// SigPolicy 签名策略。
type SigPolicy struct {
	TrustedKeys      []string // base64 Ed25519 公钥
	TrustedPQKeys    []string // base64 ML-DSA 公钥；非空时钉住允许的后量子签名钥
	RequireSignature bool
	RequirePQ        bool // true = 必须有可验证的 ML-DSA 附加签名
}

// VerifyDetachedSums 校验"对清单文件的分离签名"（Ed25519 单签口径，保留给旧调用方）。
// sigB64 为空时按策略决定放行/拒绝；返回 (verified bool, err error)。
func VerifyDetachedSums(sumsPath, sigB64 string, p SigPolicy) (bool, error) {
	return VerifyDetachedSumsDual(sumsPath, sigB64, "", p)
}

// VerifyDetachedSumsDual 同时校验 Ed25519 旧签名与可选的 ML-DSA 附加签名。
// pqB64 为空表示发布物没带 .sig.pq：按 RequirePQ / TrustedPQKeys 决定放行还是拒绝。
func VerifyDetachedSumsDual(sumsPath, sigB64, pqB64 string, p SigPolicy) (bool, error) {
	if sigB64 == "" {
		if p.RequireSignature {
			return false, errors.New("更新清单缺少签名，按策略拒装（update.requireSignature=true）")
		}
		if p.RequirePQ {
			return false, errors.New("更新清单缺少签名，无法附带后量子证明（update.requirePQ=true）")
		}
		if len(p.TrustedKeys) > 0 {
			return false, nil // 允许放行，但明确标注"未验签"
		}
		return false, nil
	}
	if len(p.TrustedKeys) == 0 {
		// 有签名但没锚：不能"猜"它可信，拒装
		return false, errors.New("更新清单带签名但未配置信任锚 update.trustedKeys，无法验证")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false, fmt.Errorf("签名编码非法: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return false, fmt.Errorf("签名长度 %d，Ed25519 应为 %d", len(sig), ed25519.SignatureSize)
	}
	data, err := os.ReadFile(sumsPath)
	if err != nil {
		return false, err
	}
	lastErr := errors.New("签名与任何信任锚都不匹配")
	for _, k := range p.TrustedKeys {
		pub, derr := decodeUpdateKey(k)
		if derr != nil {
			lastErr = derr
			continue
		}
		if !ed25519.Verify(pub, data, sig) {
			continue
		}
		// Ed25519 通过后再验后量子证明：证明里的 Bind 必须钉在同一把 Ed25519 身份上。
		if err := verifyUpdatePQ(pub, data, pqB64, p); err != nil {
			lastErr = err
			continue
		}
		return true, nil
	}
	return false, lastErr
}

// verifyUpdatePQ 校验 .sig.pq。空证明按 RequirePQ / TrustedPQKeys 决定去留。
func verifyUpdatePQ(edPub ed25519.PublicKey, data []byte, pqB64 string, p SigPolicy) error {
	if pqB64 == "" {
		if p.RequirePQ {
			return errors.New("发布物缺少 .sig.pq 后量子签名（update.requirePQ=true）")
		}
		if len(p.TrustedPQKeys) > 0 {
			return errors.New("已配置 update.trustedPQKeys，但发布物没有 .sig.pq")
		}
		return nil
	}
	proof, err := pqsign.Unmarshal([]byte(pqB64))
	if err != nil {
		return err
	}
	if err := pqsign.Verify(proof, edPub, data); err != nil {
		return err
	}
	if len(p.TrustedPQKeys) > 0 {
		for _, k := range p.TrustedPQKeys {
			b, derr := base64.StdEncoding.DecodeString(k)
			if derr == nil && bytes.Equal(b, proof.Pub) {
				return nil
			}
		}
		return errors.New("ML-DSA 公钥不在 update.trustedPQKeys 白名单里")
	}
	return nil
}

func decodeUpdateKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if rb, rerr := base64.RawStdEncoding.DecodeString(s); rerr == nil {
			b, err = rb, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("信任锚编码非法: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("公钥长度 %d，Ed25519 应为 %d", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// SignFileDetached 供发布工具使用：对文件生成 base64 分离签名。
func SignFileDetached(path string, priv ed25519.PrivateKey) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)), nil
}

// SignFileDetachedPQ 生成 ML-DSA 附加签名（JSON），与 Ed25519 签名覆盖同一段文件字节。
func SignFileDetachedPQ(path string, edPriv ed25519.PrivateKey, alg string, seed []byte) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	proof, err := pqsign.Sign(alg, seed, edPriv, data)
	if err != nil {
		return "", err
	}
	b, err := pqsign.Marshal(proof)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
