package update

// signature_pq_test.go：更新清单的 Ed25519 + ML-DSA 双签口径。
// 锁四件事：双签能过、缺 PQ 按策略拒绝、PQ 被换/被改必须失败、旧单签仍兼容。

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

func pqTestKey(t *testing.T) []byte {
	t.Helper()
	seed, _, err := pqsign.GenerateKey(pqsign.AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

func TestPQVerifyDualGood(t *testing.T) {
	_, priv, pubB64 := newTestKey(t)
	seed := pqTestKey(t)
	sums := writeSums(t)
	edSig, err := SignFileDetached(sums, priv)
	if err != nil {
		t.Fatal(err)
	}
	pqSig, err := SignFileDetachedPQ(sums, priv, pqsign.AlgMLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := VerifyDetachedSumsDual(sums, edSig, pqSig, SigPolicy{
		TrustedKeys: []string{pubB64}, RequireSignature: true, RequirePQ: true,
	})
	if err != nil || !ok {
		t.Fatalf("双签应通过: ok=%v err=%v", ok, err)
	}
}

func TestRequirePQRejectsLegacyOnly(t *testing.T) {
	_, priv, pubB64 := newTestKey(t)
	sums := writeSums(t)
	edSig, _ := SignFileDetached(sums, priv)
	if ok, err := VerifyDetachedSumsDual(sums, edSig, "", SigPolicy{
		TrustedKeys: []string{pubB64}, RequireSignature: true, RequirePQ: true,
	}); ok || err == nil {
		t.Fatal("requirePQ 下缺 .sig.pq 必须失败")
	}
	// 同一份单签在非严格策略下仍应通过（兼容期）。
	if ok, err := VerifyDetachedSumsDual(sums, edSig, "", SigPolicy{
		TrustedKeys: []string{pubB64}, RequireSignature: true,
	}); err != nil || !ok {
		t.Fatal("非严格策略应兼容单签")
	}
}

func TestPQTamperedFails(t *testing.T) {
	_, priv, pubB64 := newTestKey(t)
	seed := pqTestKey(t)
	sums := writeSums(t)
	edSig, _ := SignFileDetached(sums, priv)
	pqSig, _ := SignFileDetachedPQ(sums, priv, pqsign.AlgMLDSA65, seed)
	bad := strings.Replace(pqSig, `"sig":"`, `"sig":"AAAA`, 1)
	if ok, err := VerifyDetachedSumsDual(sums, edSig, bad, SigPolicy{
		TrustedKeys: []string{pubB64}, RequireSignature: true,
	}); ok || err == nil {
		t.Fatal("损坏的 PQ 签名必须失败")
	}
}

func TestPQForeignIdentityFails(t *testing.T) {
	_, privA, pubA := newTestKey(t)
	_, privB, _ := newTestKey(t)
	seed := pqTestKey(t)
	sums := writeSums(t)
	edSig, _ := SignFileDetached(sums, privA)
	// 用 B 的身份给 A 的公钥做绑定，验签必须卡在绑定。
	pqSig, err := SignFileDetachedPQ(sums, privB, pqsign.AlgMLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyDetachedSumsDual(sums, edSig, pqSig, SigPolicy{
		TrustedKeys: []string{pubA}, RequireSignature: true,
	}); ok || err == nil {
		t.Fatal("PQ 证明绑定到另一把 Ed25519 身份时必须失败")
	}
}

func TestTrustedPQKeysAllowlist(t *testing.T) {
	_, priv, pubB64 := newTestKey(t)
	seed := pqTestKey(t)
	sums := writeSums(t)
	edSig, _ := SignFileDetached(sums, priv)
	pqSig, _ := SignFileDetachedPQ(sums, priv, pqsign.AlgMLDSA65, seed)
	proof, err := pqsign.Unmarshal([]byte(pqSig))
	if err != nil {
		t.Fatal(err)
	}
	good := base64.StdEncoding.EncodeToString(proof.Pub)
	if ok, err := VerifyDetachedSumsDual(sums, edSig, pqSig, SigPolicy{
		TrustedKeys: []string{pubB64}, RequireSignature: true, TrustedPQKeys: []string{good},
	}); err != nil || !ok {
		t.Fatalf("白名单命中应通过: %v", err)
	}
	if ok, err := VerifyDetachedSumsDual(sums, edSig, pqSig, SigPolicy{
		TrustedKeys: []string{pubB64}, RequireSignature: true, TrustedPQKeys: []string{"AAAA"},
	}); ok || err == nil {
		t.Fatal("白名单不匹配必须失败")
	}
}
