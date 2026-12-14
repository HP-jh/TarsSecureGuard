package collab

// delegation_pq_test.go：委托票据的 Ed25519 + ML-DSA 双签口径。

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

func collabKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed, _, err := pqsign.GenerateKey(pqsign.AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, seed
}

func TestDelegationDualVerifies(t *testing.T) {
	pub, priv, seed := collabKey(t)
	d := &Delegation{Issuer: "gw:test", Subject: "c:a", Skill: "*", Target: "*", MaxDepth: 1, Expires: time.Now().Add(time.Minute), JTI: "j1"}
	if err := d.SignDual(priv, pqsign.AlgMLDSA65, seed); err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyWithPolicy(pub, true); err != nil {
		t.Fatalf("双签票据应通过: %v", err)
	}
}

func TestDelegationLegacyStrictFails(t *testing.T) {
	pub, priv, _ := collabKey(t)
	d := &Delegation{Issuer: "gw:test", Subject: "c:a", Skill: "*", Target: "*", MaxDepth: 1, Expires: time.Now().Add(time.Minute), JTI: "j1"}
	if err := d.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyWithPolicy(pub, false); err != nil {
		t.Fatalf("兼容模式应接受旧票: %v", err)
	}
	if err := d.VerifyWithPolicy(pub, true); err == nil {
		t.Fatal("严格模式应拒绝没有 PQ 的旧票")
	}
}

func TestDelegationTamperedPQFails(t *testing.T) {
	pub, priv, seed := collabKey(t)
	d := &Delegation{Issuer: "gw:test", Subject: "c:a", Skill: "*", Target: "*", MaxDepth: 1, Expires: time.Now().Add(time.Minute), JTI: "j1"}
	if err := d.SignDual(priv, pqsign.AlgMLDSA65, seed); err != nil {
		t.Fatal(err)
	}
	d.PQ.Sig[0] ^= 0xff
	if err := d.VerifyWithPolicy(pub, false); err == nil {
		t.Fatal("被改的 PQ 签名必须失败")
	}
}

func TestNewRootDual(t *testing.T) {
	pub, priv, seed := collabKey(t)
	d, err := NewRootDual("gw:test", "c:a", "*", "*", 2, time.Minute, "j2", time.Now(), priv, pqsign.AlgMLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyWithPolicy(pub, true); err != nil {
		t.Fatal(err)
	}
}
