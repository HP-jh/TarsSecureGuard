package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v5.5.38：验签是读路径，密钥只读不造。
// 旧行为：auditKey() 在密钥文件缺失时会生成一把新的并落盘，随后所有历史
// 条目按新密钥复算 → 全部 "hash 不匹配"，把"密钥丢了"误报成"内容被改"。
// 这组用例锁两件事：① 不生成密钥；② 报告的是密钥缺失而不是篡改。

func keyFileExists(t *testing.T, d string) bool {
	t.Helper()
	_, err := os.Stat(auditKeyPathVar)
	return err == nil
}

// TestAuditVerifyMissingKeyDoesNotGenerateKey：删掉密钥后验签不得造新密钥。
func TestAuditVerifyMissingKeyDoesNotGenerateKey(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 5)
	day := time.Now().Format("2006-01-02")
	if _, broken, msg := auditV2Verify(day); broken != 0 {
		t.Fatalf("有密钥时自校验应当通过: %s", msg)
	}
	if !keyFileExists(t, d) {
		t.Fatal("前置条件不成立：写入后应有密钥文件")
	}
	keyPath := auditKeyPathVar
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	total, broken, msg := auditV2Verify(day)
	if broken == 0 {
		t.Fatalf("密钥缺失时必须判不可信，实际 broken=0 total=%d", total)
	}
	if keyFileExists(t, d) {
		t.Fatal("验签读路径生成了新密钥——这正是 v5.5.38 要堵掉的副作用")
	}
	if !strings.Contains(msg, "密钥不可用") {
		t.Fatalf("报告未点明密钥缺失: %s", msg)
	}
}

// TestAuditVerifyMissingKeyNotReportedAsTamper：密钥缺失不能被说成"内容被篡改"。
func TestAuditVerifyMissingKeyNotReportedAsTamper(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 4)
	day := time.Now().Format("2006-01-02")
	key, err := os.ReadFile(auditKeyPathVar)
	if err != nil || len(key) != 32 {
		t.Fatalf("读密钥失败: %v len=%d", err, len(key))
	}
	if err := os.Remove(auditKeyPathVar); err != nil {
		t.Fatal(err)
	}
	_, broken, msg := auditV2Verify(day)
	if broken == 0 {
		t.Fatal("密钥缺失却判通过")
	}
	if strings.Contains(msg, "hash 不匹配") {
		t.Fatalf("把密钥缺失误报成篡改: %s", msg)
	}

	// 恢复原密钥后必须重新验通：证明这条判定只依赖密钥可用性，不是文件被改坏。
	if err := os.WriteFile(auditKeyPathVar, key, 0600); err != nil {
		t.Fatal(err)
	}
	if total, broken, msg := auditV2Verify(day); broken != 0 || total != 4 {
		t.Fatalf("恢复密钥后应验通: total=%d broken=%d %s", total, broken, msg)
	}
	_ = d
}

// TestAuditVerifyTruncatedKeyRejected：密钥长度不对同样是"不可用"，且不得被改写。
func TestAuditVerifyTruncatedKeyRejected(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 3)
	day := time.Now().Format("2006-01-02")
	if err := os.WriteFile(auditKeyPathVar, []byte("too-short"), 0600); err != nil {
		t.Fatal(err)
	}
	_, broken, msg := auditV2Verify(day)
	if broken == 0 {
		t.Fatal("密钥长度不对却判通过")
	}
	if !strings.Contains(msg, "密钥不可用") {
		t.Fatalf("报告未点明密钥不可用: %s", msg)
	}
	b, err := os.ReadFile(auditKeyPathVar)
	if err != nil || string(b) != "too-short" {
		t.Fatalf("验签改动了密钥文件: %q %v", string(b), err)
	}
	_ = d
}
