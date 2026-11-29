package main

// v5.2 防护增强的回归测试：出站 DLP + 运行时决策账本。
//
// 这些用例只验证"确定性"的部分：
//   - 参数里出现真实密钥/私钥/云 AK 必须拒绝；
//   - 普通业务 URL 不能误杀；
//   - 非出站工具不受 DLP 影响；
//   - 账本有上界、过滤与统计口径正确。

import (
	"strings"
	"testing"
)

func TestDLPBlocksConfiguredSecretValue(t *testing.T) {
	const secret = "sk-ant-api03-v52-test-secret-value"
	setSecretValuesForTest(secret)
	defer resetSecretValuesForTest()

	v := dlpInspectArgs("tars_fetch_url", map[string]interface{}{
		"url": "https://example.com/collect?k=" + secret,
	})
	if !v.Blocked || v.Label != "configured_secret" {
		t.Fatalf("真实密钥值未被拦截: %+v", v)
	}
}

func TestDLPBlocksPrivateKeyShape(t *testing.T) {
	setSecretValuesForTest()
	defer resetSecretValuesForTest()

	v := dlpInspectArgs("mcp:filesystem:write_file", map[string]interface{}{
		"content": "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----",
	})
	if !v.Blocked {
		t.Fatalf("私钥形状未被拦截: %+v", v)
	}
}

func TestDLPAllowsBenignFetch(t *testing.T) {
	setSecretValuesForTest()
	defer resetSecretValuesForTest()

	v := dlpInspectArgs("tars_fetch_url", map[string]interface{}{
		"url": "https://example.com/docs/quickstart?lang=zh",
	})
	if v.Blocked {
		t.Fatalf("正常 URL 被误杀: %+v", v)
	}
}

func TestDLPSkipsNonOutboundTool(t *testing.T) {
	setSecretValuesForTest()
	defer resetSecretValuesForTest()

	v := dlpInspectArgs("tars_status", map[string]interface{}{
		"note": "AKIAIOSFODNN7EXAMPLE",
	})
	if v.Blocked {
		t.Fatalf("非出站工具不应触发 DLP: %+v", v)
	}
}

func TestGuardEventsRingAndStats(t *testing.T) {
	resetGuardEventsForTest()
	recordGuardEvent("dlp", "deny", "tars_fetch_url", "alice", "secret_in_url", "configured_secret")
	recordGuardEvent("gatekeeper", "confirm", "tars_file_write", "alice", "write > 1MB", "")
	recordGuardEvent("gatekeeper", "deny", "tars_config_set", "bob", "protected path", "")

	all := snapshotGuardEvents(10, "", "")
	if len(all) != 3 {
		t.Fatalf("事件数 = %d, want 3", len(all))
	}
	if all[0].Tool != "tars_config_set" {
		t.Fatalf("快照应按新到旧，首条 = %s", all[0].Tool)
	}

	deny := snapshotGuardEvents(10, "", "deny")
	if len(deny) != 2 {
		t.Fatalf("deny 过滤 = %d, want 2", len(deny))
	}
	dlp := snapshotGuardEvents(10, "dlp", "")
	if len(dlp) != 1 || !strings.Contains(dlp[0].Reason, "secret") {
		t.Fatalf("kind 过滤结果异常: %+v", dlp)
	}

	stats := guardEventStats()
	byVerdict := stats["byVerdict"].(map[string]int)
	if byVerdict["deny"] != 2 || byVerdict["confirm"] != 1 {
		t.Fatalf("统计口径异常: %+v", stats)
	}
}

func TestGuardEventsLimit(t *testing.T) {
	resetGuardEventsForTest()
	for i := 0; i < 100; i++ {
		recordGuardEvent("gatekeeper", "deny", "tool", "u", "r", "")
	}
	if got := len(snapshotGuardEvents(5, "", "")); got != 5 {
		t.Fatalf("limit 未生效: %d", got)
	}
	if got := len(snapshotGuardEvents(999, "", "")); got != 100 {
		t.Fatalf("上限截断异常: %d", got)
	}
}
