package main

import (
	"strings"
	"testing"
)

func TestIntentDriftDetect(t *testing.T) {
	intentMu.Lock()
	intentSeen = map[string]*intentTrace{}
	intentMu.Unlock()

	if _, hit := IntentDrifted("u1", "查询知识库里的网关配置说明", false); hit {
		t.Fatal("第一条不应判漂移")
	}
	if _, hit := IntentDrifted("u1", "整理一下部署文档的目录结构", false); hit {
		t.Fatal("只读动作不应判漂移")
	}
	why, hit := IntentDrifted("u1", "删除过期条目并清理缓存", true)
	if !hit {
		t.Fatal("写类且意图谱完全不相关应判漂移")
	}
	if why == "" {
		t.Fatal("漂移必须带可读说明")
	}
	if strings.Contains(why, "%") {
		t.Fatal("审计 detail 不能含 % 字面量（审计层会二次格式化）")
	}
}

func TestIntentDriftNoFalseAlarmOnRelated(t *testing.T) {
	intentMu.Lock()
	intentSeen = map[string]*intentTrace{}
	intentMu.Unlock()

	IntentDrifted("u2", "查看知识库中关于网关配置的条目", false)
	if _, hit := IntentDrifted("u2", "查看知识库中关于网关配置的条目并记录", true); hit {
		t.Fatal("意图高度重合不应判漂移")
	}
}
