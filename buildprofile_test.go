package main

// buildprofile_test.go —— E2 档案约束验收。

import "testing"

func TestProfileAllowsModules(t *testing.T) {
	// 默认构建（无标签或 tsg_full）必须全开
	if !profileAllowsModule("localModels") || !profileAllowsModule("chatApi") {
		t.Fatalf("全量档不应裁剪模块，当前档案=%s", profileName())
	}
	if profileName() != profileFull {
		t.Fatalf("无标签构建应为 full 档，得到 %s", profileName())
	}
}

func TestProfileSensorDeniesHeavyStack(t *testing.T) {
	// 直接查禁止清单的判定函数（不依赖当前二进制标签，测试三档逻辑本身）
	for _, id := range []string{"chatApi", "localModels", "modelDownload", "connectors", "persona"} {
		if !deniedIn(profileSensor, id) {
			t.Fatalf("sensor 档应裁掉 %s", id)
		}
	}
	for _, id := range []string{"semanticGuard", "stats", "resourceGuardian"} {
		if deniedIn(profileSensor, id) {
			t.Fatalf("sensor 档必须保留 %s", id)
		}
	}
	if deniedIn(profileNode, "chatApi") || !deniedIn(profileNode, "persona") {
		t.Fatal("node 档应保留聊天、裁掉职业系统")
	}
	if deniedIn(profileFull, "persona") {
		t.Fatal("full 档不应裁剪任何模块")
	}
}

func TestModuleDefaultRespectsProfile(t *testing.T) {
	// 当前为 full 档：默认值应与注册表一致
	initModuleDefaults()
	defer func() {
		modMu.Lock()
		modStates = map[string]bool{}
		modMu.Unlock()
	}()
	for _, m := range moduleRegistry {
		if got := moduleEnabledByID(m.ID); got != m.Default {
			t.Fatalf("full 档模块 %s 默认值应保持 %v，实际 %v", m.ID, m.Default, got)
		}
	}
}

func TestSensorProfileWouldRejectEnable(t *testing.T) {
	// 开关接口的拒绝条件：enabled && !profileAllowsModule(id)。
	// 这里只验判定，不真调 setModuleEnabled（那会写 config 并落审计）。
	if deniedIn(profileSensor, "persona") == false {
		t.Fatal("sensor 档下 persona 应在拒绝集合内")
	}
	if deniedIn(profileSensor, "semanticGuard") == true {
		t.Fatal("sensor 档下 semanticGuard 不应被拒")
	}
}
