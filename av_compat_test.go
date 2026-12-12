package main

// v5.5.82 安全软件兼容层的行为约束测试。
//
// 这些测试守的不是"功能对不对"，而是"这层有没有偷偷做危险动作"：
// 兼容层一旦开始改系统安全设置，就会被杀软按"关闭防护"判恶意——
// 误报的根因在代码里，不在杀软的误判里。

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
)

// TestAVCompatNoSelfDisableCalls 源码级红线：兼容层不许出现"关闭防护"的调用串。
// 扫的是真实源码而不是编译产物，因为编译产物里字符串可能被优化掉，源码才是意图。
func TestAVCompatNoSelfDisableCalls(t *testing.T) {
	forbidden := []string{
		"Add-MpPreference", "Set-MpPreference",
		"-ExecutionPolicy", "Set-ExecutionPolicy",
		"reg add", "reg delete",
		"schtasks", "vssadmin", "bcdedit", "netsh advfirewall",
		"DisableRealtimeMonitoring", "DisableAntiSpyware",
	}
	files := []string{"av_compat.go", "av_compat_windows.go", "av_compat_other.go"}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("读不到 %s: %v", name, err)
		}
		src := string(b)
		for _, f := range forbidden {
			if strings.Contains(src, f) {
				t.Errorf("%s 含高危串 %q：兼容层只允许只读检测", name, f)
			}
		}
	}
}

// TestAVCompatStatusShape 快照必须完整，且"自动改系统"相关字段必须是 false。
func TestAVCompatStatusShape(t *testing.T) {
	s := scanAVCompat()

	if s.Platform != runtime.GOOS {
		t.Errorf("platform 应为 %s，got %s", runtime.GOOS, s.Platform)
	}
	if s.SelfPath == "" {
		t.Error("selfPath 不应为空：前端要靠它给用户复制路径")
	}
	if s.AutoSystemChange {
		t.Error("autoSystemChange 必须恒 false：本程序不改系统安全设置")
	}
	if s.DefenderExcluded || s.TrustedRegistered {
		t.Error("defenderExcluded / trustedRegistered 是兼容字段，必须恒 false")
	}
	if len(s.ManualSteps) == 0 {
		t.Error("manualSteps 不应为空：至少给一条通用处置方法")
	}
	if s.DetectedAVs == nil || s.Vendors == nil {
		t.Error("detectedAVs / vendors 应为空数组而不是 null，前端会直接 .join")
	}
	if runtime.GOOS != "windows" && s.Signed != "unknown" {
		t.Errorf("非 Windows 平台读不到 PE 签名，signed 应为 unknown，got %s", s.Signed)
	}
}

// TestAVManualStepsKaspersky 卡巴斯基的处置指引必须具体到菜单路径，
// 且无签名时要如实说"没有签名"，而不是含糊过去。
func TestAVManualStepsKaspersky(t *testing.T) {
	steps := avManualSteps([]string{"kaspersky"}, `C:\tsg\tsg.exe`, "none")
	joined := strings.Join(steps, "\n")

	if !strings.Contains(joined, "卡巴斯基") {
		t.Error("检测到卡巴斯基时应给出卡巴斯基专属步骤")
	}
	if !strings.Contains(joined, "管理排除项") {
		t.Error("步骤应指到「安全 → 威胁与排除 → 管理排除项」，否则用户找不到")
	}
	if !strings.Contains(joined, "没有 Authenticode 签名") {
		t.Error("signed=none 时应如实说明无签名")
	}
	for _, bad := range []string{"已自动", "已为你添加", "已加入排除"} {
		if strings.Contains(joined, bad) {
			t.Errorf("步骤里出现「%s」：程序不代劳，不能给用户这种承诺", bad)
		}
	}
}

// TestAVManualStepsGeneric 没有识别出厂商时也要有兜底，不能返回空。
func TestAVManualStepsGeneric(t *testing.T) {
	steps := avManualSteps(nil, "/usr/local/bin/tsg", "unknown")
	if len(steps) < 2 {
		t.Fatalf("通用指引至少两条（加白名单 + 签名说明），got %d", len(steps))
	}
	if !strings.Contains(strings.Join(steps, "\n"), "白名单") {
		t.Error("通用指引应提示加入白名单 / 信任区")
	}
}

// TestAVCompatHandlerJSON 端点字段名不能漂：前端按这些 key 取数据。
func TestAVCompatHandlerJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/admin/av-compat/status", nil)
	handleAVCompatStatus(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status 返回 %d", rec.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("响应不是合法 JSON: %v", err)
	}
	for _, k := range []string{"platform", "detectedAVs", "vendors", "selfPath", "signed", "autoSystemChange", "manualSteps"} {
		if _, ok := got[k]; !ok {
			t.Errorf("响应缺少字段 %s", k)
		}
	}
	if v, ok := got["autoSystemChange"].(bool); !ok || v {
		t.Error("autoSystemChange 必须是 false")
	}
}

// TestFrontendAVTipDoesNotClaimTrust 前端不许再宣称"已登记为受信任程序"。
func TestFrontendAVTipDoesNotClaimTrust(t *testing.T) {
	b, err := os.ReadFile("frontend/app.3.chat-models.js")
	if err != nil {
		t.Fatalf("读不到前端文件: %v", err)
	}
	src := string(b)
	for _, bad := range []string{"受信任登记=", "Defender 排除=", "已登记为受信任程序"} {
		if strings.Contains(src, bad) {
			t.Errorf("前端仍含「%s」：程序已不再自称受信任，文案必须同步", bad)
		}
	}
	if !strings.Contains(src, "不会自动修改系统安全设置") {
		t.Error("前端应明确告诉用户：程序不会自动改系统安全设置")
	}
}
