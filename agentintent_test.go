package main

// agentintent_test.go —— R5/R6 验收测试。
//
// 验收点：
//   1. 无意图声明即执行被拒，且审计留痕；
//   2. 令牌绑定 用户+角色+命令+意图，换任一项失效；
//   3. 令牌可吊销，吊销后立即失效；
//   4. 验证者角色不能申请写类命令的令牌（R6 显式只读）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

func initShellForTest(t *testing.T) {
	t.Helper()
	if agentShell == nil {
		initAgentShell()
	}
	if !capEnabled() {
		initCapKey()
	}
	capMu.Lock()
	capRecs = map[string]*capRec{}
	capMu.Unlock()
}

// 签发校验主链路：绑定四要素 + 吊销 + 过期。
func TestCapTokenBindingAndRevoke(t *testing.T) {
	initShellForTest(t)
	t.Setenv("TSG_TEST", "1")

	token, jti, ttl, err := capIssue("bot", shell.RoleAgent, "help", "查看命令表确认可用能力")
	if err != nil {
		t.Fatalf("签发失败: %v", err)
	}
	if ttl <= 0 || jti == "" || token == "" {
		t.Fatalf("签发结果不完整: ttl=%d jti=%q", ttl, jti)
	}

	// 正确组合通过
	if err := capVerify(token, "bot", shell.RoleAgent, "help", "查看命令表确认可用能力"); err != nil {
		t.Fatalf("应校验通过: %v", err)
	}
	// 换用户
	if err := capVerify(token, "other", shell.RoleAgent, "help", "查看命令表确认可用能力"); err == nil {
		t.Fatal("换用户应失效")
	}
	// 换命令
	if err := capVerify(token, "bot", shell.RoleAgent, "version", "查看命令表确认可用能力"); err == nil {
		t.Fatal("换命令应失效")
	}
	// 换意图（哪怕语义相同，字面不同也算不匹配）
	if err := capVerify(token, "bot", shell.RoleAgent, "help", "看命令表"); err == nil {
		t.Fatal("换意图应失效")
	}
	// 吊销后立即失效
	if !capRevokeJTI(jti) {
		t.Fatal("吊销应命中")
	}
	if err := capVerify(token, "bot", shell.RoleAgent, "help", "查看命令表确认可用能力"); err == nil ||
		!strings.Contains(err.Error(), "吊销") {
		t.Fatalf("吊销后应失效并说明原因，得到 %v", err)
	}
}

// 篡改令牌（改载荷、改签名）必须被拒。
func TestCapTokenTamperRejected(t *testing.T) {
	initShellForTest(t)
	token, _, _, err := capIssue("bot", shell.RoleAgent, "help", "查看命令表")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		t.Fatal("令牌结构异常")
	}
	// 换签名
	if err := capVerify(parts[0]+".deadbeef", "bot", shell.RoleAgent, "help", "查看命令表"); err == nil {
		t.Fatal("改签名应失效")
	}
	// 换载荷（把命令改成 kb.delete）
	bad := parts[0] + "x." + parts[1]
	if err := capVerify(bad, "bot", shell.RoleAgent, "help", "查看命令表"); err == nil {
		t.Fatal("改载荷应失效")
	}
}

// 过期令牌失效。
func TestCapTokenExpiry(t *testing.T) {
	initShellForTest(t)
	token, jti, _, err := capIssue("bot", shell.RoleAgent, "help", "查看命令表")
	if err != nil {
		t.Fatal(err)
	}
	capMu.Lock()
	capRecs[jti].Exp = time.Now().Add(-time.Second)
	capMu.Unlock()
	if err := capVerify(token, "bot", shell.RoleAgent, "help", "查看命令表"); err == nil ||
		!strings.Contains(err.Error(), "过期") {
		t.Fatalf("过期令牌应失效，得到 %v", err)
	}
}

// 使用次数上限。
func TestCapTokenUseLimit(t *testing.T) {
	initShellForTest(t)
	token, jti, _, err := capIssue("bot", shell.RoleAgent, "help", "查看命令表")
	if err != nil {
		t.Fatal(err)
	}
	capMu.Lock()
	max := capRecs[jti].MaxUses
	capMu.Unlock()
	for i := 0; i < max; i++ {
		if err := capVerify(token, "bot", shell.RoleAgent, "help", "查看命令表"); err != nil {
			t.Fatalf("第 %d 次应通过: %v", i+1, err)
		}
	}
	if err := capVerify(token, "bot", shell.RoleAgent, "help", "查看命令表"); err == nil ||
		!strings.Contains(err.Error(), "上限") {
		t.Fatalf("超上限应失效，得到 %v", err)
	}
}

// 角色越权申请令牌必须被拒：验证者只读，agent 不能申请特权命令。
func TestCapIssueRespectsTrust(t *testing.T) {
	initShellForTest(t)
	if _, _, _, err := capIssue("v", shell.RoleVerifier, "kb.add", "想写东西"); err == nil {
		t.Fatal("验证者申请写类令牌应被拒")
	}
	if _, _, _, err := capIssue("bot", shell.RoleAgent, "kb.delete", "想删东西"); err == nil {
		t.Fatal("agent 申请特权命令令牌应被拒")
	}
	if _, _, _, err := capIssue("ghost", "unknown_role", "help", "试探"); err == nil {
		t.Fatal("未知角色申请令牌应被拒")
	}
	// 验证者读类应可申请
	if _, _, _, err := capIssue("v", shell.RoleVerifier, "kb.search", "复核知识库记录"); err != nil {
		t.Fatalf("验证者读类令牌应可申请: %v", err)
	}
}

// HTTP 层：无意图声明/无令牌一律拒绝；完整流程可执行。
func TestAgentShellRequiresIntentAndToken(t *testing.T) {
	initShellForTest(t)
	cfgMu.Lock()
	oldUsers := cfg.Users
	cfg.Users = []User{{Name: "bot", Role: shell.RoleAgent, APIKey: "test-key-agent", Enabled: true}}
	cfgMu.Unlock()
	defer func() {
		cfgMu.Lock()
		cfg.Users = oldUsers
		cfgMu.Unlock()
	}()

	post := func(body map[string]interface{}) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/agent/shell", strings.NewReader(string(b)))
		req.Header.Set("X-API-Key", "test-key-agent")
		rec := httptest.NewRecorder()
		handleAgentShell(rec, req)
		return rec
	}

	// ① 什么都没带
	if rec := post(map[string]interface{}{"cmd": "help"}); rec.Code != http.StatusForbidden {
		t.Fatalf("缺声明/令牌应 403，得到 %d: %s", rec.Code, rec.Body.String())
	}
	// ② 只有声明，没有令牌
	if rec := post(map[string]interface{}{"cmd": "help", "intent": "查看能力"}); rec.Code != http.StatusForbidden {
		t.Fatalf("缺令牌应 403，得到 %d", rec.Code)
	}
	// ③ 令牌与声明不匹配（令牌是为 version 签的）
	token, _, _, err := capIssue("bot", shell.RoleAgent, "version", "读取版本")
	if err != nil {
		t.Fatal(err)
	}
	if rec := post(map[string]interface{}{"cmd": "help", "intent": "查看能力", "cap_token": token}); rec.Code != http.StatusForbidden {
		t.Fatalf("令牌与命令不匹配应 403，得到 %d", rec.Code)
	}
	// ④ 完整流程
	token, _, _, err = capIssue("bot", shell.RoleAgent, "help", "查看能力")
	if err != nil {
		t.Fatal(err)
	}
	rec := post(map[string]interface{}{"cmd": "help", "intent": "查看能力", "cap_token": token})
	if rec.Code != http.StatusOK {
		t.Fatalf("完整流程应 200，得到 %d: %s", rec.Code, rec.Body.String())
	}
	// 响应里应带六层轨迹
	var resp struct {
		OK    bool     `json:"ok"`
		Trail []string `json:"trail"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if !resp.OK || len(resp.Trail) != 6 {
		t.Fatalf("响应应含六层轨迹，得到 %+v", resp)
	}
}

// R6：审计必须区分产出与验证调用。
func TestActorPhaseDistinguishesVerifier(t *testing.T) {
	if actorPhase(shell.RoleVerifier) != "verify" {
		t.Fatal("验证者调用应记为 verify")
	}
	if actorPhase(shell.RoleAgent) != "produce" {
		t.Fatal("产出侧调用应记为 produce")
	}
	if actorPhase("admin") != "produce" {
		t.Fatal("管理员代管应记为 produce")
	}
}
