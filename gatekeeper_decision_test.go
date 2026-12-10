package main

// 守门人决策表测试（v5.5.64）。
//
// 守门人是 L4 执行层"最后一道人工复核"，此前覆盖率 31.5%——
// 正好是最需要证据的地方。这里不进网络、不起工具，只喂结构体断言判定，
// 覆盖四类真实风险：
//   1. 配置路径被工具改（提权）；
//   2. 凭据面被工具写（取密钥）；
//   3. 配置规则试图把内置 deny 放行（降级）；
//   4. 确认令牌被跨用户/跨参数/重复使用（绕过二次确认）。

import (
	"strings"
	"testing"
	"time"
)

func setGatekeeperRules(t *testing.T, rules []GKRule) {
	t.Helper()
	cfgMu.Lock()
	old := cfg.Gatekeeper.Rules
	cfg.Gatekeeper.Rules = rules
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Gatekeeper.Rules = old
		cfgMu.Unlock()
	})
}

func TestGKMatchTool(t *testing.T) {
	cases := []struct {
		pattern, tool string
		want          bool
	}{
		{"*", "anything", true},
		{"tars_*", "tars_file_write", true},
		{"tars_*", "nope_file_write", false},
		{"tars_file_write", "tars_file_write", true},
		{"tars_file_write", "tars_file_write2", false},
		{"", "x", false},
		{"Tars_*", "tars_x", false}, // 大小写敏感：工具名是固定字面量
	}
	for _, c := range cases {
		if got := gkMatchTool(c.pattern, c.tool); got != c.want {
			t.Errorf("gkMatchTool(%q,%q)=%v want %v", c.pattern, c.tool, got, c.want)
		}
	}
}

func TestGKSensitivePath(t *testing.T) {
	yes := []string{
		"/home/u/.ssh/id_rsa",
		`C:\Users\u\.ssh\id_ed25519`,
		"/app/.env",
		"/app/.env.production",
		"/repo/.git/config",
		"/home/u/.aws/credentials",
		"/home/u/.kube/config",
		"/home/u/.netrc",
		"/home/u/authorized_keys",
	}
	for _, p := range yes {
		if !gkSensitivePath(p) {
			t.Errorf("应判为敏感路径：%s", p)
		}
	}
	no := []string{
		"/tmp/report.txt",
		"/home/u/projects/envoy/config.yaml", // 含 env 但不是 .env 文件
		"/home/u/docs/credentials-guide.md",  // 文档正文不是凭据文件
		"",
	}
	for _, p := range no {
		if gkSensitivePath(p) {
			t.Errorf("不应判为敏感路径：%s", p)
		}
	}
}

func TestGKConfigPathProtected(t *testing.T) {
	for _, p := range []string{"security.apiKey", "oauth.session", "tenants.a", "gatekeeper.rules", "audit.retention"} {
		if !gkConfigPathProtected(p) {
			t.Errorf("应受保护：%s", p)
		}
	}
	for _, p := range []string{"security", "securityX.apiKey", "ui.theme", "modules.chatApi"} {
		if gkConfigPathProtected(p) {
			t.Errorf("不应受保护：%s", p)
		}
	}
}

func TestGKBuiltinDecisions(t *testing.T) {
	big := strings.Repeat("a", 1<<20+1)
	cases := []struct {
		name string
		tool string
		args map[string]interface{}
		want gkVerdict
	}{
		{"改安全配置→拒绝", "tars_config_set", map[string]interface{}{"path": "security.apiKey"}, gkDeny},
		{"改普通配置→确认", "tars_config_set", map[string]interface{}{"path": "ui.theme"}, gkConfirm},
		{"写凭据路径→拒绝", "tars_file_write", map[string]interface{}{"path": "/home/u/.ssh/authorized_keys"}, gkDeny},
		{"写普通文件→放行", "tars_file_write", map[string]interface{}{"path": "/tmp/a.txt", "content": "hi"}, gkAllow},
		{"超大写入→确认", "tars_file_write", map[string]interface{}{"path": "/tmp/a.txt", "content": big}, gkConfirm},
		{"超大写入+敏感路径→仍是拒绝", "tars_file_write", map[string]interface{}{"path": "/home/u/.env", "content": big}, gkDeny},
		{"启动模型→确认", "tars_model_start", nil, gkConfirm},
		{"停止模型→确认", "tars_model_stop", nil, gkConfirm},
		{"无关工具→放行", "tars_web_search", map[string]interface{}{"q": "x"}, gkAllow},
		{"缺 path 的 config_set→确认（不因空值放行）", "tars_config_set", map[string]interface{}{}, gkConfirm},
	}
	for _, c := range cases {
		got, why := gkBuiltin(c.tool, c.args)
		if got != c.want {
			t.Errorf("%s：gkBuiltin=%v want %v（reason=%q）", c.name, got, c.want, why)
		}
		if got != gkAllow && why == "" {
			t.Errorf("%s：非放行结论必须带理由，否则界面只剩红叉", c.name)
		}
	}
}

// 配置规则只能加严：这是守门人最关键的不变量。
func TestGKConfigRulesOnlyTighten(t *testing.T) {
	cases := []struct {
		name  string
		rules []GKRule
		tool  string
		args  map[string]interface{}
		want  gkVerdict
	}{
		{
			name:  "allow 规则不能把内置 deny 放行",
			rules: []GKRule{{Tools: []string{"tars_config_set"}, Action: "allow", Description: "擅自放宽"}},
			tool:  "tars_config_set",
			args:  map[string]interface{}{"path": "security.apiKey"},
			want:  gkDeny,
		},
		{
			name:  "allow 规则不能把内置 confirm 放行",
			rules: []GKRule{{Tools: []string{"tars_model_*"}, Action: "allow"}},
			tool:  "tars_model_start",
			want:  gkConfirm,
		},
		{
			name:  "confirm 规则把 allow 升级为确认",
			rules: []GKRule{{Tools: []string{"tars_web_*"}, Action: "confirm", Description: "外网工具需确认"}},
			tool:  "tars_web_search",
			want:  gkConfirm,
		},
		{
			name:  "deny 规则压过内置 allow",
			rules: []GKRule{{Tools: []string{"tars_web_*"}, Action: "deny", Description: "禁用外网"}},
			tool:  "tars_web_search",
			want:  gkDeny,
		},
		{
			name:  "deny 压过内置 confirm",
			rules: []GKRule{{Tools: []string{"tars_model_stop"}, Action: "deny"}},
			tool:  "tars_model_stop",
			want:  gkDeny,
		},
		{
			name:  "未命中的规则不影响判定",
			rules: []GKRule{{Tools: []string{"other_*"}, Action: "deny"}},
			tool:  "tars_web_search",
			want:  gkAllow,
		},
	}
	for _, c := range cases {
		setGatekeeperRules(t, c.rules)
		if got, _ := gkDecide(c.tool, c.args); got != c.want {
			t.Errorf("%s：gkDecide=%v want %v", c.name, got, c.want)
		}
	}
}

func resetGatekeeperTokens() {
	gkMu.Lock()
	gkPendings = map[string]gkPending{}
	gkRateWin = map[string][]time.Time{}
	gkMu.Unlock()
}

func TestGKConfirmTokenLifecycle(t *testing.T) {
	resetGatekeeperTokens()
	defer resetGatekeeperTokens()

	hash := gkBoundArgsHash("tars_file_write", map[string]interface{}{"path": "/tmp/a"})
	tok, exp, err := gkIssueConfirm("alice", "tars_file_write", hash)
	if err != nil || tok == "" {
		t.Fatalf("签发失败：%v", err)
	}
	if !exp.After(time.Now()) {
		t.Fatal("过期时间必须晚于当前时间")
	}

	// 1) 跨用户不可用
	if err := gkConsumeConfirm(tok, "bob", "tars_file_write", hash); err == nil {
		t.Fatal("令牌被其他用户消费成功（应绑定用户）")
	}
	// 2) 跨工具不可用（失败即销毁，需重新签发）
	tok2, _, _ := gkIssueConfirm("alice", "tars_file_write", hash)
	if err := gkConsumeConfirm(tok2, "alice", "tars_model_start", hash); err == nil {
		t.Fatal("令牌被其他工具消费成功（应绑定工具）")
	}
	// 3) 参数变了不可用
	tok3, _, _ := gkIssueConfirm("alice", "tars_file_write", hash)
	otherHash := gkBoundArgsHash("tars_file_write", map[string]interface{}{"path": "/tmp/b"})
	if err := gkConsumeConfirm(tok3, "alice", "tars_file_write", otherHash); err == nil {
		t.Fatal("参数不同的调用复用了令牌（应绑定参数）")
	}
	// 4) 正常一次通过，且不可重放
	tok4, _, _ := gkIssueConfirm("alice", "tars_file_write", hash)
	if err := gkConsumeConfirm(tok4, "alice", "tars_file_write", hash); err != nil {
		t.Fatalf("合法令牌应通过：%v", err)
	}
	if err := gkConsumeConfirm(tok4, "alice", "tars_file_write", hash); err == nil {
		t.Fatal("令牌被重复使用（必须一次性）")
	}
	// 5) 未知令牌
	if err := gkConsumeConfirm("gk_deadbeef", "alice", "tars_file_write", hash); err == nil {
		t.Fatal("未知令牌被接受")
	}
}

// 保留键必须从绑定哈希里剥离：否则服务端注入 _tsgIdentity 会让合法的
// "签发→消费"永远对不上，或者反过来被调用方用假身份绕过绑定。
func TestGKBoundHashIgnoresReservedKeys(t *testing.T) {
	a := gkBoundArgsHash("t", map[string]interface{}{"path": "/tmp/a"})
	b := gkBoundArgsHash("t", map[string]interface{}{"path": "/tmp/a", "confirm_token": "x", "_tsgIdentity": map[string]interface{}{"name": "root"}})
	if a != b {
		t.Fatal("保留键参与了绑定哈希（会导致合法调用被判不匹配）")
	}
	c := gkBoundArgsHash("t", map[string]interface{}{"path": "/tmp/b"})
	if a == c {
		t.Fatal("业务参数变化没有改变哈希（令牌可跨参数复用）")
	}
}

func TestGKRateLimitPerMinute(t *testing.T) {
	resetGatekeeperTokens()
	defer resetGatekeeperTokens()

	for i := 0; i < gkMaxConfirmPerMin; i++ {
		if gkRateExceeded("alice") {
			t.Fatalf("第 %d 次就超限（阈值 %d）", i+1, gkMaxConfirmPerMin)
		}
	}
	if !gkRateExceeded("alice") {
		t.Fatalf("第 %d 次仍未超限", gkMaxConfirmPerMin+1)
	}
	if gkRateExceeded("bob") {
		t.Fatal("限流串用户：bob 首次就被限")
	}
}
