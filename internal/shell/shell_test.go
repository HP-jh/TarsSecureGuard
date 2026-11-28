package shell

import (
	"errors"
	"strings"
	"testing"
)

func TestShellDeniesUnknownCommand(t *testing.T) {
	sh := New(nil, nil, "test")
	_, err := sh.Run(Caller{Name: "bot", Role: RoleAgent, IP: "127.0.0.1"}, "rm -rf", nil, "测试：未知命令")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("未知命令应返回 ErrDenied，得到 %v", err)
	}
}

func TestShellAdminOnlyCommands(t *testing.T) {
	fk := &fakeKB{}
	sh := New(nil, fk, "test")
	_, err := sh.Run(Caller{Name: "bot", Role: RoleAgent, IP: "127.0.0.1"}, "kb.delete", []string{"x"}, "测试：越权删除")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("agent 调 kb.delete 应被拒，得到 %v", err)
	}
	out, err := sh.Run(Caller{Name: "root", Role: RoleGlobalAdmin, IP: "127.0.0.1"}, "kb.delete", []string{"x"}, "测试：管理员删除")
	if err != nil {
		t.Fatalf("global_admin 调 kb.delete 不应报错: %v", err)
	}
	if m, ok := out.(map[string]interface{}); !ok || m["deleted"] != "x" {
		t.Fatalf("删除结果异常: %v", out)
	}
}

func TestShellKBAddForcedLevel(t *testing.T) {
	fk := &fakeKB{}
	sh := New(nil, fk, "test")
	out, err := sh.Run(Caller{Name: "bot", Role: RoleAgent, IP: "127.0.0.1"},
		"kb.add", []string{"测试条目", "persona", "内容正文", "a,b"}, "测试：写入知识")
	if err != nil {
		t.Fatalf("kb.add 失败: %v", err)
	}
	if fk.lastTitle != "测试条目" || len(fk.lastTags) != 2 {
		t.Fatalf("参数传递错误: %q %v", fk.lastTitle, fk.lastTags)
	}
	if m := out.(map[string]interface{}); m["level"] != "internal" {
		t.Fatalf("智能体写入必须固定 L1 internal: %v", m)
	}
}

func TestShellSanitizesControlChars(t *testing.T) {
	got := sanitizeText("line1\nline2\r\nX\tY\x00Z", 100)
	if strings.ContainsAny(got, "\n\r\x00") {
		t.Fatalf("控制字符未清除: %q", got)
	}
	if got != "line1line2XYZ" {
		t.Fatalf("清洗结果异常: %q", got)
	}
}

func TestShellArgLimits(t *testing.T) {
	sh := New(nil, nil, "test")
	long := strings.Repeat("a", maxArgLen+1)
	_, err := sh.Run(Caller{Name: "b", Role: RoleAgent, IP: "1"}, "kb.search", []string{long}, "测试：超长参数")
	if !errors.Is(err, ErrBadArgs) {
		t.Fatalf("超长参数应被拒: %v", err)
	}
	_, err = sh.Run(Caller{Name: "b", Role: RoleAgent, IP: "1"}, "kb.add",
		[]string{"t", "c", strings.Repeat("x", maxContentLen+1)}, "测试：超长内容")
	if !errors.Is(err, ErrBadArgs) && err == nil {
		t.Fatal("超长内容应被拒或截断")
	}
}

func TestShellRateLimit(t *testing.T) {
	sh := New(nil, nil, "test")
	c := Caller{Name: "bot", Role: RoleAgent, IP: "9"}
	denied := 0
	for i := 0; i < perMinuteCalls+5; i++ {
		_, err := sh.Run(c, "version", nil, "测试：限流")
		if errors.Is(err, ErrRateLimited) {
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("超预算调用必须被限流")
	}
}

func TestShellHostMissing(t *testing.T) {
	sh := New(nil, nil, "test")
	_, err := sh.Run(Caller{Name: "b", Role: RoleAgent, IP: "1"}, "sys.info", nil, "测试：主机缺能力")
	if err == nil || !strings.Contains(err.Error(), "未注入") {
		t.Fatalf("主机能力未注入应显式报错: %v", err)
	}
}

func TestShellHelp(t *testing.T) {
	sh := New(nil, nil, "test")
	out, err := sh.Run(Caller{Name: "b", Role: RoleAgent, IP: "1"}, "help", nil, "测试：帮助")
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]string)
	if _, ok := m["kb.add"]; !ok {
		t.Fatal("help 应列出 kb.add")
	}
}

// fakeKB 最小知识库替身。
type fakeKB struct {
	lastTitle string
	lastTags  []string
}

func (f *fakeKB) Search(c Caller, q string, max int) ([]map[string]interface{}, error) {
	return nil, nil
}
func (f *fakeKB) GetByID(c Caller, id string) (map[string]interface{}, error) {
	return nil, errors.New("no")
}
func (f *fakeKB) ListByCategory(c Caller, cat string, max int) ([]map[string]interface{}, error) {
	return nil, nil
}
func (f *fakeKB) Stats(c Caller) map[string]interface{} { return nil }
func (f *fakeKB) Add(c Caller, title, category, content string, tags []string) (map[string]interface{}, error) {
	f.lastTitle = title
	f.lastTags = tags
	return map[string]interface{}{"id": "fake1"}, nil
}
func (f *fakeKB) DeleteByID(c Caller, id string) error { return nil }
