package proto

import (
	"strings"
	"testing"
)

func TestNormalizeGatewayURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"http://192.168.1.10:18889/", "http://192.168.1.10:18889", true},
		{" http://localhost:18889 ", "http://localhost:18889", true},
		{"http://127.0.0.1:18889", "http://127.0.0.1:18889", true},
		{"http://[::1]:18889", "http://[::1]:18889", true},
		{"http://[fd00::1]:18889", "http://[fd00::1]:18889", true},
		{"https://gw.example.com", "https://gw.example.com", true},
		{"https://gw.example.com:8443", "https://gw.example.com:8443", true},
		{"http://gw.example.com", "", false},
		{"http://192.168.1.10/path", "", false},
		{"https://gw.example.com/api", "", false},
		{"https://user:pass@gw.example.com", "", false},
		{"https://gw.example.com?x=1", "", false},
		{"ftp://192.168.1.10", "", false},
		{"192.168.1.10:18889", "", false},
		{"http://192.168.1.10:0", "", false},
		{"http://192.168.1.10:70000", "", false},
		{"http://192.168.1.10:abc", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, err := NormalizeGatewayURL(tc.in)
		if tc.ok {
			if err != nil {
				t.Errorf("NormalizeGatewayURL(%q) unexpected error: %v", tc.in, err)
				continue
			}
			if got != tc.want {
				t.Errorf("NormalizeGatewayURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		} else if err == nil {
			t.Errorf("NormalizeGatewayURL(%q) expected error, got %q", tc.in, got)
		}
	}
}

func TestTokenMasking(t *testing.T) {
	if got := MaskToken("tsgcol_abcdefghijklmnop"); got != "tsgcol…mnop" {
		t.Errorf("MaskToken = %q", got)
	}
	if got := MaskToken("short"); got != "••••" {
		t.Errorf("MaskToken short = %q", got)
	}
}

func TestExecutableSkill(t *testing.T) {
	if !ExecutableSkill("harmony.echo", []string{"harmony.echo"}) {
		t.Error("harmony.echo should be executable when enabled")
	}
	if ExecutableSkill("harmony.echo", nil) {
		t.Error("harmony.echo should not run when disabled")
	}
	if ExecutableSkill("android.echo", []string{"android.echo"}) {
		t.Error("android.echo is not a harmony core skill")
	}
	if ExecutableSkill("harmony.other", []string{"harmony.other"}) {
		t.Error("unknown harmony skill must not be claimed")
	}
}

func TestDescribeError(t *testing.T) {
	if got := DescribeError(&HTTPError{Code: 401}); !strings.Contains(got, "401") {
		t.Errorf("401 text = %q", got)
	}
	if got := DescribeError(&HTTPError{Code: 404}); !strings.Contains(got, "协作面") {
		t.Errorf("404 text = %q", got)
	}
	if got := DescribeError(&HTTPError{Code: 500, Message: "boom"}); !strings.Contains(got, "500") || !strings.Contains(got, "boom") {
		t.Errorf("500 text = %q", got)
	}
	if got := DescribeError(nil); got != "" {
		t.Errorf("nil error text = %q", got)
	}
}

func TestAppendLogCapsAt24(t *testing.T) {
	var logs []string
	for i := 0; i < 30; i++ {
		logs = AppendLog(logs, "line")
	}
	if len(logs) != 24 {
		t.Fatalf("len = %d, want 24", len(logs))
	}
	if len(logs[0]) < len("15:04:05 ") {
		t.Errorf("newest line missing timestamp: %q", logs[0])
	}
}
