package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args []string, stdin string) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	code := run(args, strings.NewReader(stdin), &buf)
	var out map[string]any
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("output is not JSON: %v (%s)", err, buf.String())
	}
	return code, out
}

func TestCLIVersionCommand(t *testing.T) {
	code, out := runCLI(t, []string{"version"}, "")
	if code != 0 || out["ok"] != true || out["version"] != "5.6.0" {
		t.Fatalf("code=%d out=%+v", code, out)
	}
}

func TestCLIValidateURLCommand(t *testing.T) {
	code, out := runCLI(t, []string{"validate-url", "http://192.168.1.10:18889/"}, "")
	if code != 0 || out["url"] != "http://192.168.1.10:18889" {
		t.Fatalf("code=%d out=%+v", code, out)
	}
	code, out = runCLI(t, []string{"validate-url", "http://example.com"}, "")
	if code != 1 || out["ok"] != false || !strings.Contains(out["error"].(string), "明文 HTTP") {
		t.Fatalf("code=%d out=%+v", code, out)
	}
	code, _ = runCLI(t, []string{"validate-url"}, "")
	if code != 1 {
		t.Fatalf("missing arg code=%d", code)
	}
}

func TestTickCommandRejectsBadJSONAndConfig(t *testing.T) {
	if code, out := runCLI(t, []string{"tick"}, "not-json"); code != 1 || out["ok"] != false {
		t.Fatalf("bad json code=%d out=%+v", code, out)
	}
	badCfg := `{"config":{"baseUrl":"http://example.com","token":"tsgcol_1234567890123456","skills":["harmony.echo"]}}`
	if code, out := runCLI(t, []string{"tick"}, badCfg); code != 1 || !strings.Contains(out["error"].(string), "明文 HTTP") {
		t.Fatalf("bad config code=%d out=%+v", code, out)
	}
}

func TestTickCommandEndToEnd(t *testing.T) {
	token := "tsgcol_cli_test_1234567890"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-TSG-Collab-Token") != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/collab/client/heartbeat":
			var hb struct {
				Name     string `json:"name"`
				Metadata string `json:"metadata"`
			}
			if err := json.NewDecoder(r.Body).Decode(&hb); err != nil || hb.Metadata == "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"metadata must be a string"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"client":"cli-agent","pending":0,"running":0}`))
		case "/api/collab/client/inbox":
			_, _ = w.Write([]byte(`{"ok":true,"agent":"cli-agent","tasks":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer srv.Close()
	// The mock server uses loopback (127.0.0.1), which plain HTTP allows.
	input, _ := json.Marshal(map[string]any{
		"config": map[string]any{
			"baseUrl":     srv.URL,
			"token":       token,
			"name":        "cli-node",
			"skills":      []string{"harmony.echo"},
			"intervalSec": 10,
		},
	})
	code, out := runCLI(t, []string{"tick", "--outbox", t.TempDir() + "/outbox.json"}, string(input))
	if code != 0 || out["ok"] != true {
		t.Fatalf("code=%d out=%+v", code, out)
	}
	state, _ := out["state"].(map[string]any)
	if state["agent"] != "cli-agent" || state["connected"] != true {
		t.Fatalf("state=%+v", state)
	}
}

func TestUnknownAndScanArgs(t *testing.T) {
	if code, out := runCLI(t, []string{"bogus"}, ""); code != 1 || out["ok"] != false {
		t.Fatalf("unknown code=%d out=%+v", code, out)
	}
	if code, _ := runCLI(t, []string{"scan", "--ms", "10"}, ""); code != 1 {
		t.Fatalf("scan ms guard code=%d", code)
	}
}

func TestRunCommandMaxCycles(t *testing.T) {
	token := "tsgcol_cli_test_1234567890"
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-TSG-Collab-Token") != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/collab/client/heartbeat":
			var hb struct {
				Name     string `json:"name"`
				Metadata string `json:"metadata"`
			}
			if err := json.NewDecoder(r.Body).Decode(&hb); err != nil || hb.Metadata == "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"metadata must be a string"}`))
				return
			}
			hits++
			_, _ = w.Write([]byte(`{"ok":true,"client":"cli-agent","pending":0,"running":0}`))
		case "/api/collab/client/inbox":
			_, _ = w.Write([]byte(`{"ok":true,"agent":"cli-agent","tasks":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer srv.Close()
	input, _ := json.Marshal(map[string]any{
		"config": map[string]any{
			"baseUrl": srv.URL, "token": token, "name": "cli-node",
			"skills": []string{"harmony.echo"}, "intervalSec": 10,
		},
	})
	var buf bytes.Buffer
	code := run([]string{"run", "--max-cycles", "2", "--interval-ms", "200"}, bytes.NewReader(input), &buf)
	if code != 0 {
		t.Fatalf("code=%d output=%s", code, buf.String())
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 2 cycle + 1 exit lines, got %d: %s", len(lines), buf.String())
	}
	for i := 0; i < 2; i++ {
		var ev map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &ev); err != nil || ev["event"] != "cycle" || ev["ok"] != true {
			t.Fatalf("cycle line %d = %s (%v)", i, lines[i], err)
		}
	}
	var exit map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &exit); err != nil || exit["event"] != "exit" || exit["cycles"] != float64(2) {
		t.Fatalf("exit line = %s (%v)", lines[2], err)
	}
	if hits != 2 {
		t.Fatalf("heartbeat hits=%d, want 2", hits)
	}
}
