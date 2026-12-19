package node

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tsg/ohos-core/internal/proto"
)

const testToken = "tsgcol_test_token_1234567890"

type fakeGateway struct {
	mu         sync.Mutex
	tasks      []proto.TaskSummary
	results    []proto.PendingResult
	failResult bool
	statusCode int
	heartbeats int
	claimCount int
	server     *httptest.Server
}

func newFakeGateway(t *testing.T, tasks ...proto.TaskSummary) *fakeGateway {
	t.Helper()
	g := &fakeGateway{tasks: tasks}
	g.server = httptest.NewServer(http.HandlerFunc(g.handle))
	t.Cleanup(g.server.Close)
	return g
}

func (g *fakeGateway) handle(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.statusCode != 0 {
		w.WriteHeader(g.statusCode)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "forced"})
		return
	}
	if r.Header.Get("X-TSG-Collab-Token") != testToken {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad token"})
		return
	}
	if r.Header.Get("User-Agent") != "TarsSecureGuard-OHOSCore/"+proto.Version {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing ua"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/api/collab/client/heartbeat":
		// Mirror the gateway handler: metadata is decoded as a JSON string.
		var body struct {
			Name     string   `json:"name"`
			Metadata string   `json:"metadata"`
			Skills   []string `json:"skills"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Metadata == "" || body.Name == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid heartbeat body"})
			return
		}
		if !strings.HasPrefix(body.Metadata, "openharmony-core/") {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected metadata"})
			return
		}
		g.heartbeats++
		queued := 0
		for _, task := range g.tasks {
			if task.Status == "queued" {
				queued++
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "client": "agent-demo", "pending": queued, "running": 0})
	case "/api/collab/client/inbox":
		tasks := g.tasks
		if tasks == nil {
			tasks = []proto.TaskSummary{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "agent": "agent-demo", "tasks": tasks})
	case "/api/collab/client/claim":
		var body struct {
			TaskID string `json:"taskId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		var found *proto.TaskSummary
		for i := range g.tasks {
			if g.tasks[i].ID == body.TaskID && g.tasks[i].Status == "queued" {
				g.tasks[i].Status = "running"
				copyTask := g.tasks[i]
				found = &copyTask
				g.claimCount++
				break
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "task": found})
	case "/api/collab/client/result":
		if g.failResult {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "result rejected"})
			return
		}
		var item proto.PendingResult
		_ = json.NewDecoder(r.Body).Decode(&item)
		if item.Status != proto.StatusCompleted && item.Status != proto.StatusFailed {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "结果状态只能是 completed 或 failed"})
			return
		}
		matched := false
		for i := range g.tasks {
			if g.tasks[i].ID == item.TaskID {
				g.tasks[i].Status = item.Status
				matched = true
			}
		}
		if !matched {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "task not found"})
			return
		}
		g.results = append(g.results, item)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
	}
}

func baseConfig(baseURL string) proto.GatewayConfig {
	return proto.GatewayConfig{
		BaseURL:     baseURL,
		Token:       testToken,
		Name:        "test-node",
		Skills:      []string{"harmony.echo"},
		IntervalSec: 10,
	}
}

func TestTickExecutesQueuedEchoAndReportsResult(t *testing.T) {
	g := newFakeGateway(t,
		proto.TaskSummary{ID: "t1", Skill: "harmony.echo", From: "gw", To: "agent-demo", Status: "queued", Payload: "ping"},
		proto.TaskSummary{ID: "t2", Skill: "harmony.unknown", Status: "queued", Payload: "skip"},
	)
	client := NewClient(g.server.URL, testToken)
	store := &MemoryStore{}
	out := Tick(t.Context(), client, store, TickInput{Config: baseConfig(g.server.URL)})
	if !out.OK {
		t.Fatalf("Tick failed: %s", out.Error)
	}
	if !out.State.Connected || out.State.Agent != "agent-demo" {
		t.Fatalf("state = %+v", out.State)
	}
	if len(g.results) != 1 || g.results[0].TaskID != "t1" || g.results[0].Status != proto.StatusCompleted {
		t.Fatalf("results = %+v", g.results)
	}
	if g.results[0].Result == "" || g.claimCount != 1 {
		t.Fatalf("unexpected result/claim: %+v claim=%d", g.results, g.claimCount)
	}
	if len(out.State.Tasks) != 2 || out.State.Tasks[0].Status != proto.StatusCompleted {
		t.Fatalf("refreshed tasks = %+v", out.State.Tasks)
	}
	if len(store.Items) != 0 {
		t.Fatalf("outbox should be empty, got %+v", store.Items)
	}
}

func TestTickUnauthorizedStopsRunning(t *testing.T) {
	g := newFakeGateway(t)
	client := NewClient(g.server.URL, "tsgcol_wrong_token_000000")
	out := Tick(t.Context(), client, &MemoryStore{}, TickInput{Config: baseConfig(g.server.URL)})
	if out.OK || out.Network {
		t.Fatalf("expected auth failure, got %+v", out)
	}
	if out.State.Running || out.State.Connected {
		t.Fatalf("401 must stop node, state=%+v", out.State)
	}
	if out.State.Status == "" {
		t.Fatal("status message should be populated")
	}
}

func TestTickQueuesResultAndFlushesNextTick(t *testing.T) {
	g := newFakeGateway(t, proto.TaskSummary{ID: "t9", Skill: "harmony.echo", Status: "queued", Payload: "hello"})
	g.failResult = true
	client := NewClient(g.server.URL, testToken)
	store := &MemoryStore{}
	first := Tick(t.Context(), client, store, TickInput{Config: baseConfig(g.server.URL)})
	if first.OK {
		t.Fatal("first tick should report failure when result endpoint returns 503")
	}
	if len(store.Items) != 1 || store.Items[0].TaskID != "t9" {
		t.Fatalf("outbox = %+v", store.Items)
	}
	// Task is already claimed/running on the gateway; a retry of claim returns nil.
	g.failResult = false
	second := Tick(t.Context(), client, store, TickInput{Config: baseConfig(g.server.URL), State: first.State})
	if !second.OK {
		t.Fatalf("second tick should flush outbox: %s", second.Error)
	}
	if len(store.Items) != 0 {
		t.Fatalf("outbox should be cleared after flush, got %+v", store.Items)
	}
	if len(g.results) != 1 || g.results[0].TaskID != "t9" {
		t.Fatalf("results = %+v", g.results)
	}
}

func TestTickNetworkError(t *testing.T) {
	g := newFakeGateway(t)
	url := g.server.URL
	g.server.Close()
	client := NewClient(url, testToken)
	out := Tick(t.Context(), client, &MemoryStore{}, TickInput{Config: baseConfig(url)})
	if out.OK || !out.Network {
		t.Fatalf("expected network error, got %+v", out)
	}
	if !out.State.Running {
		t.Fatal("running flag must stay true on transient network error so polling continues")
	}
}

func TestConfigValidation(t *testing.T) {
	cfg := proto.GatewayConfig{BaseURL: "http://192.168.1.10:18889/", Token: " " + testToken + " ", Name: " ", Skills: []string{" harmony.echo "}, IntervalSec: 1}
	if err := ValidateConfig(&cfg); err != nil {
		t.Fatalf("ValidateConfig error: %v", err)
	}
	if cfg.BaseURL != "http://192.168.1.10:18889" || cfg.Name != "openharmony-companion" || cfg.IntervalSec != 10 || cfg.Skills[0] != "harmony.echo" {
		t.Fatalf("normalized config = %+v", cfg)
	}
	bad := proto.GatewayConfig{BaseURL: "http://192.168.1.10:18889", Token: "short"}
	if err := ValidateConfig(&bad); err == nil {
		t.Fatal("short token should be rejected")
	}
	badSkill := proto.GatewayConfig{BaseURL: "http://192.168.1.10:18889", Token: testToken, Skills: []string{"harmony.other"}}
	if err := ValidateConfig(&badSkill); err == nil {
		t.Fatal("unknown skill should be rejected")
	}
}

func TestFileStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "outbox.json")
	store := &FileStore{Path: path}
	items, err := store.LoadPending()
	if err != nil || len(items) != 0 {
		t.Fatalf("empty load = %v, %v", items, err)
	}
	want := []proto.PendingResult{{TaskID: "t1", Status: proto.StatusCompleted, Result: "ok"}}
	if err := store.SavePending(want); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := store.LoadPending()
	if err != nil || len(got) != 1 || got[0].TaskID != "t1" {
		t.Fatalf("load = %+v, %v", got, err)
	}
	if err := store.SavePending(nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	got, err = store.LoadPending()
	if err != nil || len(got) != 0 {
		t.Fatalf("after clear = %+v, %v", got, err)
	}
}

type errStore struct{}

func (errStore) LoadPending() ([]proto.PendingResult, error) {
	return nil, errors.New("disk unavailable")
}
func (errStore) SavePending([]proto.PendingResult) error { return nil }

func TestTickStoreErrorIsReported(t *testing.T) {
	g := newFakeGateway(t)
	client := NewClient(g.server.URL, testToken)
	out := Tick(t.Context(), client, errStore{}, TickInput{Config: baseConfig(g.server.URL)})
	if out.OK || out.State.Status == "" {
		t.Fatalf("expected store error, got %+v", out)
	}
}

func TestTickNormalizesLegacyOutboxStatus(t *testing.T) {
	g := newFakeGateway(t, proto.TaskSummary{ID: "t-legacy", Skill: "harmony.echo", Status: "queued", Payload: "hi"})
	// Task is already running on the gateway (claimed before a crash) and old
	// outbox items used "succeeded"; flushing must map it to "completed".
	g.tasks[0].Status = "running"
	store := &MemoryStore{Items: []proto.PendingResult{{TaskID: "t-legacy", Status: "succeeded", Result: "legacy"}}}
	client := NewClient(g.server.URL, testToken)
	out := Tick(t.Context(), client, store, TickInput{Config: baseConfig(g.server.URL)})
	if !out.OK {
		t.Fatalf("Tick failed: %s", out.Error)
	}
	if len(store.Items) != 0 {
		t.Fatalf("outbox not cleared: %+v", store.Items)
	}
	if len(g.results) != 1 || g.results[0].Status != proto.StatusCompleted {
		t.Fatalf("legacy result was not normalized: %+v", g.results)
	}
}

func TestTickRejectsUnknownResultStatusBeforeNetwork(t *testing.T) {
	client := NewClient("http://127.0.0.1:1", testToken)
	err := client.Result(t.Context(), proto.PendingResult{TaskID: "t1", Status: "done"})
	if err == nil || !strings.Contains(err.Error(), "completed") {
		t.Fatalf("expected status validation error, got %v", err)
	}
}

func TestRunnerBackoffAndRecover(t *testing.T) {
	g := newFakeGateway(t)
	g.statusCode = http.StatusServiceUnavailable
	client := NewClient(g.server.URL, testToken)
	var sleeps []time.Duration
	var cycles []TickOutput
	state := Run(t.Context(), client, &MemoryStore{}, baseConfig(g.server.URL), proto.RuntimeState{}, RunnerOptions{
		Interval:    5 * time.Second,
		MaxCycles:   3,
		BaseBackoff: 100 * time.Millisecond,
		MaxBackoff:  250 * time.Millisecond,
		Jitter:      func() float64 { return 0.5 },
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
		OnCycle: func(out TickOutput) {
			cycles = append(cycles, out)
			if len(cycles) == 2 {
				g.mu.Lock()
				g.statusCode = 0
				g.mu.Unlock()
			}
		},
	})
	if len(cycles) != 3 || cycles[0].OK || cycles[1].OK || !cycles[2].OK {
		t.Fatalf("cycles = %+v", cycles)
	}
	if len(sleeps) != 2 || sleeps[0] != 100*time.Millisecond || sleeps[1] != 200*time.Millisecond {
		t.Fatalf("backoff sleeps = %v", sleeps)
	}
	if !state.Connected || !state.Running {
		t.Fatalf("state = %+v", state)
	}
}

func TestRunnerStopsOnFatalStatus(t *testing.T) {
	g := newFakeGateway(t)
	client := NewClient(g.server.URL, "tsgcol_wrong_token_000000")
	sleepCalls := 0
	state := Run(t.Context(), client, &MemoryStore{}, baseConfig(g.server.URL), proto.RuntimeState{}, RunnerOptions{
		MaxCycles: 5,
		Sleep: func(context.Context, time.Duration) error {
			sleepCalls++
			return nil
		},
	})
	if state.Running {
		t.Fatalf("401 must stop the runner: %+v", state)
	}
	if sleepCalls != 0 {
		t.Fatalf("runner must not sleep after fatal status, sleepCalls=%d", sleepCalls)
	}
}

func TestRunnerContextCancel(t *testing.T) {
	g := newFakeGateway(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := NewClient(g.server.URL, testToken)
	cycles := 0
	state := Run(ctx, client, &MemoryStore{}, baseConfig(g.server.URL), proto.RuntimeState{}, RunnerOptions{
		Interval: 10 * time.Second,
		Sleep:    SleepContext,
		OnCycle: func(TickOutput) {
			cycles++
			cancel()
		},
	})
	if cycles != 1 || state.Running {
		t.Fatalf("cycles=%d state=%+v", cycles, state)
	}
	found := false
	for _, line := range state.Logs {
		if strings.Contains(line, "context-canceled") {
			found = true
		}
	}
	if !found {
		t.Fatalf("logs = %+v", state.Logs)
	}
}

func TestBackoffDelay(t *testing.T) {
	cases := []struct {
		attempt int
		jitter  float64
		want    time.Duration
	}{
		{1, 0.5, 10}, {2, 0.5, 20}, {3, 0.5, 40}, {4, 0.5, 50}, {9, 0.5, 50},
		{1, 0, 8}, {3, 1, 48},
	}
	for _, tc := range cases {
		got := BackoffDelay(tc.attempt, 10*time.Millisecond, 50*time.Millisecond, tc.jitter)
		if got != tc.want*time.Millisecond {
			t.Errorf("BackoffDelay(%d, jitter=%v) = %v, want %v", tc.attempt, tc.jitter, got, tc.want*time.Millisecond)
		}
	}
}
