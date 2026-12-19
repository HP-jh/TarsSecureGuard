package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"tsg/ohos-core/internal/proto"
)

const maxBody = 1 << 20

type PendingStore interface {
	LoadPending() ([]proto.PendingResult, error)
	SavePending(items []proto.PendingResult) error
}

type MemoryStore struct {
	Items []proto.PendingResult
}

func (m *MemoryStore) LoadPending() ([]proto.PendingResult, error) {
	out := make([]proto.PendingResult, len(m.Items))
	copy(out, m.Items)
	return out, nil
}

func (m *MemoryStore) SavePending(items []proto.PendingResult) error {
	m.Items = make([]proto.PendingResult, len(items))
	copy(m.Items, items)
	return nil
}

type FileStore struct {
	Path string
}

func (f *FileStore) LoadPending() ([]proto.PendingResult, error) {
	data, err := os.ReadFile(f.Path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var items []proto.PendingResult
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, fmt.Errorf("离线队列文件损坏：%w", err)
	}
	return items, nil
}

func (f *FileStore) SavePending(items []proto.PendingResult) error {
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	if len(items) == 0 {
		if err := os.Remove(f.Path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.Path)
}

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
	Now     func() time.Time
}

func NewClient(baseURL, token string) *Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTP: &http.Client{
			Timeout:   12 * time.Second,
			Transport: transport,
		},
		Now: time.Now,
	}
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	if c.Token == "" || !strings.HasPrefix(c.Token, "tsgcol_") {
		return &proto.HTTPError{Code: 401, Message: "缺少 tsgcol_ 客户端令牌"}
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("X-TSG-Collab-Token", c.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "TarsSecureGuard-OHOSCore/"+proto.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(data))
		var envelope struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &envelope) == nil && envelope.Error != "" {
			msg = envelope.Error
		}
		if len(msg) > 180 {
			msg = msg[:180]
		}
		return &proto.HTTPError{Code: resp.StatusCode, Message: msg}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("网关返回非 JSON 响应：%w", err)
	}
	return nil
}

func (c *Client) Heartbeat(ctx context.Context, cfg proto.GatewayConfig) (proto.HeartbeatResult, error) {
	var out proto.HeartbeatResult
	skills := cfg.Skills
	if skills == nil {
		skills = []string{}
	}
	err := c.do(ctx, http.MethodPost, "/api/collab/client/heartbeat", map[string]any{
		"name": cfg.Name,
		// Gateway decodes metadata as a JSON string (not an object); keep the
		// richer build details inside this string so the schema stays aligned.
		"metadata": "openharmony-core/" + proto.Version + " " + runtime.GOOS + "/" + runtime.GOARCH + " openharmony-go",
		"skills":   skills,
	}, &out)
	return out, err
}

func (c *Client) Inbox(ctx context.Context) ([]proto.TaskSummary, error) {
	var out proto.InboxResult
	if err := c.do(ctx, http.MethodGet, "/api/collab/client/inbox", nil, &out); err != nil {
		return nil, err
	}
	if out.Tasks == nil {
		return []proto.TaskSummary{}, nil
	}
	return out.Tasks, nil
}

func (c *Client) Claim(ctx context.Context, id string) (*proto.TaskSummary, error) {
	var out proto.ClaimResult
	if err := c.do(ctx, http.MethodPost, "/api/collab/client/claim", map[string]string{"taskId": id}, &out); err != nil {
		return nil, err
	}
	return out.Task, nil
}

func (c *Client) Result(ctx context.Context, item proto.PendingResult) error {
	status, err := proto.NormalizeResultStatus(item.Status)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/api/collab/client/result", map[string]string{
		"taskId": item.TaskID,
		"status": status,
		"result": item.Result,
		"error":  item.Error,
	}, nil)
}

type TickInput struct {
	Config proto.GatewayConfig `json:"config"`
	State  proto.RuntimeState  `json:"state"`
}

type TickOutput struct {
	OK         bool               `json:"ok"`
	State      proto.RuntimeState `json:"state"`
	Error      string             `json:"error,omitempty"`
	Network    bool               `json:"network"`
	StatusCode int                `json:"statusCode,omitempty"`
}

func statusForError(err error) int {
	if he, ok := err.(*proto.HTTPError); ok {
		return he.Code
	}
	return 0
}

func ensureSlices(state proto.RuntimeState) proto.RuntimeState {
	if state.Tasks == nil {
		state.Tasks = []proto.TaskSummary{}
	}
	if state.Logs == nil {
		state.Logs = []string{}
	}
	return state
}

// Tick performs one polling cycle: heartbeat, flush outbox, inbox, claim, execute, result, inbox refresh.
func Tick(ctx context.Context, client *Client, store PendingStore, in TickInput) TickOutput {
	state := ensureSlices(in.State)
	state.Running = true
	cfg := in.Config

	hb, err := client.Heartbeat(ctx, cfg)
	if err != nil {
		state.Connected = false
		state.Pending = 0
		state.Status = proto.DescribeError(err)
		state.Logs = proto.AppendLog(state.Logs, "心跳失败："+state.Status)
		code := statusForError(err)
		network := code == 0
		if code == 401 || code == 404 {
			state.Running = false
		}
		return TickOutput{OK: false, State: state, Error: state.Status, Network: network, StatusCode: code}
	}
	state.Connected = true
	state.Agent = hb.Client
	state.Pending = hb.Pending
	state.LastHeartbeatMs = client.Now().UnixMilli()
	state.Status = "已连接"

	pending, err := store.LoadPending()
	if err != nil {
		state.Status = proto.DescribeError(err)
		state.Logs = proto.AppendLog(state.Logs, "离线队列读取失败："+state.Status)
		return TickOutput{OK: false, State: state, Error: state.Status, StatusCode: statusForError(err)}
	}
	if len(pending) > 0 {
		flushed := make([]proto.PendingResult, 0, len(pending))
		failed := false
		var flushErr error
		for _, item := range pending {
			if err := client.Result(ctx, item); err != nil {
				flushed = append(flushed, item)
				if failed {
					continue
				}
				code := statusForError(err)
				if code == 401 || code == 404 {
					flushErr = err
					failed = true
					continue
				}
				failed = true
				flushErr = err
			}
		}
		_ = store.SavePending(flushed)
		if flushErr != nil {
			state.Status = proto.DescribeError(flushErr)
			state.Logs = proto.AppendLog(state.Logs, "补发离线回执失败："+state.Status)
			return TickOutput{OK: false, State: state, Error: state.Status, StatusCode: statusForError(flushErr)}
		}
		state.Logs = proto.AppendLog(state.Logs, fmt.Sprintf("已补发 %d 条离线回执", len(pending)))
	}

	tasks, err := client.Inbox(ctx)
	if err != nil {
		code := statusForError(err)
		if code == 401 || code == 404 {
			state.Running = false
		}
		state.Status = proto.DescribeError(err)
		state.Logs = proto.AppendLog(state.Logs, "收件箱同步失败："+state.Status)
		return TickOutput{OK: false, State: state, Error: state.Status, Network: code == 0, StatusCode: code}
	}
	state.Tasks = tasks
	executed := 0
	for _, task := range tasks {
		if task.Status != "queued" || !proto.ExecutableSkill(task.Skill, cfg.Skills) {
			continue
		}
		claimed, err := client.Claim(ctx, task.ID)
		if err != nil {
			code := statusForError(err)
			if code == 401 || code == 404 {
				state.Running = false
			}
			state.Status = proto.DescribeError(err)
			state.Logs = proto.AppendLog(state.Logs, "领取任务失败："+state.Status)
			return TickOutput{OK: false, State: state, Error: state.Status, Network: code == 0, StatusCode: code}
		}
		if claimed == nil {
			continue
		}
		resultText := fmt.Sprintf("鸿蒙伴随节点（Go 核心）已执行 %s：%s", claimed.ID, claimed.Payload)
		item := proto.PendingResult{TaskID: claimed.ID, Status: proto.StatusCompleted, Result: resultText, Error: ""}
		if err := client.Result(ctx, item); err != nil {
			code := statusForError(err)
			if code == 401 || code == 404 {
				state.Running = false
			}
			current, loadErr := store.LoadPending()
			if loadErr == nil {
				current = append(current, item)
				_ = store.SavePending(current)
			}
			state.Status = proto.DescribeError(err)
			state.Logs = proto.AppendLog(state.Logs, "回执发送失败，已入离线队列："+state.Status)
			return TickOutput{OK: false, State: state, Error: state.Status, Network: code == 0, StatusCode: code}
		}
		state.Logs = proto.AppendLog(state.Logs, "完成任务 "+claimed.ID+" ("+claimed.Skill+")")
		executed++
	}
	if refreshed, err := client.Inbox(ctx); err == nil {
		state.Tasks = refreshed
	}
	state.Logs = proto.AppendLog(state.Logs, fmt.Sprintf("心跳成功，执行 %d 个任务", executed))
	return TickOutput{OK: true, State: state}
}

// ValidateConfig trims and validates a gateway config for the bridge.
func ValidateConfig(cfg *proto.GatewayConfig) error {
	normalized, err := proto.NormalizeGatewayURL(cfg.BaseURL)
	if err != nil {
		return err
	}
	cfg.BaseURL = normalized
	cfg.Token = strings.TrimSpace(cfg.Token)
	if !strings.HasPrefix(cfg.Token, "tsgcol_") || len(cfg.Token) < 16 {
		return errors.New("客户端令牌应以 tsgcol_ 开头且不少于 16 位")
	}
	if strings.TrimSpace(cfg.Name) == "" {
		cfg.Name = "openharmony-companion"
	}
	if len(cfg.Name) > 48 {
		return errors.New("节点名称不能超过 48 个字符")
	}
	for i, s := range cfg.Skills {
		s = strings.TrimSpace(s)
		if s != "harmony.echo" {
			return errors.New("当前核心仅支持 harmony.echo，收到：" + s)
		}
		cfg.Skills[i] = s
	}
	if cfg.IntervalSec < 10 || cfg.IntervalSec > 120 {
		cfg.IntervalSec = 10
	}
	return nil
}

func EndpointForSender(remote net.Addr) string {
	if remote == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return ""
	}
	if strings.Contains(host, ":") {
		return "http://[" + host + "]:18889"
	}
	return "http://" + host + ":18889"
}
