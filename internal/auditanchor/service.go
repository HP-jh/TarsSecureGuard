package auditanchor

// service.go —— 外部锚定服务层（v5.8.1）：配置快照由调用方以函数注入，
// HTTP 投递、本地 JSONL、状态文件与状态视图都在本包，根包只留接线与 HTTP 门面。

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/state"
)

// AnchorInfo 是本地审计锚点的只读快照（由根包在持锁下读取后传入）。
type AnchorInfo struct {
	Day  string
	Seq  int
	Root string
	At   string
	Mac  string
}

// Config 是每次操作时读取的动态配置。
type Config struct {
	Enabled         bool
	URL             string
	IntervalMinutes int
}

// Delivery 是一次投递结果。
type Delivery struct {
	OK         bool   `json:"ok"`
	At         string `json:"at"`
	StatusCode int    `json:"statusCode,omitempty"`
	Error      string `json:"error,omitempty"`
	Digest     string `json:"digest,omitempty"`
}

type persisted struct {
	LastDelivery *Delivery `json:"lastDelivery,omitempty"`
}

// Service 组合配置、密钥、本地锚点读取与投递；调用方每次创建轻量实例即可。
type Service struct {
	Dir       string
	Version   string
	Client    *http.Client
	Config    func() Config
	GetKey    func() ([]byte, error)
	GetAnchor func() (AnchorInfo, bool, string)
	Now       func() time.Time
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) client() *http.Client {
	if s != nil && s.Client != nil {
		return s.Client
	}
	return &http.Client{Timeout: 5 * time.Second}
}

func (s *Service) journal() *Journal {
	return &Journal{Path: s.Dir + "/audit-external-anchors.jsonl"}
}

func (s *Service) store() state.JSONStore {
	return &state.LocalFileStore{Dir: s.Dir, Mode: 0o600}
}

func (s *Service) intervalMin() int {
	c := s.Config()
	iv := c.IntervalMinutes
	if iv <= 0 {
		iv = 60
	}
	if iv < 1 {
		iv = 1
	}
	if iv > 1440 {
		iv = 1440
	}
	return iv
}

// ValidURL 校验锚定地址：空串（本地签名）或 http(s) URL，禁止换行。
func ValidURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return errors.New("锚定地址含非法字符")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("锚定地址只支持 http(s) URL 或留空")
	}
	return nil
}

func (s *Service) deliver(target string, cp Checkpoint) Delivery {
	d := Delivery{At: s.now().Format(time.RFC3339)}
	if dg, err := Digest(cp); err == nil {
		d.Digest = dg
	}
	if err := ValidURL(target); err != nil {
		d.Error = err.Error()
		return d
	}
	payload, err := json.Marshal(cp)
	if err != nil {
		d.Error = "序列化检查点失败: " + err.Error()
		return d
	}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		d.Error = "构造锚定请求失败: " + err.Error()
		return d
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "TarsSecureGuard-AuditAnchor/"+s.Version)
	req.Header.Set("X-TSG-Anchor-Version", "1")
	resp, err := s.client().Do(req)
	if err != nil {
		d.Error = "投递失败: " + err.Error()
		return d
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	d.StatusCode = resp.StatusCode
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		d.Error = fmt.Sprintf("外部锚点返回 HTTP %d", resp.StatusCode)
		return d
	}
	d.OK = true
	return d
}

// Create 生成（或复用同一本地锚点的）签名检查点，并按配置投递。
func (s *Service) Create() (Checkpoint, bool, Delivery, error) {
	conf := s.Config()
	conf.URL = strings.TrimSpace(conf.URL)
	if !conf.Enabled {
		return Checkpoint{}, false, Delivery{}, errors.New("审计外部锚定未启用（audit.anchor.enabled=false）")
	}
	if err := ValidURL(conf.URL); err != nil {
		return Checkpoint{}, false, Delivery{}, err
	}
	key, err := s.GetKey()
	if err != nil {
		return Checkpoint{}, false, Delivery{}, fmt.Errorf("读取审计密钥失败: %w", err)
	}
	priv, err := DerivePrivateKey(key)
	if err != nil {
		return Checkpoint{}, false, Delivery{}, err
	}
	anchor, ok, aborted := s.GetAnchor()
	if !ok {
		msg := "尚未生成本地审计锚点"
		if aborted != "" {
			msg += "（" + aborted + "）"
		}
		return Checkpoint{}, false, Delivery{}, errors.New(msg)
	}
	j := s.journal()
	latest, err := j.Latest()
	if err != nil {
		return Checkpoint{}, false, Delivery{}, fmt.Errorf("读取外部锚点日志失败: %w", err)
	}
	madeNew := true
	var cp Checkpoint
	if latest != nil && latest.Day == anchor.Day && latest.Seq == anchor.Seq && latest.Root == anchor.Root && latest.AnchorMac == anchor.Mac {
		cp = *latest
		madeNew = false
	} else {
		prevDigest := ""
		if latest != nil {
			prevDigest, _ = Digest(*latest)
		}
		body := Body{
			Version: Version, Issuer: Issuer, Kind: Kind,
			Day: anchor.Day, Seq: anchor.Seq, Root: anchor.Root,
			AnchorAt: anchor.At, AnchorMac: anchor.Mac, PrevDigest: prevDigest,
			CreatedAt: s.now().Format(time.RFC3339),
		}
		cp, err = Sign(priv, body)
		if err != nil {
			return Checkpoint{}, false, Delivery{}, err
		}
		if err := Verify(cp); err != nil {
			return Checkpoint{}, false, Delivery{}, fmt.Errorf("检查点自检失败: %w", err)
		}
		if err := j.Append(cp); err != nil {
			return Checkpoint{}, false, Delivery{}, fmt.Errorf("写入外部锚点日志失败: %w", err)
		}
	}
	var delivery Delivery
	if conf.URL == "" {
		delivery = Delivery{OK: true, At: s.now().Format(time.RFC3339), Digest: mustDigest(cp), Error: "local_only"}
	} else {
		delivery = s.deliver(conf.URL, cp)
	}
	var st persisted
	_, _ = s.store().Load("audit-external-anchor-state.json", &st)
	st.LastDelivery = &delivery
	_ = s.store().Save("audit-external-anchor-state.json", st)
	return cp, madeNew, delivery, nil
}

func mustDigest(cp Checkpoint) string {
	d, _ := Digest(cp)
	return d
}

// StatusView 返回状态接口视图（不含绝对路径/密钥）。
func (s *Service) StatusView() map[string]interface{} {
	conf := s.Config()
	conf.URL = strings.TrimSpace(conf.URL)
	mode := "disabled"
	if conf.Enabled {
		if conf.URL == "" {
			mode = "local_signed"
		} else {
			mode = "remote_push"
		}
	}
	out := map[string]interface{}{
		"enabled":         conf.Enabled,
		"mode":            mode,
		"urlConfigured":   conf.URL != "",
		"intervalMinutes": s.intervalMin(),
		"algorithm":       "Ed25519",
		"localChainKept":  true,
	}
	j := s.journal()
	if n, err := j.Count(); err == nil {
		out["checkpointCount"] = n
	}
	if latest, err := j.Latest(); err == nil && latest != nil {
		dg, _ := Digest(*latest)
		out["lastCheckpoint"] = map[string]interface{}{
			"day": latest.Day, "seq": latest.Seq, "root": latest.Root,
			"anchorAt": latest.AnchorAt, "createdAt": latest.CreatedAt,
			"digest": dg, "keyId": latest.KeyID, "prevDigest": latest.PrevDigest,
		}
	}
	var st persisted
	if ok, _ := s.store().Load("audit-external-anchor-state.json", &st); ok && st.LastDelivery != nil {
		out["lastDelivery"] = st.LastDelivery
	}
	return out
}
