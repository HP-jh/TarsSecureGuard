package main

// collab_http.go —— v5.5.0 智能体协作面的 HTTP 入口（默认关闭）。
//
//	GET  /api/collab/agents              发现智能体（按技能过滤）
//	POST /api/collab/enroll              身份登记：agentID ↔ 公钥（管理员）
//	POST /api/collab/register            登记能力卡（须先完成身份登记）
//	POST /api/collab/token               签一张短票据（管理员）
//	POST /api/collab/delegate            提交跨智能体委托（验票/限深/防环/留痕）
//	POST /api/collab/revoke              吊销票据（子票连坐失效，管理员）
//	GET  /api/collab/audit               协作审计链 + 链完整性
//	POST /api/collab/browser/open        为某智能体开独立浏览器会话
//	POST /api/collab/browser/navigate    导航前过出口策略
//	POST /api/collab/browser/close       关闭会话
//	GET  /api/collab/browser/list        会话清单
//
// 默认关闭：state/collab-policy.json 不存在或 enabled=false 时全部 404。
// 所有写操作要求 admin 角色；票据只由网关签，有效期上限 5 分钟。

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/agentbrowser"
	"github.com/HP-jh/TarsSecureGuard/internal/collab"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

// collabPolicyFile 是本地策略文件：不含任何密钥，只含开关与白名单。
type collabPolicyFile struct {
	Enabled           bool     `json:"enabled"`
	AllowDomains      []string `json:"allowDomains"`
	AllowPrivate      bool     `json:"allowPrivate"`
	MaxSessions       int      `json:"maxSessions"`
	MaxPages          int      `json:"maxPages"`
	SessionTTLMinutes int      `json:"sessionTTLMinutes"`
	// 每会话下载配额（避免 agent 把下载目录当成外带通道或撑爆磁盘）。
	MaxDownloadFiles int `json:"maxDownloadFiles"`
	MaxDownloadMB    int `json:"maxDownloadMB"`
	// Pins 是静态 host→IP 钉住（空气隔离/已知站点用），不参与密钥存储。
	Pins map[string]string `json:"pins,omitempty"`
	// LockResolve 是解析层默认拒绝：不给就是 true（未钉住的 host 一律
	// ERR_NAME_NOT_RESOLVED），显式写 false 才退回"只钉白名单、其余走系统解析"。
	LockResolve *bool `json:"lockResolve,omitempty"`
}

var (
	collabBusOnce sync.Once
	collabBusVal  *collab.Bus
	collabBusErr  error
	collabBroker  *agentbrowser.Broker
	collabBrokerM sync.Mutex
)

func collabPolicyPath() string {
	return filepath.Join(appDir(), "state", "collab-policy.json")
}

func loadCollabPolicy() collabPolicyFile {
	var p collabPolicyFile
	b, err := os.ReadFile(collabPolicyPath())
	if err == nil {
		_ = json.Unmarshal(b, &p)
	}
	return p
}

func collabEnabled() bool { return loadCollabPolicy().Enabled }

// getCollabBus 用网关自己的 ed25519 身份做票据签发锚。
// 复用 mesh 私钥：一个网关只有一份身份，避免"多把根钥"带来的吊销难题。
func getCollabBus() (*collab.Bus, error) {
	collabBusOnce.Do(func() {
		collabBusErr = nil
		priv, err := loadMeshKey()
		if err != nil {
			collabBusErr = err
			return
		}
		b := collab.NewBus(priv.Public().(ed25519.PublicKey))
		b.RequirePQ = meshRequirePQ()
		if err := b.SetStorePath(filepath.Join(appDir(), "state", "collab-bus.json")); err != nil {
			collabBusErr = err
			return
		}
		collabBusVal = b
	})
	if collabBusVal == nil {
		if collabBusErr != nil {
			return nil, collabBusErr
		}
		return nil, errors.New("协作总线未初始化（网关身份密钥不可用）")
	}
	return collabBusVal, nil
}

// signCollabRoot 签根票：后量子钥可用就双签；不可用且开了 requirePQ 就拒绝，
// 否则退回旧的单签口径（兼容期，旧节点仍能验）。
func signCollabRoot(priv ed25519.PrivateKey, issuer, subject, skill, target string, depth int, ttl time.Duration, jti string, now time.Time) (*collab.Delegation, error) {
	seed, serr := loadMeshPQSeed()
	if serr == nil {
		return collab.NewRootDual(issuer, subject, skill, target, depth, ttl, jti, now, priv, pqsign.AlgMLDSA65, seed)
	}
	if meshRequirePQ() {
		return nil, fmt.Errorf("mesh.requirePQ=true 但 mesh 后量子钥不可用：%w", serr)
	}
	return collab.NewRoot(issuer, subject, skill, target, depth, ttl, jti, now, priv)
}

func getBrowserBroker() (*agentbrowser.Broker, error) {
	collabBrokerM.Lock()
	defer collabBrokerM.Unlock()
	if collabBroker != nil {
		return collabBroker, nil
	}
	p := loadCollabPolicy()
	ttl := time.Duration(p.SessionTTLMinutes) * time.Minute
	resolver := func(host string) ([]net.IP, error) {
		if v, ok := p.Pins[strings.ToLower(host)]; ok {
			ip := net.ParseIP(v)
			if ip == nil {
				return nil, errors.New("静态钉住的 IP 非法: " + v)
			}
			return []net.IP{ip}, nil
		}
		return agentbrowser.SystemResolver(host)
	}
	// 没配置就当安全侧默认：解析锁开着，重定向到未校验的新域名会在 DNS 层失败。
	locked := true
	if p.LockResolve != nil {
		locked = *p.LockResolve
	}
	b, err := agentbrowser.NewBroker(agentbrowser.Policy{
		Root:             filepath.Join(appDir(), "state", "browser"),
		LockResolve:      locked,
		AllowDomains:     p.AllowDomains,
		AllowPrivate:     p.AllowPrivate,
		MaxSessions:      p.MaxSessions,
		MaxPages:         p.MaxPages,
		MaxDownloadFiles: p.MaxDownloadFiles,
		MaxDownloadBytes: int64(p.MaxDownloadMB) << 20,
		SessionTTL:       ttl,
		Resolver:         resolver,
	})
	if err != nil {
		return nil, err
	}
	collabBroker = b
	return b, nil
}

// collabGuard：默认 404 + 只读 GET 不限角色（仍需登录），写操作 admin。
func collabGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !collabEnabled() {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

func collabWrite(next http.HandlerFunc) http.HandlerFunc {
	return collabGuard(requireRole(next, "admin"))
}

func collabDecodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "请求体不是合法 JSON: " + err.Error()})
		return false
	}
	return true
}

func collabError(w http.ResponseWriter, err error) {
	var denied *collab.ErrDenied
	if errors.As(err, &denied) {
		status := http.StatusForbidden
		if collab.ErrNotEnrolled(err) {
			status = http.StatusUnauthorized
		}
		kernel.WriteJSONStatus(w, status, map[string]string{"error": denied.Reason, "code": denied.Code})
		return
	}
	kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
}

func handleCollabAgents(w http.ResponseWriter, r *http.Request) {
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{
		"agents": bus.Discover(strings.TrimSpace(r.URL.Query().Get("skill"))),
	})
}

func handleCollabEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Agent          string `json:"agent"`
		PubKey         string `json:"pubkey"`
		ExpiresMinutes int    `json:"expiresMinutes"`
	}
	if !collabDecodeJSON(w, r, &req) {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PubKey))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		collabError(w, collab.NewDenied("enroll_pubkey", "公钥必须是 base64 的 32 字节 ed25519 公钥"))
		return
	}
	if req.ExpiresMinutes <= 0 || req.ExpiresMinutes > 24*60 {
		req.ExpiresMinutes = 60
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	if err := bus.Enroll(req.Agent, ed25519.PublicKey(raw), time.Now().Add(time.Duration(req.ExpiresMinutes)*time.Minute)); err != nil {
		collabError(w, err)
		return
	}
	auditLog("COLLAB_ENROLL", "admin", "登记智能体身份 "+req.Agent)
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]string{"status": "enrolled", "agent": req.Agent})
}

func handleCollabRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Card     mesh.Card `json:"card"`
		Skills   []string  `json:"skills"`
		Endpoint string    `json:"endpoint"`
	}
	if !collabDecodeJSON(w, r, &req) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	if err := bus.Register(&req.Card, req.Skills, req.Endpoint); err != nil {
		collabError(w, err)
		return
	}
	auditLog("COLLAB_REGISTER", "admin", "登记能力卡 "+req.Card.AgentID)
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]string{"status": "registered", "agent": req.Card.AgentID})
}

func handleCollabToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Subject string `json:"subject"`
		Target  string `json:"target"`
		Skill   string `json:"skill"`
		Depth   int    `json:"depth"`
		TTLSec  int    `json:"ttlSeconds"`
	}
	if !collabDecodeJSON(w, r, &req) {
		return
	}
	if req.TTLSec <= 0 || req.TTLSec > 300 {
		req.TTLSec = 120
	}
	priv, err := loadMeshKey()
	if err != nil {
		collabError(w, err)
		return
	}
	nodeID, _, _, _ := meshIdentity()
	jti, err := randomHex(8)
	if err != nil {
		collabError(w, err)
		return
	}
	d, err := signCollabRoot(priv, "gw:"+nodeID, req.Subject, req.Skill, req.Target, req.Depth,
		time.Duration(req.TTLSec)*time.Second, jti, time.Now())
	if err != nil {
		collabError(w, err)
		return
	}
	auditLog("COLLAB_TOKEN", "admin", "签发票据 subject="+req.Subject+" target="+req.Target+" skill="+req.Skill)
	kernel.WriteJSONStatus(w, http.StatusOK, d)
}

func handleCollabDelegate(w http.ResponseWriter, r *http.Request) {
	var t collab.Task
	if !decodeJSONBody(w, r, &t) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	rc, err := bus.Submit(t)
	if err != nil {
		auditLog("COLLAB_DENY", t.From, "拒绝委托 → "+t.To+" skill="+t.Skill)
		collabError(w, err)
		return
	}
	auditLog("COLLAB_DELEGATE", t.From, "委托 → "+t.To+" skill="+t.Skill+" hop="+collabItoa(rc.Hop))
	kernel.WriteJSONStatus(w, http.StatusOK, rc)
}

func handleCollabRevoke(w http.ResponseWriter, r *http.Request) {
	var d collab.Delegation
	if !decodeJSONBody(w, r, &d) {
		return
	}
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	if err := bus.Revoke(&d); err != nil {
		auditLog("COLLAB_REVOKE_DENY", "admin", "拒绝吊销票据（验签不过）")
		collabError(w, err)
		return
	}
	auditLog("COLLAB_REVOKE", "admin", "吊销票据 subject="+d.Subject+" jti="+d.JTI)
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"revoked": true, "jti": d.JTI, "count": bus.RevokedCount()})
}

func handleCollabAudit(w http.ResponseWriter, r *http.Request) {
	bus, err := getCollabBus()
	if err != nil {
		collabError(w, err)
		return
	}
	seq, verr := bus.VerifyChain()
	status := "intact"
	if verr != nil {
		status = "broken"
	}
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{
		"chain":       status,
		"brokenAt":    seq,
		"entries":     bus.Audits(),
		"verifyError": errString(verr),
	})
}

func handleCollabBrowserOpen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Agent string `json:"agent"`
	}
	if !collabDecodeJSON(w, r, &req) {
		return
	}
	b, err := getBrowserBroker()
	if err != nil {
		collabError(w, err)
		return
	}
	s, err := b.Open(req.Agent)
	if err != nil {
		collabError(w, err)
		return
	}
	auditLog("COLLAB_BROWSER_OPEN", "admin", "为 "+s.Agent+" 开浏览器会话 "+s.ID)
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"session": s, "args": s.Args()})
}

func handleCollabBrowserNavigate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID string `json:"sessionId"`
		URL       string `json:"url"`
	}
	if !collabDecodeJSON(w, r, &req) {
		return
	}
	b, err := getBrowserBroker()
	if err != nil {
		collabError(w, err)
		return
	}
	if err := b.Navigate(req.SessionID, req.URL); err != nil {
		auditLog("COLLAB_BROWSER_DENY", "admin", "拒绝导航 "+redactURLHost(req.URL))
		collabError(w, err)
		return
	}
	auditLog("COLLAB_BROWSER_NAV", "admin", "导航 "+redactURLHost(req.URL))
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]string{"status": "allowed"})
}

func handleCollabBrowserClose(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID string `json:"sessionId"`
	}
	if !collabDecodeJSON(w, r, &req) {
		return
	}
	b, err := getBrowserBroker()
	if err != nil {
		collabError(w, err)
		return
	}
	if err := b.Close(req.SessionID); err != nil {
		collabError(w, err)
		return
	}
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]string{"status": "closed"})
}

func handleCollabBrowserList(w http.ResponseWriter, r *http.Request) {
	b, err := getBrowserBroker()
	if err != nil {
		collabError(w, err)
		return
	}
	kernel.WriteJSONStatus(w, http.StatusOK, map[string]any{"sessions": b.List()})
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// redactURLHost 只留主机名进审计：路径/查询里经常带 token，不该落日志。
func redactURLHost(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return "(非法 URL)"
	}
	rest := raw[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if strings.Contains(rest, "@") {
		return "(含凭据的 URL)"
	}
	return rest
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func collabItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func registerCollabRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/collab/agents", collabGuard(handleCollabAgents))
	mux.HandleFunc("/api/collab/enroll", collabWrite(handleCollabEnroll))
	mux.HandleFunc("/api/collab/register", collabWrite(handleCollabRegister))
	mux.HandleFunc("/api/collab/token", collabWrite(handleCollabToken))
	mux.HandleFunc("/api/collab/delegate", collabWrite(handleCollabDelegate))
	mux.HandleFunc("/api/collab/revoke", collabWrite(handleCollabRevoke))
	mux.HandleFunc("/api/collab/audit", collabGuard(handleCollabAudit))
	mux.HandleFunc("/api/collab/browser/open", collabWrite(handleCollabBrowserOpen))
	mux.HandleFunc("/api/collab/browser/navigate", collabWrite(handleCollabBrowserNavigate))
	mux.HandleFunc("/api/collab/browser/close", collabWrite(handleCollabBrowserClose))
	mux.HandleFunc("/api/collab/browser/list", collabGuard(handleCollabBrowserList))
}
