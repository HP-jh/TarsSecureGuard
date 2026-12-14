// Package agentbrowser 是"每个智能体一台自己的浏览器"的会话经纪。
//
// 现实里 agent 共用一台浏览器 = 共用 cookie、共用登录态、共用缓存、共用下载目录，
// 一个被提示注入的 agent 就能读到另一个的会话；浏览器上下文（browser context）
// 才是隔离单位，不是一个窗口。
//
// 这里不做渲染：真正的浏览器由外部 Chromium/Playwright 驱动，本包负责
//  1. 给每个 smart agent 一个独立 profile 目录（0700，互不可见）；
//  2. 导航前的出口策略（协议/域名白名单/私网/凭据 URL 一律拒）；
//  3. 会话与页面配额、TTL，防止"开个浏览器把主机拖死"；
//  4. 每个动作都可审计（调用方负责落审计，本包只给事实）。
package agentbrowser

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Policy 是浏览器面的硬策略。AllowDomains 为空表示"不允许任何导航"——默认拒绝。
type Policy struct {
	Root         string
	AllowDomains []string // 例：example.com、*.example.com
	AllowPrivate bool     // 是否允许私网/回环（默认 false）
	// LockResolve 打开后，Chromium 的解析器只认本会话钉住的 host，其余一律
	// ~NOTFOUND（ERR_NAME_NOT_RESOLVED）。这样即使页面被重定向到一个没经过
	// Navigate 校验的新域名，浏览器也解析不出来 —— 把"重定向链不过网关"的
	// 缺口在解析层堵住。代价：驱动必须在 Navigate 之后按 Session.Args() 启动，
	// 且白名单只能是字面域名（通配无法枚举，见 Open 的校验）。
	LockResolve bool
	MaxSessions int // 每 agent 同时会话上限
	MaxPages    int // 每会话页面上限
	// 下载配额：会话下载目录里的文件数与字节数上限。不设上限等于把磁盘
	// 交给被提示注入的 agent（CWE-400/770），也等于给它一个稳定的外带通道。
	MaxDownloadFiles int
	MaxDownloadBytes int64
	SessionTTL       time.Duration // 会话有效期
	Now              func() time.Time
	// Resolver 把主机名解析成 IP（默认走系统 DNS，3 秒超时）。
	// 可注入是为了单测不打真网络，也是为了将来接"DoH/固定解析器"。
	Resolver func(host string) ([]net.IP, error)
}

// Session 是一个智能体的浏览器会话。ProfileDir 是隔离边界：不同会话不共享 cookie。
type Session struct {
	ID          string            `json:"id"`
	Agent       string            `json:"agent"`
	ProfileDir  string            `json:"profileDir"`
	DownloadDir string            `json:"downloadDir"`
	Driver      string            `json:"driver"`
	CreatedAt   time.Time         `json:"createdAt"`
	Expires     time.Time         `json:"expires"`
	Pages       []string          `json:"pages"`
	Pins        map[string]string `json:"pins,omitempty"` // host → 已校验 IP（用于 Chromium host-resolver-rules 钉住）
	LockResolve bool              `json:"lockResolve"`    // 解析层默认拒绝：未钉住的 host 一律 ~NOTFOUND
	Downloads   int               `json:"downloads"`      // 最近一次核算的文件数
	DownBytes   int64             `json:"downloadBytes"`  // 最近一次核算的总字节
	Closed      bool              `json:"closed"`
}

type Broker struct {
	p     Policy
	mu    sync.Mutex
	sess  map[string]*Session
	perAA map[string]int
}

// NewBroker 初始化根目录（0700）。根目录本身不可被普通用户读到，
// 因为里面装着各 agent 的登录态。
func NewBroker(p Policy) (*Broker, error) {
	if p.Root == "" {
		return nil, errors.New("浏览器根目录不能为空")
	}
	if p.MaxSessions <= 0 {
		p.MaxSessions = 2
	}
	if p.MaxPages <= 0 {
		p.MaxPages = 32
	}
	if p.SessionTTL <= 0 {
		p.SessionTTL = 30 * time.Minute
	}
	if p.MaxDownloadFiles <= 0 {
		p.MaxDownloadFiles = 200
	}
	if p.MaxDownloadBytes <= 0 {
		p.MaxDownloadBytes = 64 << 20
	}
	if p.Now == nil {
		p.Now = time.Now
	}
	if p.Resolver == nil {
		p.Resolver = defaultResolver
	}
	if p.LockResolve {
		// 打开解析锁前先拒绝自相矛盾的配置，避免"白名单写着却全站打不开"。
		for _, d := range p.AllowDomains {
			if strings.Contains(d, "*") {
				return nil, errors.New("LockResolve 需要字面域名白名单，通配条目无法钉住: " + d)
			}
		}
		// 一个钉都没有就等于全站拒绝，这种配置要么是错，要么该直接不开浏览器。
		if len(p.AllowDomains) == 0 {
			return nil, errors.New("LockResolve 已开但白名单为空：会拒绝所有域名")
		}
	}
	if err := os.MkdirAll(p.Root, 0o700); err != nil {
		return nil, fmt.Errorf("创建浏览器根目录: %w", err)
	}
	return &Broker{p: p, sess: map[string]*Session{}, perAA: map[string]int{}}, nil
}

// Open 为一个智能体开会话。同一 agent 的会话数受 MaxSessions 限制。
func (b *Broker) Open(agent string) (*Session, error) {
	key, err := sanitizeAgent(agent)
	if err != nil {
		return nil, err
	}
	now := b.p.Now()
	// 先回收过期会话，否则 TTL 只是装饰。
	b.gcLocked(now)

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.perAA[key] >= b.p.MaxSessions {
		return nil, errors.New("agent " + key + " 已达会话上限 " + strconv.Itoa(b.p.MaxSessions))
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	// Windows 的文件名不允许冒号。`home:agent` 这种命名空间写法只在标识层有意义，
	// 落到目录上统一换成 '-'，两个平台的目录结构保持一致。
	dirKey := strings.ReplaceAll(key, ":", "-")
	dir := filepath.Join(b.p.Root, dirKey, id)
	prof := filepath.Join(dir, "profile")
	dl := filepath.Join(dir, "downloads")
	if err := os.MkdirAll(prof, 0o700); err != nil {
		return nil, fmt.Errorf("创建 profile: %w", err)
	}
	if err := os.MkdirAll(dl, 0o700); err != nil {
		return nil, fmt.Errorf("创建下载目录: %w", err)
	}
	s := &Session{
		ID: id, Agent: key, ProfileDir: prof, DownloadDir: dl,
		Driver: "cdp-external", CreatedAt: now, Expires: now.Add(b.p.SessionTTL),
		Pins: map[string]string{}, LockResolve: b.p.LockResolve,
	}
	b.sess[id] = s
	b.perAA[key]++
	return s, nil
}

// Args 返回给外部 Chromium 的启动参数：每个会话独立的 user-data-dir，
// 这样 cookie/localStorage/凭据都不跨智能体共享。
func (s *Session) Args() []string {
	args := []string{
		"--user-data-dir=" + s.ProfileDir,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-sync",
		"--disable-extensions",
	}
	// 把解析并校验过的 IP 钉给浏览器：只校验域名、不钉 IP 的话，
	// 从"校验"到"连接"之间还能被换掉（DNS rebinding / TOCTOU）。
	if len(s.Pins) > 0 || s.LockResolve {
		hosts := make([]string, 0, len(s.Pins))
		for h := range s.Pins {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		rules := make([]string, 0, len(hosts)+1)
		for _, h := range hosts {
			rules = append(rules, "MAP "+h+" "+s.Pins[h])
		}
		// 顺序很重要：具体 MAP 先写，catch-all 最后。Chromium 的
		// HostMappingRules 按加入顺序取第一条命中，所以钉住的仍走钉住，
		// 没钉住的一律 ERR_NAME_NOT_RESOLVED。
		if s.LockResolve {
			rules = append(rules, "MAP * ~NOTFOUND")
		}
		args = append(args, "--host-resolver-rules="+strings.Join(rules, ", "))
	}
	return args
}

// Navigate 校验并记录一次导航。真正的页面跳转由外部驱动执行，
// 这里只做"允许不允许"和配额，保证策略不依赖驱动自觉。
func (b *Broker) Navigate(sessionID, raw string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.sess[sessionID]
	if !ok || s.Closed {
		return errors.New("会话不存在或已关闭")
	}
	if b.p.Now().After(s.Expires) {
		b.closeLocked(s)
		return errors.New("会话已过期，请重新开启")
	}
	if err := CheckURL(b.p, raw); err != nil {
		return err
	}
	if len(s.Pages) >= b.p.MaxPages {
		return errors.New("会话页面配额已用尽（" + strconv.Itoa(b.p.MaxPages) + "）")
	}
	// 每次导航前核算下载目录：一次超限就拒绝继续导航，避免"边下边撑爆磁盘"。
	files, bytes, err := scanDownloads(s.DownloadDir, b.p.MaxDownloadFiles, b.p.MaxDownloadBytes)
	if err != nil {
		return err
	}
	s.Downloads, s.DownBytes = files, bytes
	if files > b.p.MaxDownloadFiles {
		return errors.New("下载文件数超配额（" + strconv.Itoa(files) + " > " + strconv.Itoa(b.p.MaxDownloadFiles) + "）")
	}
	if bytes > b.p.MaxDownloadBytes {
		return errors.New("下载字节超配额（" + strconv.FormatInt(bytes, 10) + " > " + strconv.FormatInt(b.p.MaxDownloadBytes, 10) + "）")
	}
	u, _ := url.Parse(raw)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	ips, err := checkAndResolve(b.p, raw)
	if err != nil {
		return err
	}
	pin, err := pickPinnable(ips)
	if err != nil {
		return err
	}
	s.Pins[host] = pin.String()
	s.Pages = append(s.Pages, canonicalURL(u))
	return nil
}

// Close 关闭会话。profile 目录保留（取证需要），但会话不再可用。
func (b *Broker) Close(sessionID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.sess[sessionID]
	if !ok {
		return errors.New("会话不存在")
	}
	b.closeLocked(s)
	return nil
}

// GC 回收过期会话，返回回收数量。
func (b *Broker) GC() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, s := range b.sess {
		if !s.Closed && b.p.Now().After(s.Expires) {
			b.closeLocked(s)
			// 过期会话的下载目录直接清掉：临时文件不留在盘上等审计，
			// 但也别把磁盘当仓库（profile 仍保留给取证）。
			_ = purgeDownloads(s.DownloadDir)
			n++
		}
	}
	return n
}

// List 返回会话快照（含已关闭），供审计面展示"谁开了几台浏览器"。
func (b *Broker) List() []Session {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Session, 0, len(b.sess))
	for _, s := range b.sess {
		cp := *s
		cp.Pages = append([]string(nil), s.Pages...)
		out = append(out, cp)
	}
	return out
}

func (b *Broker) closeLocked(s *Session) {
	s.Closed = true
	if n := b.perAA[s.Agent]; n > 1 {
		b.perAA[s.Agent] = n - 1
	} else {
		delete(b.perAA, s.Agent)
	}
}

func (b *Broker) gcLocked(now time.Time) {
	for _, s := range b.sess {
		if !s.Closed && now.After(s.Expires) {
			b.closeLocked(s)
			_ = purgeDownloads(s.DownloadDir)
		}
	}
}

// scanDownloads 统计下载目录里的常规文件数与字节数。
// 只数普通文件：符号链接一律跳过（不跟随，避免借符号链接把统计指向任意路径），
// 并在达到上限后停止累加，防止一个"几百万小文件"的目录把核算本身变成攻击点。
func scanDownloads(dir string, maxFiles int, maxBytes int64) (int, int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		return 0, 0, errors.New("读取下载目录失败")
	}
	files, bytes := 0, int64(0)
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files++
		bytes += info.Size()
		if files > maxFiles || bytes > maxBytes {
			break
		}
	}
	return files, bytes, nil
}

// DownloadUsage 供审计面查看"这个 agent 下到了多少"，返回最近核算值。
func (b *Broker) DownloadUsage(sessionID string) (int, int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.sess[sessionID]
	if !ok {
		return 0, 0, errors.New("会话不存在")
	}
	files, bytes, err := scanDownloads(s.DownloadDir, b.p.MaxDownloadFiles, b.p.MaxDownloadBytes)
	if err != nil {
		return 0, 0, err
	}
	s.Downloads, s.DownBytes = files, bytes
	return files, bytes, nil
}

func purgeDownloads(dir string) error {
	if dir == "" {
		return nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.MkdirAll(dir, 0o700)
}

// CheckURL 是纯函数版导航策略，便于单测与复用（MCP 工具、shell 包装）。
func CheckURL(p Policy, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("URL 为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("URL 无法解析")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("只允许 http/https，拒绝 " + strconv.Quote(u.Scheme))
	}
	if u.User != nil {
		return errors.New("拒绝含凭据的 URL（user:pass@host）")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("URL 缺少主机名")
	}
	_, err = checkAndResolve(p, raw)
	return err
}

func domainAllowed(allow []string, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, d := range allow {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" {
			continue
		}
		if strings.HasPrefix(d, "*.") {
			base := d[2:]
			if strings.HasSuffix(host, "."+base) && host != base {
				return true
			}
			continue
		}
		if host == d {
			return true
		}
	}
	return false
}

func isPrivateHost(host string) bool {
	if host == "localhost" || host == "localhost.localdomain" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

func canonicalURL(u *url.URL) string {
	cp := *u
	cp.User = nil
	cp.Fragment = ""
	return cp.String()
}

func sanitizeAgent(agent string) (string, error) {
	a := strings.TrimSpace(agent)
	if a == "" {
		return "", errors.New("智能体标识为空")
	}
	if len(a) > 96 {
		return "", errors.New("智能体标识过长")
	}
	for _, ch := range a {
		ok := ch == ':' || ch == '.' || ch == '_' || ch == '-' ||
			(ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !ok {
			return "", errors.New("智能体标识含非法字符 " + strconv.QuoteRune(ch))
		}
	}
	if strings.HasPrefix(a, ".") || strings.Contains(a, "..") {
		return "", errors.New("智能体标识不得含路径片段")
	}
	return a, nil
}

func randomID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
