package main

// mesh_team.go —— v5.5.89 团队通知：老板通过网关给已连接设备发消息。
//
//	POST /api/mesh/notify/send     本机发送（仅老板/管理员）
//	GET  /api/mesh/inbox           本机收件箱
//	POST /api/mesh/inbox/read      标记已读
//
// 传输复用发现器的 UDP socket（TSG-TEAM/1），不再对局域网开第二个 HTTP 端口。
// 消息用 mesh 私钥签名，接收端只认 Hub 里已信任的能力卡；如果本机钉了
// ownerFingerprint，则只接收这台“老板设备”的通知。文本只存进本地收件箱，
// 不写审计正文，审计只记 id/from/len。

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

const (
	teamMessageMaxRunes = 2000
	teamInboxMax        = 200
	teamNotifyMaxPeers  = 32
	teamMessageMaxSkew  = 10 * time.Minute
)

type TeamMessage struct {
	ID              string `json:"id"`
	FromNode        string `json:"fromNode"`
	FromAgent       string `json:"fromAgent"`
	FromNickname    string `json:"fromNickname"`
	FromRole        string `json:"fromRole"`
	FromFingerprint string `json:"fromFingerprint"`
	Text            string `json:"text"`
	SentAt          int64  `json:"sentAt"`
	Read            bool   `json:"read"`
	Sig             []byte `json:"sig"`
}

func (m *TeamMessage) canonical() ([]byte, error) {
	cp := *m
	cp.Sig = nil
	cp.Read = false
	return json.Marshal(&cp)
}

func signTeamMessage(priv ed25519.PrivateKey, m *TeamMessage) error {
	if m == nil || len(priv) != ed25519.PrivateKeySize {
		return errors.New("团队消息或私钥为空")
	}
	b, err := m.canonical()
	if err != nil {
		return err
	}
	m.Sig = ed25519.Sign(priv, b)
	return nil
}

func verifyTeamMessage(card *mesh.Card, m *TeamMessage) error {
	if card == nil || m == nil {
		return errors.New("缺少发送方设备身份")
	}
	if m.FromNode != card.NodeID || m.FromAgent != card.AgentID {
		return errors.New("发送方与设备身份不一致")
	}
	if m.FromFingerprint != card.Fingerprint() {
		return errors.New("发送方指纹不一致")
	}
	if len(m.Sig) != ed25519.SignatureSize {
		return errors.New("消息签名长度非法")
	}
	b, err := m.canonical()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(card.PubKey), b, m.Sig) {
		return errors.New("消息签名不匹配")
	}
	return nil
}

var (
	teamInboxMu   sync.Mutex
	teamInbox     []TeamMessage
	teamInboxSeen map[string]bool
	teamInboxOnce sync.Once
)

func teamInboxPath() string {
	return filepath.Join(appDir(), "state", "team-inbox.json")
}

func loadTeamInbox() {
	teamInboxOnce.Do(func() {
		teamInboxSeen = map[string]bool{}
		b, err := os.ReadFile(teamInboxPath())
		if err != nil {
			return
		}
		var stored []TeamMessage
		if json.Unmarshal(b, &stored) != nil {
			return
		}
		if len(stored) > teamInboxMax {
			stored = stored[len(stored)-teamInboxMax:]
		}
		teamInbox = stored
		for _, m := range stored {
			teamInboxSeen[m.ID] = true
		}
	})
}

func saveTeamInboxLocked() {
	// 调用方持有 teamInboxMu；文件小（最多 200 条），失败只记日志不阻断收件。
	if err := os.MkdirAll(filepath.Dir(teamInboxPath()), 0o700); err != nil {
		logMsg("[TEAM] 收件箱目录创建失败: " + err.Error())
		return
	}
	b, err := json.Marshal(teamInbox)
	if err != nil {
		return
	}
	tmp := teamInboxPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		logMsg("[TEAM] 收件箱写入失败: " + err.Error())
		return
	}
	if err := os.Rename(tmp, teamInboxPath()); err != nil {
		logMsg("[TEAM] 收件箱落盘失败: " + err.Error())
	}
}

func teamInboxAppend(m TeamMessage) bool {
	loadTeamInbox()
	teamInboxMu.Lock()
	defer teamInboxMu.Unlock()
	if teamInboxSeen[m.ID] {
		return false
	}
	teamInboxSeen[m.ID] = true
	teamInbox = append(teamInbox, m)
	if len(teamInbox) > teamInboxMax {
		drop := len(teamInbox) - teamInboxMax
		for _, old := range teamInbox[:drop] {
			delete(teamInboxSeen, old.ID)
		}
		teamInbox = teamInbox[drop:]
	}
	saveTeamInboxLocked()
	return true
}

func teamInboxList() ([]TeamMessage, int) {
	loadTeamInbox()
	teamInboxMu.Lock()
	defer teamInboxMu.Unlock()
	out := make([]TeamMessage, len(teamInbox))
	copy(out, teamInbox)
	unread := 0
	for _, m := range out {
		if !m.Read {
			unread++
		}
	}
	return out, unread
}

func teamInboxMarkRead(ids []string) int {
	loadTeamInbox()
	teamInboxMu.Lock()
	defer teamInboxMu.Unlock()
	all := len(ids) == 0
	for i := range teamInbox {
		if all || teamIDIn(teamInbox[i].ID, ids) {
			teamInbox[i].Read = true
		}
	}
	saveTeamInboxLocked()
	unread := 0
	for _, m := range teamInbox {
		if !m.Read {
			unread++
		}
	}
	return unread
}

func teamIDIn(id string, ids []string) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

func meshCardByFingerprint(fp string) *mesh.Card {
	for _, c := range getMeshHub().Members() {
		if c.Fingerprint() == fp {
			cp := c
			return &cp
		}
	}
	return nil
}

func meshOwnerFingerprint() string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Mesh.OwnerFingerprint
}

// teamAcceptMessage 是接收端的唯一准入入口：HTTP 不再暴露，UDP 回调和测试共用。
func teamAcceptMessage(m TeamMessage) error {
	if !meshEnabled() {
		return errors.New("mesh 未启用")
	}
	if m.ID == "" || strings.TrimSpace(m.Text) == "" || len([]rune(m.Text)) > teamMessageMaxRunes {
		return errors.New("消息内容或 id 非法")
	}
	now := time.Now()
	at := time.Unix(m.SentAt, 0)
	if m.SentAt <= 0 || at.Before(now.Add(-teamMessageMaxSkew)) || at.After(now.Add(teamMessageMaxSkew)) {
		return errors.New("消息时间超出允许范围")
	}
	card := meshCardByFingerprint(m.FromFingerprint)
	if card == nil {
		return errors.New("发送方不是已信任设备")
	}
	if err := verifyTeamMessage(card, &m); err != nil {
		return fmt.Errorf("消息校验失败：%w", err)
	}
	role := mesh.NormalizeRole(m.FromRole)
	if role != mesh.RoleOwner && role != mesh.RoleAdmin {
		return errors.New("只有老板或管理员能发团队通知")
	}
	if owner := meshOwnerFingerprint(); owner != "" && owner != m.FromFingerprint {
		return errors.New("这条通知不是来自本机钉住的老板设备")
	}
	m.Read = false
	if !teamInboxAppend(m) {
		return nil // 重复包按成功处理，避免发送方因重试看到假失败
	}
	auditLog("TEAM_NOTIFY_RECV", "mesh", "id="+m.ID+" from="+m.FromNode+" len="+strconv.Itoa(len([]rune(m.Text))))
	return nil
}

func handleTeamInbox(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	msgs, unread := teamInboxList()
	kernel.WriteJSON(w, map[string]interface{}{
		"messages": msgs, "unread": unread, "count": len(msgs),
	})
}

func handleTeamInboxRead(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		IDs []string `json:"ids"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	unread := teamInboxMarkRead(req.IDs)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "unread": unread})
}

func handleTeamNotifySend(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !requireMesh(w) {
		return
	}
	cfgMu.RLock()
	role := mesh.NormalizeRole(cfg.Mesh.Role)
	nickname := cfg.Mesh.Nickname
	cfgMu.RUnlock()
	if role != mesh.RoleOwner && role != mesh.RoleAdmin {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "只有老板或管理员能发团队通知"})
		return
	}
	var req struct {
		Text       string   `json:"text"`
		Recipients []string `json:"recipients"` // 空 = 所有已连接设备
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" || len([]rune(text)) > teamMessageMaxRunes {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "消息需为 1-2000 个字符"})
		return
	}
	priv, err := loadMeshKey()
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	card, err := ownMeshCard()
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if nickname == "" {
		nickname = card.NodeID
	}
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	m := TeamMessage{
		ID: hex.EncodeToString(raw), FromNode: card.NodeID, FromAgent: card.AgentID,
		FromNickname: nickname, FromRole: role, FromFingerprint: card.Fingerprint(),
		Text: text, SentAt: time.Now().Unix(),
	}
	if err := signTeamMessage(priv, &m); err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	body, _ := json.Marshal(&m)

	want := map[string]bool{}
	for _, fp := range req.Recipients {
		want[fp] = true
	}
	peers := meshDiscoveryPeers()
	recipients := make([]mesh.Peer, 0, len(peers))
	for _, p := range peers {
		if !p.Trusted || p.Fingerprint == card.Fingerprint() {
			continue
		}
		if len(want) > 0 && !want[p.Fingerprint] {
			continue
		}
		if len(recipients) >= teamNotifyMaxPeers {
			break
		}
		recipients = append(recipients, p)
	}
	if len(recipients) == 0 {
		kernel.WriteJSON(w, map[string]interface{}{"ok": false, "delivered": 0, "failed": 0, "message": "没有已连接的设备；先让对方信任并连接"})
		return
	}

	type result struct {
		fp  string
		err error
	}
	results := make(chan result, len(recipients))
	for _, p := range recipients {
		p := p
		go func() {
			err := meshDiscoverySendTeam(p.Addr, body)
			results <- result{fp: p.Fingerprint, err: err}
		}()
	}
	delivered, failed := 0, 0
	errs := []string{}
	for i := 0; i < len(recipients); i++ {
		r := <-results
		if r.err == nil {
			delivered++
		} else {
			failed++
			if len(errs) < 4 {
				errs = append(errs, r.fp+": "+r.err.Error())
			}
		}
	}
	auditLog("TEAM_NOTIFY_SEND", userFromRequestSafe(r), "id="+m.ID+" delivered="+strconv.Itoa(delivered)+" failed="+strconv.Itoa(failed))
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": delivered > 0, "id": m.ID, "delivered": delivered, "failed": failed, "errors": errs,
	})
}

// teamUDPHandler 把发现器收到的 TSG-TEAM/1 原始 JSON 交给准入层。
func teamUDPHandler(payload []byte, _ net.Addr) {
	var m TeamMessage
	if err := json.Unmarshal(payload, &m); err != nil {
		logMsg("[TEAM] 收到非法团队消息: " + err.Error())
		return
	}
	if err := teamAcceptMessage(m); err != nil {
		logMsg("[TEAM] 拒收团队消息: " + err.Error())
	}
}
