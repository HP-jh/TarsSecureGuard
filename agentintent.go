package main

// agentintent.go —— R5：意图声明 + 能力令牌（capability token）。
//
// 要解决的问题：智能体调受限 shell 时，"凭什么可以调这条命令"没有记录。
// 只有角色不够——同一个 agent 角色既能读知识，也能写知识，事后审计只能说
// "agent 调了 kb.add"，说不出"为了什么、什么时候被批准的"。
//
// 两段式：
//  1. 意图声明（intent）：调用方先声明"我要用这条命令做什么"，必填、可读、
//     进审计。没声明就没有下一步。
//  2. 能力令牌（cap_token）：网关按角色信任级签发，绑定 用户+角色+命令+意图，
//     短时有效（5 分钟），有使用次数上限，登记在内存表里可随时吊销。
//
// 安全边界（照控制平面模式：agent 提案、控制平面裁决、能力显式授予）：
//   - 令牌用进程内随机密钥 HMAC 签名，重启即失效（宁可贵一点，不留长期凭证）；
//   - 令牌只解决"授权"，不解决"执行"：shell 六层闸门仍然逐层判定；
//   - 吊销是即时生效的：verify 每次查表，不缓存"已验证"结果。

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

const (
	capTTL       = 5 * time.Minute
	capIntentMax = 200
	// 使用次数按信任级给：只读可以多调，写与特权必须少而准。
	capUsesObserve    = 60
	capUsesWrite      = 10
	capUsesPrivileged = 3
	capMaxRecords     = 4096 // 内存表上限，超出先清过期再拒签
)

var (
	capMu   sync.Mutex
	capRecs = map[string]*capRec{}
	capKey  []byte
)

// capRec 是一条已签发令牌的登记项。吊销标记就长在这里。
type capRec struct {
	JTI     string    `json:"jti"`
	User    string    `json:"user"`
	Role    string    `json:"role"`
	Cmd     string    `json:"cmd"`
	Intent  string    `json:"intent"`
	Exp     time.Time `json:"exp"`
	MaxUses int       `json:"max_uses"`
	Uses    int       `json:"uses"`
	Revoked bool      `json:"revoked"`
}

type capPayload struct {
	JTI string `json:"jti"`
	U   string `json:"u"`
	R   string `json:"r"`
	C   string `json:"c"`
	I   string `json:"i"`
	E   int64  `json:"e"`
}

func initCapKey() {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		// 随机源不可用就不签发任何令牌（fail-closed），不能退化成固定密钥。
		capKey = nil
		return
	}
	capKey = k
}

// capEnabled 报告令牌机制是否可用。
func capEnabled() bool { return len(capKey) == 32 }

// capSign 对 payload 的规范字节做 HMAC-SHA256。
func capSign(b []byte) string {
	m := hmac.New(sha256.New, capKey)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

// capIssue 签发令牌。授权判定复用 shell.AuthorizeFor，不另立标准。
func capIssue(user, role, cmd, intent string) (token, jti string, ttlSec int, err error) {
	if !capEnabled() {
		return "", "", 0, errors.New("能力令牌不可用（随机源初始化失败）")
	}
	intent = strings.TrimSpace(intent)
	if intent == "" {
		return "", "", 0, errors.New("缺少意图声明")
	}
	if len(intent) > capIntentMax {
		return "", "", 0, fmt.Errorf("意图声明最长 %d 字节", capIntentMax)
	}
	if agentShell == nil {
		return "", "", 0, errors.New("智能体 shell 未就绪")
	}
	rt, ct, ok := agentShell.AuthorizeFor(role, cmd)
	if !ok {
		return "", "", 0, fmt.Errorf("角色 %s（%s）无权申请命令 %s（需要 %s 信任级）", user, rt, cmd, ct)
	}

	uses := capUsesObserve
	switch ct {
	case shell.TrustWrite:
		uses = capUsesWrite
	case shell.TrustPrivileged:
		uses = capUsesPrivileged
	}

	// jti 用 16 字节随机（128 位），不依赖计数器，避免可预测。
	jb := make([]byte, 16)
	if _, err := rand.Read(jb); err != nil {
		return "", "", 0, errors.New("随机源不可用")
	}
	jti = hex.EncodeToString(jb)
	rec := &capRec{
		JTI: jti, User: user, Role: role, Cmd: cmd, Intent: intent,
		Exp: time.Now().Add(capTTL), MaxUses: uses,
	}

	payload := capPayload{JTI: jti, U: user, R: role, C: cmd, I: intent, E: rec.Exp.Unix()}
	pb, _ := json.Marshal(payload)
	p64 := base64.RawURLEncoding.EncodeToString(pb)
	token = p64 + "." + capSign(pb)

	capMu.Lock()
	defer capMu.Unlock()
	if len(capRecs) >= capMaxRecords {
		capSweepLocked()
		if len(capRecs) >= capMaxRecords {
			return "", "", 0, errors.New("令牌表已满，请稍后重试或吊销旧令牌")
		}
	}
	capRecs[jti] = rec
	return token, jti, int(capTTL.Seconds()), nil
}

// capVerify 校验令牌并把使用计数 +1。任何一项不满足都返回具体原因。
func capVerify(token, user, role, cmd, intent string) error {
	if !capEnabled() {
		return errors.New("能力令牌不可用")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("令牌格式非法")
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("令牌载荷损坏")
	}
	// 先验签，再解析内容——签名不对就不看里面的字段。
	if subtle.ConstantTimeCompare([]byte(capSign(pb)), []byte(parts[1])) != 1 {
		return errors.New("令牌签名校验失败")
	}
	var p capPayload
	if err := json.Unmarshal(pb, &p); err != nil {
		return errors.New("令牌载荷无法解析")
	}

	capMu.Lock()
	defer capMu.Unlock()
	rec, ok := capRecs[p.JTI]
	if !ok {
		return errors.New("令牌未登记（可能已过期或被清理）")
	}
	if rec.Revoked {
		return errors.New("令牌已被吊销")
	}
	if time.Now().After(rec.Exp) {
		capDeleteLocked(p.JTI)
		return errors.New("令牌已过期")
	}
	if rec.User != user || rec.Cmd != cmd || rec.Intent != strings.TrimSpace(intent) {
		return errors.New("令牌与本次调用不匹配（用户/命令/意图必须一致）")
	}
	if rec.Role != role {
		return errors.New("令牌签发角色与当前角色不一致")
	}
	if rec.Uses >= rec.MaxUses {
		return fmt.Errorf("令牌使用次数已达上限（%d）", rec.MaxUses)
	}
	rec.Uses++
	return nil
}

// capRevokeJTI 吊销单条令牌。返回是否命中。
func capRevokeJTI(jti string) bool {
	capMu.Lock()
	defer capMu.Unlock()
	rec, ok := capRecs[jti]
	if !ok {
		return false
	}
	rec.Revoked = true
	return true
}

// capRevokeUser 吊销某调用方的全部令牌，返回吊销条数。
func capRevokeUser(user string) int {
	capMu.Lock()
	defer capMu.Unlock()
	n := 0
	for _, rec := range capRecs {
		if rec.User == user && !rec.Revoked {
			rec.Revoked = true
			n++
		}
	}
	return n
}

// capRevokeAll 吊销全部令牌，返回吊销条数。
func capRevokeAll() int {
	capMu.Lock()
	defer capMu.Unlock()
	n := 0
	for _, rec := range capRecs {
		if !rec.Revoked {
			rec.Revoked = true
			n++
		}
	}
	return n
}

func capDeleteLocked(jti string) { delete(capRecs, jti) }

// capSweepLocked 清理过期与已吊销的记录（调用方持锁）。
func capSweepLocked() {
	now := time.Now()
	for jti, rec := range capRecs {
		if now.After(rec.Exp) || rec.Revoked {
			delete(capRecs, jti)
		}
	}
}

// capList 返回未过期令牌的只读视图（供管理面展示，不含令牌原文）。
func capList() []map[string]interface{} {
	capMu.Lock()
	capSweepLocked()
	recs := make([]*capRec, 0, len(capRecs))
	for _, r := range capRecs {
		cp := *r
		recs = append(recs, &cp)
	}
	capMu.Unlock()

	sort.Slice(recs, func(i, j int) bool { return recs[i].Exp.After(recs[j].Exp) })
	out := make([]map[string]interface{}, 0, len(recs))
	for _, r := range recs {
		out = append(out, map[string]interface{}{
			"jti": r.JTI, "user": r.User, "role": r.Role, "cmd": r.Cmd,
			"intent": r.Intent, "expires_at": r.Exp.Format(time.RFC3339),
			"uses": r.Uses, "max_uses": r.MaxUses, "revoked": r.Revoked,
		})
	}
	return out
}

// 进程启动即生成令牌密钥（不落盘、不配置，重启即失效）。
func init() { initCapKey() }
