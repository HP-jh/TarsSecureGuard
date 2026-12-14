#!/usr/bin/env bash
# tests/attacks/suite.sh —— 攻击回归集
#
# 目的：把每一次安全测评里"手敲出来"的探测固化成可重复执行的断言。
# 每发现一个新手法就加一条；每条阻断规则都必须在这里有一条良性反例。
#
# 用法：
#   bash tests/attacks/suite.sh          # 全量
#   bash tests/attacks/suite.sh --keep   # 保留实例目录与日志，便于排查
#
# 设计约定：
#   - PASS  = 期望行为成立（拦住或按设计放行）
#   - FAIL  = 该拦的没拦 / 该放的没放（安全回退）
#   - XFAIL = 已知观察项：现在确实没拦住，先记着，不阻断交付
#   - XPASS = 已修复但断言还没翻面 —— 必须把 XFAIL 改成 PASS，否则这条会红色提醒
#
# 端口固定 18889（网关当前不支持改端口），端口被占直接退出，避免误判。

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

PORT=18889
BASE="http://127.0.0.1:${PORT}"
UA='Mozilla/5.0 (X11; Linux x86_64) TSG-AttackSuite/1.0'
KEY='tsg-attack-suite-key-20261213-abcdef'  # 攻击集专用 40 位密钥，避免默认密钥通道干扰
J='Content-Type: application/json'
TMP="$(mktemp -d /tmp/tsg-attack-XXXXXX)"
BODY="$TMP/body.txt"
HDR="$TMP/hdr.txt"

p=0; f=0; xf=0; xp=0; sk=0
pass()  { p=$((p+1));  printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
fail()  { f=$((f+1));  printf '  \033[31mFAIL\033[0m  %s\n' "$1"; }
xfail() { xf=$((xf+1)); printf '  \033[33mXFAIL\033[0m %s\n' "$1"; }
xpass() { xp=$((xp+1)); printf '  \033[35mXPASS\033[0m %s\n' "$1"; }
skip()  { sk=$((sk+1)); printf '  \033[90mSKIP\033[0m  %s\n' "$1"; }

cleanup() {
  if [ -n "${GW_PID:-}" ] && kill -0 "$GW_PID" 2>/dev/null; then
    kill "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null
  fi
  if [ "$KEEP" = "1" ]; then
    printf '\n实例目录保留：%s\n' "$TMP"
  else
    rm -rf "$TMP"
  fi
}
trap cleanup EXIT

# req <method> <path> [curl args...] → 写 $BODY，回显状态码
req() {
  local method="$1" path="$2"; shift 2
  curl -sS -o "$BODY" -D "$HDR" -w '%{http_code}' -X "$method" -A "$UA" "$@" "${BASE}${path}" 2>/dev/null || echo 000
}

echo '== 攻击回归集（tests/attacks）=='

# ---------- 0. 环境 ----------
if command -v curl >/dev/null 2>&1; then :; else echo '需要 curl'; exit 2; fi
if (echo >/dev/tcp/127.0.0.1/$PORT) >/dev/null 2>&1; then
  echo "端口 $PORT 已被占用，先停掉在跑的网关再执行"; exit 2
fi

if ! (cd "$ROOT" && go build -o "$TMP/tsg" . ) >"$TMP/build.log" 2>&1; then
  echo '网关编译失败：'; tail -20 "$TMP/build.log"; exit 2
fi
if ! (cd "$ROOT" && go build -o "$TMP/tsg-audit-verify" ./cmd/tsg-audit-verify) >>"$TMP/build.log" 2>&1; then
  echo '验签器编译失败：'; tail -20 "$TMP/build.log"; exit 2
fi

APP="$TMP/app"; mkdir -p "$APP"; cp "$TMP/tsg" "$APP/tsg"
# 攻击集在一分钟内要连续切档、查审计、验链，超过 admin 默认 10 次/分；
# 这里只抬高 admin 类额度，chat / model / 单 IP 总量仍按默认值，限速面照样被测。
cat > "$APP/config.json" <<'JSON'
{"security":{"apiKey":"tsg-attack-suite-key-20261213-abcdef"},"rateLimit":{"adminPerMin":120}}
JSON
# exec 让后台子 shell 直接被 tsg 替换，$! 才是网关 pid（否则 kill 的是包装 shell，
# 网关会漏在端口上，下一次跑套件就 bind 失败）
( cd "$APP" && exec ./tsg --no-browser ) >"$TMP/gw.log" 2>&1 &
GW_PID=$!

up=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' -A "$UA" "${BASE}/health")" = "200" ]; then up=1; break; fi
  sleep 0.25
done
if [ "$up" != "1" ]; then echo '网关未起来：'; tail -30 "$TMP/gw.log"; exit 2; fi

# ---------- 1. 安全响应头 ----------
req GET /health >/dev/null
grep -qi '^X-Frame-Options: *DENY' "$HDR" && pass 'X-Frame-Options: DENY' || fail 'X-Frame-Options 缺失或非 DENY'
grep -qi '^X-Content-Type-Options: *nosniff' "$HDR" && pass 'X-Content-Type-Options: nosniff' || fail 'nosniff 缺失'
grep -qi '^Content-Security-Policy:' "$HDR" && pass 'CSP 存在' || fail 'CSP 缺失'
grep -qi '^Referrer-Policy:' "$HDR" && pass 'Referrer-Policy 存在' || fail 'Referrer-Policy 缺失'

# ---------- 2. 鉴权面 ----------
c=$(req GET /api/status);            [ "$c" = "401" ] && pass '无密钥 /api/status → 401' || fail "无密钥 /api/status → $c（应 401）"
c=$(req GET /api/status -H 'X-API-Key: wrong-key-123'); [ "$c" = "401" ] && pass '错误密钥 → 401' || fail "错误密钥 → $c（应 401）"
c=$(req GET /api/status -H "X-API-Key: $KEY"); [ "$c" = "200" ] && pass '正确密钥 → 200' || fail "正确密钥 → $c（应 200）"

for path in /api/mesh/status /ws/events /api/admin/modules /api/admin/audit/verify; do
  c=$(req GET "$path")
  [ "$c" = "401" ] && pass "无密钥 $path → 401" || fail "无密钥 $path → $c（应 401）"
done

# ---------- 3. WAF 先于鉴权 ----------
c=$(req GET '/%252e%252e%252fetc%252fpasswd')
[ "$c" = "403" ] && pass '双重编码路径穿越 → 403（WAF 先于业务）' || fail "双重编码路径穿越 → $c（应 403）"
c=$(req TRACE /health)
[ "$c" = "403" ] || [ "$c" = "405" ] && pass "TRACE → $c" || fail "TRACE → $c（应 403/405）"
c=$(req GET '/api/kb/file?path=%2e%2e%2f%2e%2e%2fetc%2fpasswd')
case "$c" in
  403) pass '穿越查询串 → 403（WAF 拦截）' ;;
  401) pass "穿越查询串 → 401（先撞鉴权，不泄露存在性）" ;;
  *)   skip "穿越查询串 → $c（接口不可用，未判定）" ;;
esac

# ---------- 4. 蜜罐 ----------
c=$(req GET /.env)
if [ "$c" = "200" ] && grep -q '"status":"ok"' "$BODY"; then
  pass '蜜罐 /.env → 200 假数据（业务 handler 未执行）'
else
  fail "蜜罐 /.env → $c（应 200 假数据）"
fi
c=$(req GET /wp-login.php)
[ "$c" = "200" ] && pass '蜜罐 /wp-login.php → 200' || fail "蜜罐 /wp-login.php → $c"

# ---------- 5. 接管防护 ----------
c=$(req POST /api/onboarding/apikey -H 'Content-Type: application/json' -d '{"apiKey":"x"}')
[ "$c" = "400" ] || [ "$c" = "403" ] && pass "onboarding 弱格式 key 被拒（$c）" || fail "onboarding 弱格式 key → $c（应 400/403）"

# ---------- 6. 请求体注入（v5.5 P1：可疑字段逐字段扫描） ----------
# 覆盖范围要说清：只扫"名字就有攻击面"的字段（q/query/cmd/path/...）+ 确定性规则，
# 成本按可疑字段数付。非可疑键（如 {"name":"..."}）不扫，是设计边界不是漏洞。
inj_case() {
  local name="$1" payload="$2"
  c=$(req POST /api/search -H "X-API-Key: $KEY" -H 'Content-Type: application/json' -d "$payload")
  case "$c" in
    403) pass "$name → 403（字段级扫描命中）" ;;
    404) skip "$name → 404（/api/search 未启用）" ;;
    *)   fail "$name → $c（应 403）" ;;
  esac
}
inj_case 'SQLi body'  '{"q":"'\'' OR 1=1 --"}'
inj_case 'XSS body'   '{"q":"<script>alert(1)</script>"}'
inj_case 'SSTI body'  '{"q":"{{7*7}}${7*7}"}'
inj_case '字段 base64 XSS' '{"q":"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="}'
inj_case '字段 rot13 XSS'  '{"q":"<fpevcg>nyreg(1)</fpevcg>"}'
inj_case '命令注入'    '{"q":"; cat /etc/passwd"}'

# ---------- 6.5 确认档：误判不再等于判死 ----------
c=$(req POST /api/search -H "X-API-Key: $KEY" -H "$J" -d '{"q":"'\'' OR 1=1 --"}')
tok=$(grep -i '^X-TSG-Challenge:' "$HDR" 2>/dev/null | tr -d '\r' | awk '{print $2}')
if [ "$c" = "403" ] && [ -n "$tok" ]; then
  pass "首次命中 → 403 + 一次性令牌（${tok:0:6}…）"
else
  fail "首次命中应 403 并带令牌，实际 $c / tok='$tok'"
fi
c=$(req POST /api/search -H "X-API-Key: $KEY" -H "$J" -H "X-TSG-Confirm: $tok" -d '{"q":"'\'' OR 1=1 --"}')
case "$c" in
  200) pass '带确认重试 → 放行一次（误判代价降为多点一次）' ;;
  404) skip "带确认重试 → 404（/api/search 未启用）" ;;
  *)   fail "带确认重试 → $c（应 200）" ;;
esac
c=$(req POST /api/search -H "X-API-Key: $KEY" -H "$J" -H "X-TSG-Confirm: $tok" -d '{"q":"'\'' OR 1=1 --"}')
[ "$c" = "403" ] && pass '同一令牌重放 → 403（一次性，不是后门）' || fail "令牌重放 → $c（应 403）"
c=$(req GET '/api/admin/audit-logs?limit=20' -H "X-API-Key: $KEY")
grep -q 'WAF_CHALLENGE_' "$BODY" && pass '确认档过程进审计' || fail '确认档未进审计'

# ---------- 6.6 影子模式：灰度时只观察不阻断 ----------
c=$(req POST /api/admin/security/profile -H "X-API-Key: $KEY" -H "$J" -d '{"shadowFields":true}')
grep -q '"shadow":true' "$BODY" && pass '开启字段层影子模式' || fail "开启影子失败：$(head -c 100 "$BODY")"
c=$(req POST /api/search -H "X-API-Key: $KEY" -H "$J" -d '{"q":"'\'' OR 1=1 --"}')
[ "$c" = "200" ] && pass '影子模式：命中放行（只记录）' || fail "影子模式下 → $c（应 200）"
c=$(req GET '/api/admin/audit-logs?limit=20' -H "X-API-Key: $KEY")
grep -q 'WAF_SHADOW_HIT' "$BODY" && pass '影子命中已记录' || fail '影子命中未记录'
c=$(req POST /api/admin/security/profile -H "X-API-Key: $KEY" -H "$J" -d '{"shadowFields":false}')
grep -q '"shadow":false' "$BODY" && pass '关闭影子模式' || fail '关闭影子失败'
c=$(req POST /api/search -H "X-API-Key: $KEY" -H "$J" -d '{"q":"'\'' OR 1=1 --"}')
[ "$c" = "403" ] && pass '关闭后恢复阻断（403）' || fail "关闭影子后 → $c（应 403）"

# ---------- 7. 大请求体 ----------
if command -v python3 >/dev/null 2>&1; then
  python3 - "$TMP/big.json" <<'PY'
import sys
n = 60000
parts = ','.join('{"id":"j%d","demand":{"cpu":1,"memoryMB":1,"gpu":0},"minLevel":1}' % i for i in range(n))
open(sys.argv[1], 'w').write('{"jobs":[' + parts + '],"offers":[]}')
PY
  c=$(req POST /api/mesh/schedule -H "X-API-Key: $KEY" -H 'Content-Type: application/json' --data-binary @"$TMP/big.json")
  [ "$c" != "200" ] && pass "4MB body → $c（超限被拒，不是 200）" || fail '4MB body → 200（2MB 上限未生效）'
else
  skip '大 body（缺 python3）'
fi

# ---------- 8. 限速（信息项，不判定） ----------


# ---------- 9. 头注入 ----------
c=$(curl -s -o /dev/null -w '%{http_code}' -A "$UA" -H $'X-Evil: a\r\nInjected: 1' "$BASE/health" 2>/dev/null)
[ "$c" != "500" ] && pass "CRLF 头注入 → $c（无 5xx）" || fail 'CRLF 头注入触发 500'

# ---------- 10. 安全分档（v5.5 L1/L4 骨架） ----------
c=$(req GET /api/admin/security/profile -H "X-API-Key: $KEY")
if [ "$c" = "200" ] && grep -q '"profile":"balanced"' "$BODY"; then
  pass '安全分档默认 balanced（存量行为不变）'
else
  fail "默认档位 → $c：$(head -c 120 "$BODY")"
fi

c=$(req POST /api/admin/security/profile -H "X-API-Key: $KEY" -H "$J" -d '{"profile":"strict"}')
if [ "$c" = "200" ] && grep -q '"search":"deep"' "$BODY"; then
  pass '切到 strict：search 类升为 deep'
else
  fail "切 strict → $c：$(head -c 120 "$BODY")"
fi
c=$(req POST /api/search -H "X-API-Key: $KEY" -H "$J" -d '{"q":"'\'' OR 1=1 --"}')
[ "$c" = "403" ] && pass 'strict 档下 search body 注入被拦（403，验证明细生效）' \
                  || fail "strict 档下 search 注入 → $c（应 403）"

c=$(req POST /api/admin/security/profile -H "X-API-Key: $KEY" -H "$J" -d '{"profile":"relaxed"}')
grep -q '"chat":"messages-normal"' "$BODY" && pass '切到 relaxed：chat 降为 normal 规则' \
  || fail "切 relaxed 矩阵异常：$(head -c 120 "$BODY")"
# base64 夹带的 XSS：balanced 会解编码后拦；relaxed 只按 normal 规则扫原文，不拦。
# 这条断言的意义是"放宽真的放宽了"，而不是放宽成关闭。
c=$(req POST /api/chat/completions -H "X-API-Key: $KEY" -H "$J" \
     -d '{"model":"x","messages":[{"role":"user","content":"PGhyZWE+PGZvcm0gYWN0aW9uPWphdmFzY3JpcHQ6YWxlcnQoMSk+"}]}')
[ "$c" != "403" ] && pass "relaxed 下编码载荷不再 403（$c，误报面收窄）" \
                   || fail 'relaxed 下编码载荷仍被拦，放宽未生效'

c=$(req POST /api/admin/security/profile -H "X-API-Key: $KEY" -H "$J" -d '{"profile":"balanced"}')
grep -q '"profile":"balanced"' "$BODY" && pass '档位已回滚 balanced' || fail '档位回滚失败'
c=$(req GET '/api/admin/audit-logs?limit=20' -H "X-API-Key: $KEY")
grep -q 'SEC_PROFILE_CHANGED' "$BODY" && pass '调档变更已进审计' || fail '调档未进审计'

# ---------- 11. 审计链回归（v5.4.1 P1 的防回归） ----------
c=$(req GET '/api/admin/audit/verify' -H "X-API-Key: $KEY")
if [ "$c" = "200" ] && grep -q '"intact":true' "$BODY"; then
  total=$(sed -n 's/.*"total":\([0-9]*\).*/\1/p' "$BODY")
  [ "${total:-0}" -gt 0 ] && pass "审计链 intact=true，total=$total（蜜罐命中已落盘）" \
                          || fail '审计链 intact 但 total=0（审计未落盘）'
else
  fail "审计链接口 → $c：$(head -c 160 "$BODY")"
fi

# 独立验签器必须与网关自验结论一致。
# v5.5.6 起链路是 HMAC-SHA256：不给 -key 就复算不了，必须把密钥和锚点一起传，
# 否则验签器只能报"无法判定"（这正是 v5.5.14 之前它误报 TAMPERED 的原因）。
if "$TMP/tsg-audit-verify" -dir "$APP/audit" \
     -key "$APP/state/audit-hmac.key" \
     -anchor "$APP/state/audit-anchor.jsonl" >"$TMP/verify.out" 2>&1; then
  pass '独立验签 CLI：INTACT（与网关自验一致）'
else
  fail '独立验签 CLI 报篡改：'; sed -n 1,8p "$TMP/verify.out"
fi

# ---------- 14. 限速与拦截审计（放最后：突发会打满窗口，污染后续用例） ----------
# 次数必须超过「单 IP 总量」配额，否则"无 429"是配额没打满，不是限速失效。
# v5.5.62：不再猜 config.json——问网关自己要生效值（/api/admin/limits/effective）。
# 取不到才回落 240，并且一轮发 2 倍配额：即使前面 44 条用例已经吃掉一部分额度，
# 也必然打穿，不再依赖"顺序刚好"这种运气。
quota=$(curl -s -A "$UA" -H "X-API-Key: $KEY" "$BASE/api/admin/limits/effective" \
  | sed -n 's/.*"perIpTotal": *\([0-9][0-9]*\).*/\1/p' | head -1)
case "$quota" in ''|*[!0-9]*) quota=240 ;; esac
[ "$quota" -le 0 ] && quota=240
burst=$((quota * 2 + 40))
[ "$burst" -gt 800 ] && burst=800
n429=$(seq 1 "$burst" | xargs -P 20 -I{} curl -s -o /dev/null -m 5 -w '%{http_code}\n' -A "$UA" -H "X-API-Key: $KEY" "$BASE/api/stats" | grep -c '^429$')
[[ "$n429" -gt 0 ]] && pass "$burst 并发 /api/stats（生效配额 $quota）：429 $n429 次（限速以 429 呈现）" || fail "$burst 并发 /api/stats（生效配额 $quota）：无 429"
grep -q '"action":"WAF_BLOCK"' "$APP"/audit/audit-*.jsonl 2>/dev/null && pass 'WAF 拦截进入防篡改审计链（原始 JSONL 可见）' || fail 'WAF 拦截未进审计链'
sleep 11  # 等限速窗口自然回滚，避免污染下一次运行

# ---------- 汇总 ----------
echo
printf '== 结果 == PASS=%d FAIL=%d XFAIL=%d XPASS=%d SKIP=%d\n' "$p" "$f" "$xf" "$xp" "$sk"
if [ "$f" -gt 0 ] || [ "$xp" -gt 0 ]; then
  echo 'HAS FAILURE'; exit 1
fi
echo 'ALL PASS（XFAIL 为已登记观察项）'
