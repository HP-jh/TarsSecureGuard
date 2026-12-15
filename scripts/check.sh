#!/usr/bin/env bash
# scripts/check.sh —— 提交门禁一条命令。
#
# 跑完 19 项检查：gofmt -s、go vet、零依赖、代码标准、配置发布快照、
# 配置无锁读台账、路由索引、接口文档、前端事件、杀软误报面、根包结构账本、
# 全量测试、测试顺序无关、六目标交叉编译、事实表新鲜、规范回归、攻击回归（可选）、
# 模块独立编译（build + 测试编译 + pkg 依赖边界）、WAF 扫描基准不退化（scripts/check-bench.sh）；
# 最后给工作区提示。任何一项 FAIL 立即退出非零，CI 与本地共用同一份执行体。
#
# 用法：bash scripts/check.sh [--fast] [--attacks]
#   --fast     跳过交叉编译、顺序测试与 WAF 基准（本地迭代用，提交前不要用）
#   --attacks  额外跑攻击回归集（要起实例、占 18889 端口；发版前必跑）

set -uo pipefail

GO="${GO:-go}"
if [ -x /opt/go/bin/go ]; then GO=/opt/go/bin/go; fi
GOFMT="$(dirname "$GO")/gofmt"
if [ ! -x "$GOFMT" ]; then GOFMT=gofmt; fi

FAST=0
ATTACKS=0
for arg in "$@"; do
  case "$arg" in
    --fast) FAST=1 ;;
    --attacks) ATTACKS=1 ;;
  esac
done

failed=0
ok()   { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; failed=1; }

echo "== TSG check =="

# 1) 格式
if [ -z "$("$GOFMT" -s -l . 2>/dev/null)" ]; then ok "gofmt -s"; else bad "gofmt -s（上面列出的文件需要格式化）"; fi

# 2) 静态检查
if "$GO" vet ./... >/tmp/tsg_vet.log 2>&1; then ok "go vet ./..."; else bad "go vet ./..."; cat /tmp/tsg_vet.log | head -20; fi

# 3) 零依赖守门
if [ ! -s go.sum ]; then ok "go.sum 为空（零第三方依赖）"; else bad "go.sum 非空，依赖红线被破"; fi

# 3.5) 代码标准：命名/响应/日志/注释，ERROR 级必须清零
if python3 scripts/style-check.py --strict >/tmp/tsg_style.log 2>&1; then
  ok "style-check 无 ERROR 级违规"
else
  bad "style-check 有 ERROR 级违规"
  grep -E 'FAIL' /tmp/tsg_style.log | head -8
fi

# 3.55) 配置写入必须发布快照（v5.5.77，ADR-0013）：改了 cfg 不发布 = 改了不生效，
# 这种 bug 不报错、不写日志，只能靠门禁兜。
if python3 scripts/check-cfg-publish.py >/tmp/tsg_cfgpublish.log 2>&1; then
  ok "配置写入点全部发布快照（cfg-publish 0 违规）"
else
  bad "存在改了 cfg 但没发布快照的函数"
  head -12 /tmp/tsg_cfgpublish.log
fi

# 3.56) 读 cfg 的持锁台账不许悄悄变差（v5.5.78）：无锁读清单见 docs/CFG_READ_AUDIT.md，
# 清一个划掉一个；新增无锁读直接失败，防止边清边加。
if python3 scripts/gen-cfg-read-audit.py --check >/tmp/tsg_cfgread.log 2>&1; then
  ok "$(grep -o '无锁读 [0-9]* 个（基线 [0-9]*）' /tmp/tsg_cfgread.log | head -1) 无新增"
else
  bad "新增了无锁读 cfg 的函数"
  head -12 /tmp/tsg_cfgread.log
fi

# 3.6) 路由索引与代码一致（v5.5.63）：文档里的接口必须真的注册过
if python3 scripts/gen-route-index.py --check >/tmp/tsg_routes.log 2>&1; then
  ok "路由索引与 routes.go 一致（$(grep -c '^| `/' docs/API_ROUTES.md 2>/dev/null || echo 0) 条）"
else
  bad "路由索引漂移"; head -3 /tmp/tsg_routes.log
fi

# 3.7) 叙述文档不许写幽灵接口（v5.5.65）：api-reference.md 与 172 条路由互为标尺。
#      门禁自己先跑自测，避免"检查脚本坏了但一直 PASS"。
if python3 scripts/check-api-docs.py --self-test >/tmp/tsg_apidoc_self.log 2>&1; then
  if python3 scripts/check-api-docs.py >/tmp/tsg_apidoc.log 2>&1; then
    ok "$(grep -o '接口文档：.*' /tmp/tsg_apidoc.log | head -1)"
  else
    bad "接口文档校验失败"; head -8 /tmp/tsg_apidoc.log
  fi
else
  bad "check-api-docs 自测失败（门禁本身不可信）"; cat /tmp/tsg_apidoc_self.log
fi

# 3.8) 前端事件不许回到内联写法（v5.5.67）：内联事件意味着数据被拼进属性里的 JS 字符串，
#      HTML 转义只挡第一层，单引号能闭合逃逸（"有 escHtml 却仍能注入"的根因）。
#      门禁自己先自测，再校验真实页面：零内联事件、动作名有实现、动态实参过 escHtml。
if python3 scripts/check-html-events.py --self-test >/tmp/tsg_html_self.log 2>&1; then
  if python3 scripts/check-html-events.py >/tmp/tsg_html.log 2>&1; then
    ok "$(grep -o '前端事件门禁：.*' /tmp/tsg_html.log | head -1)"
  else
    bad "前端事件门禁失败"; head -8 /tmp/tsg_html.log
  fi
else
  bad "check-html-events 自测失败（门禁本身不可信）"; cat /tmp/tsg_html_self.log
fi

# 3.85) 杀软误报面不许回潮（v5.5.82）：v4.7.0 的兼容层用 PowerShell 改 Defender 排除，
#       「无签名 + 隐藏窗口 + 改安全设置」这组是卡巴斯基判 HEUR:Trojan 的直接原因。
#       门禁先自测规则有效，再扫真实源码。
if python3 scripts/check-av-heuristics.py --self-test >/tmp/tsg_av_self.log 2>&1; then
  if python3 scripts/check-av-heuristics.py >/tmp/tsg_av.log 2>&1; then
    ok "$(grep -o '杀软误报面：.*' /tmp/tsg_av.log | head -1)"
  else
    bad "杀软误报面门禁失败"; head -10 /tmp/tsg_av.log
  fi
else
  bad "check-av-heuristics 自测失败（门禁本身不可信）"; cat /tmp/tsg_av_self.log
fi

# 3.9) 根包结构账本不许悄悄过期（v5.5.69）：根包要按三层拆（见 ADR-0012），拆之前先立账。
#      只校验结构性三项——文件数 / 顶层 var 数 / init() 数。行数只记录不校验：
#      根包每天都在长行数，拿行数当红线只会逼人去改基线。
if python3 scripts/gen-layer-map.py --check >/tmp/tsg_layer.log 2>&1; then
  ok "$(grep -o '根包账本与代码一致.*' /tmp/tsg_layer.log | head -1)"
else
  bad "根包结构账本过期"; head -6 /tmp/tsg_layer.log
fi

# 4) 全量测试
if "$GO" test -count=1 ./... >/tmp/tsg_test.log 2>&1; then
  ok "go test ./...（含 pkg/ 子包）"
else
  bad "go test"; grep -E "^--- FAIL|^FAIL" /tmp/tsg_test.log | head -10
fi

# 4.5) 顺序无关性（v5.5.63）：根包测试换随机顺序再跑一遍。
# 这一条是为了挡住"单跑过、整包跑就红"的顺序依赖（v5.5.61 的工具白名单缓存就是一例）。
if [ "$FAST" -eq 1 ]; then
  echo "  SKIP  测试顺序无关性（--fast）"
elif "$GO" test -count=1 -shuffle=on . >/tmp/tsg_shuffle.log 2>&1; then
  ok "根包测试顺序无关（-shuffle=on）"
else
  bad "根包测试存在顺序依赖"; grep -E "^--- FAIL|^FAIL|shuffle seed" /tmp/tsg_shuffle.log | head -8
fi

# 5) 交叉编译（六目标）
if [ "$FAST" -eq 1 ]; then
  echo "  SKIP  交叉编译（--fast）"
else
  cross_fail=""
  for t in "linux amd64" "linux arm64" "windows amd64" "darwin amd64" "darwin arm64" "android arm64"; do
    set -- $t
    if ! out=$(GOOS=$1 GOARCH=$2 CGO_ENABLED=0 "$GO" build ./... 2>&1); then
      cross_fail="$cross_fail $1/$2"
      echo "$out" | head -3
    fi
  done
  if [ -z "$cross_fail" ]; then ok "六目标交叉编译"; else bad "交叉编译:$cross_fail"; fi
fi

# 6) 规范门禁：事实表必须与工作树一致，债务计数只减不增
if bash scripts/spec-facts.sh --print >/tmp/tsg_facts.md 2>/tmp/tsg_facts.err && \
   diff -q /tmp/tsg_facts.md docs/spec/_facts.md >/dev/null 2>&1; then
  ok "docs/spec/_facts.md 与工作树一致"
else
  bad "事实表过期：先跑 bash scripts/spec-facts.sh 并提交"
  head -5 /tmp/tsg_facts.err 2>/dev/null
fi
if python3 scripts/spec-check.py --baseline scripts/spec-baseline.txt >/tmp/tsg_spec.log 2>&1; then
  ok "spec-check 无回归"
else
  bad "spec-check 超基线"
  grep -E 'FAIL' /tmp/tsg_spec.log | head -8
fi

# 6.5) 攻击回归集（可选）：起干净实例跑静态断言，XFAIL 不算失败
if [ "$ATTACKS" -eq 1 ]; then
  if bash tests/attacks/suite.sh >/tmp/tsg_attacks.log 2>&1; then
    ok "攻击回归集（PASS=$(awk -F'PASS=' '/== 结果 ==/{split($2,a," ");print a[1]}' /tmp/tsg_attacks.log)）"
  else
    bad "攻击回归集有 FAIL/XPASS：见 /tmp/tsg_attacks.log"
    grep -E 'FAIL|XPASS' /tmp/tsg_attacks.log | head -8
  fi
else
  echo "  SKIP  攻击回归集（加 --attacks 启用）"
fi

# 6.6) 模块独立编译：每个 internal/pkg 包都能单独 build + 单独编译测试，
#      且 pkg -> internal 依赖不越白名单（契约见 docs/BUILD.md）
if bash scripts/check-modules.sh >/tmp/tsg_modules.log 2>&1; then
  ok "$(grep -oE '[0-9]+ 个模块可独立编译' /tmp/tsg_modules.log | head -1)"
else
  bad "模块独立编译：见 /tmp/tsg_modules.log"
  grep -E 'FAIL' /tmp/tsg_modules.log | head -8
fi

# 6.7) WAF / 字段扫描基准不退化（N6）：ns/op 按同进程标尺归一化后比基线，
#      上涨 >10% 报红；首轮超阈值自动复测合并样本，单轮环境抖动不误红。
if [ "$FAST" -eq 1 ]; then
  echo "  SKIP  WAF 扫描基准（--fast）"
elif bash scripts/check-bench.sh >/tmp/tsg_bench.log 2>&1; then
  ok "WAF 扫描基准不退化（$(grep -c '^PASS ' /tmp/tsg_bench.log) 项）"
else
  bad "WAF 扫描基准退化：见 /tmp/tsg_bench.log"
  grep -E '^FAIL|NOTE' /tmp/tsg_bench.log | head -8
fi

# 7) 工作区干净（防止漏提交）。
#    v5.5.84：不是 git 仓库时必须 SKIP。此前 `git status` 在非仓库目录返回空，
#    条件不成立 → 误报 "PASS 工作区干净"，等于把"没检查"说成"检查通过"。
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  printf '  \033[33mSKIP\033[0m  工作区检查（当前目录不是 git 仓库）\n'
elif [ -n "$(git status --porcelain | grep -v 'state/tier1-cache.json')" ]; then
  printf '  \033[33mNOTE\033[0m  工作区有未提交改动\n'
else
  ok "工作区干净"
fi

echo "== 结果 =="
if [ "$failed" -eq 0 ]; then echo "ALL PASS"; exit 0; else echo "HAS FAILURE"; exit 1; fi
