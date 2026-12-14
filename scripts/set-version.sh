#!/usr/bin/env bash
# set-version.sh —— 一个版本号，改到所有该改的地方（v5.5.62）
#
# 为什么需要它：版本串散在 20+ 个文件里（Go 常量、Cargo.toml、tauri.conf.json、
# 前端页脚、以及一批断言当前版本的单测）。漏一处，version_lock_test 会红；
# 改多了，会把 CHANGELOG 和文档里的历史版本号一起改写掉。
#
# 规则：
#   - 只改进代码与构建配置：*.go / *.toml / *.json / frontend/*.html / README 的版本行
#   - 绝不改 CHANGELOG.md 与 docs/（那是历史记录，改了就是说谎）
#   - 改完打印"文档里仍提到旧版本"的文件，供人工决定要不要补一条新记录
#
# 用法：bash scripts/set-version.sh 5.5.62
set -euo pipefail

NEW="${1:-}"
if [ -z "$NEW" ]; then
  echo "用法：bash scripts/set-version.sh <新版本号>  例：5.5.62" >&2
  exit 2
fi
if ! printf '%s' "$NEW" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "版本号格式应为 X.Y.Z：$NEW" >&2
  exit 2
fi

cd "$(dirname "$0")/.."

OLD=$(sed -n 's/^var version = "\([0-9.]*\)".*/\1/p' runtime_globals.go | head -1)
if [ -z "$OLD" ]; then
  echo "读不到 runtime_globals.go 里的当前版本，拒绝盲改" >&2
  exit 1
fi
if [ "$OLD" = "$NEW" ]; then
  echo "当前已经是 $NEW，无改动"
  exit 0
fi

echo "版本：$OLD → $NEW"

# 1) 代码与构建配置（这些必须一致，否则运行时报错版本对不上）
# 云端交付副本常常没有 .git（git grep 会直接失败），这里保留 git 路径，另加 find 回退。
collect_code_hits() {
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git grep -l --fixed-strings "$OLD" -- \
      '*.go' '*.toml' '*.json' 'frontend/*.html' 'README.md' 2>/dev/null || true
  else
    while IFS= read -r -d '' f; do
      grep -qF -- "$OLD" "$f" && printf '%s\n' "$f"
    done < <(find . -type f \( -name '*.go' -o -name '*.toml' -o -name '*.json' \
      -o -path './frontend/*.html' -o -name 'README.md' \) \
      ! -path './docs/*' ! -name 'CHANGELOG.md' -print0)
  fi
}
mapfile -t CODE_FILES < <(collect_code_hits)

changed=0
for f in "${CODE_FILES[@]:-}"; do
  [ -z "$f" ] && continue
  case "$f" in
    CHANGELOG.md|docs/*) continue ;;
  esac
  # macOS / GNU sed 兼容：先写临时文件再 mv
  sed "s/$OLD/$NEW/g" "$f" > "$f.tmp" && mv "$f.tmp" "$f"
  changed=$((changed + 1))
done
echo "已改 $changed 个代码/配置文件"

# 2) 文档里的旧版本只做提示，不改（历史记录不能改写）
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  DOC_HITS=$(git grep -l --fixed-strings "$OLD" -- 'CHANGELOG.md' 'docs/*' 2>/dev/null || true)
else
  DOC_HITS=""
  while IFS= read -r -d '' f; do
    grep -qF -- "$OLD" "$f" && DOC_HITS="${DOC_HITS}${f}"$'\n'
  done < <(find . -type f \( -path './docs/*' -o -name 'CHANGELOG.md' \) -print0)
fi
if [ -n "$DOC_HITS" ]; then
  echo "提示：以下文档仍记录旧版本 $OLD（属历史，不自动改）："
  printf '  %s\n' $DOC_HITS
fi

# 3) 自检：代码侧不应再有旧版本残留
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  LEFT=$(git grep -n --fixed-strings "$OLD" -- '*.go' '*.toml' '*.json' 'frontend/*.html' 2>/dev/null || true)
else
  LEFT=""
  while IFS= read -r -d '' f; do
    hits=$(grep -nF -- "$OLD" "$f" || true)
    [ -n "$hits" ] && LEFT="${LEFT}${f}:${hits}"$'\n'
  done < <(find . -type f \( -name '*.go' -o -name '*.toml' -o -name '*.json' \
    -o -path './frontend/*.html' \) ! -path './docs/*' -print0)
fi
if [ -n "$LEFT" ]; then
  echo "仍有代码文件残留 $OLD：" >&2
  printf '%s\n' "$LEFT" >&2
  exit 1
fi
echo "完成：代码侧版本已统一为 $NEW"
