#!/usr/bin/env bash
# scripts/check-repro.sh —— 可复现构建校验
#
# 做法：把同一份源码复制到两个不同路径，各构建一次，比较 SHA256。
#   - 对照组：不带 -trimpath（路径会写进二进制，两次应当不同）
#   - 实验组：-trimpath -buildvcs=false（两次必须逐字节一致）
#
# 对照组不同、实验组相同，才说明这套 flag 真的起作用；
# 实验组不同 = 有新的非确定性来源（时间戳、随机 map 顺序、生成代码），要查。
#
# 用法：bash scripts/check-repro.sh

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d /tmp/tsg-repro-XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

echo "== 可复现构建校验 =="

copy_tree() {
  local dst="$1"
  mkdir -p "$dst"
  ( cd "$ROOT" && tar \
      --exclude=./.git \
      --exclude=./dist \
      --exclude=./state \
      --exclude=./crownext/target \
      -cf - . ) | ( cd "$dst" && tar -xf - )
}

copy_tree "$TMP/a1"
copy_tree "$TMP/a2"
echo "  源码已复制到两个不同路径：$TMP/a1 与 $TMP/a2"

build() {
  local dir="$1" out="$2"; shift 2
  ( cd "$dir" && CGO_ENABLED=0 go build "$@" -ldflags "-s -w -X main.version=repro" -o "$out" . )
}

echo "  [对照组] 不带 -trimpath"
build "$TMP/a1" "$TMP/plain1" || { echo "FAIL 构建失败"; exit 1; }
build "$TMP/a2" "$TMP/plain2" || { echo "FAIL 构建失败"; exit 1; }
p1="$(sha256sum "$TMP/plain1" | cut -d' ' -f1)"
p2="$(sha256sum "$TMP/plain2" | cut -d' ' -f1)"

echo "  [实验组] -trimpath -buildvcs=false"
build "$TMP/a1" "$TMP/trim1" -trimpath -buildvcs=false || { echo "FAIL 构建失败"; exit 1; }
build "$TMP/a2" "$TMP/trim2" -trimpath -buildvcs=false || { echo "FAIL 构建失败"; exit 1; }
t1="$(sha256sum "$TMP/trim1" | cut -d' ' -f1)"
t2="$(sha256sum "$TMP/trim2" | cut -d' ' -f1)"

echo
echo "  对照组  ${p1:0:16}  ${p2:0:16}  $([ "$p1" = "$p2" ] && echo '相同（异常：路径没进产物？）' || echo '不同（符合预期）')"
echo "  实验组  ${t1:0:16}  ${t2:0:16}  $([ "$t1" = "$t2" ] && echo '相同' || echo '不同（异常）')"

fail=0
if [ "$p1" = "$p2" ]; then
  echo "  WARN  对照组也一致，说明这版工具链没有把路径写进产物；校验仍然有效但少了一层对照"
fi
if [ "$t1" != "$t2" ]; then
  echo "  FAIL  -trimpath 下两次构建仍不一致，存在非确定性来源"
  fail=1
fi

echo "== 结果 =="
if [ "$fail" -eq 0 ]; then
  echo "PASS  实验组逐字节一致"
  exit 0
fi
echo "HAS FAILURE"
exit 1
