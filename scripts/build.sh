#!/usr/bin/env bash
# scripts/build.sh —— 三档档案构建（E2）。
#
#   tsg-full    完整网关，默认发布形态
#   tsg-node    网关节点：去模型下载/自动拉起/扩展器/职业系统
#   tsg-sensor  传感器节点：只留安全判定与遥测
#
# 用法：
#   bash scripts/build.sh            # 宿主机三个都编，产物在 dist/
#   bash scripts/build.sh full       # 只编一档
#   bash scripts/build.sh --check    # 只做编译校验（不落产物，交叉编译四个目标）
#
# 产物命名：dist/tsg-<profile>-<os>-<arch>[.exe]
#
# Mesh 数据面（mesh/tsg-meshd，Rust）默认不编：它是可选 sidecar，缺了网关照常跑
# （/api/mesh/status 报 available=false，调度回退 Go 单机 DRF）。要一起产出时加
# --with-mesh；cargo 不在或编译失败只打印 SKIP/FAIL，不影响主二进制构建结果。
# 这样"sidecar 永远不存在"就不会再变成默认状态。

set -uo pipefail

GO="${GO:-go}"
if [ -x /opt/go/bin/go ]; then GO=/opt/go/bin/go; fi

PROFILES=(full node sensor)
fail=0

# 版本注入：优先取环境变量，其次 git describe；都没有就用源码里的常量。
# -trimpath / -buildvcs=false 与 Release 保持一致：产物不带本机路径与 git 脏状态。
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || true)}"
#[allow: 无 git 源码包回退到 runtime_globals.go 的版本常量]
[ -z "$VERSION" ] && VERSION="$(sed -n 's/^var version = "\(.*\)"/\1/p' runtime_globals.go | head -1)"
VERSION="${VERSION#v}"   # 程序自己会加 v 前缀，这里统一存裸版本号
LDFLAGS="-s -w"
if [ -n "$VERSION" ]; then
  LDFLAGS="$LDFLAGS -X main.version=$VERSION"
fi

build_one() {
  local prof=$1 os=$2 arch=$3 out=$4
  local tags="tsg_${prof}"
  [ "$prof" = "full" ] && tags="tsg_full"
  if GOOS=$os GOARCH=$arch CGO_ENABLED=0 "$GO" build -trimpath -buildvcs=false -tags "$tags" \
      -ldflags "$LDFLAGS" -o "$out" . >/tmp/tsg_build_${prof}_${os}_${arch}.log 2>&1; then
    printf '  \033[32mOK\033[0m   %-7s %s/%s -> %s\n' "$prof" "$os" "$arch" "$out"
  else
    printf '  \033[31mFAIL\033[0m %-7s %s/%s\n' "$prof" "$os" "$arch"
    head -5 "/tmp/tsg_build_${prof}_${os}_${arch}.log"
    fail=1
  fi
}

WITH_MESH=0
for a in "$@"; do
  [ "$a" = "--with-mesh" ] && WITH_MESH=1
done

build_mesh_sidecar() {
  local outdir="$1"
  if ! command -v cargo >/dev/null 2>&1; then
    printf '  \033[33mSKIP\033[0m  mesh sidecar（未安装 cargo）\n'
    return 0
  fi
  if ( cd mesh/tsg-meshd && cargo build --release ) >/tmp/tsg_mesh_build.log 2>&1; then
    local bin="mesh/tsg-meshd/target/release/tsg-meshd"
    [ -f "$bin.exe" ] && bin="$bin.exe"
    mkdir -p "$outdir"
    cp "$bin" "$outdir/" && printf '  \033[32mOK\033[0m   mesh sidecar -> %s/%s\n' "$outdir" "$(basename "$bin")"
  else
    printf '  \033[31mFAIL\033[0m mesh sidecar（主构建不受影响，见 /tmp/tsg_mesh_build.log）\n'
    head -3 /tmp/tsg_mesh_build.log
  fi
}

echo "== TSG build =="

if [ "${1:-}" = "--check" ]; then
  # 只有 tsg-full 需要四平台；node/sensor 主要跑在本机与 ARM 小机上
  for t in "linux amd64" "linux arm64" "windows amd64" "darwin arm64"; do
    set -- $t
    build_one full "$1" "$2" "/tmp/tsg-check-full-$1-$2"
  done
  for prof in node sensor; do
    for t in "linux arm64" "linux amd64"; do
      set -- $t
      build_one "$prof" "$1" "$2" "/tmp/tsg-check-$prof-$1-$2"
    done
  done
  [ $fail -eq 0 ] && echo "ALL PASS" || echo "HAS FAILURE"
  exit $fail
fi

mkdir -p dist
pick="${1:-}"
if [ -n "$pick" ]; then
  case "$pick" in full|node|sensor) PROFILES=("$pick") ;; *) echo "未知档案: $pick（full|node|sensor）"; exit 2 ;; esac
fi

os=$(uname -s | tr 'A-Z' 'a-z')
arch=$(uname -m)
case "$arch" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; esac
ext=""; [ "$os" = "windows" ] && ext=".exe"

for prof in "${PROFILES[@]}"; do
  build_one "$prof" "$os" "$arch" "dist/tsg-${prof}-${os}-${arch}${ext}"
done

[ "$WITH_MESH" -eq 1 ] && build_mesh_sidecar dist

if [ $fail -eq 0 ]; then
  # v5.8.1 发布信任链：同目录生成 SHA256SUMS、SBOM 与 release-manifest.json
  "$GO" run ./cmd/tsg-release manifest -dir dist -version "$VERSION" -os "$os" -arch "$arch" >/tmp/tsg_release_manifest.log 2>&1 || {
    echo "FAIL  release manifest 生成失败"; head -5 /tmp/tsg_release_manifest.log; fail=1
  }
fi

[ $fail -eq 0 ] && echo "ALL PASS" || echo "HAS FAILURE"
exit $fail
