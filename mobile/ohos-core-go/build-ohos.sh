#!/usr/bin/env bash
# 在 Linux x64 主机上用 OpenHarmony SIG Go 工具链交叉编译 tsg-ohos-core（纯 Go、CGO_ENABLED=0）。
# 用法：OHOS_GO=/path/to/ohos_golang_go/bin/go OBJCOPY=/path/to/llvm-objcopy ./build-ohos.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OHOS_GO="${OHOS_GO:-/home/user/tsg-toolchains/ohos-go-1.26.7/ohos_golang_go/bin/go}"
OUT="${OUT:-${REPO_ROOT}/mobile/harmonyos/entry/libs/arm64-v8a/tsg-ohos-core}"
PERMISSION_JSON="${SCRIPT_DIR}/../harmonyos/entry/bin/tsg-ohos-core.permission.json"
EXTRACT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)/.ohos-build"

if ! "${OHOS_GO}" version | grep -q 'linux/amd64'; then
  echo "OHOS_GO 不是可执行的 Linux 工具链：${OHOS_GO}" >&2
  exit 1
fi
if ! "${OHOS_GO}" tool dist list | grep -qx 'openharmony/arm64'; then
  echo "OHOS_GO 不支持 openharmony/arm64" >&2
  exit 1
fi

mkdir -p "$(dirname "${OUT}")" "${EXTRACT_DIR}"
cd "${SCRIPT_DIR}"
# 先在主机目标上跑 vet/test，再切到 openharmony/arm64 交叉编译；
# 否则测试二进制是 AArch64，x64 主机会报 exec format error。
export GOTOOLCHAIN=local
"${OHOS_GO}" vet ./...
"${OHOS_GO}" test ./...
export CGO_ENABLED=0 GOOS=openharmony GOARCH=arm64
"${OHOS_GO}" build -trimpath -ldflags='-s -w' -o "${EXTRACT_DIR}/tsg-ohos-core" ./cmd/tsg-ohos-core

if [ -n "${OBJCOPY:-}" ] && [ -x "${OBJCOPY}" ]; then
  "${OBJCOPY}" --add-section ".permission=${PERMISSION_JSON}" "${EXTRACT_DIR}/tsg-ohos-core" "${OUT}"
  echo "已注入 .permission 节 -> ${OUT}"
else
  cp "${EXTRACT_DIR}/tsg-ohos-core" "${OUT}"
  echo "WARN: 未提供 OBJCOPY，已输出未注入 .permission 节的 bin；真机联调前需用 objcopy/binary-sign-tool 注入权限节" >&2
fi
chmod 755 "${OUT}"
sha256sum "${OUT}"
file "${OUT}"