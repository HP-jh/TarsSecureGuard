#!/usr/bin/env bash
# v5.7.0 构建思维导图前端（TypeScript → 单文件经典脚本，无第三方依赖）。
# 源：frontend-src/mindmap/engine.ts（3D 投影引擎）与 view.ts（工作台界面逻辑）
# 产物：frontend/app.19b.mindmap3d.js 与 frontend/app.19.mindmap.js；首行 'use strict'; 且 ≤800 行。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TSC_BIN="${TSC_BIN:-/opt/vm/preinstall/npm-global/bin/tsc}"
if [ ! -x "$TSC_BIN" ]; then
  if command -v tsc >/dev/null 2>&1; then TSC_BIN="$(command -v tsc)"; else
    echo "找不到 tsc，请设置 TSC_BIN" >&2; exit 1; fi
fi
compile_one() {
  local src="$1" out="$2"
  local tmp="$ROOT/.mindmap.build.$$.js"
  "$TSC_BIN" --ignoreDeprecations 6.0 --target ES2020 --lib ES2020,DOM --module none --strict false --noImplicitAny false --noEmitOnError --outFile "$tmp" "$ROOT/frontend-src/mindmap/$src"
  python3 - "$tmp" "$out" <<'PY'
import sys
src, out = sys.argv[1], sys.argv[2]
text = open(src, 'r', encoding='utf-8').read()
lines = text.splitlines()
while lines and lines[0].strip() in ('"use strict";', "'use strict';", ''):
    lines.pop(0)
body = "'use strict';\n" + "\n".join(lines).rstrip() + "\n"
if len(body.rstrip('\n').splitlines()) > 800:
    raise SystemExit(out + " 超过 800 行上限")
open(out, 'w', encoding='utf-8').write(body)
print("built", out, "lines:", len(body.rstrip('\n').splitlines()))
PY
  rm -f "$tmp"
  node --check "$out"
}
compile_one engine.ts "$ROOT/frontend/app.19b.mindmap3d.js"
compile_one view.ts "$ROOT/frontend/app.19.mindmap.js"
