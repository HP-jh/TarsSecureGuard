#!/usr/bin/env bash
# hostguard-linux.sh —— 只圈 agent 进程树的出站默认拒绝（nftables UID 规则）。
#
# 设计口径：
#   - 不动整机 OUTPUT 链的默认策略（policy 仍是 accept），只对 agent 专用 UID 追加 drop；
#   - agent 起的子进程继承 UID，所以 curl/nc/子 shell 都被覆盖；
#   - 规则写成文件并挂 systemd 单元，重启后自动恢复；
#   - 任何 apply 都先打印将执行的命令，并用 --apply 显式确认。
#
# 用法：
#   sudo bash scripts/hostguard-linux.sh --uid 1001 --allow-port 3128 --status
#   sudo bash scripts/hostguard-linux.sh --uid 1001 --allow-port 3128 --apply
#   sudo bash scripts/hostguard-linux.sh --rollback
set -euo pipefail

UID_AGENT=""; ALLOW_PORTS=""; DNS=1; MODE="status"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --uid) UID_AGENT="${2:?}"; shift 2;;
    --allow-port) ALLOW_PORTS="${2:?}"; shift 2;;
    --no-dns) DNS=0; shift;;
    --apply) MODE="apply"; shift;;
    --rollback) MODE="rollback"; shift;;
    --status) MODE="status"; shift;;
    *) echo "未知参数: $1" >&2; exit 2;;
  esac
done

TABLE=tsg_guard
NFT_FILE=/etc/tsg/tsg-guard.nft
UNIT=/etc/systemd/system/tsg-guard.service

need_root() { [[ $EUID -eq 0 ]] || { echo "需要 root（改 nftables 规则属于系统级操作）" >&2; exit 1; }; }

render_rules() {
  cat <<RULES
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
  chain out {
    type filter hook output priority 0; policy accept;
    oif "lo" accept
    ct state established,related accept
RULES
  [[ "$DNS" == "1" ]] && cat <<RULES
    udp dport 53 accept
    tcp dport 53 accept
RULES
  IFS=',' read -ra PORTS <<< "$ALLOW_PORTS"
  for p in "${PORTS[@]}"; do
    [[ -z "$p" ]] && continue
    echo "    tcp dport $p accept"
    echo "    udp dport $p accept"
  done
  cat <<RULES
    meta skuid $UID_AGENT drop
  }
}
RULES
}

case "$MODE" in
  status)
    need_root
    echo "== 当前规则 =="
    nft list table inet $TABLE 2>/dev/null || echo "（未安装 $TABLE）"
    echo "== 单元 =="
    systemctl is-enabled tsg-guard.service 2>/dev/null || echo "（未启用）"
    ;;
  apply)
    need_root
    [[ -n "$UID_AGENT" ]] || { echo "必须给 --uid（agent 专用低权用户）" >&2; exit 1; }
    id -u "$UID_AGENT" >/dev/null 2>&1 && { echo "警告：$UID_AGENT 是用户名，脚本要数字 UID；用 id -u $UID_AGENT 取" >&2; }
    mkdir -p /etc/tsg
    render_rules > "$NFT_FILE"
    echo "== 将写入 $NFT_FILE =="; cat "$NFT_FILE"
    echo "== 将安装单元 $UNIT（重启后自动恢复）=="
    cat > "$UNIT" <<UNITEOF
[Unit]
Description=TSG host guard (egress deny for agent UID $UID_AGENT)
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f $NFT_FILE
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNITEOF
    nft -f "$NFT_FILE"
    systemctl daemon-reload
    systemctl enable --now tsg-guard.service
    echo "已生效。回滚：sudo bash scripts/hostguard-linux.sh --rollback"
    ;;
  rollback)
    need_root
    systemctl disable --now tsg-guard.service 2>/dev/null || true
    rm -f "$UNIT" "$NFT_FILE"
    systemctl daemon-reload
    nft delete table inet $TABLE 2>/dev/null || true
    echo "已回滚：规则与单元均已移除"
    ;;
esac
