#!/usr/bin/env bash
# 一键还原：系统侧按清单逐条恢复，用户级代理停用并清理；日志与缓存保留在 ~/.local/state/doh360
#
#   sudo ./scripts/uninstall.sh              # 完整还原
#   ./scripts/uninstall.sh                   # 只还原用户级部分
#   ./scripts/uninstall.sh --purge           # 连配置和服务日志一起删
set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
DRY=0
[ "${1:-}" = "--dry-run" ] && DRY=1

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ✓\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }
run()  { if [ "$DRY" = 1 ]; then printf '   [dry-run] %s\n' "$*"; else "$@"; fi; }

if [ "${EUID:-$(id -u)}" -eq 0 ]; then
    TARGET_USER="${SUDO_USER:-root}"
    RUN_AS_ROOT=1
else
    TARGET_USER="$(id -un)"
    RUN_AS_ROOT=0
fi
TARGET_HOME=$(eval echo "~$TARGET_USER")
TARGET_UID=$(id -u "$TARGET_USER")

as_user() {
    if [ "$RUN_AS_ROOT" = 1 ] && [ "$TARGET_USER" != "root" ]; then
        sudo -u "$TARGET_USER" env HOME="$TARGET_HOME" \
            XDG_RUNTIME_DIR="/run/user/$TARGET_UID" \
            DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$TARGET_UID/bus" "$@"
    else
        "$@"
    fi
}

say "1/3 停止用户级代理"
as_user systemctl --user disable --now doh360-proxy 2>/dev/null && ok "已停止" || warn "本来就没在跑"
run rm -f "$TARGET_HOME/.config/systemd/user/doh360-proxy.service"
as_user systemctl --user daemon-reload 2>/dev/null || true
run rm -f "$TARGET_HOME/.local/bin/doh360-proxy.py"
ok "用户级单元与可执行文件已清理"

if [ "$PURGE" = 1 ]; then
    say "2/3 --purge：删除配置"
    run rm -rf "$TARGET_HOME/.config/doh360"
    ok "配置已删"
else
    say "2/3 保留配置（$TARGET_HOME/.config/doh360/config.json）"
fi

say "3/3 系统侧还原"
if [ -f /var/lib/doh360/INSTALLED ] || [ -L /var/lib/doh360/latest ]; then
    if [ "$RUN_AS_ROOT" = 1 ]; then
        bash "$REPO/scripts/restore-root.sh"
    else
        sudo bash "$REPO/scripts/restore-root.sh"
    fi
else
    warn "没有系统侧安装记录，跳过（或你只装过用户级部分）"
fi

echo
echo "还原完成。建议再确认一次："
echo "  getent hosts www.qq.com"
echo "  resolvectl status | head -20"
echo "  grep '^hosts:' /etc/nsswitch.conf"
