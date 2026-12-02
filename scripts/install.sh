#!/usr/bin/env bash
# 一键安装：用户级 DoH 代理 + 系统侧接线（systemd-resolved / nsswitch / resolv.conf）
#
#   sudo ./scripts/install.sh            # 完整安装（含系统侧）
#   ./scripts/install.sh --no-root       # 只装用户级代理，系统侧命令打印出来自己执行
#   ./scripts/install.sh --dry-run       # 只显示将要做什么
#
# 设计约束：所有系统侧改动都带备份和清单，随时可 ./scripts/uninstall.sh 一键还原。
set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DRY=0
DO_ROOT=1
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY=1 ;;
        --no-root) DO_ROOT=0 ;;
        -h|--help) sed -n '2,8p' "$0" ; exit 0 ;;
        *) echo "未知参数：$arg" >&2; exit 1 ;;
    esac
done

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ✓\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m  ✗\033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY" = 1 ]; then printf '   [dry-run] %s\n' "$*"; else "$@"; fi; }

# ---------------------------------------------------------- 目标用户与环境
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

say "目标用户：$TARGET_USER（$TARGET_HOME）"

# ---------------------------------------------------------- 1. 环境检查
say "1/6 环境检查"
command -v python3 >/dev/null || die "找不到 python3"
PYV=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')
python3 - <<'EOF' || die "Python 版本过低，需要 3.9+"
import sys
sys.exit(0 if sys.version_info >= (3, 9) else 1)
EOF
ok "python3 $PYV"

command -v systemctl >/dev/null || die "找不到 systemctl（这套方案依赖 systemd）"
systemctl --version | head -1 | sed 's/^/    /'
if ! as_user systemctl --user show-environment >/dev/null 2>&1; then
    warn "用户级 systemd 不可用（无 XDG_RUNTIME_DIR？）"
fi
if systemctl is-active --quiet systemd-resolved; then
    ok "systemd-resolved 运行中"
else
    warn "systemd-resolved 未运行，安装后需要先启动它"
fi
RESOLVED_VER=$(systemctl --version | head -1 | awk '{print $2}')
if [ "${RESOLVED_VER:-0}" -ge 248 ] 2>/dev/null; then
    ok "systemd $RESOLVED_VER 自带原生 DoH，本方案用用户级代理是为了细粒度仲裁与回退"
else
    warn "systemd $RESOLVED_VER 低于 248，原生 DNSOverHTTPS 不可用，本方案正好补上这个缺口"
fi

# ---------------------------------------------------------- 2. 配置与代理
say "2/6 安装代理到 ~/.local/bin"
run install -d "$TARGET_HOME/.local/bin" "$TARGET_HOME/.config/doh360" "$TARGET_HOME/.config/systemd/user"
run install -m 0755 "$REPO/doh360-proxy.py" "$TARGET_HOME/.local/bin/doh360-proxy.py"
if [ -f "$TARGET_HOME/.config/doh360/config.json" ]; then
    warn "已有配置，保留：$TARGET_HOME/.config/doh360/config.json"
else
    run cp "$REPO/config.example.json" "$TARGET_HOME/.config/doh360/config.json"
    [ "$DRY" = 1 ] || chown "$TARGET_USER" "$TARGET_HOME/.config/doh360/config.json" 2>/dev/null || true
fi
[ "$DRY" = 1 ] || chown -R "$TARGET_USER" "$TARGET_HOME/.local/bin" "$TARGET_HOME/.config/doh360" 2>/dev/null || true
ok "可执行文件 $TARGET_HOME/.local/bin/doh360-proxy.py"

# ---------------------------------------------------------- 3. systemd 用户单元
say "3/6 写入 systemd 用户单元"
UNIT="$TARGET_HOME/.config/systemd/user/doh360-proxy.service"
if [ "$DRY" = 1 ]; then
    echo "   [dry-run] 生成 $UNIT"
else
    cat > "$UNIT" <<'UNITEOF'
[Unit]
Description=doh360 local DoH resolver (multi-provider arbitration + cache)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/doh360-proxy.py
Environment=DOH360_CONFIG=%h/.config/doh360/config.json
Restart=always
RestartSec=2
LimitNOFILE=65536
# 只监听 127.0.0.1，无需额外权限
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=default.target
UNITEOF
    chown "$TARGET_USER" "$UNIT" 2>/dev/null || true
fi
run as_user systemctl --user daemon-reload
run as_user systemctl --user enable --now doh360-proxy
ok "doh360-proxy 已 enable --now（Restart=always，挂了 2 秒自动拉起）"

# ---------------------------------------------------------- 4. 端口自检
say "4/6 端口自检"
if [ "$DRY" = 1 ]; then
    echo "   [dry-run] 等待 127.0.0.1:5353 就绪并试查一条"
else
    for i in $(seq 1 20); do
        if python3 "$REPO/scripts/query.py" www.qq.com A 5353 >/dev/null 2>&1; then
            ok "代理应答正常"
            break
        fi
        [ "$i" = 20 ] && die "代理没有应答，看日志：journalctl --user -u doh360-proxy -n 50"
        sleep 0.5
    done
fi

# ---------------------------------------------------------- 5. 系统侧接线
say "5/6 系统侧接线（resolved drop-in / nsswitch / resolv.conf / NM）"
if [ "$DO_ROOT" = 1 ]; then
    if [ "$DRY" = 1 ]; then
        echo "   [dry-run] 调 scripts/root-fix.sh"
    elif [ "$RUN_AS_ROOT" = 1 ]; then
        bash "$REPO/scripts/root-fix.sh"
    else
        sudo bash "$REPO/scripts/root-fix.sh"
    fi
else
    warn "已跳过。稍后用 root 执行：sudo $REPO/scripts/root-fix.sh"
fi

# ---------------------------------------------------------- 6. 验证
say "6/6 三条路径验证"
if [ "$DRY" = 1 ]; then
    echo "   [dry-run] 调 scripts/verify.sh"
else
    bash "$REPO/scripts/verify.sh" || warn "验证未全部通过，看上面的输出"
fi

cat <<EOF

安装完成。日常命令：
  查看状态    systemctl --user status doh360-proxy
  查看日志    journalctl --user -u doh360-proxy -f
  调参        \$EDITOR ~/.config/doh360/config.json && systemctl --user restart doh360-proxy
  一键还原    sudo $REPO/scripts/uninstall.sh
EOF
