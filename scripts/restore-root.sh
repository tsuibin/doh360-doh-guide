#!/usr/bin/env bash
# 只还原系统侧（root 部分）；用户级代理由 uninstall.sh 处理
set -euo pipefail

STATE=/var/lib/doh360
say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ✓\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }

[ "${EUID:-$(id -u)}" -eq 0 ] || { echo "需要 root：sudo $0" >&2; exit 1; }

if [ ! -L "$STATE/latest" ]; then
    echo "没有找到安装记录（$STATE/latest），系统侧看起来没改过。"
    exit 0
fi
BK=$(readlink -f "$STATE/latest")
MAN="$BK/manifest.tsv"
[ -f "$MAN" ] || { echo "备份清单缺失：$MAN" >&2; exit 1; }

say "按清单还原 $MAN"
while IFS=$'\t' read -r type path payload; do
    [ -z "${path:-}" ] && continue
    case "$type" in
        symlink)
            rm -f "$path"
            ln -sfn "$payload" "$path"
            ok "symlink  $path -> $payload"
            ;;
        file)
            [ -f "$payload" ] || { warn "备份丢失，跳过 $path"; continue; }
            cp -a "$payload" "$path"
            chattr -i "$path" 2>/dev/null || true
            ok "file     $path"
            ;;
        absent)
            rm -f "$path"
            ok "remove   $path（原本不存在）"
            ;;
        *) warn "未知条目类型 $type" ;;
    esac
done < "$MAN"

say "重启 systemd-resolved"
systemctl restart systemd-resolved || warn "重启失败，手动执行：systemctl restart systemd-resolved"
rm -f "$STATE/INSTALLED"
rm -f "$STATE/latest"
mv "$BK" "$STATE/backup/restored-$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true

if resolvectl status 2>/dev/null | grep -q "127.0.0.1:5353"; then
    warn "resolved 仍在用 127.0.0.1:5353，检查 /etc/systemd/resolved.conf.d/ 下是否还有残留"
else
    ok "resolved 已不再指向本地代理"
fi
echo
echo "系统侧已还原。验证：getent hosts www.qq.com && resolvectl status | head -20"
