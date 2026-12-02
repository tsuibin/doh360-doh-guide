#!/usr/bin/env bash
# 系统侧接线（需 root）：resolved drop-in + nsswitch + resolv.conf + NetworkManager
#
# 每一次改动都写入 /var/lib/doh360/manifest.tsv，uninstall.sh 据此逐条还原。
# 重复执行安全：已装过就跳过（--force 会先还原再重装）。
set -euo pipefail

STATE=/var/lib/doh360
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

[ "${EUID:-$(id -u)}" -eq 0 ] || { echo "需要 root：sudo $0" >&2; exit 1; }

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ✓\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }

if [ -f "$STATE/INSTALLED" ] && [ "$FORCE" = 0 ]; then
    warn "系统侧已安装过（$STATE/INSTALLED），跳过。要重装请加 --force"
    exit 0
fi
if [ -f "$STATE/INSTALLED" ] && [ "$FORCE" = 1 ]; then
    say "已装过，先还原再重装"
    bash "$(dirname "$0")/restore-root.sh"
fi

TS=$(date +%Y%m%d-%H%M%S)
BK="$STATE/backup/$TS"
mkdir -p "$BK"
MAN="$BK/manifest.tsv"
: > "$MAN"
ln -sfn "$BK" "$STATE/latest"
ok "备份目录 $BK"

save() {                                    # save <path>
    local p="$1"
    case "$p" in *$'\t'*) echo "路径含制表符，放弃：$p" >&2; exit 1 ;; esac
    if [ -L "$p" ]; then
        printf 'symlink\t%s\t%s\n' "$p" "$(readlink "$p")" >> "$MAN"
    elif [ -f "$p" ]; then
        cp -a "$p" "$BK/$(echo "$p" | tr '/' '_')"
        printf 'file\t%s\t%s\n' "$p" "$BK/$(echo "$p" | tr '/' '_')" >> "$MAN"
    else
        printf 'absent\t%s\t-\n' "$p" >> "$MAN"
    fi
}

# ---------------------------------------------------------------- 1. drop-in
say "1/5 systemd-resolved drop-in"
DROPIN=/etc/systemd/resolved.conf.d/360-doh.conf
mkdir -p /etc/systemd/resolved.conf.d
save "$DROPIN"
cat > "$DROPIN" <<'EOF'
# 由 doh360 install 写入；uninstall.sh 会删除本文件并还原原配置
[Resolve]
DNS=127.0.0.1:5353
FallbackDNS=
DNSOverTLS=no
DNSSEC=no
Cache=yes
EOF
ok "$DROPIN"

# ---------------------------------------------------------------- 2. nsswitch
say "2/5 /etc/nsswitch.conf"
save /etc/nsswitch.conf
python3 - <<'PY'
import re
path = "/etc/nsswitch.conf"
lines = open(path, encoding="utf-8").read().splitlines()
for i, ln in enumerate(lines):
    if re.match(r"^\s*hosts\s*:", ln):
        toks = ln.split(":", 1)[1].split()
        mdns = next((t for t in toks if "mdns" in t), None)
        tail = toks[toks.index("dns") + 1:] if "dns" in toks else []
        parts = ["hosts:", "files"]
        if mdns:
            parts += [mdns, "[NOTFOUND=return]"]
        parts += ["resolve", "dns"] + tail
        lines[i] = " ".join(parts)
        break
else:
    lines.append("hosts: files resolve dns")
open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("    nsswitch hosts 行 →", next(l for l in lines if l.startswith("hosts:")))
PY
ok "resolve 已排在 dns 之前"

# ---------------------------------------------------------------- 3. resolv.conf
say "3/5 /etc/resolv.conf"
save /etc/resolv.conf
chattr -i /etc/resolv.conf 2>/dev/null || true
python3 - <<'PY'
import os, re
path = "/etc/resolv.conf"
keep = []
target = os.path.realpath(path)
try:
    for ln in open(target, encoding="utf-8", errors="ignore"):
        if re.match(r"^\s*(search|domain)\s*", ln) and len(keep) < 2:
            keep.append(ln.strip())
except FileNotFoundError:
    pass
if os.path.islink(path):
    os.unlink(path)
with open(path, "w", encoding="utf-8") as f:
    f.write("# 由 doh360 install 写入；uninstall.sh 会还原\n")
    f.write("nameserver 127.0.0.53\n")
    f.write("options edns0 trust-ad\n")
    for ln in keep:
        f.write(ln + "\n")
print("    resolv.conf →", " / ".join(keep + ["nameserver 127.0.0.53"]))
PY
ok "nameserver 指向 resolved stub（127.0.0.53）"

# ---------------------------------------------------------------- 4. NetworkManager
say "4/5 NetworkManager 别来抢 resolv.conf"
NMCONF=/etc/NetworkManager/conf.d/99-doh360.conf
mkdir -p /etc/NetworkManager/conf.d
if [ -d /etc/NetworkManager/conf.d ]; then
    save "$NMCONF"
    cat > "$NMCONF" <<'EOF'
[main]
dns=none
EOF
    ok "$NMCONF（dns=none）"
    if systemctl is-active --quiet NetworkManager; then
        systemctl reload NetworkManager || warn "NetworkManager reload 失败，手动重启后生效"
    else
        warn "NetworkManager 未运行，跳过 reload"
    fi
else
    warn "没有 NetworkManager 目录，跳过（用 networkd 的机器不需要这步）"
fi

# ---------------------------------------------------------------- 5. 重启 resolved
say "5/5 重启 systemd-resolved 并自检"
systemctl restart systemd-resolved
sleep 1
if resolvectl status 2>/dev/null | grep -q "127.0.0.1:5353"; then
    ok "resolved 已指向 127.0.0.1:5353"
else
    warn "resolvectl 里没看到 127.0.0.1:5353，稍等几秒再查：resolvectl status | head -20"
fi
echo "$TS" > "$STATE/INSTALLED"
ok "系统侧接线完成（清单 $MAN）"
echo
echo "提示：resolvectl status 会显示 resolv.conf mode: foreign，这是正常的。"
echo "还原：sudo $(dirname "$0")/uninstall.sh"
