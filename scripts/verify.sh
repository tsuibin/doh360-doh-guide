#!/usr/bin/env bash
# 三条独立路径验证：代理直查 / resolved / glibc(NSS)，外加链路配置检查
set -uo pipefail
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PORT=$(python3 -c "import json,os;p=os.path.expanduser('~/.config/doh360/config.json');print(json.load(open(p)).get('port',5353) if os.path.exists(p) else 5353)" 2>/dev/null || echo 5353)
NAME=${1:-www.qq.com}
FAIL=0

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ✓\033[0m %s\n' "$*"; }
bad()  { printf '\033[1;31m  ✗\033[0m %s\n' "$*"; FAIL=1; }

say "1/6 本地代理 $PORT 端口"
if python3 "$REPO/scripts/query.py" "$NAME" A "$PORT" | sed 's/^/    /'; then ok "代理应答正常"; else bad "代理无应答"; fi

say "2/6 resolved（127.0.0.53）"
if command -v dig >/dev/null; then
    if dig +short +time=2 +tries=1 @127.0.0.53 "$NAME" A | sed 's/^/    /' | grep -qE '^ +[0-9]+\.'; then
        ok "stub 应答正常"
    else
        bad "stub 无有效应答"
    fi
else
    if resolvectl query "$NAME" 2>/dev/null | sed 's/^/    /' | grep -q "$NAME"; then ok "resolvectl 有结果"; else bad "resolvectl 查询失败"; fi
fi

say "3/6 glibc / NSS"
if getent hosts "$NAME" | sed 's/^/    /' | grep -q .; then ok "getent 有结果"; else bad "getent 查不到（多半是 nsswitch 顺序不对）"; fi

say "4/6 链路配置"
grep -E '^\s*hosts\s*:' /etc/nsswitch.conf | sed 's/^/    /'
NSS_VERDICT=$(python3 - <<'PY'
import re
line = next((l for l in open("/etc/nsswitch.conf", encoding="utf-8") if re.match(r"^\s*hosts\s*:", l)), "")
toks = line.split(":", 1)[-1].split()
has_resolve = "resolve" in toks
has_dns = "dns" in toks
order_ok = has_resolve and has_dns and toks.index("resolve") < toks.index("dns")
if not has_resolve:
    print("bad|hosts 行里没有 resolve，getent 不会走 DoH")
elif not has_dns:
    print("bad|hosts 行里没有 dns，解析会失去明文兜底")
elif not order_ok:
    print("bad|dns 排在 resolve 之前，getent 会绕过 DoH")
else:
    print("ok|resolve 在 dns 之前")
PY
)
case "$NSS_VERDICT" in
    ok\|*) ok "${NSS_VERDICT#*|}" ;;
    *) bad "${NSS_VERDICT#*|}" ;;
esac
echo "    resolv.conf → $(grep -E '^\s*nameserver' /etc/resolv.conf | head -1 | awk '{print $2}')"
if command -v resolvectl >/dev/null; then
    resolvectl status 2>/dev/null | grep -E 'Current DNS Server|DNS Servers|resolv.conf mode' | sed 's/^/    /'
fi

say "5/6 仲裁与缓存统计（来自日志）"
if command -v journalctl >/dev/null; then
    journalctl --user -u doh360-proxy --since '-15min' --no-pager 2>/dev/null \
        | grep -E '缓存命中|仲裁' | tail -5 | sed 's/^/    /'
    if journalctl --user -u doh360-proxy --since '-5min' --no-pager 2>/dev/null \
        | grep -q 'Temporary failure in name resolution'; then
        bad "日志里出现自举循环（Temporary failure in name resolution）"
    else
        ok "没有自举循环"
    fi
fi

say "6/6 结论"
if [ "$FAIL" = 0 ]; then
    printf '\033[1;32m全部通过\033[0m\n'
else
    printf '\033[1;31m有项目未通过，见上面 ✗\033[0m\n'
fi
exit "$FAIL"
