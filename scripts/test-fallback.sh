#!/usr/bin/env bash
# 在备用端口上演示两条故障路径，不影响正在运行的 5353 服务：
#   15354  只用明文 DNS（模拟 DoH 不可用）
#   15355  强制 DoH 失败且不验证（模拟上游全挂，观察回退与 SERVFAIL）
set -euo pipefail
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

wait_port() {
    for _ in $(seq 1 30); do
        python3 "$REPO/scripts/query.py" "$2" A "$1" >/dev/null 2>&1 && return 0
        sleep 0.4
    done
    return 1
}

echo "==> 启动 15354（强制明文，模拟 DoH 不可用）"
DOH360_PORT=15354 DOH360_FORCE=fallback python3 "$REPO/doh360-proxy.py" > /tmp/doh360-15354.log 2>&1 &
PIDS+=($!)
wait_port 15354 www.qq.com || { echo "15354 起不来"; cat /tmp/doh360-15354.log; exit 1; }
python3 "$REPO/scripts/query.py" www.qq.com A 15354 | sed 's/^/    /'

echo
echo "==> 启动 15355（强制 DoH 失败，观察降级）"
DOH360_PORT=15355 DOH360_FORCE=dohfail python3 "$REPO/doh360-proxy.py" > /tmp/doh360-15355.log 2>&1 &
PIDS+=($!)
sleep 3
python3 "$REPO/scripts/query.py" www.qq.com A 15355 | sed 's/^/    /' || true
echo "    日志："
tail -5 /tmp/doh360-15355.log | sed 's/^/      /'

echo
echo "两个备用实例会在退出时清理。"
