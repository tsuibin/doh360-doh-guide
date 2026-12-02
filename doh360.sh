#!/usr/bin/env bash
# 统一入口：装、查、验、测、还原
#
#   ./doh360.sh install            一键安装（用户级 + 系统侧）
#   ./doh360.sh status             看服务、端口、上游分数、缓存命中
#   ./doh360.sh verify             三条路径验证
#   ./doh360.sh test               跑单元测试 + 备用端口故障演练
#   ./doh360.sh restore            一键还原
set -euo pipefail
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CMD=${1:-help}
shift || true

case "$CMD" in
    install)  exec bash "$REPO/scripts/install.sh" "$@" ;;
    restore)  exec bash "$REPO/scripts/uninstall.sh" "$@" ;;
    verify)   exec bash "$REPO/scripts/verify.sh" "$@" ;;
    test)
        echo "==> 单元测试"
        python3 "$REPO/tests/test_arbitration.py" || true
        echo
        echo "==> 故障演练"
        bash "$REPO/scripts/test-fallback.sh"
        ;;
    status)
        echo "==> 服务"
        systemctl --user status doh360-proxy --no-pager 2>/dev/null | head -8 || echo "  用户级服务未运行"
        echo
        echo "==> 监听"
        (ss -lunp 2>/dev/null || netstat -lunp 2>/dev/null) | grep -E '5353' || echo "  5353 没有监听"
        echo
        echo "==> 最近统计"
        journalctl --user -u doh360-proxy --since '-30min' --no-pager 2>/dev/null \
            | grep -E '缓存命中|仲裁|隔离' | tail -8 || echo "  暂无统计（启动满 60 秒后才打印）"
        echo
        echo "==> 配置"
        echo "  ${HOME}/.config/doh360/config.json"
        python3 -c "import json,os;p=os.path.expanduser('~/.config/doh360/config.json');print(json.dumps(json.load(open(p)),ensure_ascii=False,indent=2)) if os.path.exists(p) else print('  尚未安装')"
        ;;
    help|-h|--help|*)
        sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'
        ;;
esac
