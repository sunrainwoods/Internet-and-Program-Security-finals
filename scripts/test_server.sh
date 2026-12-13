#!/bin/sh
# test_server.sh — 啟動 server，跑 tests/test_server basic，再關閉（make servertest 會呼叫）
. "$(dirname "$0")/_common.sh"
need "$SERVER" "$TEST"

start_server results/servertest.log -w 8
$TEST -p "$PORT" basic; RC=$?
stop_server
[ $RC -eq 0 ] && echo "server 測試全部通過" || echo "server 測試有失敗項目（log：results/servertest.log）"
exit $RC
