#!/bin/sh
# demo_timeout.sh — E7：difficulty 32、timeout 3 秒 → 回 TIMEOUT，礦工停止該工作（負責人：B）
. "$(dirname "$0")/_common.sh"
need "$SERVER" "$TEST"

LOG=results/e7_timeout.log
start_server "$LOG"

echo "== 送出 difficulty 32、timeout 3000 ms 的工作"
$TEST -p "$PORT" timeout; RC=$?

echo "== 逾時後再等 2 秒，看礦工是否已停止（hashes/s 應回到 0）"
sleep 2
$TEST -p "$PORT" stats
grep "master" "$LOG" | grep "hashes=" | tail -4

stop_server
[ $RC -eq 0 ] && echo "E7 通過" || echo "E7 失敗"
exit $RC
