#!/bin/sh
# demo_respawn.sh — E9：kill -9 礦工與連線 worker → master 自動重生，系統繼續服務（負責人：B、C）
. "$(dirname "$0")/_common.sh"
need "$SERVER" "$TEST"

LOG=results/e9_respawn.log
start_server "$LOG" -m 2 -w 4
RC=0

for name in hf-miner-0 hf-conn-0; do
    OLD=$(pids_of $name)
    echo "== kill -9 $name（pid $OLD）"
    kill -9 $OLD
    sleep 2
    NEW=$(pids_of $name)
    if [ -n "$NEW" ] && [ "$NEW" != "$OLD" ]; then
        echo "PASS $name 已重生（新 pid $NEW）"
    else
        echo "FAIL $name 沒有重生"; RC=1
    fi
done

echo "== 重生後系統仍可服務"
$TEST -p "$PORT" solve || RC=1
$TEST -p "$PORT" stats

echo "== master log"
grep -E "意外結束|已重生" "$LOG"

stop_server
[ $RC -eq 0 ] && echo "E9 通過" || echo "E9 失敗"
exit $RC
