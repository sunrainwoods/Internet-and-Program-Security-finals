#!/bin/sh
# demo_shutdown.sh — E8：壓測進行中關閉 server（負責人：B）
#   預期：進行中的請求收到 SHUTTING_DOWN、所有子行程被回收、/dev/shm/hashforge_shm 已刪除
#
# 對 master 送 SIGINT 等同在 server 終端機按 Ctrl+C（子行程忽略 SIGINT，由 master 統一指揮）。
# 若 hf_bench 已完成，可設 BENCH=1 讓背景同時跑壓測。
. "$(dirname "$0")/_common.sh"
need "$SERVER" "$TEST"

LOG=results/e8_shutdown.log
start_server "$LOG"
echo "關閉前的子行程數：$(pgrep -P "$SP" | wc -l)"

if [ "${BENCH:-0}" = 1 ] && [ -x ./hf_bench ]; then
    ./hf_bench -h 127.0.0.1 -p "$PORT" -t 100 -n 1000 -d 20 > results/e8_bench.log 2>&1 &
fi

echo "== 送出一個很難的工作，2 秒後關閉 server"
$TEST -p "$PORT" inflight & CP=$!
sleep 2

echo "== 送出 SIGINT 給 master（pid $SP）"
kill -INT "$SP"
wait "$CP"; RC=$?
wait "$SP"; echo "master 結束，exit code $?"

LEFT=$(pgrep -x 'hf-(conn|miner)-[0-9]+' | wc -l)
echo "殘留的子行程：$LEFT"
[ "$LEFT" -eq 0 ] || RC=1
if [ -e /dev/shm/hashforge_shm ]; then
    echo "FAIL /dev/shm/hashforge_shm 仍存在"; RC=1
else
    echo "PASS /dev/shm/hashforge_shm 已刪除"
fi

echo "== master log"
grep "\[master\]" "$LOG" | grep -v "hashes=" | tail -5

[ $RC -eq 0 ] && echo "E8 通過" || echo "E8 失敗"
exit $RC
