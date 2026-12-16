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

echo "== 連線 worker 在工作途中被 kill -9（孤兒工作清理）"
$TEST -p "$PORT" inflight >/dev/null 2>&1 & CP=$!
sleep 1
# 從 log 找出剛登入、正在等這個工作的連線 worker（log 標籤 [conn-N]）
CONN=$(grep "登入成功" "$LOG" | tail -1 | sed -n 's/.*\[\(conn-[0-9]*\)\].*/\1/p')
VPID=$(pids_of "hf-$CONN")
echo "   正在處理工作的是 $CONN（pid $VPID），kill -9"
kill -9 $VPID
wait $CP 2>/dev/null
sleep 2
if grep -q "FAKE engine" "$LOG"; then
    echo "SKIP fake engine 沒有共用的工作表，不需要清理"
elif grep -q "清理孤兒工作" "$LOG"; then
    echo "PASS 引擎已清理孤兒工作：$(grep '清理孤兒工作' "$LOG" | tail -1 | sed 's/.*\] //')"
    LAST=$(grep "\[master\] conns=" "$LOG" | tail -1)
    case "$LAST" in
        *hashes=0.00M/s*) echo "PASS 礦工已停止計算（hashes/s = 0）" ;;
        *) echo "FAIL 礦工仍在計算：$LAST"; RC=1 ;;
    esac
else
    echo "FAIL 沒有清理孤兒工作"; RC=1
fi
# 被殺的 worker 來不及把 active_conns 減回去，master 要代為修正；client 也已斷線，所以應該回到 0
LAST=$(grep "\[master\] conns=" "$LOG" | tail -1)
case "$LAST" in
    *"conns=0 "*) echo "PASS active_conns 已修正為 0：$(grep 'active_conns 已修正' "$LOG" | tail -1 | sed 's/.*\] //')" ;;
    *) echo "FAIL active_conns 沒有歸零：$LAST"; RC=1 ;;
esac

echo "== 重生後系統仍可服務"
$TEST -p "$PORT" solve || RC=1
$TEST -p "$PORT" stats

echo "== master log"
grep -E "意外結束|已重生|清理孤兒工作|active_conns 已修正" "$LOG"

stop_server
[ $RC -eq 0 ] && echo "E9 通過" || echo "E9 失敗"
exit $RC
