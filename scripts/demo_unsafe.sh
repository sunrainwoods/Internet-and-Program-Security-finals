#!/bin/sh
# demo_unsafe.sh — E3、E4：有鎖（safe）vs 無鎖（-DHF_UNSAFE）對照實驗（負責人：C）
#
# E3：移除臨界區 #1 的 job.lock → 多個礦工領取重複 nonce 區段，總雜湊次數明顯增加
# E4：移除臨界區 #2 的 job.lock → 低難度工作出現兩位以上礦工重複宣告得標
set -e
cd "$(dirname "$0")/.."
mkdir -p results

SAFE=./tests/test_engine
UNSAFE=./tests/test_engine_unsafe

if [ ! -x "$SAFE" ] || [ ! -x "$UNSAFE" ]; then
    echo "找不到測試程式，請先執行 make tests/test_engine tests/test_engine_unsafe"
    exit 1
fi

echo "============================================================"
echo "E3：臨界區 #1（領取 nonce 區段）有鎖 vs 無鎖對照（4 礦工，6 筆，diff=20）"
echo "============================================================"
E3_SAFE_LOG=results/e3_safe.log
E3_UNSAFE_LOG=results/e3_unsafe.log
echo "[SAFE]   $($SAFE e3 4 6 20 2>"$E3_SAFE_LOG")"
echo "[UNSAFE] $($UNSAFE e3 4 6 20 2>"$E3_UNSAFE_LOG")"
DUP_SAFE=$(grep -c "DUP-CHUNK" "$E3_SAFE_LOG" || true)
DUP_UNSAFE=$(grep -c "DUP-CHUNK" "$E3_UNSAFE_LOG" || true)
echo "重複領取 nonce 區段次數：SAFE=$DUP_SAFE 次 vs UNSAFE=$DUP_UNSAFE 次（log：$E3_UNSAFE_LOG）"
grep "DUP-CHUNK" "$E3_UNSAFE_LOG" | head -n 8 || true
echo ""

echo "============================================================"
echo "E4：臨界區 #2（宣告得標）有鎖 vs 無鎖對照（4 礦工，20 筆，diff=8）"
echo "============================================================"
LOG=results/e4_unsafe.log
echo "--- SAFE 版本 ---"
$SAFE e4 4 20 8
echo ""
echo "--- UNSAFE 版本（log 存於 $LOG）---"
$UNSAFE e4 4 20 8 2>"$LOG"
DW=$(grep -c "DOUBLE-WINNER" "$LOG" || true)
echo "偵測到重複得標（DOUBLE-WINNER）次數：$DW"
grep "DOUBLE-WINNER" "$LOG" | head -n 10 || true
