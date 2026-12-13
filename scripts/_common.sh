# _common.sh — demo 腳本共用的函式（負責人：B），由其他腳本 source
#
# 環境變數：PORT（預設 9600）、SERVER（預設 ./hf_server）、SERVER_ARGS（額外參數）

cd "$(dirname "$0")/.." || exit 1
PORT=${PORT:-9600}
SERVER=${SERVER:-./hf_server}
SERVER_ARGS=${SERVER_ARGS:-}
TEST=./tests/test_server
mkdir -p results

need() {
    for f in "$@"; do
        [ -x "$f" ] || { echo "找不到 $f，請先執行 make && make tests/test_server"; exit 1; }
    done
}

# start_server <log 檔> [額外參數…]：背景啟動 server，等它可以服務；SP = master pid
start_server() {
    log=$1; shift
    if [ -e /dev/shm/hashforge_shm ] && pgrep -x hf_server >/dev/null; then
        echo "已經有 hf_server 在執行，請先關掉它"; exit 1
    fi
    # shellcheck disable=SC2086
    $SERVER -p "$PORT" $SERVER_ARGS "$@" > "$log" 2>&1 &
    SP=$!
    i=0
    while ! $TEST -p "$PORT" stats >/dev/null 2>&1; do
        i=$((i + 1))
        if [ $i -ge 50 ] || ! kill -0 "$SP" 2>/dev/null; then
            echo "server 啟動失敗，log："; cat "$log"; exit 1
        fi
        sleep 0.1
    done
    echo "server 已啟動（master pid $SP，port $PORT，log：$log）"
}

stop_server() {
    kill -INT "$SP" 2>/dev/null
    wait "$SP" 2>/dev/null
}

pids_of() { pgrep -x "$1" | tr '\n' ' '; }
