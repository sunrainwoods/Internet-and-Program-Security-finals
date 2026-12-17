# HashForge Makefile
#
#   make              建出 libhfcommon.so、hf_server（若 server/ 有程式）、hf_client、hf_bench
#   make lib          只建共用函式庫
#   make server_fake  只用 B 的 server 架構 + 假引擎（不需要 C 的程式），產生 hf_server_fake
#   make server_unsafe  加 -DHF_UNSAFE，產生移除 lock 的對照版本（E3、E4）
#   make unittest     跑函式庫單元測試
#   make enginetest   跑 C 的挖礦引擎與 IPC 獨立測試（不經網路）
#   make demo_unsafe  跑 E3、E4（safe vs -DHF_UNSAFE 對照實驗）
#   make servertest   啟動 server 跑整合測試（登入、工作、錯誤狀態碼）
#   make demo_e7 / demo_e8 / demo_e9   逾時、graceful shutdown、子行程重生
#   make test         跑 E1（100 threads 壓測）
#   make bench        跑 E2（1/2/4/8 礦工），輸出 results/scaling.csv
#   make clean        清除編譯產物與殘留的 /dev/shm/hashforge_shm
#
# 相依套件：sudo apt install build-essential libssl-dev

CC       := gcc
CSTD     := -std=c11 -D_GNU_SOURCE
WARN     := -Wall -Wextra
OPT      ?= -O2 -g
CFLAGS   := $(CSTD) $(WARN) $(OPT) -Iinclude -pthread
LDLIBS   := -L. -lhfcommon -Wl,-rpath,'$$ORIGIN' -lcrypto -pthread -lrt

LIB      := libhfcommon.so
LIB_SRC  := lib/net.c lib/proto.c lib/crc32.c lib/pow.c lib/log.c
LIB_OBJ  := $(LIB_SRC:.c=.o)
HEADERS  := $(wildcard include/*.h)

# server/ 由 B、C 負責；還沒有檔案時自動略過
SERVER_SRC := $(wildcard server/*.c)
SERVER_HDR := $(wildcard server/*.h)
B_SRC       := server/main.c server/conn_worker.c server/signals.c
FAKE_ENGINE := server/fake/engine_fake.c
# C 的 server/engine.c 還沒完成時，hf_server 暫時連結 fake engine（B 開發用）
ifeq ($(wildcard server/engine.c),)
ifneq ($(SERVER_SRC),)
SERVER_SRC += $(FAKE_ENGINE)
USING_FAKE := 1
endif
endif
# Client（A）：session.c 是 hf_client 與 hf_bench 共用的連線 / 登入 / 請求封裝
CLIENT_COMMON := client/session.c
CLIENT_HDR    := $(wildcard client/*.h)
BENCH_SRC     := client/hf_bench.c client/stats.c

TARGETS := $(LIB) hf_client hf_bench
ifneq ($(SERVER_SRC),)
TARGETS += hf_server
endif

.PHONY: all lib server server_fake server_unsafe client unittest enginetest demo_unsafe servertest demo_e7 demo_e8 demo_e9 test bench clean

all: $(TARGETS)
	@echo "建置完成：$(TARGETS)"
ifeq ($(SERVER_SRC),)
	@echo "（server/ 目前沒有原始碼，略過 hf_server）"
endif
ifdef USING_FAKE
	@echo "（server/engine.c 尚未完成，hf_server 暫用 fake engine）"
endif

lib: $(LIB)

# ---------- 共用函式庫 ----------
lib/%.o: lib/%.c $(HEADERS)
	$(CC) $(CFLAGS) -fPIC -c $< -o $@

$(LIB): $(LIB_OBJ)
	$(CC) -shared -o $@ $^ -lcrypto -pthread

# ---------- Server ----------
server: hf_server

hf_server: $(SERVER_SRC) $(LIB) $(HEADERS) $(SERVER_HDR)
	$(CC) $(CFLAGS) $(SERVER_SRC) -o $@ $(LDLIBS)

# 只有 B 的 server 架構 + fake engine，不受 C 的進度影響
server_fake: hf_server_fake
hf_server_fake: $(B_SRC) $(FAKE_ENGINE) $(LIB) $(HEADERS) $(SERVER_HDR)
	$(CC) $(CFLAGS) $(B_SRC) $(FAKE_ENGINE) -o $@ $(LDLIBS)

server_unsafe: $(SERVER_SRC) $(LIB) $(HEADERS) $(SERVER_HDR)
	$(CC) $(CFLAGS) -DHF_UNSAFE $(SERVER_SRC) -o hf_server_unsafe $(LDLIBS)

# ---------- Client ----------
client: hf_client hf_bench

hf_client: client/hf_client.c $(CLIENT_COMMON) $(CLIENT_HDR) $(LIB) $(HEADERS)
	$(CC) $(CFLAGS) client/hf_client.c $(CLIENT_COMMON) -o $@ $(LDLIBS)

hf_bench: $(BENCH_SRC) $(CLIENT_COMMON) $(CLIENT_HDR) $(LIB) $(HEADERS)
	$(CC) $(CFLAGS) $(BENCH_SRC) $(CLIENT_COMMON) -o $@ $(LDLIBS)

# ---------- 測試 ----------
tests/test_lib: tests/test_lib.c $(LIB) $(HEADERS)
	$(CC) $(CFLAGS) $< -o $@ -L. -lhfcommon -Wl,-rpath,'$$ORIGIN/..' -lcrypto -pthread

unittest: tests/test_lib
	./tests/test_lib

# C：挖礦引擎獨立測試與 E3 / E4 對照實驗
C_SRC := server/shm.c server/engine.c server/miner.c
tests/test_engine: tests/test_engine.c $(C_SRC) $(LIB) $(HEADERS) $(SERVER_HDR)
	$(CC) $(CFLAGS) tests/test_engine.c $(C_SRC) -o $@ -L. -lhfcommon -Wl,-rpath,'$$ORIGIN/..' -lcrypto -pthread -lrt

tests/test_engine_unsafe: tests/test_engine.c $(C_SRC) $(LIB) $(HEADERS) $(SERVER_HDR)
	$(CC) $(CFLAGS) -DHF_UNSAFE tests/test_engine.c $(C_SRC) -o $@ -L. -lhfcommon -Wl,-rpath,'$$ORIGIN/..' -lcrypto -pthread -lrt

enginetest: tests/test_engine
	./tests/test_engine

demo_unsafe: tests/test_engine tests/test_engine_unsafe
	sh scripts/demo_unsafe.sh

# B：server 整合測試工具與 E7 / E8 / E9 demo（會自己啟動、關閉 hf_server）
tests/test_server: tests/test_server.c $(LIB) $(HEADERS)
	$(CC) $(CFLAGS) $< -o $@ -L. -lhfcommon -Wl,-rpath,'$$ORIGIN/..' -lcrypto -pthread

servertest: hf_server tests/test_server
	sh scripts/test_server.sh

demo_e7: hf_server tests/test_server
	sh scripts/demo_timeout.sh

demo_e8: hf_server tests/test_server
	sh scripts/demo_shutdown.sh

demo_e9: hf_server tests/test_server
	sh scripts/demo_respawn.sh

# E1：需要 server 先在另一個終端機啟動（./hf_server）
# difficulty 18、每個工作期限 60 秒：在核心數較少的機器上也能全部完成（difficulty 20 的過載結果見 DESIGN.md 2.6）
test: hf_bench
	@mkdir -p results
	./hf_bench -h 127.0.0.1 -p 9600 -t 100 -n 10 -d 18 -T 60000 -s results/e1_summary.csv

# E2：由 scripts/bench_scaling.sh 自動跑 1 / 2 / 4 / 8 礦工並輸出 CSV
bench: all tests/test_engine
	@mkdir -p results
	sh scripts/bench_scaling.sh > results/scaling.csv
	@cat results/scaling.csv

clean:
	rm -f $(LIB_OBJ) $(LIB) hf_server hf_server_unsafe hf_server_fake hf_client hf_bench tests/test_lib tests/test_server tests/test_engine tests/test_engine_unsafe
	rm -f /dev/shm/hashforge_shm
