# HashForge: A High-Concurrency Proof-of-Work Mining Pool Server

> 網路系統程式開發與安全｜期末專題｜3 人小組

HashForge 是一個工作量證明（Proof-of-Work）挖礦池服務。Client 送出一段資料和難度，Server 把 nonce 搜尋範圍切成許多段，交給多個礦工 process 平行運算；第一個找到答案的礦工得標，其他礦工立即停止，Server 回傳 nonce 和 hash，Client 自行重算 SHA-256 驗證。

```
hash = SHA256( data ‖ nonce )        合格條件：hash 的前 difficulty 個 bit 都是 0
```

---

## 分工

| 成員 | 角色 | 負責模組 | 主要檔案 | 負責實驗 |
|---|---|---|---|---|
| 林哲丞（112820019） | **A：協定、函式庫、Client** | 自訂協定、`libhfcommon.so`（socket、封包、CRC32、XOR、SHA-256/PoW、log）、`hf_client`、`hf_bench`、Makefile 骨架 | `include/hf_*.h`、`lib/*`、`client/*`、`tests/test_lib.c`、`docs/PROTOCOL.md` | E1、E5、E6、E10 |
| 何昕哲（112820032） | **B：Server 架構** | Master、prefork 連線 workers、登入流程、SIGCHLD 重生、graceful shutdown、timeout、heartbeat | `server/main.c`、`server/conn_worker.c`、`server/signals.c`、`tests/test_server.c`、`scripts/demo_*.sh` | E7、E8、E9 |
| 陳昱霖（112820030） | **C：挖礦引擎與 IPC** | Shared memory 與同步物件、nonce 區段分配、得標宣告、礦工主迴圈、robust mutex、unsafe 對照版本 | `server/engine.c`、`server/miner.c`、`server/shm.c`、`include/hf_shm.h`、`tests/test_engine.c` | E2、E3、E4 |

---

## 題目要求對照

| 題目要求 | 本專案做法 |
|---|---|
| Client：Multi-thread、≥ 100 併發連線 | `hf_bench`：每個 thread 一條 TCP 連線（預設 100），barrier 同步後同時開始 |
| Bonus：Latency、Throughput 統計 | min / avg / p50 / p95 / p99 / max latency、jobs/s、hashes/s，可輸出 CSV |
| Server：Multi-Process | Master + prefork 連線 workers（共用 listen fd accept）+ 礦工 workers |
| IPC | POSIX shared memory（工作表、統計）+ process-shared / robust mutex、condition variable、semaphore |
| 自訂協定（Header + Body）| 20 bytes header：length、magic、version、flags、opcode、status、req_id、CRC32，詳見 [`docs/PROTOCOL.md`](docs/PROTOCOL.md) |
| Library 封裝 | `libhfcommon.so`，Client 與 Server 共用 |
| Security | ① CRC32 checksum ② challenge-response 登入（密碼不上網路）③ payload XOR 加密（選用）|
| Reliability | ① Graceful shutdown ② Request timeout ③ Heartbeat + 自動重連 ④ 子行程崩潰自動重生 |
| GitHub、Makefile | 本 repo、`Makefile` |

---

## 建置

環境：Ubuntu 24.04（WSL2）、gcc、GNU make、OpenSSL libcrypto

```bash
sudo apt install build-essential libssl-dev
make              # 產出 libhfcommon.so、hf_server、hf_client、hf_bench
make unittest     # 函式庫單元測試
```

---

## 執行

### Server

```bash
./hf_server                 # 預設 port 9600、128 個連線 workers、礦工數 = CPU 核心數
./hf_server -m 4 -q         # 4 個礦工，不印每秒統計
```

| 選項 | 說明 | 預設 |
|---|---|---|
| `-p PORT` | listen port | 9600 |
| `-w N` | 連線 workers 數量（需 ≥ 同時連線數）| 128 |
| `-m M` | 礦工數量 | CPU 核心數 |
| `-u FILE` | 帳號檔（`username:password`）| `users.txt` |
| `-t MS` | 工作預設逾時 | 30000 |
| `-v` / `-q` | 顯示 DEBUG log / 不印每秒統計 | |

按 `Ctrl+C` 會 graceful shutdown：通知所有子行程結束、回收、刪除 shared memory。

測試帳號（`users.txt`）：`alice / alice123`、`bob / bob123`、`bench / bench`

### Client

```bash
./hf_client submit 20 "hello"      # 送出挖礦工作，並在 client 端驗證答案
./hf_client stats                  # 查詢 server 統計
./hf_client ping                   # PING，顯示來回時間
./hf_client -x submit 16 "secret"  # 啟用 XOR 加密
./hf_client -b 5                   # 互動模式，每 5 秒閒置時送 heartbeat，斷線自動重連
```

| 選項 | 說明 | 預設 |
|---|---|---|
| `-h HOST` / `-p PORT` | server 位址 | 127.0.0.1 / 9600 |
| `-u USER` / `-P PASS` | 帳號密碼 | alice / alice123 |
| `-x` | payload XOR 加密 | 關閉 |
| `-b SEC` | heartbeat 間隔（0 = 關閉）| 20 |
| `-n` | 不登入（測試 `NOT_AUTHENTICATED`）| |
| `-v` | 顯示 DEBUG log | |

互動模式指令：`submit <difficulty> <data> [timeout_ms]`、`stats`、`ping`、`corrupt [次數]`、`quit`

### 壓力測試

```bash
./hf_bench -t 100 -n 10 -d 20 -s results/e1_summary.csv -o results/e1_requests.csv
```

| 選項 | 說明 | 預設 |
|---|---|---|
| `-t` | 並行連線（thread）數 | 100 |
| `-n` | 每個 thread 的工作數 | 10 |
| `-d` | difficulty | 20 |
| `-T` | 每個工作的期限（ms）| 30000 |
| `-o FILE` | 每筆請求明細 CSV | |
| `-s FILE` | 總結附加到 CSV（多次執行後方便畫圖）| |
| `-x` | XOR 加密 | |

---

## 實驗

| # | 實驗 | 指令 | 負責 |
|---|---|---|---|
| E1 | 100 threads 壓測，全部成功且 client 驗證通過 | `make test`（需先啟動 server）| A |
| E2 | 礦工數 1 / 2 / 4 / 8 的擴展性 | `make bench` → `results/scaling.csv` | C |
| E3 | 無鎖版本領取 nonce 區段會重複 | `make demo_unsafe` | C |
| E4 | 無鎖版本出現多個得標者 | `make demo_unsafe` | C |
| E5 | 壞 checksum → `BAD_CHECKSUM`，3 次後斷線 | `./hf_client corrupt` | A |
| E6 | 錯誤密碼 / 未登入 | `./hf_client -P wrong stats`、`./hf_client -n submit 10 abc` | A |
| E7 | 工作逾時 → `TIMEOUT`，礦工停止 | `make demo_e7` | B |
| E8 | Ctrl+C graceful shutdown | `make demo_e8` | B |
| E9 | `kill -9` 子行程後自動重生 | `make demo_e9` | B |
| E10 | Server 重啟後 client 自動重連 | `./hf_client -b 2`，再關閉並重啟 server | A |

其他測試：`make unittest`（函式庫）、`make enginetest`（引擎與 IPC）、`make servertest`（server 整合測試）

實驗結果與設計理由見 [`docs/DESIGN.md`](docs/DESIGN.md)。

---

## 目錄結構

```
.
├── Makefile
├── users.txt              測試帳號
├── include/               共用標頭（協定、函式庫、shared memory、引擎介面）
├── lib/                   libhfcommon.so 原始碼（A）
├── server/                hf_server（B：架構；C：引擎與 IPC）
│   └── fake/              假引擎（B 在 C 完成前開發用）
├── client/                hf_client、hf_bench（A）
├── tests/                 單元測試與整合測試
├── scripts/               實驗腳本
└── docs/
    ├── PROTOCOL.md        協定規格
    └── DESIGN.md          架構、lock 設計理由、實驗結果
```
