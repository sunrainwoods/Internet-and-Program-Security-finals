# HashForge 系統設計與實驗報告

> 網路系統程式開發與安全｜期末專題  
> 本文件說明 HashForge 的系統架構、IPC 與同步設計理由、安全性／可靠性機制，以及實驗驗證結果。

---

## 1. 系統總覽與架構

HashForge 採用 **Multi-Thread Client（`hf_bench` / `hf_client`）** 搭配 **Multi-Process Server（Master + Prefork 連線 Workers + 礦工 Workers）**，透過共用動態函式庫 `libhfcommon.so` 與自訂二進位協定（詳見 [`PROTOCOL.md`](PROTOCOL.md)）通訊，Server 內部則以 **POSIX Shared Memory（`/hashforge_shm`）** 進行跨行程任務排程與統計同步。

---

## 2. 協定、函式庫與 Client 設計（組員 A）

對應原始碼：`include/hf_net.h`／`hf_proto.h`／`hf_pow.h`／`hf_log.h`、`lib/*.c`（`libhfcommon.so`）、`client/session.c`、`client/hf_client.c`、`client/hf_bench.c`、`client/stats.c`、`tests/test_lib.c`。協定的完整規格（欄位、OpCode、狀態碼、封包範例）見 [`PROTOCOL.md`](PROTOCOL.md)。

### 2.1 共用函式庫 `libhfcommon.so`

| 模組 | 內容 | 使用者 |
|---|---|---|
| `hf_net` | `hf_listen`、`hf_connect`（可設逾時的 non-blocking connect）、`hf_send_all`、`hf_recv_exact`、`hf_set_timeout` | Client、Server |
| `hf_proto` | `hf_send_msg`／`hf_recv_msg`（封包收送與驗證）、CRC32、XOR、所有 body 的 pack／unpack | Client、Server |
| `hf_pow` | `hf_pow_hash`、`hf_pow_check`、`hf_auth_proof`、`hf_random_bytes`（SHA-256 使用 OpenSSL `libcrypto`）| 礦工挖礦、Client 驗證答案、雙方登入 |
| `hf_log` | `[時間][pid][tid][等級][標籤]` 格式的 log | 所有 process |

選擇**動態函式庫（.so）**而不是靜態函式庫：Client 和 Server 共用同一份機器碼，修改函式庫後只需重新編譯 `.so`。執行檔以 `-Wl,-rpath,'$ORIGIN'` 連結，放在專案根目錄就能直接執行，不需要設定 `LD_LIBRARY_PATH`。

`hf_pow` 放在共用函式庫裡有實際的理由：Server 的礦工用它挖礦、Client 用**同一份程式碼**重算 hash 驗證答案；登入的 `proof = SHA256(challenge ‖ password)` 也由雙方呼叫同一個 `hf_auth_proof()` 計算，避免兩邊實作不一致。

幾個實作上的細節：

| 問題 | 做法 |
|---|---|
| TCP 是位元組串流，一次 `recv` 可能只拿到部分資料 | `hf_recv_exact` 迴圈讀滿指定長度；`EINTR` 重試；`recv` 回傳 0 判定對方關閉 |
| 對方斷線時 `send` 會觸發 `SIGPIPE`，預設會終止整個 process | 一律使用 `send(..., MSG_NOSIGNAL)`，改為回傳 `HF_ERR_CLOSED` |
| 多個 process／thread 同時寫 log，輸出互相交錯 | 先用 `vsnprintf` 組好整行，再用一次 `write()` 寫出（小於 `PIPE_BUF` 的寫入不會交錯）|
| 不同 CPU 的 byte order 不同 | 所有欄位以 `put_u16/u32/u64`、`get_*` 逐欄位轉成 big-endian，不直接 `memcpy` struct（struct 有 padding）|
| CRC32 查表在多執行緒下的初始化 | 以 `pthread_once` 只建表一次 |

### 2.2 協定設計重點

Header 固定 20 bytes：`length(4) | magic(2) | version(1) | flags(1) | opcode(2) | status(2) | req_id(4) | CRC32(4)`。

- **length 放在最前面**：接收端先讀 4 bytes 就知道整個封包多長，解決 TCP 黏包／拆包問題。
- **回應 opcode = 請求 opcode | `0x8000`**、**`req_id` 原樣回傳**：Client 能確認收到的回應確實對應自己的請求。
- **錯誤分兩類處理**（`hf_recv_msg` 的回傳值）：
  - CRC 錯誤、magic／version 錯誤：整個封包**已經讀完**，下一個封包的起點仍然確定，連線可以繼續使用（Server 累積 3 次才斷線）。
  - `length` 不合法（`HF_ERR_BAD_LEN`）：無法判斷下一個封包從哪裡開始，連線已經失去同步，回覆 `BAD_HEADER` 後**立即關閉**。

### 2.3 安全性設計

| 機制 | 防範的問題 | 設計理由 |
|---|---|---|
| **CRC32 checksum** | 傳輸錯誤、封包被竄改 | 涵蓋整個封包（含 header），計算時 checksum 欄位填 0；計算的是加密後、實際在網路上傳送的 bytes，接收端驗證時不需要先解密 |
| **Challenge-response 登入** | 密碼被竊聽、重放攻擊 | 密碼本身從不在網路上傳送；Server 每次產生 16 bytes 的新亂數 challenge，錄下的 proof 無法在下一次登入重複使用 |
| **帳號不存在與密碼錯誤回覆相同** | 帳號列舉 | 兩種情況都回 `AUTH_FAILED`，攻擊者無法藉此判斷哪些帳號存在（E6）|
| **XOR 加密（選用，`hf_client -x`）** | 明文傳輸 | `flags` bit0 標示；送出時加密 body 的**副本**，不改動呼叫者的資料。XOR 只能避免一眼看出明文，並非真正的加密 |
| **先檢查 length 再配置記憶體** | 惡意 client 填入巨大 length，讓 server 配置大量記憶體 | `length` 不在 20–65536 之間就直接拒絕，完全不呼叫 `malloc` |
| **整個封包共用一個讀取期限** | Slowloris（每隔一段時間送 1 byte，長期佔住連線 worker）| `hf_recv_exact` 在開始時以 `CLOCK_MONOTONIC` 算出期限，不因收到部分資料而重新計時 |
| **username 字元限制** | 利用 `:` 或換行混淆 `users.txt` 的解析 | 只接受 1–32 個可見 ASCII 字元，且不可含 `:` |

### 2.4 Client 架構

**`client/session.c`：共用的連線封裝**
`hf_client` 和 `hf_bench` 共用連線、登入（HELLO → CHALLENGE → PROOF → OK）、請求與重連的邏輯。每個請求帶遞增的 `req_id`，收到 `req_id` 不符的封包會丟棄；`SUBMIT_JOB` 的等待時間設為「工作期限 + 2 秒網路餘裕」，避免 server 剛好在期限回覆 `TIMEOUT` 時 client 先放棄等待。

**`hf_client`：Heartbeat 與自動重連（E10）**

```
主執行緒：讀取指令 ──┐
                      ├─ 共用一條連線，以 mutex 保護（一問一答不可交錯）
Heartbeat 執行緒 ────┘   閒置超過 N 秒送 PING；PING 失敗 → 自動重連
```

- **指數退避（exponential backoff）**：重連失敗後等待 1、2、4、8 秒（上限 8 秒）再試。server 剛重啟、還沒準備好時，不會被大量重連請求淹沒。
- **可中斷**：等待期間每 0.1 秒檢查一次結束旗標，使用者輸入 `quit` 或按 Ctrl+C 時能在 0.1 秒內結束（SIGINT handler 只設旗標，符合 async-signal-safe 的要求）。
- 重新登入被拒（`AUTH_FAILED`）時停止重連，避免以錯誤密碼無限重試。
- Heartbeat 間隔預設 20 秒，小於 server 的閒置斷線時間（60 秒）。

**`hf_bench`：壓力測試（E1）**

| 設計 | 理由 |
|---|---|
| 每個 thread 一條 TCP 連線 | 真正產生 N 條並行連線，而不是共用連線排隊 |
| `pthread_barrier`：所有 thread 都連線、登入完成後才同時開始送工作 | 確保量測期間真的有 N 條並行連線；登入時間不計入 latency |
| 每個 thread 只寫自己的結果陣列，全部 `join` 之後才合併 | 量測期間完全不需要上鎖，不會因為統計本身拉高 latency |
| 以 `CLOCK_MONOTONIC` 計時 | 不受系統時間調整影響 |
| 百分位數用 nearest-rank 法 | 排序後取第 ⌈p/100 × n⌉ 筆，結果一定是實際量到的值 |
| 每筆回應都在 client 端重算 SHA-256 | 不信任 server：確認回傳的 hash 正確，且前 difficulty bit 為 0 |

### 2.5 函式庫測試

`make unittest` 共 52 項測試，全部通過；另外以 AddressSanitizer 與 UndefinedBehaviorSanitizer 執行，沒有記憶體錯誤或 memory leak。涵蓋的情境包含：

- CRC32 與 SHA-256 的標準測試值（`"123456789"` → `0xCBF43926`、`SHA256("abc")`）
- 資料分 3 次到達仍能讀滿、200 ms 逾時的實際等待時間、對方送一半就斷線
- 對已關閉的連線送資料不會被 `SIGPIPE` 終止
- 改壞 1 byte → `BAD_CHECKSUM`，且**下一個封包仍能正確讀到**
- `length = 2 GB` → 立即回傳 `HF_ERR_BAD_LEN`，不配置記憶體
- 最大 body（65,516 bytes）完整收送、XOR 加密後封包中找不到明文

### 2.6 實驗結果（E1、E5、E6、E10）

測試環境：WSL2 Ubuntu 24.04；server 使用預設值（16 個礦工、128 個連線 worker），所有指令皆在同一台機器上執行。

#### E1：100 條並行連線壓力測試

指令：`./hf_bench -t 100 -n 10 -d <difficulty> -s results/e1_summary.csv`（100 threads，每個 thread 依序送出 10 個工作，每個工作期限 30 秒）。

![E1 壓力測試（difficulty 18）](images/e1_bench_d18.png)

| 項目 | difficulty 18 | difficulty 20（過載測試）|
|---|---:|---:|
| 並行連線（登入成功）| 100（100）| 100（100）|
| 總請求 | 1,000 | 1,000 |
| 成功 | **1,000** | 930 |
| 逾時（`TIMEOUT`）| 0 | 70 |
| Client 驗證失敗 | **0** | **0** |
| 網路錯誤 | 0 | 0 |
| 總耗時 | 29.89 秒 | 126.37 秒 |
| Throughput | **33.46 jobs/s** | 7.36 jobs/s |
| 有效 hash rate | 8.69 M hashes/s | 6.03 M hashes/s |
| Latency min / avg | 12.6 / 2,552.3 ms | 15.9 / 9,122.2 ms |
| Latency p50 / p95 / p99 | 1,587.2 / 6,894.9 / 8,623.5 ms | 8,106.3 / 25,365.4 / 28,147.3 ms |
| Latency max | 13,267.9 ms | 29,675.8 ms |

**觀察與分析**：

- **difficulty 18：100 條連線全部登入，1,000 個工作全部成功，client 端重算 SHA-256 全部驗證通過**，證明 server 能穩定承受 100 條並行連線。
- **Latency 主要來自排隊，不是網路**：最小值只有 12.6 ms（工作剛好很快解出），但平均 2.6 秒。原因是 100 個工作同時分享 16 個礦工的算力；加上 PoW 的運算量本身是隨機的（期望值 2^difficulty 次，但每次實際需要的次數差異很大），所以 latency 分布有明顯的長尾（p99 是 p50 的 5.4 倍）。
- **difficulty 20 是刻意的過載測試**：運算量是 difficulty 18 的 4 倍，100 個工作同時排隊時，平均每個工作要等 9 秒以上，運氣差的工作會超過 30 秒期限。結果有 70 個工作逾時，但：
  - 逾時的工作都**準時在 30 秒收到 `TIMEOUT`**（最大 latency 29.68 秒，緊貼期限），不是連線被切斷；
  - **網路錯誤 0、client 驗證失敗 0**，server 在過載下沒有崩潰，也沒有回傳錯誤的答案；
  - 逾時後連線仍然正常，bench 接著送下一個工作，最後全部以 `BYE` 正常結束。

![E1 過載測試（difficulty 20）：70 個工作在 30 秒期限收到 TIMEOUT，網路錯誤與驗證失敗皆為 0](images/e1_bench_d20_overload.png)
- **有效 hash rate 低於 server 的原始算力**：bench 只累計「成功解出的工作」的 `hashes_tried`，不包含逾時工作已經算過的部分，也不包含工作解出後其他礦工到下一個檢查點前多算的尾數。E7 顯示 16 個礦工全速計算時約為 21 M hashes/s，因此 8.69 M hashes/s 代表的是「有轉換成答案」的算力。

#### E5：Integrity Check（CRC32）

指令：`./hf_client corrupt`。Client 手動組出一個 PING 封包，算好 CRC32 後**故意改壞 1 個 bit**，連續送出 3 次：

![E5 壞 checksum](images/e5_corrupt.png)

```text
第 1 個壞封包 → BAD_CHECKSUM
第 2 個壞封包 → BAD_CHECKSUM
第 3 個壞封包 → BAD_CHECKSUM
之後送 PING → 連線已被關閉（server 已主動斷線）
```

Server log（節錄，省略日期與 pid）：

```text
[20:13:29.543][WARN ][conn-74] 收到錯誤封包：BAD_CHECKSUM（第 1 次）
[20:13:29.543][WARN ][conn-74] 收到錯誤封包：BAD_CHECKSUM（第 2 次）
[20:13:29.543][WARN ][conn-74] 收到錯誤封包：BAD_CHECKSUM（第 3 次）
[20:13:29.543][WARN ][conn-74] 錯誤封包累積 3 次，斷線
```

**結論**：被改壞的封包都被偵測並拒絕，server 每次都帶著原本的 `req_id` 回覆 `BAD_CHECKSUM`；前兩次之後連線仍可使用（壞封包已完整讀完，沒有失去同步），累積 3 次後 server 主動斷線，防止惡意 client 持續送垃圾資料。

#### E6：Authentication

指令：`./hf_client -P wrong stats`、`./hf_client -u nobody -P x stats`、`./hf_client -n submit 10 abc`。

![E6 登入驗證](images/e6_auth.png)

| 情境 | Client 收到 | Server log |
|---|---|---|
| 帳號存在、密碼錯誤（alice / wrong）| `AUTH_FAILED` | `使用者 "alice" 登入失敗（第 1 次）` |
| 帳號不存在（nobody）| `AUTH_FAILED` | `使用者 "nobody" 登入失敗（第 1 次）` |
| 未登入就送 `SUBMIT_JOB` | `NOT_AUTHENTICATED`（0.1 ms）| — |

**結論**：未通過 challenge-response 驗證的連線無法使用需要登入的功能。帳號不存在和密碼錯誤得到**完全相同**的回覆，攻擊者無法藉由回覆差異列舉帳號；同一連線登入失敗 3 次 server 就會斷線（`make servertest` 驗證）。

#### E10：Heartbeat 與自動重連

左邊終端機執行 server，右邊執行 `./hf_client -b 2`（每 2 秒閒置時送 PING）；在 server 端按 Ctrl+C，約 13 秒後重新啟動 server。

![E10 自動重連](images/e10_reconnect.png)

| 時間 | 事件 |
|---|---|
| 20:15:03.705 | Server 收到 Ctrl+C，開始 graceful shutdown；0.5 秒內回收 144 個子行程並刪除 shared memory |
| 20:15:05.302 | Client 的 heartbeat PING 失敗，偵測到斷線，開始自動重連 |
| 05.302 → 06.314 → 08.377 → 12.474 | 第 1–4 次重連失敗（`Connection refused`），等待時間依指數退避為 1、2、4、8 秒 |
| 20:15:16.704 | Server 重新啟動 |
| 20:15:20.647 | Client 第 5 次重連成功，並**自動重新登入**（新 session）|

**結論**：Client 在 server 消失後 2 秒內（一個 heartbeat 週期）就偵測到斷線，並以指數退避持續重試；server 恢復後，client 在下一次重試時自動完成重新連線與登入，使用者不需要手動重新啟動 client。

---

## 3. Server 架構與可靠性設計（組員 B）

對應原始碼：`server/main.c`（master）、`server/conn_worker.c`（連線 worker）、`server/signals.c`、`server/server.h`、`tests/test_server.c`、`scripts/demo_timeout.sh`／`demo_shutdown.sh`／`demo_respawn.sh`。

### 3.1 行程架構（Prefork）

```
hf_server (master)                         ── 不處理任何連線，只負責管理
├── shm_create("/hashforge_shm")           ── 在 fork 之前建立，子行程直接繼承 mapping
├── hf_listen(port) → listen fd            ── 在 fork 之前建立，所有連線 worker 共用
├── hf-miner-0 … hf-miner-(M-1)            ── 礦工（C 的 miner_main），預設 M = CPU 核心數
└── hf-conn-0  … hf-conn-(N-1)             ── 連線 worker，預設 N = 128，各自對同一個 listen fd 呼叫 accept4()
```

- **為什麼用 prefork 而不是「每條連線 fork 一次」**：fork 的成本在啟動時一次付清，連線進來時不需要 fork；workers 共用同一個 listen fd，由 kernel 決定由誰 `accept()`，不需要 master 轉送 fd。
- **一個 worker 同一時間只服務一條連線**：`SUBMIT_JOB` 會在 `engine_wait()` 阻塞直到工作結束，程式流程維持「一問一答」的簡單同步寫法；並行度由 worker 數量 N 決定（`-w` 可調，上限 128）。E1 的 100 條並行連線即由 100 個以上的 worker 同時服務。
- **一個 worker 崩潰只影響一條連線**：行程之間記憶體隔離，worker 被 `kill -9` 時只有它手上那條連線斷線，master 隨即重生（見 3.5）。
- **行程命名**：子行程以 `prctl(PR_SET_NAME)` 命名為 `hf-conn-N`／`hf-miner-N`，`ps`、`pgrep -x hf-miner-0` 可直接找到特定子行程，demo 腳本也靠這個名稱指定要 kill 的對象。

### 3.2 連線 worker 與登入流程

每條連線的處理流程（`serve_client()`）：

1. `accept4(SOCK_CLOEXEC)` → 設定 `TCP_NODELAY`（小封包一問一答，關閉 Nagle）與 5 秒 send 逾時。
2. **Challenge-Response 登入**：`LOGIN_HELLO(username)` → server 回 16 bytes 隨機 challenge → client 回 `SHA256(challenge ‖ password)` → server 以**常數時間比較**驗證，成功回 `LOGIN_OK(session_id)`。
   - 密碼不會出現在網路上；challenge 每次重新產生且**只能用一次**，攔截到的 proof 無法重放。
   - **帳號不存在時仍回一個 challenge**，最後同樣回 `AUTH_FAILED`，攻擊者無法藉此判斷帳號是否存在。
   - 同一條連線登入失敗 3 次即斷線，防止暴力猜密碼。
3. 未登入時只接受 `LOGIN_*`、`PING`，其他請求回 `NOT_AUTHENTICATED`。
4. 協定錯誤（CRC32 錯誤、header 不合法）回對應的錯誤狀態碼並保留原 `req_id`；累積 3 次斷線（E5）。
5. 收到 `BYE` 或 client 斷線後關閉 fd，回到 `accept()` 等下一條連線。

統計欄位分工：`total_requests`、`active_conns` 由連線 worker 維護；`jobs_solved`、`jobs_timeout`、`total_hashes` 由引擎（C）維護。

### 3.3 Timeout 設計

| 期限 | 預設 | 作用 | 觸發後 |
|---|---:|---|---|
| 登入期限 | 10 秒 | 連上後必須在期限內完成登入，避免只連線不登入的連線佔住 worker | 斷線 |
| 閒置期限 | 60 秒 | 已登入但完全不送封包；client 以 heartbeat `PING` 維持連線（E10） | 斷線 |
| 封包期限 | 5 秒 | 封包開始傳送後必須在期限內傳完，防止 slowloris 式「慢慢送」攻擊 | 斷線 |
| 工作期限 | 30 秒（client 可指定，上限 600 秒） | `SUBMIT_JOB` 的 PoW 工作在期限內沒解出 | 回 `TIMEOUT`，並請引擎讓礦工停手（E7） |

等待時一律以 `poll()` 分成 **500 ms 的小段**，每段之間檢查 `shutting_down`；因此即使 worker 正在等 client 送下一個封包，關閉時也能在 0.5 秒內反應。

### 3.4 Signal 處理

原則：**signal handler 只設定 `volatile sig_atomic_t` 旗標**，不呼叫 `printf`、`hf_log`、`malloc` 等非 async-signal-safe 函式；實際處理都在主迴圈中進行。

| Signal | Master | 子行程 |
|---|---|---|
| `SIGINT` | 計數（第 1 次 graceful shutdown，第 2 次強制結束） | **忽略** |
| `SIGTERM` | 同 `SIGINT` | 設旗標 → 結束主迴圈 |
| `SIGCHLD` | 設旗標（`SA_NOCLDSTOP`），主迴圈 `waitpid(WNOHANG)` 回收 | 預設 |
| `SIGPIPE` | 忽略（改由 `send()` 回傳 `EPIPE` 處理） | 忽略 |

- **為什麼子行程忽略 `SIGINT`**：在終端機按 Ctrl+C 時，kernel 會把 `SIGINT` 送給整個 process group。若每個子行程各自結束，master 就無法控制關閉順序（例如礦工先死、連線 worker 還在等結果）。因此子行程忽略 `SIGINT`，**由 master 統一指揮**。
- **不設 `SA_RESTART`**：讓 master 的 `nanosleep()`、子行程阻塞中的 `accept()` 被 signal 打斷並回傳 `EINTR`，立刻回到迴圈開頭檢查旗標。
- **避免「檢查完旗標、還沒進 `accept()` 就收到 signal」的競爭**：listen fd 設定 1 秒 `SO_RCVTIMEO`，`accept()` 最慢 1 秒也會醒來重新檢查 `shutting_down`，不會永遠睡著。

### 3.5 SIGCHLD 崩潰重生與孤兒資源清理

Master 主迴圈每 200 ms（或被 `SIGCHLD` 打斷時）以 `waitpid(-1, WNOHANG)` 回收所有結束的子行程，依 pid 找出它的角色與編號後：

1. **記錄原因**：`exit code` 或被哪個 signal 終止。
2. **連線 worker 專屬的清理**（必須在 `waitpid` 之後、重生之前，pid 才不會被新行程重用）：
   - **孤兒工作**：worker 可能死在 `engine_submit()` 之後、`engine_release()` 之前，該工作再也沒有人會等。master 呼叫 C 提供的 `engine_cleanup_owner(pid)`，依 `owner_pid` 釋放格子並讓礦工停手。
   - **連線數修正**：被 `kill -9` 的 worker 來不及執行 `active_conns--`。master 在 fork 前用 `mmap(MAP_SHARED | MAP_ANONYMOUS)` 建立 B 自用的「worker 是否正在服務連線」旗標陣列；worker 在同一把 `stats.lock` 內同時修改 `active_conns` 與自己的旗標，master 回收時若發現旗標為 1 就代為減回。此設計**不需要修改小組共用的 `hf_shm_t`**。
3. **重生**：在同一個編號重新 fork。若子行程出生**不到 1 秒**就死掉，延後 1 秒才重生，避免程式有 bug 時陷入瘋狂 fork 的崩潰迴圈（crash loop）。

若子行程是在持有 shared memory 的 mutex 時被殺，下一個上鎖者會收到 `EOWNERDEAD` 並呼叫 `pthread_mutex_consistent()` 恢復（見 4.3），master 自己存取 `stats.lock`、`table_lock` 時也同樣處理。

### 3.6 Graceful Shutdown

收到第一次 `SIGINT`／`SIGTERM` 後，master 依序執行：

```
1. shm->shutting_down = 1（加 memory barrier）
      ├─ 連線 worker：新請求一律回 SHUTTING_DOWN（BYE 除外）
      └─ engine_wait()：進行中的工作在約 1 秒內回傳 SHUTTING_DOWN，client 收到明確的回覆而不是斷線
2. broadcast work_cv（保險：叫醒任何還在等待的礦工）
3. SIGTERM 給所有子行程：讓阻塞在 accept() 的 worker 立刻醒來
4. 等待回收所有子行程
      └─ 超過 10 秒，或使用者再按一次 Ctrl+C → 對剩下的子行程送 SIGKILL
5. close(listen fd)、shm_destroy()：只有 master 負責刪除 /hashforge_shm
```

這個順序保證：**進行中的 client 一定先收到回覆、再看到連線關閉**；所有子行程都被回收，不留下 zombie；shared memory 一定被刪除，下次啟動不會因為 `O_EXCL` 而失敗。

### 3.7 實驗結果（E7、E8、E9）

測試環境：WSL2 Ubuntu 24.04；除特別註明外為預設值 16 個礦工、128 個連線 worker。三個實驗都有自動化腳本，輸出 `PASS`／`FAIL`，log 存在 `results/`。

#### E7：工作逾時（`make demo_e7`）

送出 `difficulty = 32`（期望約需 2³² 次雜湊，幾乎不可能在期限內解出）、`timeout = 3000 ms` 的工作：

![E7 工作逾時](images/e7_timeout.png)

| master 每秒統計 | hashes/s | 說明 |
|---|---:|---|
| 18:53:26.733 | 21.28 M | 16 個礦工全速計算 |
| 18:53:27.742 | 21.24 M | 仍在計算 |
| （第 3.00 秒） | — | client 收到 `TIMEOUT` |
| 18:53:28.745 | 20.21 M | 這一秒內大部分時間工作仍在進行；`timeout` 計數變為 1 |
| 18:53:29.752 | **0.00 M** | 礦工於下一個檢查點（每 4096 次）發現工作已結束，全部停手 |

**結論**：逾時判定精準（3.00 秒），且逾時的工作不會繼續浪費 CPU。

#### E8：Graceful Shutdown

**(a) 自動 demo（`make demo_e8`）**：server 有 144 個子行程（128 連線 worker + 16 礦工），送出一個 `difficulty = 31` 的工作，2 秒後對 master 送 `SIGINT`。

![E8 自動 demo](images/e8_shutdown_demo.png)

| 檢查項目 | 結果 |
|---|---|
| 進行中的工作 | client 收到 `SHUTTING_DOWN`（而非連線被切斷） |
| 從開始 shutdown 到 144 個子行程全部回收 | 約 10 ms（18:54:48.199 → 18:54:48.209） |
| master exit code | 0 |
| 殘留子行程 | 0 |
| `/dev/shm/hashforge_shm` | 已刪除 |

**(b) 壓測進行中按 Ctrl+C（題目要求的情境）**：左邊 `./hf_server -m 4`，右邊 `./hf_bench -t 50 -n 10 -d 22 -o results/e8_bench.csv`，壓測進行約 7 秒、已完成 29 筆工作時在 server 端按 Ctrl+C。

![E8 壓測中按 Ctrl+C（1）](images/e8_shutdown_bench_1.png)

![E8 壓測中按 Ctrl+C（2）](images/e8_shutdown_bench_2.png)

| 檢查項目 | 結果 |
|---|---|
| 按下 Ctrl+C → 所有子行程回收 → shm 刪除 | 18:58:12.037 → 12.042 → 12.043（約 6 ms） |
| bench 收到 `SHUTTING_DOWN` 的請求 | **100 筆**（`grep -c SHUTTING_DOWN results/e8_bench.csv`） |
| 殘留子行程（`pgrep -c hf-`） | 0 |
| `/dev/shm` 中的 `hashforge_shm` | 不存在 |

bench 統計為「成功 29、其他錯誤 100、網路錯誤 50」，三者都是預期行為：

1. 按下 Ctrl+C 時，50 條連線上**進行中的工作**全部收到 `SHUTTING_DOWN`（50 筆）。
2. bench 不知道 server 正在關閉，每條連線再送一筆新工作，server 在關閉期間**拒絕新工作**並回覆 `SHUTTING_DOWN`（50 筆，合計 100 筆）。
3. 之後 server 關閉連線，bench 再送時發現**連線已斷**（50 筆網路錯誤），重連失敗後結束。

也就是說，**每個 client 都先收到明確的 `SHUTTING_DOWN` 回覆，連線才被關閉**，沒有任何請求被無聲丟棄。

#### E9：崩潰重生（`make demo_e9`）

![E9 崩潰重生](images/e9_respawn.png)

| 步驟 | 結果 |
|---|---|
| `kill -9 hf-miner-0` | master 記錄「被 signal 9（Killed）終止」；礦工 #0 在 1 秒後重生（01.855 → 02.872），因為它剛出生不到 1 秒，觸發崩潰迴圈節流 |
| `kill -9 hf-conn-0`（閒置中） | 連線 worker #0 立即重生（03.869 → 03.869） |
| `kill -9` 正在處理工作的連線 worker | 引擎清理孤兒工作（`清理孤兒工作：slot 0（job 1，原 owner pid 695，狀態 1）`）；礦工停止計算（hashes/s = 0）；`active_conns` 由 master 修正回 0 |
| 重生後送出新工作 | 登入、`SUBMIT_JOB difficulty 16` 成功，client 驗證通過 |

**結論**：任何單一子行程崩潰都不會讓 server 停止服務，也不會留下佔用 CPU 的孤兒工作或錯誤的統計數字。

---

## 4. 挖礦引擎、Shared Memory 與跨行程同步設計（組員 C）

對應原始碼：`include/hf_shm.h`、`include/engine.h`、`server/shm.c`、`server/engine.c`、`server/miner.c`、`tests/test_engine.c`。

### 4.1 Shared Memory 結構設計（`hf_shm_t`）

Server 啟動時由 Master 在 `fork()` 任何子行程之前呼叫 `shm_create()`，透過 `shm_open("/hashforge_shm", O_CREAT | O_EXCL | O_RDWR, 0600)` + `ftruncate()` + `mmap(..., MAP_SHARED, ...)` 建立單一塊共用記憶體，子行程 `fork()` 後直接繼承 mapping（亦支援獨立測試行程以 `shm_attach()` 附掛）。

核心結構包含三個層級：

```
hf_shm_t ("/hashforge_shm")
├── magic / shutting_down / next_job_id / start_time
├── table_lock (PTHREAD_PROCESS_SHARED + ROBUST)   ── 保護工作槽配置與釋放
├── work_cv    (PTHREAD_PROCESS_SHARED)            ── 關閉與排程通知
├── jobs[MAX_JOBS = 256] (hf_job_t)
│   ├── lock       (PTHREAD_PROCESS_SHARED + ROBUST) ── 保護單一工作欄位
│   ├── done       (sem_t, pshared=1)                ── 礦工得標後 sem_post 通知連線 worker
│   ├── generation (uint32_t)                        ── 格子每次釋放遞增，防礦工誤寫舊工作
│   ├── owner_pid  (pid_t)                           ── 記錄提交此工作的連線 worker pid（孤兒工作清理用）
│   ├── state      (JOB_FREE / RUNNING / SOLVED / TIMEOUT / CANCELLED)
│   ├── difficulty / data_len / data[256]
│   ├── next_nonce (臨界區 #1：分段發派的下一段起點，每段 CHUNK_SIZE = 65536)
│   ├── hashes_tried (每 4096 次以 lock-free atomic 即時累加，降低回報誤差)
│   └── nonce / hash[32] / winner (臨界區 #2：第一個解出者寫入)
├── stats (hf_stats_t)
│   └── lock (PTHREAD_PROCESS_SHARED + ROBUST) + total_requests / jobs_solved / jobs_timeout / total_hashes / active_conns
└── miner_pids[64] / miner_heartbeat[64]
```

**關鍵欄位設計理由**：

1. **`generation` 版本號（解決 ABA / 槽位重用問題）**：
   當某個工作被礦工 A 解出、連線 worker 呼叫 `engine_release()` 歸還格子並迅速被下一筆工作重用時，原本還在算舊工作剩餘區段的礦工 B 可能會晚幾毫秒才回來寫入結果。礦工領取區段時會先記下 `my_gen = job->generation`，計算過程與寫回結果前都會比對 `job->generation == my_gen`，只要格子已被釋放（`generation++`），礦工便立即放棄舊結果，絕不污染新工作。
2. **`owner_pid` 與 `engine_cleanup_owner()`（防止孤兒工作洩漏）**：
   若連線 worker 在呼叫 `engine_submit()` 後、`engine_release()` 前意外崩潰（例如被 `SIGKILL`），該工作將無人呼叫 `engine_release()`，導致礦工白白浪費 CPU 且 `jobs[]` 格子永久洩漏。因此在 `engine_submit()` 時記錄 `job->owner_pid = getpid()`；Master 在 `waitpid()` 回收死掉的連線 worker 之後、重生之前呼叫 `engine_cleanup_owner(pid)`，將該行程擁有的非 `JOB_FREE` 格子遞增 `generation++` 並重置為 `JOB_FREE`，讓仍在算該工作的礦工於下次檢查點立刻停手。
3. **即時更新 `hashes_tried`**：
   若礦工等到整個 `CHUNK_SIZE`（65536 次）算完才更新 `job->hashes_tried`，在某礦工提早得標時 `engine_wait()` 會立刻回傳，導致其他礦工算到一半的次數漏計。因此礦工每算 4096 次便以 `__atomic_fetch_add(&job->hashes_tried, delta, __ATOMIC_RELAXED)` 即時累加（無鎖競爭、成本幾乎為零），使 `JOB_RESULT.hashes_tried` 成為貼近真實算力的約略值（實測與 `stats.total_hashes` 一致度達 98% 以上）。

---

### 4.2 Lock 順序與無鎖計算原則

為避免跨行程 Deadlock 並最大化多核平行吞吐量，所有存取 Shared Memory 的程式碼嚴格遵守兩條規則：

1. **全域固定 Lock 順序**：
   ```
   table_lock  ──▶  job.lock  ──▶  stats.lock
   ```
   任何函式絕不反向加鎖（例如持有 `job.lock` 時絕不去搶 `table_lock`），從結構上杜絕循環等待（circular wait）。
2. **計算 SHA-256 時絕對不持有任何鎖**：
   礦工只在「臨界區 #1（複製工作參數並領取 `[start_nonce, start_nonce + 65536)`）」與「臨界區 #2（回報剩餘算力與宣告得標）」短暫持鎖數微秒；實際最耗時的 65,536 次 SHA-256 運算完全在無鎖狀態下於各自的 CPU 核心平行執行，並每 4,096 次檢查一次 `shutting_down`、`generation` 與 `state`，確保他礦工得標或工作逾時時能迅速停手。

---

### 4.3 Robust Mutex 與 `EOWNERDEAD` 崩潰恢復

在 Multi-Process 架構下，如果某個礦工或連線 worker 在持有 shared memory mutex 期間遭到 `kill -9`（`SIGKILL`），普通的 `pthread_mutex_t` 會永久卡在 locked 狀態，導致整個 Server 死結。

因此我們在 `server/shm.c` 初始化 `table_lock`、`jobs[i].lock` 與 `stats.lock` 時，全部設定：

```c
pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
```

並統一透過 `hf_robust_lock()`（`server/engine_internal.h`）上鎖：

```c
static inline void hf_robust_lock(pthread_mutex_t *m)
{
    int r = pthread_mutex_lock(m);
    if (r == EOWNERDEAD) {
        pthread_mutex_consistent(m);
    }
}
```

當持有鎖的子行程意外死亡時，下一個嘗試上鎖的行程會從核心收到 **`EOWNERDEAD`** 而非永久阻塞，呼叫 `pthread_mutex_consistent()` 宣告恢復一致性後即可繼續正常服務。此機制已於 `tests/test_engine.c` 與 `make demo_e9` 透過實際對礦工送出 `SIGKILL` 驗證通過。

---

### 4.4 為什麼礦工空閒時改用短退避輪詢，而不用 `pthread_cond_timedwait`？

在實測 **E9（對礦工送出 `kill -9` 後自動重生，接著執行 Graceful Shutdown）** 時，我們遇到一個經典的 Linux glibc（NPTL）系統限制：

- **`pthread_cond_t` 在 Linux glibc 中不具備 robust 特性**（不同於 `PTHREAD_MUTEX_ROBUST`）。
- glibc 的 `pthread_cond_t` 內部以兩組 waiter group（`G1` / `G2`）與 `__wrefs` 計數器追蹤等待中的執行緒／行程。
- 若某個空閒礦工正睡眠在 `pthread_cond_timedwait(&shm->work_cv, &shm->table_lock, &ts)` 中，此時遭到 `SIGKILL` 終止，該礦工無法執行離開 condvar 的清理程式，會永久殘留 `G1` 的 waiter refcount。
- 結果造成：後續呼叫 `pthread_cond_broadcast(&shm->work_cv)` 嘗試 quiesce 舊 group 時，以及關閉時呼叫 `pthread_cond_destroy(&shm->work_cv)` 等待 `__wrefs == 0` 時，**Master 行程會永久卡死（Deadlock）**。

**解法**：
在 `server/miner.c` 中，礦工發現目前沒有 `JOB_RUNNING` 工作時，**先解鎖 `table_lock`，再使用短時間指數退避 `nanosleep`（1 ms → 2 ms → … → 上限 20 ms）** 輪詢，一旦有工作立即回到 1 ms。

- 空閒時 CPU 使用率趨近 0%，有工作時冷啟動延遲 < 2 ms（相較 difficulty 20 單筆約 100–500 ms 可忽略，且高負載下礦工完全不會進入睡眠）。
- **任何時刻對任意礦工送出 `SIGKILL` 都不會損壞跨行程同步物件**，Graceful Shutdown 與 `shm_destroy()` 皆能於毫秒級乾淨結束。

---

## 5. 實驗結果與分析（組員 C：E2、E3、E4）

測試環境：WSL2 Ubuntu Linux（`gcc -O2`，OpenSSL `libcrypto` SHA-256）。

### 5.1 E2：多核心平行擴展性（1 / 2 / 4 / 8 礦工）

指令：`make bench`（執行 `scripts/bench_scaling.sh`，負載固定為 12 筆 `difficulty = 20` 的 PoW 工作，輸出至 `results/scaling.csv`）。

| 礦工數（`-m`） | 完成工作數 | 總耗時（ms） | Throughput（jobs/s） | Hash Rate（M hashes/s） | Job 加速比 | Hash 加速比 |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 12 | 3,657 | 3.28 | 3.14 | 1.00× | 1.00× |
| 2 | 12 | 1,982 | 6.05 | 5.93 | 1.84× | 1.89× |
| 4 | 12 | 1,245 | 9.64 | 10.05 | 2.94× | 3.20× |
| 8 | 12 | 871 | 13.78 | 15.08 | 4.20× | 4.80× |

![E2 Multi-Miner Scaling](images/e2_scaling.png)

**觀察與分析**：
- 礦工從 1 增加到 8 時，總算力由 **3.14 M hashes/s 提升至 15.08 M hashes/s（4.80× 加速）**，完成 12 筆工作的時間由 3.66 秒縮短至 0.87 秒（4.20× 加速），證明「計算 SHA-256 時不持鎖」的架構能有效發揮多核心平行效能。
- 加速比低於理想線性（8×）的原因包含：① 每次工作收尾時，其餘礦工在達到 4,096 次檢查點前會多算一小段尾數（Amdahl's Law 與收尾浪費）；② CPU 實體核心數與超執行緒（SMT）競爭以及 Turbo Boost 隨多核負載降頻。

---

### 5.2 E3 & E4：Lock 必要性對照實驗（Safe vs `-DHF_UNSAFE`）

指令：`make demo_unsafe`（執行 `scripts/demo_unsafe.sh`，以同一份 `server/miner.c` 原始碼加上 `-DHF_UNSAFE` 編譯旗標，移除臨界區 #1 與 #2 的 `job.lock`）。

> **實驗方法誠實說明（重要）**：
> 1. **刻意放大競爭視窗**：在真實多核 CPU 上，單純讀寫 `next_nonce` 或檢查 `job->state` 的競爭視窗僅有數十奈秒；為了在短時間的自動化測試中穩定重現並量化 race condition，`-DHF_UNSAFE` 版本刻意在臨界區 #1（讀寫 `next_nonce` 之間）加入 `sched_yield()` + `200 µs` 延遲，並在臨界區 #2（檢查 `state == JOB_RUNNING` 與寫入 `JOB_SOLVED` 之間）加入 `sched_yield()` + `1000 µs` 延遲。
> 2. **有鎖版本的「0 次」意義**：有鎖版本（SAFE）程式碼中並未包含重複偵測計數邏輯；其不會發生重複領取與重複得標，是因為 `job.lock` 互斥鎖在設計與執行順序上即保證了 check-then-act 的原子性，而非透過偵測器量測得到的 0 次。

#### E3：臨界區 #1（領取 nonce 區段）對照（4 礦工，6 筆，difficulty = 20）

| 版本 | 完成工作數 | `job_hashes_tried` | `total_hashes` | 重複領取 nonce 區段 |
|---|---:|---:|---:|---|
| **SAFE（有 `job.lock`）** | 6 / 6 | 5,818,985 | 5,892,713 | 受互斥鎖保護，不可能重複 |
| **UNSAFE（`-DHF_UNSAFE`）** | 6 / 6 | 6,121,948 | 6,175,196 | **偵測到 18 次重複領取** |

UNSAFE 版本實測 log 節錄（`results/e3_unsafe.log`）：
```text
[WARN ][miner-1] [UNSAFE][DUP-CHUNK] job 1 miner #1 重複領取 nonce 區段 [65536, 131072)（目前 next_nonce=131072）
[WARN ][miner-2] [UNSAFE][DUP-CHUNK] job 1 miner #2 重複領取 nonce 區段 [65536, 131072)（目前 next_nonce=131072）
[WARN ][miner-1] [UNSAFE][DUP-CHUNK] job 2 miner #1 重複領取 nonce 區段 [0, 65536)（目前 next_nonce=65536）
[WARN ][miner-3] [UNSAFE][DUP-CHUNK] job 2 miner #3 重複領取 nonce 區段 [0, 65536)（目前 next_nonce=65536）
```

**結論**：移除 `job.lock` 後，多位礦工會同時讀到相同的 `next_nonce`，導致多個核心重複計算同一段 `[start, start + 65536)` 雜湊區間，直接浪費算力並拖累吞吐量。

#### E4：臨界區 #2（宣告得標）對照（4 礦工，20 筆，difficulty = 8）

| 版本 | 實際提交並完成 | `stats.jobs_solved` 統計值 | 重複得標（`DOUBLE-WINNER`） |
|---|---:|---:|---|
| **SAFE（有 `job.lock`）** | 20 / 20 | **20**（精準一致） | 受互斥鎖保護，保證單一得標者 |
| **UNSAFE（`-DHF_UNSAFE`）** | 20 / 20 | **35**（異常多計 15 筆！） | **偵測到 15 次重複得標** |

UNSAFE 版本實測 log 節錄（`results/e4_unsafe.log`）：
```text
[WARN ][miner-2] [UNSAFE][DOUBLE-WINNER] job 1 已有得標者 miner #3，但 miner #2 也宣告得標（nonce=256）
[WARN ][miner-0] [UNSAFE][DOUBLE-WINNER] job 1 已有得標者 miner #3，但 miner #0 也宣告得標（nonce=65837）
[WARN ][miner-1] [UNSAFE][DOUBLE-WINNER] job 2 已有得標者 miner #3，但 miner #1 也宣告得標（nonce=66356）
[WARN ][miner-2] [UNSAFE][DOUBLE-WINNER] job 2 已有得標者 miner #3，但 miner #2 也宣告得標（nonce=131301）
```

**結論**：在低難度下多位礦工會幾乎同時找到不同合格 nonce；若沒有 `job.lock` 保護 `if (job->state == JOB_RUNNING)` → `job->state = JOB_SOLVED` 的 check-then-act，會導致多位礦工重複宣告得標、互相覆蓋 `job->nonce`／`job->hash`／`job->winner`，並造成全域統計 `stats.jobs_solved` 嚴重失真（20 筆工作被計為 35 筆）與重複 `sem_post`。
