# HashForge 系統設計與實驗報告

> 網路系統程式開發與安全｜期末專題  
> 本文件說明 HashForge 的系統架構、IPC 與同步設計理由、安全性／可靠性機制，以及實驗驗證結果。

---

## 1. 系統總覽與架構

HashForge 採用 **Multi-Thread Client（`hf_bench` / `hf_client`）** 搭配 **Multi-Process Server（Master + Prefork 連線 Workers + 礦工 Workers）**，透過共用動態函式庫 `libhfcommon.so` 與自訂二進位協定（詳見 [`PROTOCOL.md`](PROTOCOL.md)）通訊，Server 內部則以 **POSIX Shared Memory（`/hashforge_shm`）** 進行跨行程任務排程與統計同步。

---

## 2. 協定、函式庫與 Client 設計（組員 A）

> _（待組員 A 補上：`libhfcommon.so` 封裝、CRC32 / Challenge-Response / XOR 加密設計理由、`hf_bench` 壓測架構與 E1 / E5 / E6 / E10 實驗結果）_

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

![E8 壓測中按 Ctrl+C（1）](images/e8_shutdown_bench_1.webp)

![E8 壓測中按 Ctrl+C（2）](images/e8_shutdown_bench_2.webp)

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
