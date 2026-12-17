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

> _（待組員 B 補上：Master-Worker prefork 架構、Signal 處理、Graceful Shutdown、Timeout、SIGCHLD 崩潰重生、孤兒工作清理串接與 E7 / E8 / E9 實驗結果）_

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
