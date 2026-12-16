# HashForge 自訂應用層協定（Protocol v1）

> 負責人：A｜實作：`include/hf_proto.h`、`lib/proto.c`（`libhfcommon.so`）
> 本專案不使用 HTTP、WebSocket 等現成的應用層協定，Client 與 Server 之間的所有通訊都使用本文件定義的二進位協定，跑在 TCP 之上。

---

## 1. 設計原則

| 原則 | 做法 |
|---|---|
| 解決 TCP 黏包／拆包 | 每個封包的前 4 bytes 就是「整個封包的長度」，接收端先讀長度，再讀滿剩下的 bytes |
| 跨平台一致 | 所有多 byte 欄位一律使用 **network byte order（big-endian）**，逐欄位轉換，不直接 `memcpy` struct |
| 完整性 | 每個封包帶 **CRC32** checksum，涵蓋整個封包 |
| 快速過濾垃圾資料 | 固定的 magic number `0x4846`（"HF"）與版本號 |
| 請求與回應配對 | `req_id` 由 client 指定，server 原樣回傳 |
| 防止資源耗盡 | 封包長度上限 64 KiB，**先檢查長度才配置記憶體** |

---

## 2. 封包格式

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+---------------------------------------------------------------+
|                     length（整個封包長度）                       |   0
+-------------------------------+---------------+---------------+
|        magic = 0x4846         |  version = 1  |     flags     |   4
+-------------------------------+---------------+---------------+
|            opcode             |            status             |   8
+-------------------------------+-------------------------------+
|                            req_id                             |  12
+---------------------------------------------------------------+
|                       checksum（CRC32）                         |  16
+---------------------------------------------------------------+
|                       body（0–65516 bytes）                     |  20
|                              ...                              |
```

### 2.1 Header（固定 20 bytes）

| Offset | 欄位 | 型別 | 說明 |
|---|---|---|---|
| 0 | `length` | u32 | 整個封包長度（header + body），合法範圍 **20–65536** |
| 4 | `magic` | u16 | 固定 `0x4846`（ASCII "HF"）|
| 6 | `version` | u8 | 固定 `1` |
| 7 | `flags` | u8 | bit0 = body 已經過 XOR 加密；其餘位元保留為 0 |
| 8 | `opcode` | u16 | 指令代碼（見第 3 節）；回應 = 請求 opcode \| `0x8000` |
| 10 | `status` | u16 | 請求填 0；回應填狀態碼（見第 4 節）|
| 12 | `req_id` | u32 | client 自訂的請求編號，server 原樣回傳 |
| 16 | `checksum` | u32 | CRC32（IEEE 802.3，與 zlib 相同）。計算時此欄位先填 0，範圍為**整個封包** |

### 2.2 收送流程

**送出（`hf_send_msg`）**
1. 組好 header，checksum 欄位先填 0
2. 若 `flags` 含 XOR，對 body 的副本加密
3. 對整個封包計算 CRC32，寫回 checksum 欄位
4. header 與 body 一次送出

**接收（`hf_recv_msg`）**
1. 讀 4 bytes 的 `length`
2. 檢查 `20 ≤ length ≤ 65536`，不合法就立即停止（**不配置記憶體**）
3. 讀滿剩下的 `length - 4` bytes（整個封包共用同一個期限）
4. 檢查 magic、version
5. 取出 checksum、該欄位清 0、重算 CRC32 比對
6. 若 `flags` 含 XOR，解密 body

> checksum 計算的是**加密後**、實際在網路上傳送的 bytes，因此接收端驗證 CRC 時不需要先解密。

---

## 3. OpCode

| 請求 | 值 | 回應 | 值 | 需要登入 |
|---|---|---|---|---|
| `LOGIN_HELLO` | `0x0001` | `LOGIN_CHALLENGE` | `0x8001` | 否 |
| `LOGIN_PROOF` | `0x0002` | `LOGIN_OK` | `0x8002` | 否 |
| `SUBMIT_JOB` | `0x0010` | `JOB_RESULT` | `0x8010` | 是 |
| `QUERY_STATS` | `0x0020` | `STATS` | `0x8020` | 是 |
| `PING` | `0x0030` | `PONG` | `0x8030` | 否 |
| `BYE` | `0x00F0` | `BYE_ACK` | `0x80F0` | 否 |

未登入就送出需要登入的請求，server 回覆 `NOT_AUTHENTICATED`。

---

## 4. 狀態碼

| 值 | 名稱 | 意義 |
|---|---|---|
| 0 | `OK` | 成功 |
| 1 | `BAD_CHECKSUM` | CRC32 不符 |
| 2 | `BAD_HEADER` | magic、version 或 length 不合法 |
| 3 | `UNKNOWN_OPCODE` | 不認得的 opcode |
| 4 | `NOT_AUTHENTICATED` | 尚未登入 |
| 5 | `AUTH_FAILED` | 帳號或密碼錯誤 |
| 6 | `BAD_REQUEST` | 參數不合法（difficulty 超出範圍、data 太長、流程順序錯誤…）|
| 7 | `SERVER_BUSY` | 工作表已滿 |
| 8 | `TIMEOUT` | 工作在期限內沒有解出 |
| 9 | `SHUTTING_DOWN` | Server 正在關閉 |

---

## 5. Body 格式

所有欄位依序緊密排列，沒有 padding。

### 5.1 登入

| 封包 | 欄位 | 長度 |
|---|---|---|
| `LOGIN_HELLO` | `username_len` u8 + `username`（1–32 個可見 ASCII 字元，不可含 `:`）| 1 + n |
| `LOGIN_CHALLENGE` | `challenge[16]`：server 用 `/dev/urandom` 產生的亂數 | 16 |
| `LOGIN_PROOF` | `proof[32]` = `SHA256(challenge[16] ‖ password)` | 32 |
| `LOGIN_OK` | `session_id` u32 | 4 |

### 5.2 SUBMIT_JOB（8 + n bytes）

| Offset | 欄位 | 型別 | 說明 |
|---|---|---|---|
| 0 | `difficulty` | u8 | 1–32：hash 的前 difficulty 個 bit 必須為 0 |
| 1 | `reserved` | u8 | 0 |
| 2 | `timeout_ms` | u32 | 0 = 使用 server 預設值（30000）|
| 6 | `data_len` | u16 | 1–256 |
| 8 | `data` | bytes | 要挖礦的資料 |

### 5.3 JOB_RESULT（58 bytes，`status = OK` 時才有 body）

| Offset | 欄位 | 型別 | 說明 |
|---|---|---|---|
| 0 | `job_id` | u32 | |
| 4 | `nonce` | u64 | 找到的答案 |
| 12 | `hash` | 32 bytes | `SHA256(data ‖ nonce)`，nonce 以 8 bytes big-endian 附加 |
| 44 | `hashes_tried` | u64 | 所有礦工對這個工作總共算了幾次 |
| 52 | `elapsed_us` | u32 | server 端耗時（微秒）|
| 56 | `winner_miner` | u16 | 得標礦工編號 |

Client 收到後會**自行重算** `SHA256(data ‖ nonce)`，確認與 `hash` 相同且前 `difficulty` 個 bit 為 0，不必信任 server。

### 5.4 STATS（44 bytes）

| Offset | 欄位 | 型別 |
|---|---|---|
| 0 | `total_requests` | u64 |
| 8 | `jobs_solved` | u64 |
| 16 | `jobs_timeout` | u64 |
| 24 | `total_hashes` | u64 |
| 32 | `active_conns` | u32 |
| 36 | `alive_miners` | u16 |
| 38 | `num_miners` | u16 |
| 40 | `uptime_s` | u32 |

### 5.5 其他

`PING`、`PONG`、`QUERY_STATS`、`BYE`、`BYE_ACK` 的 body 為空。

---

## 6. 實際封包範例

**PING**（`req_id = 1`，20 bytes，沒有 body）
```
00 00 00 14  48 46  01  00  00 30  00 00  00 00 00 01  56 E5 60 DF
└─length=20┘ └"HF"┘ ver flags └PING┘ status └─req_id=1─┘ └──CRC32──┘
```

**SUBMIT_JOB**（`req_id = 2`，difficulty 20，timeout 30000 ms，data = "hello"，共 33 bytes）
```
header: 00 00 00 21  48 46 01 00  00 10  00 00  00 00 00 02  E8 E1 C5 86
body:   14  00  00 00 75 30  00 05  68 65 6C 6C 6F
        │   │   └timeout=30000┘ │    └── "hello" ──┘
        │   reserved        data_len=5
        difficulty=20
```

---

## 7. 連線流程

```
Client                                   Server
  │──── TCP connect ─────────────────────▶│
  │──── LOGIN_HELLO(username) ───────────▶│
  │◀─── LOGIN_CHALLENGE(challenge[16]) ───│  產生亂數 challenge
  │  proof = SHA256(challenge ‖ password) │
  │──── LOGIN_PROOF(proof) ──────────────▶│  用 users.txt 的密碼重算比對
  │◀─── LOGIN_OK(session_id) ─────────────│
  │                                       │
  │──── SUBMIT_JOB(difficulty, data) ────▶│  礦工平行挖礦
  │◀─── JOB_RESULT(nonce, hash, …) ───────│
  │  client 重算 SHA-256 驗證              │
  │                                       │
  │──── PING（閒置時定期送）───────────────▶│  heartbeat
  │◀─── PONG ─────────────────────────────│
  │                                       │
  │──── BYE ─────────────────────────────▶│
  │◀─── BYE_ACK，然後關閉連線 ──────────────│
```

---

## 8. 錯誤處理規則

| 情況 | Server 行為 | 連線 |
|---|---|---|
| CRC32 不符 | 回 `BAD_CHECKSUM`（帶原本的 `req_id`）| 保留；同一連線累積 **3 次**協定錯誤就斷線 |
| magic / version 錯誤 | 回 `BAD_HEADER` | 同上 |
| `length` 不合法 | 回 `BAD_HEADER` | **立即關閉**：已無法判斷下一個封包從哪裡開始 |
| 登入失敗 | 回 `AUTH_FAILED` | 同一連線累積 **3 次**就斷線 |
| 封包傳到一半停住 | — | 一個封包必須在 **5 秒**內傳完，否則斷線（request timeout）|
| 連上後未完成登入 | — | **10 秒**內必須登入完成 |
| 已登入但閒置 | — | **60 秒**沒有任何封包就斷線，client 應定期送 `PING` |

`hf_recv_msg` 的回傳值對應：

| 回傳值 | 意義 | 連線還能用嗎 |
|---|---|---|
| `0` | 成功 | 可以 |
| `-HF_ST_BAD_CHECKSUM` | CRC 不符，整個封包已讀完 | 可以 |
| `-HF_ST_BAD_HEADER` | magic / version 錯誤，整個封包已讀完 | 可以 |
| `HF_ERR_BAD_LEN` | length 不合法，失去同步 | 不行，回覆後關閉 |
| `HF_ERR_CLOSED` / `HF_ERR_TIMEOUT` / `HF_ERR_IO` | I/O 錯誤 | 不行 |

---

## 9. 安全性設計

| 項目 | 防範的問題 | 做法 |
|---|---|---|
| CRC32 checksum | 傳輸錯誤、封包被竄改 | 涵蓋整個封包，錯誤的封包會被拒絕 |
| Challenge-response 登入 | 密碼被竊聽、重放攻擊 | 密碼本身從不出現在網路上；每次登入的 challenge 都是新的亂數，錄下的 proof 無法重複使用 |
| XOR 加密（選用）| 明文傳輸 | `flags` bit0 標示，body 以固定金鑰 XOR；`hf_client -x` 啟用 |
| 長度上限、先檢查再配置 | 惡意的超大 length 讓 server 配置大量記憶體 | `length` 超過 64 KiB 直接拒絕，不呼叫 `malloc` |
| 整個封包共用一個讀取期限 | Slowloris（每次只送 1 byte 拖住連線）| `hf_recv_exact` 以單一期限計時，不因收到部分資料而延長 |
| username 字元限制 | 利用 `:` 或換行混淆帳號檔解析 | 只允許可見 ASCII，且不可含 `:` |

> XOR 只能防止「一眼看出明文」，不是真正的加密；課程用途下以展示「payload 不以明文傳輸」為目的。

---

## 10. 驗證

- `make unittest`：52 項函式庫測試，包含封包來回、XOR、壞 checksum 不影響下一個封包、超大 length 立即拒絕、封包只到一半會逾時等
- `make servertest`：server 整合測試（未登入、錯誤密碼、壞 checksum 3 次斷線、length 不合法立即斷線等）
- `hf_client corrupt`（E5）、`hf_client -P wrong stats` / `hf_client -n submit …`（E6）
