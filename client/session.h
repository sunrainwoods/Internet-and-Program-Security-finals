/* session.h — Client 端連線 / 登入 / 請求封裝（hf_client 與 hf_bench 共用，負責人：A）
 *
 * 一個 hf_session_t 代表一條登入中的連線。不是 thread-safe：
 * 多個 thread 共用同一個 session 時（例如 hf_client 的 heartbeat thread），呼叫者要自己加鎖。
 */
#ifndef HF_CLIENT_SESSION_H
#define HF_CLIENT_SESSION_H

#include <stdint.h>
#include "hf_proto.h"

typedef struct {
    /* 設定（hf_sess_init 填入）*/
    char     host[128];
    uint16_t port;
    char     user[HF_MAX_USERNAME + 1];
    char     pass[128];
    int      use_xor;            /* 1 = 所有請求的 body 都做 XOR 加密（flags bit0）*/
    int      io_timeout_ms;      /* 連線、登入、一般請求的等待上限 */

    /* 狀態 */
    int      fd;                 /* -1 = 未連線 */
    int      logged_in;
    uint32_t session_id;
    uint32_t next_req_id;
} hf_session_t;

/* 回傳值慣例（所有 hf_sess_* 函式）：
 *   >= 0  server 回覆的狀態碼（HF_ST_OK、HF_ST_TIMEOUT…）
 *   <  0  本地錯誤：HF_ERR_*（I/O）或 -HF_ST_*（收到壞封包），連線應視為已斷 */

void hf_sess_init(hf_session_t *s, const char *host, uint16_t port,
                  const char *user, const char *pass);

/* 只建立 TCP 連線，不登入 */
int  hf_sess_connect(hf_session_t *s);

/* 登入：LOGIN_HELLO → LOGIN_CHALLENGE → LOGIN_PROOF(SHA256(challenge||password)) → LOGIN_OK */
int  hf_sess_login(hf_session_t *s);

/* connect + login；失敗時會關閉連線 */
int  hf_sess_open(hf_session_t *s);

/* 斷線後重新連線並登入。最多嘗試 max_tries 次（<= 0 表示無限），每次間隔 1、2、4、8…秒（上限 8 秒）*/
int  hf_sess_reconnect(hf_session_t *s, int max_tries);

/* 通用請求：送出 opcode + body，等待對應的回應（檢查 req_id 與 opcode）。
 * 成功時 *resp 要由呼叫者 hf_msg_free。timeout_ms <= 0 表示使用 io_timeout_ms */
int  hf_sess_request(hf_session_t *s, uint16_t opcode, const uint8_t *body, uint32_t len,
                     hf_msg_t *resp, int timeout_ms);

/* SUBMIT_JOB。job_timeout_ms 會一併傳給 server；client 端額外多等 2 秒的網路餘裕 */
int  hf_sess_submit(hf_session_t *s, uint8_t difficulty, const uint8_t *data, uint16_t len,
                    uint32_t job_timeout_ms, hf_job_result_t *out);

int  hf_sess_stats(hf_session_t *s, hf_stats_msg_t *out);

/* PING；*rtt_us 回傳來回時間（微秒），可為 NULL */
int  hf_sess_ping(hf_session_t *s, uint32_t *rtt_us);

/* 測試用（E5）：送出一個 checksum 故意錯誤的 PING，回傳 server 的狀態碼 */
int  hf_sess_send_corrupt(hf_session_t *s);

/* 送 BYE（盡力而為）後關閉連線 */
void hf_sess_close(hf_session_t *s);

/* 驗證 JOB_RESULT：重算 SHA256(data || nonce)，確認與 server 回傳的 hash 相同，且前 difficulty bit 為 0 */
int  hf_verify_result(const uint8_t *data, uint16_t len, uint8_t difficulty, const hf_job_result_t *r);

/* 把 hf_sess_* 的回傳值轉成可讀字串 */
const char *hf_sess_strerror(int rc);

uint64_t hf_now_us(void);

#endif /* HF_CLIENT_SESSION_H */
