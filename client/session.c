/* session.c — Client 端連線 / 登入 / 請求封裝（負責人：A）*/
#include "session.h"
#include "hf_log.h"
#include "hf_net.h"
#include "hf_pow.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define JOB_WAIT_MARGIN_MS  2000   /* SUBMIT_JOB：比 server 的工作期限多等這麼久 */

uint64_t hf_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

const char *hf_sess_strerror(int rc)
{
    switch (rc) {
    case HF_ERR_IO:      return "I/O 錯誤";
    case HF_ERR_CLOSED:  return "連線已被關閉";
    case HF_ERR_TIMEOUT: return "等待逾時";
    case HF_ERR_NOMEM:   return "記憶體不足";
    case HF_ERR_BAD_LEN: return "收到 length 不合法的封包";
    default: break;
    }
    if (rc < 0) return hf_status_str(-rc);   /* -HF_ST_BAD_CHECKSUM 等 */
    return hf_status_str(rc);
}

void hf_sess_init(hf_session_t *s, const char *host, uint16_t port,
                  const char *user, const char *pass)
{
    memset(s, 0, sizeof(*s));
    snprintf(s->host, sizeof(s->host), "%s", host);
    snprintf(s->user, sizeof(s->user), "%s", user);
    snprintf(s->pass, sizeof(s->pass), "%s", pass);
    s->port = port;
    s->fd = -1;
    s->io_timeout_ms = 10000;
    s->next_req_id = 1;
}

static void drop(hf_session_t *s)
{
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
    s->logged_in = 0;
}

int hf_sess_connect(hf_session_t *s)
{
    drop(s);
    int fd = hf_connect(s->host, s->port, s->io_timeout_ms);
    if (fd < 0) return fd;
    s->fd = fd;
    return HF_ST_OK;
}

int hf_sess_request(hf_session_t *s, uint16_t opcode, const uint8_t *body, uint32_t len,
                    hf_msg_t *resp, int timeout_ms)
{
    if (s->fd < 0) return HF_ERR_CLOSED;
    if (timeout_ms <= 0) timeout_ms = s->io_timeout_ms;

    hf_msg_t req = {
        .opcode = opcode, .req_id = s->next_req_id++,
        .flags = s->use_xor ? HF_FLAG_XOR : 0,
        .body = (uint8_t *)body, .body_len = len
    };
    int rc = hf_send_msg(s->fd, &req);
    if (rc != 0) { drop(s); return rc; }

    /* 一問一答：理論上下一個封包就是回應。req_id 不符的封包直接丟掉（防止讀到舊的回應）*/
    for (;;) {
        rc = hf_recv_msg(s->fd, resp, timeout_ms);
        if (rc != 0) { drop(s); return rc; }
        if (resp->req_id == req.req_id) break;
        hf_log(HF_LOG_WARN, "收到 req_id=%u 的回應，預期 %u，略過", resp->req_id, req.req_id);
        hf_msg_free(resp);
    }

    /* 協定錯誤（BAD_CHECKSUM、NOT_AUTHENTICATED…）時 server 可能用原 opcode 回覆，不強制檢查 */
    if (resp->status == HF_ST_OK && resp->opcode != (opcode | HF_RESP_BIT)) {
        hf_log(HF_LOG_WARN, "回應 opcode %s 與請求 %s 不符",
               hf_opcode_str(resp->opcode), hf_opcode_str(opcode));
        hf_msg_free(resp);
        return HF_ST_BAD_REQUEST;
    }
    return resp->status;
}

int hf_sess_login(hf_session_t *s)
{
    uint8_t buf[64];
    hf_msg_t resp;

    /* 1. HELLO */
    hf_login_hello_t hello = { .username_len = (uint8_t)strlen(s->user) };
    memcpy(hello.username, s->user, hello.username_len);
    int n = hf_pack_login_hello(&hello, buf, sizeof(buf));
    if (n < 0) return HF_ST_BAD_REQUEST;

    int st = hf_sess_request(s, HF_OP_LOGIN_HELLO, buf, (uint32_t)n, &resp, 0);
    if (st != HF_ST_OK) { if (st > 0) hf_msg_free(&resp); return st; }

    /* 2. CHALLENGE */
    hf_login_challenge_t ch;
    int bad = hf_unpack_login_challenge(resp.body, resp.body_len, &ch);
    hf_msg_free(&resp);
    if (bad) return HF_ST_BAD_REQUEST;

    /* 3. PROOF = SHA256(challenge || password)：密碼本身不會出現在網路上 */
    hf_login_proof_t pf;
    hf_auth_proof(ch.challenge, s->pass, pf.proof);
    n = hf_pack_login_proof(&pf, buf, sizeof(buf));
    st = hf_sess_request(s, HF_OP_LOGIN_PROOF, buf, (uint32_t)n, &resp, 0);
    if (st != HF_ST_OK) { if (st > 0) hf_msg_free(&resp); return st; }

    /* 4. OK */
    hf_login_ok_t ok;
    bad = hf_unpack_login_ok(resp.body, resp.body_len, &ok);
    hf_msg_free(&resp);
    if (bad) return HF_ST_BAD_REQUEST;

    s->session_id = ok.session_id;
    s->logged_in = 1;
    return HF_ST_OK;
}

int hf_sess_open(hf_session_t *s)
{
    int rc = hf_sess_connect(s);
    if (rc != HF_ST_OK) return rc;
    rc = hf_sess_login(s);
    if (rc != HF_ST_OK) drop(s);
    return rc;
}

int hf_sess_reconnect(hf_session_t *s, int max_tries)
{
    int delay = 1;
    for (int i = 1; max_tries <= 0 || i <= max_tries; i++) {
        int rc = hf_sess_open(s);
        if (rc == HF_ST_OK) {
            hf_log(HF_LOG_INFO, "重新連線成功（第 %d 次嘗試，session %u）", i, s->session_id);
            return rc;
        }
        if (rc == HF_ST_AUTH_FAILED) return rc;          /* 密碼錯誤，重試也沒用 */
        hf_log(HF_LOG_WARN, "重新連線失敗（第 %d 次）：%s，%d 秒後重試",
               i, hf_sess_strerror(rc), delay);
        sleep((unsigned)delay);
        if (delay < 8) delay *= 2;                      /* 指數退避：1, 2, 4, 8, 8… */
    }
    return HF_ERR_TIMEOUT;
}

int hf_sess_submit(hf_session_t *s, uint8_t difficulty, const uint8_t *data, uint16_t len,
                   uint32_t job_timeout_ms, hf_job_result_t *out)
{
    hf_submit_job_t job = { .difficulty = difficulty, .timeout_ms = job_timeout_ms, .data_len = len };
    if (len < 1 || len > HF_MAX_DATA) return HF_ST_BAD_REQUEST;
    memcpy(job.data, data, len);

    uint8_t buf[HF_SUBMIT_JOB_HDR_SIZE + HF_MAX_DATA];
    int n = hf_pack_submit_job(&job, buf, sizeof(buf));
    if (n < 0) return HF_ST_BAD_REQUEST;

    /* server 預設 30 秒；client 等待時間 = 工作期限 + 網路餘裕 */
    int wait = (int)(job_timeout_ms ? job_timeout_ms : 30000) + JOB_WAIT_MARGIN_MS;

    hf_msg_t resp;
    int st = hf_sess_request(s, HF_OP_SUBMIT_JOB, buf, (uint32_t)n, &resp, wait);
    if (st < 0) return st;
    if (st == HF_ST_OK && hf_unpack_job_result(resp.body, resp.body_len, out) != 0)
        st = HF_ST_BAD_REQUEST;
    hf_msg_free(&resp);
    return st;
}

int hf_sess_stats(hf_session_t *s, hf_stats_msg_t *out)
{
    hf_msg_t resp;
    int st = hf_sess_request(s, HF_OP_QUERY_STATS, NULL, 0, &resp, 0);
    if (st < 0) return st;
    if (st == HF_ST_OK && hf_unpack_stats(resp.body, resp.body_len, out) != 0)
        st = HF_ST_BAD_REQUEST;
    hf_msg_free(&resp);
    return st;
}

int hf_sess_ping(hf_session_t *s, uint32_t *rtt_us)
{
    hf_msg_t resp;
    uint64_t t0 = hf_now_us();
    int st = hf_sess_request(s, HF_OP_PING, NULL, 0, &resp, 0);
    if (st < 0) return st;
    if (rtt_us) *rtt_us = (uint32_t)(hf_now_us() - t0);
    hf_msg_free(&resp);
    return st;
}

int hf_sess_send_corrupt(hf_session_t *s)
{
    if (s->fd < 0) return HF_ERR_CLOSED;

    /* 手動組一個 PING 封包（header only），算好 CRC32 後故意把 checksum 改壞 1 bit */
    uint8_t pkt[HF_HEADER_SIZE] = {0};
    uint32_t req_id = s->next_req_id++;
    pkt[3] = HF_HEADER_SIZE;                                     /* length = 20 */
    pkt[4] = (uint8_t)(HF_MAGIC >> 8); pkt[5] = (uint8_t)HF_MAGIC;
    pkt[6] = HF_VERSION;
    pkt[8] = (uint8_t)(HF_OP_PING >> 8); pkt[9] = (uint8_t)HF_OP_PING;
    pkt[12] = (uint8_t)(req_id >> 24); pkt[13] = (uint8_t)(req_id >> 16);
    pkt[14] = (uint8_t)(req_id >> 8);  pkt[15] = (uint8_t)req_id;
    uint32_t crc = hf_crc32(pkt, sizeof(pkt)) ^ 0x00000001u;     /* 改壞 */
    pkt[16] = (uint8_t)(crc >> 24); pkt[17] = (uint8_t)(crc >> 16);
    pkt[18] = (uint8_t)(crc >> 8);  pkt[19] = (uint8_t)crc;

    int rc = hf_send_all(s->fd, pkt, sizeof(pkt));
    if (rc != 0) { drop(s); return rc; }

    hf_msg_t resp;
    rc = hf_recv_msg(s->fd, &resp, s->io_timeout_ms);
    if (rc != 0) { drop(s); return rc; }
    int st = resp.status;
    hf_msg_free(&resp);
    return st;
}

void hf_sess_close(hf_session_t *s)
{
    if (s->fd >= 0) {
        hf_msg_t resp;
        if (hf_sess_request(s, HF_OP_BYE, NULL, 0, &resp, 1000) >= 0)
            hf_msg_free(&resp);
    }
    drop(s);
}

int hf_verify_result(const uint8_t *data, uint16_t len, uint8_t difficulty, const hf_job_result_t *r)
{
    uint8_t h[32];
    hf_pow_hash(data, len, r->nonce, h);
    return memcmp(h, r->hash, 32) == 0 && hf_pow_check(h, difficulty);
}
