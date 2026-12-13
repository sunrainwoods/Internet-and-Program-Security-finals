/* proto.c — 封包收送與 body pack/unpack（libhfcommon.so，負責人：A）*/
#include "hf_proto.h"
#include "hf_net.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---------- big-endian 讀寫工具（不要直接 memcpy struct 到網路上）---------- */
static inline void put_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static inline void put_u64(uint8_t *p, uint64_t v)
{
    put_u32(p, (uint32_t)(v >> 32));
    put_u32(p + 4, (uint32_t)v);
}
static inline uint16_t get_u16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline uint64_t get_u64(const uint8_t *p)
{
    return ((uint64_t)get_u32(p) << 32) | get_u32(p + 4);
}

/* ---------- 封包收送 ---------- */
static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int hf_send_msg(int fd, const hf_msg_t *m)
{
    if (m->body_len > HF_MAX_BODY || (m->body_len > 0 && m->body == NULL)) {
        errno = EINVAL;
        return HF_ERR_IO;
    }

    size_t total = HF_HEADER_SIZE + (size_t)m->body_len;
    uint8_t *pkt = malloc(total);
    if (!pkt) return HF_ERR_NOMEM;

    put_u32(pkt + HF_OFF_LENGTH, (uint32_t)total);
    put_u16(pkt + HF_OFF_MAGIC, HF_MAGIC);
    pkt[HF_OFF_VERSION] = HF_VERSION;
    pkt[HF_OFF_FLAGS]   = m->flags;
    put_u16(pkt + HF_OFF_OPCODE, m->opcode);
    put_u16(pkt + HF_OFF_STATUS, m->status);
    put_u32(pkt + HF_OFF_REQID, m->req_id);
    put_u32(pkt + HF_OFF_CHECKSUM, 0);                  /* 計算前先填 0 */

    if (m->body_len > 0) {
        memcpy(pkt + HF_HEADER_SIZE, m->body, m->body_len);
        if (m->flags & HF_FLAG_XOR)                     /* 加密副本，不改呼叫者的 body */
            hf_xor_crypt(pkt + HF_HEADER_SIZE, m->body_len);
    }

    /* checksum 涵蓋整個封包（加密後的內容，也就是線上實際傳送的 bytes）*/
    put_u32(pkt + HF_OFF_CHECKSUM, hf_crc32(pkt, total));

    int r = hf_send_all(fd, pkt, total);                /* 一次送出，避免 header 和 body 分開送 */
    free(pkt);
    return r;
}

int hf_recv_msg(int fd, hf_msg_t *m, int timeout_ms)
{
    memset(m, 0, sizeof(*m));
    int64_t deadline = (timeout_ms > 0) ? now_ms() + timeout_ms : -1;

    /* 1. 先讀 4 bytes 的 length */
    uint8_t lenbuf[4];
    int r = hf_recv_exact(fd, lenbuf, 4, timeout_ms);
    if (r != 0) return r;
    uint32_t total = get_u32(lenbuf);

    /* 2. 先檢查範圍才配置記憶體：避免對方填一個巨大的 length 讓我們 malloc 數 GB */
    if (total < HF_HEADER_SIZE || total > HF_MAX_PACKET)
        return HF_ERR_BAD_LEN;

    uint8_t *pkt = malloc(total);
    if (!pkt) return HF_ERR_NOMEM;
    memcpy(pkt, lenbuf, 4);

    /* 3. 讀滿剩下的部分，共用同一個期限 */
    int left_ms = 0;
    if (deadline >= 0) {
        int64_t left = deadline - now_ms();
        if (left <= 0) { free(pkt); return HF_ERR_TIMEOUT; }
        left_ms = (int)left;
    }
    r = hf_recv_exact(fd, pkt + 4, total - 4, left_ms);
    if (r != 0) { free(pkt); return r; }

    /* 4. 先填 header 欄位：就算後面驗證失敗，server 也能帶 req_id 回覆錯誤 */
    m->flags    = pkt[HF_OFF_FLAGS];
    m->opcode   = get_u16(pkt + HF_OFF_OPCODE);
    m->status   = get_u16(pkt + HF_OFF_STATUS);
    m->req_id   = get_u32(pkt + HF_OFF_REQID);
    m->body_len = total - HF_HEADER_SIZE;

    /* 5. magic / version */
    if (get_u16(pkt + HF_OFF_MAGIC) != HF_MAGIC || pkt[HF_OFF_VERSION] != HF_VERSION) {
        free(pkt);
        m->body_len = 0;
        return -HF_ST_BAD_HEADER;
    }

    /* 6. CRC32：取出 checksum、該欄位清 0、重算比對 */
    uint32_t got = get_u32(pkt + HF_OFF_CHECKSUM);
    put_u32(pkt + HF_OFF_CHECKSUM, 0);
    if (hf_crc32(pkt, total) != got) {
        free(pkt);
        m->body_len = 0;
        return -HF_ST_BAD_CHECKSUM;
    }

    /* 7. body 另外配置一份（多 1 byte 放 '\0'，方便當字串除錯），再必要時解密 */
    if (m->body_len > 0) {
        m->body = malloc(m->body_len + 1);
        if (!m->body) { free(pkt); m->body_len = 0; return HF_ERR_NOMEM; }
        memcpy(m->body, pkt + HF_HEADER_SIZE, m->body_len);
        m->body[m->body_len] = '\0';
        if (m->flags & HF_FLAG_XOR)
            hf_xor_crypt(m->body, m->body_len);
    }
    free(pkt);
    return 0;
}

void hf_msg_free(hf_msg_t *m)
{
    if (!m) return;
    free(m->body);
    m->body = NULL;
    m->body_len = 0;
}

/* ---------- XOR（選做）---------- */
static const uint8_t g_xor_key[] = "HashForge-2026";   /* 金鑰待小組決定 */

void hf_xor_crypt(uint8_t *buf, size_t len)
{
    const size_t klen = sizeof(g_xor_key) - 1;
    for (size_t i = 0; i < len; i++)
        buf[i] ^= g_xor_key[i % klen];
}

/* ---------- 字串轉換 ---------- */
const char *hf_status_str(int status)
{
    switch (status) {
    case HF_ST_OK:                return "OK";
    case HF_ST_BAD_CHECKSUM:      return "BAD_CHECKSUM";
    case HF_ST_BAD_HEADER:        return "BAD_HEADER";
    case HF_ST_UNKNOWN_OPCODE:    return "UNKNOWN_OPCODE";
    case HF_ST_NOT_AUTHENTICATED: return "NOT_AUTHENTICATED";
    case HF_ST_AUTH_FAILED:       return "AUTH_FAILED";
    case HF_ST_BAD_REQUEST:       return "BAD_REQUEST";
    case HF_ST_SERVER_BUSY:       return "SERVER_BUSY";
    case HF_ST_TIMEOUT:           return "TIMEOUT";
    case HF_ST_SHUTTING_DOWN:     return "SHUTTING_DOWN";
    default:                      return "UNKNOWN_STATUS";
    }
}

const char *hf_opcode_str(int opcode)
{
    switch (opcode) {
    case HF_OP_LOGIN_HELLO:     return "LOGIN_HELLO";
    case HF_OP_LOGIN_PROOF:     return "LOGIN_PROOF";
    case HF_OP_SUBMIT_JOB:      return "SUBMIT_JOB";
    case HF_OP_QUERY_STATS:     return "QUERY_STATS";
    case HF_OP_PING:            return "PING";
    case HF_OP_BYE:             return "BYE";
    case HF_OP_LOGIN_CHALLENGE: return "LOGIN_CHALLENGE";
    case HF_OP_LOGIN_OK:        return "LOGIN_OK";
    case HF_OP_JOB_RESULT:      return "JOB_RESULT";
    case HF_OP_STATS:           return "STATS";
    case HF_OP_PONG:            return "PONG";
    case HF_OP_BYE_ACK:         return "BYE_ACK";
    default:                    return "UNKNOWN_OPCODE";
    }
}

/* ---------- Body pack / unpack ---------- */

/* 範例：SUBMIT_JOB = difficulty u8 | reserved u8 | timeout_ms u32 | data_len u16 | data */
int hf_pack_submit_job(const hf_submit_job_t *in, uint8_t *out, size_t out_cap)
{
    if (in->data_len < 1 || in->data_len > HF_MAX_DATA) return -1;
    size_t need = HF_SUBMIT_JOB_HDR_SIZE + in->data_len;
    if (out_cap < need) return -1;
    out[0] = in->difficulty;
    out[1] = 0;
    put_u32(out + 2, in->timeout_ms);
    put_u16(out + 6, in->data_len);
    memcpy(out + 8, in->data, in->data_len);
    return (int)need;
}

int hf_unpack_submit_job(const uint8_t *body, size_t len, hf_submit_job_t *out)
{
    if (len < HF_SUBMIT_JOB_HDR_SIZE) return -1;
    out->difficulty = body[0];
    out->timeout_ms = get_u32(body + 2);
    out->data_len   = get_u16(body + 6);
    if (out->difficulty < 1 || out->difficulty > 32) return -1;
    if (out->data_len < 1 || out->data_len > HF_MAX_DATA) return -1;
    if (len != HF_SUBMIT_JOB_HDR_SIZE + (size_t)out->data_len) return -1;
    memcpy(out->data, body + 8, out->data_len);
    return 0;
}

/* LOGIN_HELLO = username_len u8 | username（1–32 字元，不可含 ':'、換行等控制字元）*/
static int valid_username(const char *u, size_t n)
{
    if (n < 1 || n > HF_MAX_USERNAME) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)u[i];
        if (c < 0x21 || c > 0x7E || c == ':') return 0;   /* users.txt 以 ':' 分隔 */
    }
    return 1;
}

int hf_pack_login_hello(const hf_login_hello_t *in, uint8_t *out, size_t out_cap)
{
    size_t n = in->username_len;
    if (!valid_username(in->username, n) || out_cap < 1 + n) return -1;
    out[0] = (uint8_t)n;
    memcpy(out + 1, in->username, n);
    return (int)(1 + n);
}

int hf_unpack_login_hello(const uint8_t *body, size_t len, hf_login_hello_t *out)
{
    if (len < 1) return -1;
    size_t n = body[0];
    if (len != 1 + n || !valid_username((const char *)body + 1, n)) return -1;
    out->username_len = (uint8_t)n;
    memcpy(out->username, body + 1, n);
    out->username[n] = '\0';
    return 0;
}

/* 固定長度的 bytes 欄位：LOGIN_CHALLENGE（16）、LOGIN_PROOF（32）*/
int hf_pack_login_challenge(const hf_login_challenge_t *in, uint8_t *out, size_t out_cap)
{
    if (out_cap < HF_CHALLENGE_LEN) return -1;
    memcpy(out, in->challenge, HF_CHALLENGE_LEN);
    return HF_CHALLENGE_LEN;
}

int hf_unpack_login_challenge(const uint8_t *body, size_t len, hf_login_challenge_t *out)
{
    if (len != HF_CHALLENGE_LEN) return -1;
    memcpy(out->challenge, body, HF_CHALLENGE_LEN);
    return 0;
}

int hf_pack_login_proof(const hf_login_proof_t *in, uint8_t *out, size_t out_cap)
{
    if (out_cap < HF_PROOF_LEN) return -1;
    memcpy(out, in->proof, HF_PROOF_LEN);
    return HF_PROOF_LEN;
}

int hf_unpack_login_proof(const uint8_t *body, size_t len, hf_login_proof_t *out)
{
    if (len != HF_PROOF_LEN) return -1;
    memcpy(out->proof, body, HF_PROOF_LEN);
    return 0;
}

/* LOGIN_OK = session_id u32 */
int hf_pack_login_ok(const hf_login_ok_t *in, uint8_t *out, size_t out_cap)
{
    if (out_cap < HF_LOGIN_OK_SIZE) return -1;
    put_u32(out, in->session_id);
    return HF_LOGIN_OK_SIZE;
}

int hf_unpack_login_ok(const uint8_t *body, size_t len, hf_login_ok_t *out)
{
    if (len != HF_LOGIN_OK_SIZE) return -1;
    out->session_id = get_u32(body);
    return 0;
}

/* JOB_RESULT = job_id u32 | nonce u64 | hash[32] | hashes_tried u64 | elapsed_us u32 | winner_miner u16
 * offset：     0            4           12         44                 52              56   → 共 58 */
int hf_pack_job_result(const hf_job_result_t *in, uint8_t *out, size_t out_cap)
{
    if (out_cap < HF_JOB_RESULT_SIZE) return -1;
    put_u32(out + 0, in->job_id);
    put_u64(out + 4, in->nonce);
    memcpy(out + 12, in->hash, HF_HASH_LEN);
    put_u64(out + 44, in->hashes_tried);
    put_u32(out + 52, in->elapsed_us);
    put_u16(out + 56, in->winner_miner);
    return HF_JOB_RESULT_SIZE;
}

int hf_unpack_job_result(const uint8_t *body, size_t len, hf_job_result_t *out)
{
    if (len != HF_JOB_RESULT_SIZE) return -1;
    out->job_id       = get_u32(body + 0);
    out->nonce        = get_u64(body + 4);
    memcpy(out->hash, body + 12, HF_HASH_LEN);
    out->hashes_tried = get_u64(body + 44);
    out->elapsed_us   = get_u32(body + 52);
    out->winner_miner = get_u16(body + 56);
    return 0;
}

/* STATS = total_requests u64 | jobs_solved u64 | jobs_timeout u64 | total_hashes u64 |
 *         active_conns u32 | alive_miners u16 | num_miners u16 | uptime_s u32   → 共 44 */
int hf_pack_stats(const hf_stats_msg_t *in, uint8_t *out, size_t out_cap)
{
    if (out_cap < HF_STATS_SIZE) return -1;
    put_u64(out + 0,  in->total_requests);
    put_u64(out + 8,  in->jobs_solved);
    put_u64(out + 16, in->jobs_timeout);
    put_u64(out + 24, in->total_hashes);
    put_u32(out + 32, in->active_conns);
    put_u16(out + 36, in->alive_miners);
    put_u16(out + 38, in->num_miners);
    put_u32(out + 40, in->uptime_s);
    return HF_STATS_SIZE;
}

int hf_unpack_stats(const uint8_t *body, size_t len, hf_stats_msg_t *out)
{
    if (len != HF_STATS_SIZE) return -1;
    out->total_requests = get_u64(body + 0);
    out->jobs_solved    = get_u64(body + 8);
    out->jobs_timeout   = get_u64(body + 16);
    out->total_hashes   = get_u64(body + 24);
    out->active_conns   = get_u32(body + 32);
    out->alive_miners   = get_u16(body + 36);
    out->num_miners     = get_u16(body + 38);
    out->uptime_s       = get_u32(body + 40);
    return 0;
}
