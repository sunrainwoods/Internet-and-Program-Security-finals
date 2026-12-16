/* test_server.c — Server 整合測試工具（負責人：B）
 *
 * 透過 libhfcommon 連到執行中的 hf_server，檢查 server 端行為。
 * 和 A 的 hf_client / hf_bench 無關，只是 B 用來驗證 server 與跑 E7、E8、E9 的小工具。
 *
 * 用法：tests/test_server [-H host] [-p port] [-u user] [-P password] <指令>
 *   basic      登入、SUBMIT_JOB 驗證答案、STATS、各種錯誤狀態碼
 *   timeout    E7：difficulty 32、timeout 3 秒 → 預期 TIMEOUT
 *   inflight   E8：送出一個很難的工作，預期在 server 關閉時收到 SHUTTING_DOWN
 *   solve      送出一個 difficulty 16 的工作並驗證（E9 重生後確認還能服務）
 *   stats      印出 server 統計
 * 全部通過回傳 0，否則回傳 1。
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "hf_net.h"
#include "hf_pow.h"
#include "hf_proto.h"

static const char *g_host = "127.0.0.1";
static uint16_t    g_port = 9600;
static const char *g_user = "alice";
static const char *g_pass = "alice123";
static int         g_fail = 0;
static uint32_t    g_req  = 1;

#define CHECK(name, cond) do {                                  \
        int ok_ = (cond);                                       \
        printf("%s %s\n", ok_ ? "PASS" : "FAIL", name);         \
        if (!ok_) g_fail = 1;                                   \
        fflush(stdout);                                         \
    } while (0)

static int conn(void)
{
    int fd = hf_connect(g_host, g_port, 3000);
    if (fd < 0) {
        fprintf(stderr, "無法連線到 %s:%u\n", g_host, g_port);
        exit(1);
    }
    return fd;
}

/* 送一個請求、收一個回應。回傳回應的 status；I/O 失敗回傳 -1。resp 可為 NULL */
static int rpc(int fd, uint16_t op, const uint8_t *body, uint32_t len, hf_msg_t *resp)
{
    hf_msg_t m = { .opcode = op, .req_id = g_req++, .body = (uint8_t *)body, .body_len = len };
    if (hf_send_msg(fd, &m) != 0) return -1;
    hf_msg_t r;
    int rc = hf_recv_msg(fd, &r, 120000);
    if (rc != 0) return -1;
    if (r.req_id != m.req_id || r.opcode != (op | HF_RESP_BIT)) {
        printf("     回應不符：opcode 0x%04x req_id %u（預期 0x%04x / %u）\n",
               r.opcode, r.req_id, op | HF_RESP_BIT, m.req_id);
        hf_msg_free(&r);
        return -1;
    }
    int st = r.status;
    if (resp) *resp = r; else hf_msg_free(&r);
    return st;
}

static int login(int fd, const char *user, const char *pass)
{
    hf_login_hello_t h;
    memset(&h, 0, sizeof(h));
    h.username_len = (uint8_t)strlen(user);
    memcpy(h.username, user, h.username_len);
    uint8_t body[64];
    int n = hf_pack_login_hello(&h, body, sizeof(body));

    hf_msg_t r;
    if (rpc(fd, HF_OP_LOGIN_HELLO, body, (uint32_t)n, &r) != HF_ST_OK) return -1;
    hf_login_challenge_t ch;
    int bad = hf_unpack_login_challenge(r.body, r.body_len, &ch);
    hf_msg_free(&r);
    if (bad) return -1;

    hf_login_proof_t pf;
    hf_auth_proof(ch.challenge, pass, pf.proof);
    n = hf_pack_login_proof(&pf, body, sizeof(body));
    return rpc(fd, HF_OP_LOGIN_PROOF, body, (uint32_t)n, NULL);
}

/* 送 SUBMIT_JOB；status OK 時會驗證答案，驗證失敗回傳 -2 */
static int submit(int fd, const char *data, uint8_t diff, uint32_t timeout_ms, hf_job_result_t *out)
{
    hf_submit_job_t j;
    memset(&j, 0, sizeof(j));
    j.difficulty = diff;
    j.timeout_ms = timeout_ms;
    j.data_len   = (uint16_t)strlen(data);
    memcpy(j.data, data, j.data_len);
    uint8_t body[HF_SUBMIT_JOB_HDR_SIZE + HF_MAX_DATA];
    int n = hf_pack_submit_job(&j, body, sizeof(body));

    hf_msg_t r;
    int st = rpc(fd, HF_OP_SUBMIT_JOB, body, (uint32_t)n, &r);
    if (st != HF_ST_OK) {
        if (st >= 0) hf_msg_free(&r);
        return st;
    }
    hf_job_result_t res;
    int bad = hf_unpack_job_result(r.body, r.body_len, &res);
    hf_msg_free(&r);
    if (bad) return -2;

    /* Client 自行重算 SHA256(data || nonce) */
    uint8_t h[32];
    hf_pow_hash(j.data, j.data_len, res.nonce, h);
    if (memcmp(h, res.hash, 32) != 0 || !hf_pow_check(h, diff)) return -2;
    if (out) *out = res;
    return HF_ST_OK;
}

/* 送出 checksum 故意算錯的 PING */
static int send_bad_checksum(int fd)
{
    uint8_t p[HF_HEADER_SIZE] = { 0 };
    p[3] = HF_HEADER_SIZE;                       /* length = 20 */
    p[4] = 0x48; p[5] = 0x46; p[6] = HF_VERSION;
    p[9] = HF_OP_PING;
    p[15] = (uint8_t)g_req++;
    uint32_t crc = htonl(hf_crc32(p, sizeof(p)) ^ 1);
    memcpy(p + HF_OFF_CHECKSUM, &crc, 4);
    if (hf_send_all(fd, p, sizeof(p)) != 0) return -1;
    hf_msg_t r;
    if (hf_recv_msg(fd, &r, 3000) != 0) return -1;
    int st = r.status;
    hf_msg_free(&r);
    return st;
}

static int is_closed(int fd)
{
    uint8_t b;
    return hf_recv_exact(fd, &b, 1, 3000) == HF_ERR_CLOSED;
}

static void cmd_basic(void)
{
    int fd = conn();
    CHECK("未登入 PING → PONG", rpc(fd, HF_OP_PING, NULL, 0, NULL) == HF_ST_OK);
    CHECK("未登入 SUBMIT_JOB → NOT_AUTHENTICATED", submit(fd, "x", 8, 0, NULL) == HF_ST_NOT_AUTHENTICATED);
    CHECK("未登入 QUERY_STATS → NOT_AUTHENTICATED", rpc(fd, HF_OP_QUERY_STATS, NULL, 0, NULL) == HF_ST_NOT_AUTHENTICATED);
    CHECK("不認得的 opcode → UNKNOWN_OPCODE", rpc(fd, 0x0777, NULL, 0, NULL) == HF_ST_UNKNOWN_OPCODE);
    CHECK("未 HELLO 就送 PROOF → BAD_REQUEST",
          rpc(fd, HF_OP_LOGIN_PROOF, (const uint8_t *)"0123456789abcdef0123456789abcdef", 32, NULL) == HF_ST_BAD_REQUEST);
    CHECK("正確密碼登入 → OK", login(fd, g_user, g_pass) == HF_ST_OK);

    hf_job_result_t res;
    CHECK("SUBMIT_JOB difficulty 16 → OK 且 client 驗證通過", submit(fd, "hello", 16, 0, &res) == HF_ST_OK);
    printf("     job %u nonce %llu，試了 %llu 次，%.1f ms，礦工 #%u\n", res.job_id,
           (unsigned long long)res.nonce, (unsigned long long)res.hashes_tried,
           res.elapsed_us / 1000.0, res.winner_miner);

    uint8_t bad_job[HF_SUBMIT_JOB_HDR_SIZE + 1] = { 33, 0, 0, 0, 0, 0, 0, 1, 'x' };  /* difficulty 33 */
    CHECK("difficulty 33 → BAD_REQUEST", rpc(fd, HF_OP_SUBMIT_JOB, bad_job, sizeof(bad_job), NULL) == HF_ST_BAD_REQUEST);

    hf_msg_t r;
    int st = rpc(fd, HF_OP_QUERY_STATS, NULL, 0, &r);
    hf_stats_msg_t s;
    CHECK("QUERY_STATS → OK", st == HF_ST_OK && hf_unpack_stats(r.body, r.body_len, &s) == 0);
    if (st == HF_ST_OK) hf_msg_free(&r);

    CHECK("difficulty 32、timeout 1 秒 → TIMEOUT", submit(fd, "zzz", 32, 1000, NULL) == HF_ST_TIMEOUT);
    CHECK("BYE → BYE_ACK", rpc(fd, HF_OP_BYE, NULL, 0, NULL) == HF_ST_OK);
    CHECK("BYE 之後連線關閉", is_closed(fd));
    close(fd);

    fd = conn();
    CHECK("錯誤密碼 → AUTH_FAILED", login(fd, g_user, "wrong-password") == HF_ST_AUTH_FAILED);
    CHECK("不存在的帳號 → AUTH_FAILED", login(fd, "nobody", "x") == HF_ST_AUTH_FAILED);
    CHECK("第 3 次登入失敗 → AUTH_FAILED", login(fd, g_user, "wrong-again") == HF_ST_AUTH_FAILED);
    CHECK("登入失敗 3 次後斷線", is_closed(fd));
    close(fd);

    fd = conn();
    for (int i = 1; i <= 3; i++) {
        char name[64];
        snprintf(name, sizeof(name), "錯誤 checksum 第 %d 次 → BAD_CHECKSUM", i);
        CHECK(name, send_bad_checksum(fd) == HF_ST_BAD_CHECKSUM);
    }
    CHECK("錯誤 checksum 3 次後斷線", is_closed(fd));
    close(fd);

    fd = conn();
    uint8_t huge[4] = { 0x00, 0x0F, 0x42, 0x3F };   /* length = 999999 */
    hf_send_all(fd, huge, sizeof(huge));
    hf_msg_t hr;
    int rc = hf_recv_msg(fd, &hr, 3000);
    CHECK("length 不合法 → BAD_HEADER", rc == 0 && hr.status == HF_ST_BAD_HEADER);
    if (rc == 0) hf_msg_free(&hr);
    CHECK("length 不合法後斷線", is_closed(fd));
    close(fd);
}

static void cmd_timeout(void)
{
    int fd = conn();
    if (login(fd, g_user, g_pass) != HF_ST_OK) { CHECK("登入", 0); return; }
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    int st = submit(fd, "E7-timeout", 32, 3000, NULL);
    clock_gettime(CLOCK_MONOTONIC, &b);
    double sec = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
    printf("     %.2f 秒後收到 %s\n", sec, st >= 0 ? hf_status_str(st) : "I/O 錯誤");
    CHECK("E7：difficulty 32、timeout 3 秒 → TIMEOUT", st == HF_ST_TIMEOUT && sec >= 2.9 && sec < 5.0);
    close(fd);
}

static void cmd_inflight(void)
{
    int fd = conn();
    if (login(fd, g_user, g_pass) != HF_ST_OK) { CHECK("登入", 0); return; }
    printf("     已送出 difficulty 31 的工作，等待 server 關閉…\n");
    fflush(stdout);
    int st = submit(fd, "E8-inflight", 31, 120000, NULL);
    CHECK("E8：進行中的工作收到 SHUTTING_DOWN", st == HF_ST_SHUTTING_DOWN);
    close(fd);
}

static void cmd_solve(void)
{
    int fd = conn();
    CHECK("登入", login(fd, g_user, g_pass) == HF_ST_OK);
    CHECK("SUBMIT_JOB difficulty 16 → OK 且驗證通過", submit(fd, "still-alive", 16, 0, NULL) == HF_ST_OK);
    close(fd);
}

static void cmd_stats(void)
{
    int fd = conn();
    if (login(fd, g_user, g_pass) != HF_ST_OK) { CHECK("登入", 0); return; }
    hf_msg_t r;
    hf_stats_msg_t s;
    if (rpc(fd, HF_OP_QUERY_STATS, NULL, 0, &r) != HF_ST_OK || hf_unpack_stats(r.body, r.body_len, &s)) {
        CHECK("QUERY_STATS", 0);
        return;
    }
    hf_msg_free(&r);
    printf("requests=%llu solved=%llu timeout=%llu hashes=%llu conns=%u miners=%u/%u uptime=%us\n",
           (unsigned long long)s.total_requests, (unsigned long long)s.jobs_solved,
           (unsigned long long)s.jobs_timeout, (unsigned long long)s.total_hashes,
           s.active_conns, s.alive_miners, s.num_miners, s.uptime_s);
    close(fd);
}

int main(int argc, char **argv)
{
    int opt;
    while ((opt = getopt(argc, argv, "H:p:u:P:")) != -1) {
        switch (opt) {
        case 'H': g_host = optarg; break;
        case 'p': g_port = (uint16_t)atoi(optarg); break;
        case 'u': g_user = optarg; break;
        case 'P': g_pass = optarg; break;
        default:  goto usage;
        }
    }
    if (optind >= argc) goto usage;

    const char *cmd = argv[optind];
    if      (!strcmp(cmd, "basic"))    cmd_basic();
    else if (!strcmp(cmd, "timeout"))  cmd_timeout();
    else if (!strcmp(cmd, "inflight")) cmd_inflight();
    else if (!strcmp(cmd, "solve"))    cmd_solve();
    else if (!strcmp(cmd, "stats"))    cmd_stats();
    else goto usage;
    return g_fail;

usage:
    fprintf(stderr, "用法：%s [-H host] [-p port] [-u user] [-P password] basic|timeout|inflight|solve|stats\n",
            argv[0]);
    return 2;
}
