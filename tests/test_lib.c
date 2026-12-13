/* test_lib.c — libhfcommon.so 單元測試（make unittest）
 * 每完成一個函式就在這裡加測試，交給 B、C 之前要全部通過。
 */
#include "hf_log.h"
#include "hf_net.h"
#include "hf_pow.h"
#include "hf_proto.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int g_fail = 0, g_pass = 0;
#define CHECK(cond, name) do {                                   \
        if (cond) { g_pass++; printf("  [PASS] %s\n", name); }   \
        else      { g_fail++; printf("  [FAIL] %s\n", name); }   \
    } while (0)

static void test_crc32(void)
{
    puts("CRC32");
    CHECK(hf_crc32("123456789", 9) == 0xCBF43926u, "標準測試值 123456789 → 0xCBF43926");
    CHECK(hf_crc32("", 0) == 0x00000000u, "空字串 → 0");
}

static void test_sha256(void)
{
    puts("SHA-256 / PoW");
    uint8_t h[32];
    char hex[65];
    hf_sha256("abc", 3, h);
    hf_hash_to_hex(h, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "SHA256(\"abc\") 標準測試值");

    uint8_t z[32] = {0x00, 0x0F};             /* 前 12 bit 為 0 */
    CHECK(hf_pow_check(z, 12) == 1, "pow_check：前 12 bit 為 0 → 通過 12");
    CHECK(hf_pow_check(z, 13) == 0, "pow_check：第 13 bit 為 1 → 不通過 13");

    /* 暴力找一個 difficulty 12 的 nonce，再用同一函式驗證 */
    const uint8_t data[] = "hello hashforge";
    uint64_t nonce = 0;
    for (;; nonce++) {
        hf_pow_hash(data, sizeof(data) - 1, nonce, h);
        if (hf_pow_check(h, 12)) break;
    }
    hf_hash_to_hex(h, hex);
    printf("    找到 nonce=%llu hash=%s\n", (unsigned long long)nonce, hex);
    CHECK(h[0] == 0 && (h[1] >> 4) == 0, "挖到的 hash 前 12 bit 確實為 0");

    uint8_t ch[16] = {0}, p1[32], p2[32];
    hf_auth_proof(ch, "secret", p1);
    hf_auth_proof(ch, "secret", p2);
    CHECK(memcmp(p1, p2, 32) == 0, "auth_proof 結果固定");
}

static void test_submit_job(void)
{
    puts("SUBMIT_JOB pack/unpack");
    hf_submit_job_t in = { .difficulty = 20, .timeout_ms = 30000, .data_len = 5 };
    memcpy(in.data, "hello", 5);
    uint8_t buf[512];
    int n = hf_pack_submit_job(&in, buf, sizeof(buf));
    CHECK(n == 13, "pack 長度 = 8 + 5");
    CHECK(buf[2] == 0x00 && buf[3] == 0x00 && buf[4] == 0x75 && buf[5] == 0x30,
          "timeout_ms 為 big-endian（30000 = 0x00007530）");

    hf_submit_job_t out;
    CHECK(hf_unpack_submit_job(buf, (size_t)n, &out) == 0, "unpack 成功");
    CHECK(out.difficulty == 20 && out.timeout_ms == 30000 && out.data_len == 5 &&
          memcmp(out.data, "hello", 5) == 0, "來回轉換後欄位一致");
    CHECK(hf_unpack_submit_job(buf, (size_t)n - 1, &out) == -1, "長度不符 → 拒絕");
    buf[0] = 40;
    CHECK(hf_unpack_submit_job(buf, (size_t)n, &out) == -1, "difficulty 超出範圍 → 拒絕");
}

static void test_xor(void)
{
    puts("XOR");
    uint8_t b[] = "plaintext payload";
    uint8_t orig[sizeof(b)];
    memcpy(orig, b, sizeof(b));
    hf_xor_crypt(b, sizeof(b));
    CHECK(memcmp(b, orig, sizeof(b)) != 0, "加密後內容改變");
    hf_xor_crypt(b, sizeof(b));
    CHECK(memcmp(b, orig, sizeof(b)) == 0, "再做一次還原");
}

/* ---------- net.c ---------- */
static int64_t ms_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* 另一個 thread 把 "HELLO-WORLD" 拆成 3 次、每次間隔 50ms 送出，模擬 TCP 分段到達 */
static void *slow_writer(void *arg)
{
    int fd = *(int *)arg;
    const char *parts[] = { "HEL", "LO-WO", "RLD" };
    for (int i = 0; i < 3; i++) {
        usleep(50 * 1000);
        hf_send_all(fd, parts[i], strlen(parts[i]));
    }
    return NULL;
}

static void test_net(void)
{
    puts("net");
    int sv[2];
    char buf[64];

    /* 1. 分段到達也能讀滿 */
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    pthread_t th;
    pthread_create(&th, NULL, slow_writer, &sv[1]);
    memset(buf, 0, sizeof(buf));
    int r = hf_recv_exact(sv[0], buf, 11, 2000);
    pthread_join(th, NULL);
    CHECK(r == 0 && memcmp(buf, "HELLO-WORLD", 11) == 0, "recv_exact：資料分 3 次到達仍能讀滿 11 bytes");

    /* 2. 沒有資料 → 逾時，且等待時間約等於設定值 */
    int64_t t0 = ms_now();
    r = hf_recv_exact(sv[0], buf, 4, 200);
    int64_t dt = ms_now() - t0;
    printf("    逾時實際等待 %lld ms\n", (long long)dt);
    CHECK(r == HF_ERR_TIMEOUT && dt >= 190 && dt < 400, "recv_exact：200ms 內沒資料 → HF_ERR_TIMEOUT");

    /* 3. 只收到一半就斷線 → CLOSED */
    hf_send_all(sv[1], "AB", 2);
    close(sv[1]);
    r = hf_recv_exact(sv[0], buf, 4, 1000);
    CHECK(r == HF_ERR_CLOSED, "recv_exact：對方送一半後關閉 → HF_ERR_CLOSED");

    /* 4. 對已關閉的對象送資料 → CLOSED，而不是被 SIGPIPE 殺掉 */
    r = hf_send_all(sv[0], "x", 1);
    CHECK(r == HF_ERR_CLOSED, "send_all：對方已關閉 → HF_ERR_CLOSED（process 沒有被 SIGPIPE 終止）");
    close(sv[0]);

    /* 5. SO_RCVTIMEO 路徑（timeout_ms = 0，改由 hf_set_timeout 控制）*/
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    CHECK(hf_set_timeout(sv[0], 150) == 0, "set_timeout 成功");
    r = hf_recv_exact(sv[0], buf, 4, 0);
    CHECK(r == HF_ERR_TIMEOUT, "SO_RCVTIMEO 到期 → HF_ERR_TIMEOUT");
    close(sv[0]);
    close(sv[1]);

    /* 6. 真正的 TCP：listen → connect → accept → 雙向收送 */
    const uint16_t port = 19600;
    int lfd = hf_listen(port, 16);
    CHECK(lfd >= 0, "hf_listen(19600)");
    int cfd = hf_connect("127.0.0.1", port, 1000);
    CHECK(cfd >= 0, "hf_connect(127.0.0.1:19600, timeout 1000ms)");
    int afd = accept(lfd, NULL, NULL);
    CHECK(afd >= 0, "accept");
    hf_send_all(cfd, "ping", 4);
    memset(buf, 0, sizeof(buf));
    r = hf_recv_exact(afd, buf, 4, 1000);
    CHECK(r == 0 && memcmp(buf, "ping", 4) == 0, "TCP：client → server");
    hf_send_all(afd, "pong", 4);
    r = hf_recv_exact(cfd, buf, 4, 1000);
    CHECK(r == 0 && memcmp(buf, "pong", 4) == 0, "TCP：server → client");
    close(afd);
    close(cfd);
    close(lfd);

    /* 7. 連到沒人在聽的 port → 失敗（不會卡住）*/
    t0 = ms_now();
    cfd = hf_connect("127.0.0.1", port, 1000);
    CHECK(cfd < 0 && ms_now() - t0 < 500, "hf_connect：port 沒開 → 立即失敗");

    /* 8. 解析不到的主機名稱 → 失敗 */
    cfd = hf_connect("no-such-host.invalid", port, 500);
    CHECK(cfd < 0, "hf_connect：主機名稱無法解析 → 失敗");
}

/* ---------- proto.c ---------- */

/* 用 hf_send_msg 產生一個合法封包，取回它的原始 bytes（方便之後故意改壞）*/
static size_t make_raw(const hf_msg_t *m, uint8_t *raw, size_t cap)
{
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    hf_send_msg(sv[1], m);
    close(sv[1]);
    size_t n = 0;
    ssize_t r;
    while (n < cap && (r = read(sv[0], raw + n, cap - n)) > 0) n += (size_t)r;
    close(sv[0]);
    return n;
}

static void *big_sender(void *arg)
{
    hf_msg_t *m = (hf_msg_t *)((void **)arg)[0];
    int fd = *(int *)((void **)arg)[1];
    hf_send_msg(fd, m);
    return NULL;
}

static void test_proto_wire(void)
{
    puts("hf_send_msg / hf_recv_msg");
    int sv[2];
    hf_msg_t in, out;
    uint8_t raw[256];

    /* 1. 正常來回 */
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    in = (hf_msg_t){ .opcode = HF_OP_SUBMIT_JOB, .req_id = 42, .body = (uint8_t *)"payload", .body_len = 7 };
    CHECK(hf_send_msg(sv[1], &in) == 0, "send_msg 成功");
    int r = hf_recv_msg(sv[0], &out, 1000);
    CHECK(r == 0 && out.opcode == HF_OP_SUBMIT_JOB && out.req_id == 42 && out.status == 0 &&
          out.body_len == 7 && memcmp(out.body, "payload", 7) == 0, "recv_msg 收到的欄位與送出的一致");
    hf_msg_free(&out);

    /* 2. 空 body（PING）*/
    in = (hf_msg_t){ .opcode = HF_OP_PING, .req_id = 7 };
    hf_send_msg(sv[1], &in);
    r = hf_recv_msg(sv[0], &out, 1000);
    CHECK(r == 0 && out.opcode == HF_OP_PING && out.body_len == 0 && out.body == NULL, "空 body 的 PING");
    hf_msg_free(&out);
    close(sv[0]); close(sv[1]);

    /* 3. header 格式：前 4 bytes 是總長度、magic = "HF"、big-endian */
    in = (hf_msg_t){ .opcode = HF_OP_SUBMIT_JOB, .req_id = 0x01020304, .body = (uint8_t *)"abc", .body_len = 3 };
    size_t n = make_raw(&in, raw, sizeof(raw));
    CHECK(n == 23 && raw[0] == 0 && raw[3] == 23 && raw[4] == 'H' && raw[5] == 'F' &&
          raw[8] == 0x00 && raw[9] == 0x10 && raw[12] == 1 && raw[15] == 4,
          "線上格式：length=23、magic=\"HF\"、opcode 0x0010、req_id big-endian");

    /* 4. XOR：線上看不到明文，收到後自動解密 */
    in = (hf_msg_t){ .opcode = HF_OP_SUBMIT_JOB, .flags = HF_FLAG_XOR,
                     .body = (uint8_t *)"secret-data", .body_len = 11 };
    n = make_raw(&in, raw, sizeof(raw));
    CHECK(memmem(raw, n, "secret-data", 11) == NULL, "XOR：封包原始 bytes 中找不到明文");
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    hf_send_all(sv[1], raw, n);
    r = hf_recv_msg(sv[0], &out, 1000);
    CHECK(r == 0 && memcmp(out.body, "secret-data", 11) == 0, "XOR：收到後自動解密回明文");
    CHECK(memcmp(in.body, "secret-data", 11) == 0, "XOR：送出時沒有改到呼叫者的 body");
    hf_msg_free(&out);

    /* 5. 改壞 body 的一個 byte → BAD_CHECKSUM，但 req_id 有填，而且連線仍同步 */
    in = (hf_msg_t){ .opcode = HF_OP_SUBMIT_JOB, .req_id = 99, .body = (uint8_t *)"hello", .body_len = 5 };
    n = make_raw(&in, raw, sizeof(raw));
    raw[HF_HEADER_SIZE + 1] ^= 0x01;
    hf_send_all(sv[1], raw, n);
    in = (hf_msg_t){ .opcode = HF_OP_PING, .req_id = 100 };
    hf_send_msg(sv[1], &in);
    r = hf_recv_msg(sv[0], &out, 1000);
    CHECK(r == -HF_ST_BAD_CHECKSUM && out.req_id == 99, "改壞 1 byte → -BAD_CHECKSUM，且 req_id=99 仍可用來回覆");
    r = hf_recv_msg(sv[0], &out, 1000);
    CHECK(r == 0 && out.opcode == HF_OP_PING && out.req_id == 100, "壞封包之後的下一個封包仍能正確讀到（沒有失去同步）");
    hf_msg_free(&out);

    /* 6. magic 錯誤 → BAD_HEADER */
    in = (hf_msg_t){ .opcode = HF_OP_PING, .req_id = 5 };
    n = make_raw(&in, raw, sizeof(raw));
    raw[4] = 'X';
    hf_send_all(sv[1], raw, n);
    r = hf_recv_msg(sv[0], &out, 1000);
    CHECK(r == -HF_ST_BAD_HEADER && out.req_id == 5, "magic 錯誤 → -BAD_HEADER");

    /* 7. length 超大 → 立即回傳 BAD_LEN，不會真的配置記憶體或等待讀完 */
    uint8_t huge[4] = { 0x7F, 0xFF, 0xFF, 0xFF };
    hf_send_all(sv[1], huge, 4);
    int64_t t0 = ms_now();
    r = hf_recv_msg(sv[0], &out, 1000);
    CHECK(r == HF_ERR_BAD_LEN && ms_now() - t0 < 100, "length = 2GB → 立即 HF_ERR_BAD_LEN");
    close(sv[0]); close(sv[1]);

    /* 8. length 太小（小於 header）→ BAD_LEN */
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    uint8_t tiny[4] = { 0, 0, 0, 10 };
    hf_send_all(sv[1], tiny, 4);
    CHECK(hf_recv_msg(sv[0], &out, 1000) == HF_ERR_BAD_LEN, "length = 10（< 20）→ HF_ERR_BAD_LEN");
    close(sv[0]); close(sv[1]);

    /* 9. 只送一半就停 → 整個封包的期限到了就逾時 */
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    in = (hf_msg_t){ .opcode = HF_OP_PING };
    n = make_raw(&in, raw, sizeof(raw));
    hf_send_all(sv[1], raw, 10);
    t0 = ms_now();
    r = hf_recv_msg(sv[0], &out, 300);
    int64_t dt = ms_now() - t0;
    CHECK(r == HF_ERR_TIMEOUT && dt >= 290 && dt < 500, "封包只到一半 → 300ms 後 HF_ERR_TIMEOUT");
    close(sv[0]); close(sv[1]);

    /* 10. 最大 body（65516 bytes）*/
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    static uint8_t big[HF_MAX_BODY];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 31);
    in = (hf_msg_t){ .opcode = HF_OP_SUBMIT_JOB, .body = big, .body_len = HF_MAX_BODY };
    void *args[2] = { &in, &sv[1] };
    pthread_t th;
    pthread_create(&th, NULL, big_sender, args);        /* 超過 socket 緩衝區，要另一個 thread 送 */
    r = hf_recv_msg(sv[0], &out, 2000);
    pthread_join(th, NULL);
    CHECK(r == 0 && out.body_len == HF_MAX_BODY && memcmp(out.body, big, HF_MAX_BODY) == 0,
          "最大 body 65516 bytes 完整收到");
    hf_msg_free(&out);
    in.body_len = HF_MAX_BODY + 1;
    CHECK(hf_send_msg(sv[1], &in) < 0, "body 超過上限 → send_msg 拒絕送出");
    close(sv[0]); close(sv[1]);

    /* 11. 對方斷線 → CLOSED */
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    close(sv[1]);
    CHECK(hf_recv_msg(sv[0], &out, 1000) == HF_ERR_CLOSED, "對方斷線 → HF_ERR_CLOSED");
    close(sv[0]);
}

static void test_proto_bodies(void)
{
    puts("body pack/unpack");
    uint8_t buf[128];

    hf_login_hello_t h = { .username_len = 5 }, h2;
    memcpy(h.username, "alice", 5);
    int n = hf_pack_login_hello(&h, buf, sizeof(buf));
    CHECK(n == 6 && hf_unpack_login_hello(buf, 6, &h2) == 0 && strcmp(h2.username, "alice") == 0,
          "LOGIN_HELLO 來回（username 自動補 '\\0'）");
    buf[3] = ':';
    CHECK(hf_unpack_login_hello(buf, 6, &h2) == -1, "LOGIN_HELLO：username 含 ':' → 拒絕");

    hf_login_ok_t ok = { .session_id = 0xDEADBEEF }, ok2;
    n = hf_pack_login_ok(&ok, buf, sizeof(buf));
    CHECK(n == 4 && buf[0] == 0xDE && hf_unpack_login_ok(buf, 4, &ok2) == 0 && ok2.session_id == 0xDEADBEEF,
          "LOGIN_OK 來回");

    hf_job_result_t jr = { .job_id = 12, .nonce = 0x0102030405060708ULL, .hashes_tried = 1234567890123ULL,
                           .elapsed_us = 345678, .winner_miner = 3 }, jr2;
    for (int i = 0; i < 32; i++) jr.hash[i] = (uint8_t)i;
    n = hf_pack_job_result(&jr, buf, sizeof(buf));
    CHECK(n == 58 && buf[4] == 0x01 && buf[11] == 0x08, "JOB_RESULT 長度 58，nonce 為 big-endian");
    CHECK(hf_unpack_job_result(buf, 58, &jr2) == 0 && jr2.job_id == jr.job_id && jr2.nonce == jr.nonce &&
          memcmp(jr2.hash, jr.hash, 32) == 0 && jr2.hashes_tried == jr.hashes_tried &&
          jr2.elapsed_us == jr.elapsed_us && jr2.winner_miner == jr.winner_miner,
          "JOB_RESULT 來回（逐欄位比對；struct 有 padding 不能直接 memcmp）");
    CHECK(hf_unpack_job_result(buf, 57, &jr2) == -1, "JOB_RESULT 長度不符 → 拒絕");

    hf_stats_msg_t st = { 1, 2, 3, 4, 5, 6, 7, 8 }, st2;
    n = hf_pack_stats(&st, buf, sizeof(buf));
    CHECK(n == 44 && hf_unpack_stats(buf, 44, &st2) == 0 && st2.total_requests == 1 && st2.jobs_solved == 2 &&
          st2.jobs_timeout == 3 && st2.total_hashes == 4 && st2.active_conns == 5 &&
          st2.alive_miners == 6 && st2.num_miners == 7 && st2.uptime_s == 8, "STATS 來回");

    hf_login_proof_t pf, pf2;
    memset(pf.proof, 0xAB, 32);
    n = hf_pack_login_proof(&pf, buf, sizeof(buf));
    CHECK(n == 32 && hf_unpack_login_proof(buf, 32, &pf2) == 0 && memcmp(&pf, &pf2, 32) == 0, "LOGIN_PROOF 來回");
}

int main(void)
{
    hf_log_init("test", HF_LOG_DEBUG);
    hf_log(HF_LOG_INFO, "log 測試：這行應該有時間、pid、tid");

    test_crc32();
    test_sha256();
    test_submit_job();
    test_xor();
    test_net();
    test_proto_wire();
    test_proto_bodies();

    printf("\n結果：%d 通過，%d 失敗\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
