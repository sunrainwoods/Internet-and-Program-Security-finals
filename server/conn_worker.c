/* conn_worker.c — Prefork 連線 worker（負責人：B）
 *
 * 每個連線 worker 是一個獨立 process，和其他 workers 共用同一個 listen fd 去 accept()。
 * 一個 worker 同一時間只服務一個 client：
 *
 *   accept → [poll 等封包 → hf_recv_msg → 分派 → 回覆] … → close → 回到 accept
 *
 * Security：CRC32 檢查（hf_recv_msg）、challenge-response 登入、未登入只能 LOGIN_* / PING
 * Reliability：封包期限（request timeout）、閒置 / 登入期限（heartbeat）、graceful shutdown
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "engine.h"
#include "hf_log.h"
#include "hf_net.h"
#include "hf_pow.h"
#include "hf_proto.h"
#include "server.h"

/* ---------- 帳號表（master 在 fork 前載入，子行程唯讀）---------- */
#define HF_MAX_USERS     128
#define HF_MAX_PASSWORD  128

typedef struct {
    char name[HF_MAX_USERNAME + 1];
    char pass[HF_MAX_PASSWORD + 1];
} hf_user_t;

static hf_user_t g_users[HF_MAX_USERS];
static int       g_num_users;

/* 每個連線 worker 一格：1 = 正在服務一條連線（已計入 active_conns）。
 * master 在 fork 前用 MAP_SHARED 匿名映射建立，所有子行程共用；
 * 只在持有 stats.lock 時讀寫，所以和 active_conns 永遠一致。
 * worker 被 kill -9 時來不及把 active_conns 減回去，master 回收它之後靠這一格修正。 */
static volatile uint8_t *g_conn_busy;
static int               g_conn_busy_n;

int hf_users_load(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        hf_log(HF_LOG_ERROR, "無法開啟帳號檔 %s：%s", path, strerror(errno));
        return -1;
    }
    char line[512];
    int  lineno = 0;
    g_num_users = 0;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        line[strcspn(line, "\r\n")] = '\0';           /* 也處理 Windows 的 CRLF */
        if (line[0] == '\0' || line[0] == '#') continue;

        char *colon = strchr(line, ':');
        if (!colon) {
            hf_log(HF_LOG_WARN, "%s:%d 格式錯誤（應為 username:password），略過", path, lineno);
            continue;
        }
        *colon = '\0';
        const char *name = line, *pass = colon + 1;
        if (strlen(name) == 0 || strlen(name) > HF_MAX_USERNAME || strlen(pass) > HF_MAX_PASSWORD) {
            hf_log(HF_LOG_WARN, "%s:%d 帳號或密碼長度不合法，略過", path, lineno);
            continue;
        }
        if (g_num_users >= HF_MAX_USERS) {
            hf_log(HF_LOG_WARN, "帳號超過 %d 個，其餘略過", HF_MAX_USERS);
            break;
        }
        snprintf(g_users[g_num_users].name, sizeof(g_users[0].name), "%s", name);
        snprintf(g_users[g_num_users].pass, sizeof(g_users[0].pass), "%s", pass);
        g_num_users++;
    }
    fclose(f);
    if (g_num_users == 0) {
        hf_log(HF_LOG_ERROR, "帳號檔 %s 沒有任何有效帳號", path);
        return -1;
    }
    hf_log(HF_LOG_INFO, "已載入 %d 個帳號（%s）", g_num_users, path);
    return 0;
}

static const hf_user_t *find_user(const char *name)
{
    for (int i = 0; i < g_num_users; i++)
        if (strcmp(g_users[i].name, name) == 0) return &g_users[i];
    return NULL;
}

/* ---------- 單一連線的狀態 ---------- */
typedef struct {
    int                    fd;
    char                   peer[64];
    hf_shm_t              *shm;
    const hf_server_cfg_t *cfg;

    int              authed;
    uint32_t         session_id;
    char             username[HF_MAX_USERNAME + 1];
    const hf_user_t *pending_user;      /* LOGIN_HELLO 查到的帳號；帳號不存在時為 NULL */
    int              have_challenge;
    uint8_t          challenge[HF_CHALLENGE_LEN];

    int      proto_errors;
    int      auth_fails;
    int64_t  connected_ms;
    int64_t  last_active_ms;
} hf_conn_t;

/* handler 回傳值 */
enum { HF_KEEP = 0, HF_CLOSE = 1 };

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* 固定時間比較，避免 timing attack 猜出 proof */
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

/* 回覆：opcode = 請求 | 0x8000，req_id 原樣帶回；請求有加密就用加密回覆 */
static int reply(hf_conn_t *c, const hf_msg_t *req, uint16_t status,
                 const uint8_t *body, uint32_t body_len)
{
    hf_msg_t r;
    memset(&r, 0, sizeof(r));
    r.opcode   = (uint16_t)(req->opcode | HF_RESP_BIT);
    r.status   = status;
    r.req_id   = req->req_id;
    r.flags    = req->flags & HF_FLAG_XOR;
    r.body_len = body_len;
    r.body     = (uint8_t *)body;
    int rc = hf_send_msg(c->fd, &r);
    if (rc != 0)
        hf_log(HF_LOG_WARN, "[%s] 回覆 %s 失敗（rc=%d）", c->peer, hf_opcode_str(r.opcode), rc);
    return rc;
}

/* ---------- 各 opcode 的處理 ---------- */
static int handle_login_hello(hf_conn_t *c, const hf_msg_t *m)
{
    hf_login_hello_t hello;
    if (hf_unpack_login_hello(m->body, m->body_len, &hello) < 0)
        return reply(c, m, HF_ST_BAD_REQUEST, NULL, 0) ? HF_CLOSE : HF_KEEP;

    /* 重新登入：先清掉舊狀態 */
    c->authed       = 0;
    c->pending_user = find_user(hello.username);   /* 不存在也照樣發 challenge，避免洩漏帳號是否存在 */
    snprintf(c->username, sizeof(c->username), "%s", hello.username);

    hf_login_challenge_t ch;
    if (hf_random_bytes(ch.challenge, sizeof(ch.challenge)) < 0) {
        hf_log(HF_LOG_ERROR, "[%s] 無法產生亂數 challenge", c->peer);
        return HF_CLOSE;
    }
    memcpy(c->challenge, ch.challenge, sizeof(c->challenge));
    c->have_challenge = 1;

    uint8_t body[HF_CHALLENGE_LEN];
    int n = hf_pack_login_challenge(&ch, body, sizeof(body));
    return reply(c, m, HF_ST_OK, body, (uint32_t)n) ? HF_CLOSE : HF_KEEP;
}

static int handle_login_proof(hf_conn_t *c, const hf_msg_t *m)
{
    hf_login_proof_t proof;
    if (hf_unpack_login_proof(m->body, m->body_len, &proof) < 0 || !c->have_challenge)
        return reply(c, m, HF_ST_BAD_REQUEST, NULL, 0) ? HF_CLOSE : HF_KEEP;

    int ok = 0;
    if (c->pending_user) {
        uint8_t expect[HF_PROOF_LEN];
        hf_auth_proof(c->challenge, c->pending_user->pass, expect);
        ok = ct_equal(expect, proof.proof, HF_PROOF_LEN);
    }
    c->have_challenge = 0;                      /* challenge 只能用一次，防止重放 */
    memset(c->challenge, 0, sizeof(c->challenge));

    if (!ok) {
        c->auth_fails++;
        hf_log(HF_LOG_WARN, "[%s] 使用者 \"%s\" 登入失敗（第 %d 次）",
               c->peer, c->username, c->auth_fails);
        if (reply(c, m, HF_ST_AUTH_FAILED, NULL, 0)) return HF_CLOSE;
        if (c->auth_fails >= HF_MAX_AUTH_FAILS) {
            hf_log(HF_LOG_WARN, "[%s] 登入失敗次數過多，斷線", c->peer);
            return HF_CLOSE;
        }
        return HF_KEEP;
    }

    hf_login_ok_t lok;
    if (hf_random_bytes((uint8_t *)&lok.session_id, sizeof(lok.session_id)) < 0)
        lok.session_id = (uint32_t)now_ms();
    c->authed     = 1;
    c->session_id = lok.session_id;
    hf_log(HF_LOG_INFO, "[%s] 使用者 \"%s\" 登入成功（session %08x）",
           c->peer, c->username, c->session_id);

    uint8_t body[HF_LOGIN_OK_SIZE];
    int n = hf_pack_login_ok(&lok, body, sizeof(body));
    return reply(c, m, HF_ST_OK, body, (uint32_t)n) ? HF_CLOSE : HF_KEEP;
}

static int handle_submit_job(hf_conn_t *c, const hf_msg_t *m)
{
    if (hf_should_stop(c->shm))
        return reply(c, m, HF_ST_SHUTTING_DOWN, NULL, 0) ? HF_CLOSE : HF_KEEP;

    hf_submit_job_t job;
    if (hf_unpack_submit_job(m->body, m->body_len, &job) < 0)   /* 已檢查 difficulty 1–32、data_len 1–256 */
        return reply(c, m, HF_ST_BAD_REQUEST, NULL, 0) ? HF_CLOSE : HF_KEEP;

    int timeout_ms = (job.timeout_ms == 0) ? c->cfg->default_timeout_ms
                   : (job.timeout_ms > HF_MAX_JOB_TIMEOUT ? HF_MAX_JOB_TIMEOUT : (int)job.timeout_ms);

    int slot = -1;
    int st = engine_submit(job.data, job.data_len, job.difficulty, &slot);
    if (st != HF_ST_OK) {
        hf_log(HF_LOG_DEBUG, "[%s] engine_submit 失敗：%s", c->peer, hf_status_str(st));
        return reply(c, m, (uint16_t)st, NULL, 0) ? HF_CLOSE : HF_KEEP;
    }

    hf_job_result_t res;
    memset(&res, 0, sizeof(res));
    st = engine_wait(slot, timeout_ms, &res);
    engine_release(slot);

    if (st != HF_ST_OK) {
        hf_log(HF_LOG_INFO, "[%s] 工作（difficulty %u, timeout %d ms）結束：%s",
               c->peer, job.difficulty, timeout_ms, hf_status_str(st));
        return reply(c, m, (uint16_t)st, NULL, 0) ? HF_CLOSE : HF_KEEP;
    }

    hf_log(HF_LOG_DEBUG, "[%s] job %u 解出：nonce=%llu，礦工 #%u，%.1f ms",
           c->peer, res.job_id, (unsigned long long)res.nonce, res.winner_miner,
           res.elapsed_us / 1000.0);
    uint8_t body[HF_JOB_RESULT_SIZE];
    int n = hf_pack_job_result(&res, body, sizeof(body));
    return reply(c, m, HF_ST_OK, body, (uint32_t)n) ? HF_CLOSE : HF_KEEP;
}

static int handle_query_stats(hf_conn_t *c, const hf_msg_t *m)
{
    hf_stats_msg_t s;
    memset(&s, 0, sizeof(s));

    hf_stats_lock(c->shm);
    s.total_requests = c->shm->stats.total_requests;
    s.jobs_solved    = c->shm->stats.jobs_solved;
    s.jobs_timeout   = c->shm->stats.jobs_timeout;
    s.total_hashes   = c->shm->stats.total_hashes;
    s.active_conns   = c->shm->stats.active_conns;
    hf_stats_unlock(c->shm);

    for (int i = 0; i < c->cfg->num_miners; i++)
        if (c->shm->miner_pids[i] > 0) s.alive_miners++;
    s.num_miners = (uint16_t)c->cfg->num_miners;
    time_t up = time(NULL) - c->shm->start_time;
    s.uptime_s = (up > 0) ? (uint32_t)up : 0;

    uint8_t body[HF_STATS_SIZE];
    int n = hf_pack_stats(&s, body, sizeof(body));
    return reply(c, m, HF_ST_OK, body, (uint32_t)n) ? HF_CLOSE : HF_KEEP;
}

/* 分派一個合法封包 */
static int dispatch(hf_conn_t *c, const hf_msg_t *m)
{
    switch (m->opcode) {
    case HF_OP_LOGIN_HELLO: return handle_login_hello(c, m);
    case HF_OP_LOGIN_PROOF: return handle_login_proof(c, m);
    case HF_OP_PING:        return reply(c, m, HF_ST_OK, NULL, 0) ? HF_CLOSE : HF_KEEP;
    default: break;
    }

    switch (m->opcode) {
    case HF_OP_SUBMIT_JOB:
    case HF_OP_QUERY_STATS:
    case HF_OP_BYE:
        if (!c->authed)
            return reply(c, m, HF_ST_NOT_AUTHENTICATED, NULL, 0) ? HF_CLOSE : HF_KEEP;
        break;
    default:
        hf_log(HF_LOG_DEBUG, "[%s] 不認得的 opcode 0x%04x", c->peer, m->opcode);
        return reply(c, m, HF_ST_UNKNOWN_OPCODE, NULL, 0) ? HF_CLOSE : HF_KEEP;
    }

    switch (m->opcode) {
    case HF_OP_SUBMIT_JOB:  return handle_submit_job(c, m);
    case HF_OP_QUERY_STATS: return handle_query_stats(c, m);
    case HF_OP_BYE:
        reply(c, m, HF_ST_OK, NULL, 0);
        hf_log(HF_LOG_INFO, "[%s] 使用者 \"%s\" BYE", c->peer, c->username);
        return HF_CLOSE;
    }
    return HF_KEEP;
}

/* 讀一個封包並處理；回傳 HF_KEEP / HF_CLOSE */
static int handle_one(hf_conn_t *c, int shutting)
{
    hf_msg_t m;
    int rc = hf_recv_msg(c->fd, &m, HF_PACKET_TIMEOUT_MS);

    if (rc == 0) {
        c->last_active_ms = now_ms();
        hf_stats_lock(c->shm);
        c->shm->stats.total_requests++;
        hf_stats_unlock(c->shm);

        int ret;
        if (shutting) {          /* 關閉中：任何請求都回 SHUTTING_DOWN（BYE 除外）*/
            int is_bye = (m.opcode == HF_OP_BYE);
            reply(c, &m, is_bye ? HF_ST_OK : HF_ST_SHUTTING_DOWN, NULL, 0);
            ret = HF_CLOSE;
        } else {
            ret = dispatch(c, &m);
        }
        hf_msg_free(&m);
        return ret;
    }

    switch (rc) {
    case -HF_ST_BAD_CHECKSUM:
    case -HF_ST_BAD_HEADER:
        c->proto_errors++;
        hf_log(HF_LOG_WARN, "[%s] 收到錯誤封包：%s（第 %d 次）",
               c->peer, hf_status_str(-rc), c->proto_errors);
        if (reply(c, &m, (uint16_t)(-rc), NULL, 0)) return HF_CLOSE;
        if (c->proto_errors >= HF_MAX_PROTO_ERRORS) {
            hf_log(HF_LOG_WARN, "[%s] 錯誤封包累積 %d 次，斷線", c->peer, c->proto_errors);
            return HF_CLOSE;
        }
        return HF_KEEP;
    case HF_ERR_BAD_LEN:
        hf_log(HF_LOG_WARN, "[%s] length 欄位不合法，無法同步封包邊界，斷線", c->peer);
        reply(c, &m, HF_ST_BAD_HEADER, NULL, 0);
        return HF_CLOSE;
    case HF_ERR_CLOSED:
        hf_log(HF_LOG_DEBUG, "[%s] client 關閉連線", c->peer);
        return HF_CLOSE;
    case HF_ERR_TIMEOUT:
        hf_log(HF_LOG_WARN, "[%s] 封包未在 %d ms 內傳完，斷線", c->peer, HF_PACKET_TIMEOUT_MS);
        return HF_CLOSE;
    default:
        hf_log(HF_LOG_WARN, "[%s] 接收失敗（rc=%d）：%s", c->peer, rc, strerror(errno));
        return HF_CLOSE;
    }
}

/* 服務一個 client，直到斷線 */
static void serve_client(hf_conn_t *c)
{
    for (;;) {
        int shutting = hf_should_stop(c->shm);

        /* 用 poll 分段等待：每 HF_POLL_SLICE_MS 檢查一次關閉旗標與各種期限 */
        struct pollfd p = { .fd = c->fd, .events = POLLIN };
        int r = poll(&p, 1, HF_POLL_SLICE_MS);
        if (r < 0) {
            if (errno == EINTR) continue;
            hf_log_errno("poll");
            return;
        }
        if (r > 0) {
            if (handle_one(c, shutting) == HF_CLOSE) return;
            continue;
        }

        /* r == 0：這段時間沒有封包 */
        if (shutting) {
            hf_log(HF_LOG_DEBUG, "[%s] server 關閉中，結束閒置連線", c->peer);
            return;
        }
        int64_t now = now_ms();
        if (!c->authed && now - c->connected_ms > HF_LOGIN_TIMEOUT_MS) {
            hf_log(HF_LOG_WARN, "[%s] %d ms 內沒有完成登入，斷線", c->peer, HF_LOGIN_TIMEOUT_MS);
            return;
        }
        if (c->authed && now - c->last_active_ms > HF_IDLE_TIMEOUT_MS) {
            hf_log(HF_LOG_WARN, "[%s] %d ms 沒有收到任何封包（heartbeat 逾時），斷線",
                   c->peer, HF_IDLE_TIMEOUT_MS);
            return;
        }
    }
}

int hf_conn_slots_init(int n)
{
    void *p = mmap(NULL, (size_t)n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        hf_log_errno("mmap(conn slots)");
        return -1;
    }
    g_conn_busy   = p;                 /* 匿名映射保證初始為 0 */
    g_conn_busy_n = n;
    return 0;
}

int hf_conn_slot_reclaim(hf_shm_t *shm, int worker_id)
{
    if (worker_id < 0 || worker_id >= g_conn_busy_n) return 0;
    int fixed = 0;
    hf_stats_lock(shm);                /* 若死者正持有 stats.lock，robust mutex 會回 EOWNERDEAD 並在這裡恢復 */
    if (g_conn_busy[worker_id]) {
        g_conn_busy[worker_id] = 0;
        if (shm->stats.active_conns > 0) shm->stats.active_conns--;
        fixed = 1;
    }
    hf_stats_unlock(shm);
    return fixed;
}

void hf_conn_worker_main(int worker_id, int listen_fd, hf_shm_t *shm,
                         const hf_server_cfg_t *cfg)
{
    hf_log(HF_LOG_DEBUG, "連線 worker #%d 啟動", worker_id);

    while (!hf_should_stop(shm)) {
        struct sockaddr_in addr;
        socklen_t alen = sizeof(addr);
        /* listen fd 有 1 秒 SO_RCVTIMEO：逾時回傳 EAGAIN，回到迴圈開頭檢查旗標 */
        int fd = accept4(listen_fd, (struct sockaddr *)&addr, &alen, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED)
                continue;
            hf_log_errno("accept");
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                struct timespec ts = { 0, 100 * 1000000L };
                nanosleep(&ts, NULL);
            }
            continue;
        }

        hf_conn_t c;
        memset(&c, 0, sizeof(c));
        c.fd  = fd;
        c.shm = shm;
        c.cfg = cfg;
        c.connected_ms = c.last_active_ms = now_ms();
        char ip[INET_ADDRSTRLEN] = "?";
        inet_ntop(AF_INET, &addr.sin_addr, ip, sizeof(ip));
        snprintf(c.peer, sizeof(c.peer), "%s:%u", ip, ntohs(addr.sin_port));

        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));   /* 小封包一問一答，關掉 Nagle */
        hf_set_timeout(fd, HF_PACKET_TIMEOUT_MS);                        /* send 最多卡 5 秒 */

        /* active_conns 與 busy 旗標在同一把鎖內一起改，master 修正時才不會看到不一致的狀態 */
        hf_stats_lock(shm);
        shm->stats.active_conns++;
        if (worker_id < g_conn_busy_n) g_conn_busy[worker_id] = 1;
        hf_stats_unlock(shm);
        hf_log(HF_LOG_DEBUG, "[%s] 連線建立", c.peer);

        serve_client(&c);

        hf_stats_lock(shm);
        if (worker_id < g_conn_busy_n) g_conn_busy[worker_id] = 0;
        if (shm->stats.active_conns > 0) shm->stats.active_conns--;
        hf_stats_unlock(shm);
        close(fd);
        hf_log(HF_LOG_DEBUG, "[%s] 連線關閉", c.peer);
    }

    hf_log(HF_LOG_DEBUG, "連線 worker #%d 結束", worker_id);
}
