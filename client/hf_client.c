/* hf_client.c — HashForge 互動式 client（負責人：A）
 *
 * 用法：
 *   hf_client [選項]                 進入互動模式
 *   hf_client [選項] <指令> [參數]    執行一個指令後結束（方便寫腳本、截圖）
 *
 * 選項：
 *   -h HOST      server 位址（預設 127.0.0.1）
 *   -p PORT      server port（預設 9600）
 *   -u USER      帳號（預設 alice）
 *   -P PASS      密碼（預設 alice123）
 *   -x           啟用 payload XOR 加密
 *   -b SEC       heartbeat 間隔秒數（預設 20；0 = 關閉）。斷線時自動重連（E10）
 *   -n           不登入（用來測試 NOT_AUTHENTICATED，E6）
 *   -v           顯示 debug log
 *
 * 指令：
 *   submit <difficulty> <data> [timeout_ms]   送出挖礦工作，並在 client 端驗證答案
 *   stats                                     查詢 server 統計
 *   ping                                      送 PING，顯示來回時間
 *   corrupt [次數]                             送出 checksum 錯誤的封包（E5，預設 3 次）
 *   quit                                      結束
 */
#include "hf_log.h"
#include "hf_net.h"
#include "hf_pow.h"
#include "hf_proto.h"
#include "session.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static hf_session_t    g_sess;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;   /* 主執行緒和 heartbeat 共用連線 */
static volatile sig_atomic_t g_running = 1;
static int             g_heartbeat_s = 20;
static int             g_no_login = 0;
static uint64_t        g_last_io_us;                            /* 最後一次成功和 server 交談的時間 */

/* ---------- 連線維持 ---------- */

/* 可中斷的重連：每次失敗後等 1、2、4、8…秒（上限 8 秒），等待期間每 0.1 秒檢查 g_running，
 * 使用者輸入 quit 或按 Ctrl+C 時能立刻停止，不會卡在無限重連裡 */
static int client_reconnect(void)
{
    int delay = 1;
    for (int tries = 1; g_running; tries++) {
        int rc = g_no_login ? hf_sess_connect(&g_sess) : hf_sess_open(&g_sess);
        if (rc == HF_ST_OK) return 0;
        if (rc == HF_ST_AUTH_FAILED) {
            printf("[client] 重新登入被拒（AUTH_FAILED），停止重連\n");
            return -1;
        }
        printf("[client] 重新連線失敗（第 %d 次）：%s，%d 秒後重試（輸入 quit 或按 Ctrl+C 結束）\n",
               tries, hf_sess_strerror(rc), delay);
        for (int i = 0; i < delay * 10 && g_running; i++) usleep(100 * 1000);
        if (delay < 8) delay *= 2;
    }
    return -1;
}

/* 呼叫前必須持有 g_lock。連線已斷時自動重連，直到成功或程式要結束 */
static int ensure_connected(void)
{
    if (g_sess.fd >= 0) return 0;
    printf("\n[client] 與 server 的連線中斷，開始自動重連…\n");
    if (client_reconnect() != 0) return -1;
    printf("[client] 已重新連上 server%s\n", g_no_login ? "" : "，並完成登入");
    g_last_io_us = hf_now_us();
    return 0;
}

/* 互動模式的 Ctrl+C：只設旗標（async-signal-safe），讓重連迴圈和主迴圈自己結束 */
static void on_sigint(int sig)
{
    (void)sig;
    g_running = 0;
}

/* Heartbeat：閒置超過間隔就送 PING。PING 失敗代表斷線 → 自動重連（E10）*/
static void *heartbeat_thread(void *arg)
{
    (void)arg;
    while (g_running) {
        sleep(1);
        if (!g_running) break;
        pthread_mutex_lock(&g_lock);
        uint64_t idle_s = (hf_now_us() - g_last_io_us) / 1000000u;
        if ((int)idle_s >= g_heartbeat_s) {
            uint32_t rtt;
            int st = (g_sess.fd >= 0) ? hf_sess_ping(&g_sess, &rtt) : HF_ERR_CLOSED;
            if (st == HF_ST_OK) {
                hf_log(HF_LOG_DEBUG, "heartbeat PING OK（%u us）", rtt);
                g_last_io_us = hf_now_us();
            } else {
                printf("\n[client] heartbeat 失敗：%s\n", hf_sess_strerror(st));
                ensure_connected();
            }
        }
        pthread_mutex_unlock(&g_lock);
    }
    return NULL;
}

/* ---------- 指令 ---------- */

static void print_rc(const char *what, int rc)
{
    printf("%s → %s\n", what, hf_sess_strerror(rc));
}

static int cmd_submit(int argc, char **argv)
{
    if (argc < 3) { puts("用法：submit <difficulty> <data> [timeout_ms]"); return -1; }
    int diff = atoi(argv[1]);
    const char *data = argv[2];
    uint32_t tmo = (argc >= 4) ? (uint32_t)strtoul(argv[3], NULL, 10) : 0;
    size_t len = strlen(data);
    if (len < 1 || len > HF_MAX_DATA) { puts("data 長度必須是 1–256"); return -1; }

    printf("送出工作：difficulty=%d data=\"%s\" timeout=%u ms\n", diff, data, tmo ? tmo : 30000);
    hf_job_result_t r;
    uint64_t t0 = hf_now_us();
    int st = hf_sess_submit(&g_sess, (uint8_t)diff, (const uint8_t *)data, (uint16_t)len, tmo, &r);
    double ms = (double)(hf_now_us() - t0) / 1000.0;

    if (st != HF_ST_OK) {
        printf("結果：%s（%.1f ms）\n", hf_sess_strerror(st), ms);
        return st < 0 ? -1 : 0;
    }
    char hex[65];
    hf_hash_to_hex(r.hash, hex);
    int ok = hf_verify_result((const uint8_t *)data, (uint16_t)len, (uint8_t)diff, &r);
    printf("結果：OK（%.1f ms）\n", ms);
    printf("  job_id       %u\n", r.job_id);
    printf("  nonce        %llu\n", (unsigned long long)r.nonce);
    printf("  hash         %s\n", hex);
    printf("  hashes_tried %llu\n", (unsigned long long)r.hashes_tried);
    printf("  server 耗時  %.1f ms\n", r.elapsed_us / 1000.0);
    printf("  得標礦工     #%u\n", r.winner_miner);
    printf("  client 驗證  %s\n", ok ? "通過（重算 SHA-256 一致，且前 difficulty bit 為 0）" : "失敗！");
    return 0;
}

static int cmd_stats(void)
{
    hf_stats_msg_t s;
    int st = hf_sess_stats(&g_sess, &s);
    if (st != HF_ST_OK) { print_rc("QUERY_STATS", st); return st < 0 ? -1 : 0; }
    printf("Server 統計\n");
    printf("  總請求數     %llu\n", (unsigned long long)s.total_requests);
    printf("  已解出工作   %llu\n", (unsigned long long)s.jobs_solved);
    printf("  逾時工作     %llu\n", (unsigned long long)s.jobs_timeout);
    printf("  總雜湊次數   %llu\n", (unsigned long long)s.total_hashes);
    printf("  目前連線數   %u\n", s.active_conns);
    printf("  礦工         %u / %u 存活\n", s.alive_miners, s.num_miners);
    printf("  運行時間     %u 秒\n", s.uptime_s);
    return 0;
}

static int cmd_ping(void)
{
    uint32_t rtt = 0;
    int st = hf_sess_ping(&g_sess, &rtt);
    if (st == HF_ST_OK) printf("PONG（%.3f ms）\n", rtt / 1000.0);
    else print_rc("PING", st);
    return st < 0 ? -1 : 0;
}

/* E5：連續送出 checksum 錯誤的封包。server 每次回 BAD_CHECKSUM，第 3 次後斷線 */
static int cmd_corrupt(int argc, char **argv)
{
    int times = (argc >= 2) ? atoi(argv[1]) : 3;
    for (int i = 1; i <= times; i++) {
        int st = hf_sess_send_corrupt(&g_sess);
        printf("第 %d 個壞封包 → %s\n", i, hf_sess_strerror(st));
        if (st < 0) break;
    }
    /* 確認連線是否已被 server 關閉 */
    if (g_sess.fd >= 0) {
        uint32_t rtt;
        int st = hf_sess_ping(&g_sess, &rtt);
        printf("之後送 PING → %s%s\n", hf_sess_strerror(st),
               st < 0 ? "（server 已主動斷線）" : "（連線仍可使用）");
    } else {
        puts("server 已主動斷線");
    }
    return 0;
}

/* 執行一個指令；回傳 1 = quit */
static int run_command(int argc, char **argv)
{
    if (argc == 0) return 0;
    const char *c = argv[0];
    if (!strcmp(c, "quit") || !strcmp(c, "exit")) return 1;
    if (!strcmp(c, "help")) {
        puts("指令：submit <difficulty> <data> [timeout_ms] | stats | ping | corrupt [次數] | quit");
        return 0;
    }

    pthread_mutex_lock(&g_lock);
    if (ensure_connected() != 0) { pthread_mutex_unlock(&g_lock); return 0; }

    if      (!strcmp(c, "submit"))  cmd_submit(argc, argv);
    else if (!strcmp(c, "stats"))   cmd_stats();
    else if (!strcmp(c, "ping"))    cmd_ping();
    else if (!strcmp(c, "corrupt")) cmd_corrupt(argc, argv);
    else printf("不認得的指令：%s（輸入 help 查看）\n", c);

    if (g_sess.fd >= 0) g_last_io_us = hf_now_us();
    pthread_mutex_unlock(&g_lock);
    return 0;
}

/* ---------- main ---------- */

static void usage(const char *prog)
{
    printf("用法：%s [-h host] [-p port] [-u user] [-P pass] [-x] [-b heartbeat秒] [-n] [-v] [指令 參數…]\n"
           "指令：submit <difficulty> <data> [timeout_ms] | stats | ping | corrupt [次數]\n", prog);
}

int main(int argc, char **argv)
{
    const char *host = "127.0.0.1", *user = "alice", *pass = "alice123";
    int port = 9600, use_xor = 0, verbose = 0, opt;

    while ((opt = getopt(argc, argv, "+h:p:u:P:xb:nv")) != -1) {
        switch (opt) {
        case 'h': host = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 'u': user = optarg; break;
        case 'P': pass = optarg; break;
        case 'x': use_xor = 1; break;
        case 'b': g_heartbeat_s = atoi(optarg); break;
        case 'n': g_no_login = 1; break;
        case 'v': verbose = 1; break;
        default:  usage(argv[0]); return 2;
        }
    }
    hf_log_init("client", verbose ? HF_LOG_DEBUG : HF_LOG_WARN);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);   /* 輸出導到檔案時也逐行寫出（heartbeat 訊息才不會卡在緩衝區）*/

    hf_sess_init(&g_sess, host, (uint16_t)port, user, pass);
    g_sess.use_xor = use_xor;

    /* 連線 + 登入 */
    int rc = g_no_login ? hf_sess_connect(&g_sess) : hf_sess_open(&g_sess);
    if (rc != HF_ST_OK) {
        printf("%s %s:%d 失敗：%s\n", g_no_login ? "連線" : "登入", host, port, hf_sess_strerror(rc));
        return 1;
    }
    if (g_no_login) printf("已連線到 %s:%d（未登入）\n", host, port);
    else printf("已登入 %s:%d（使用者 %s，session %u%s）\n", host, port, user,
                g_sess.session_id, use_xor ? "，XOR 加密" : "");
    g_last_io_us = hf_now_us();

    /* 單次指令模式 */
    if (optind < argc) {
        run_command(argc - optind, argv + optind);
        hf_sess_close(&g_sess);
        return 0;
    }

    /* 互動模式：Ctrl+C 不設 SA_RESTART，讓阻塞中的 fgets 被打斷、程式正常收尾 */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);

    pthread_t hb;
    int hb_started = 0;
    if (g_heartbeat_s > 0 && pthread_create(&hb, NULL, heartbeat_thread, NULL) == 0) {
        hb_started = 1;
        printf("heartbeat：每 %d 秒閒置時送 PING，斷線會自動重連\n", g_heartbeat_s);
    }
    puts("輸入 help 查看指令");

    char line[512];
    while (g_running) {
        printf("hf> ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;

        char *args[8];
        int n = 0;
        for (char *tok = strtok(line, " \t\r\n"); tok && n < 8; tok = strtok(NULL, " \t\r\n"))
            args[n++] = tok;
        if (run_command(n, args)) break;
    }
    if (!g_running) puts("\n[client] 收到 Ctrl+C，結束");

    g_running = 0;
    if (hb_started) pthread_join(hb, NULL);
    pthread_mutex_lock(&g_lock);
    hf_sess_close(&g_sess);
    pthread_mutex_unlock(&g_lock);
    puts("bye");
    return 0;
}
