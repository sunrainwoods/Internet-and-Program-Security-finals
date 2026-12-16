/* hf_bench.c — HashForge 多執行緒壓力測試（E1，負責人：A）
 *
 * 用法：
 *   hf_bench [-h host] [-p port] [-t threads] [-n jobs] [-d difficulty] [-T timeout_ms]
 *            [-u user] [-P pass] [-x] [-o requests.csv] [-s summary.csv]
 *
 *   -t  同時連線的 thread 數（預設 100），每個 thread 各自一條 TCP 連線
 *   -n  每個 thread 送出的工作數（預設 10）
 *   -d  difficulty（預設 20）
 *   -T  每個工作的期限（毫秒，預設 30000）
 *   -o  每筆請求的明細輸出成 CSV
 *   -s  把總結附加到 CSV（第一次會寫標題列），方便多次執行後畫圖
 *
 * 流程：所有 thread 先各自連線、登入，在 barrier 等齊之後「同時」開始送工作，
 *      確保量測期間真的有 t 條並行連線。每筆回應都在 client 端重算 SHA-256 驗證。
 *      每個 thread 只寫自己的結果陣列，結束後才合併，量測期間不需要任何鎖。
 */
#include "hf_log.h"
#include "hf_net.h"
#include "hf_proto.h"
#include "session.h"
#include "stats.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    uint64_t latency_us;
    uint64_t hashes;
    int      status;        /* HF_ST_* 或負的本地錯誤碼 */
    int      verified;      /* 1 = client 驗證通過 */
} req_result_t;

typedef struct {
    int           id;
    req_result_t *results;  /* 長度 = jobs */
    int           done;     /* 實際完成（有回應或錯誤）的筆數 */
    int           login_rc;
} thread_ctx_t;

/* 設定 */
static const char *g_host = "127.0.0.1", *g_user = "bench", *g_pass = "bench";
static int g_port = 9600, g_threads = 100, g_jobs = 10, g_diff = 20, g_xor = 0;
static uint32_t g_timeout_ms = 30000;

static pthread_barrier_t g_start;
static uint64_t g_t_start_us;

static void *worker(void *arg)
{
    thread_ctx_t *c = arg;
    hf_session_t s;
    hf_sess_init(&s, g_host, (uint16_t)g_port, g_user, g_pass);
    s.use_xor = g_xor;
    s.io_timeout_ms = 15000;

    c->login_rc = hf_sess_open(&s);
    pthread_barrier_wait(&g_start);              /* 等所有 thread 都連上再一起開始 */
    if (c->login_rc != HF_ST_OK) return NULL;

    for (int j = 0; j < g_jobs; j++) {
        char data[64];
        int len = snprintf(data, sizeof(data), "hashforge-bench-t%d-j%d-%lx",
                           c->id, j, (unsigned long)hf_now_us());
        hf_job_result_t r;
        req_result_t *out = &c->results[j];

        uint64_t t0 = hf_now_us();
        out->status = hf_sess_submit(&s, (uint8_t)g_diff, (uint8_t *)data, (uint16_t)len, g_timeout_ms, &r);
        out->latency_us = hf_now_us() - t0;
        c->done++;

        if (out->status == HF_ST_OK) {
            out->hashes = r.hashes_tried;
            out->verified = hf_verify_result((uint8_t *)data, (uint16_t)len, (uint8_t)g_diff, &r);
        } else if (out->status < 0) {
            /* 連線斷了：嘗試重連一次，失敗就結束這個 thread */
            if (hf_sess_reconnect(&s, 3) != HF_ST_OK) break;
        }
    }
    hf_sess_close(&s);
    return NULL;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "用法：%s [-h host] [-p port] [-t threads] [-n jobs] [-d difficulty] [-T timeout_ms]\n"
        "         [-u user] [-P pass] [-x] [-o requests.csv] [-s summary.csv]\n", prog);
}

int main(int argc, char **argv)
{
    const char *req_csv = NULL, *sum_csv = NULL;
    int opt;
    while ((opt = getopt(argc, argv, "h:p:t:n:d:T:u:P:xo:s:")) != -1) {
        switch (opt) {
        case 'h': g_host = optarg; break;
        case 'p': g_port = atoi(optarg); break;
        case 't': g_threads = atoi(optarg); break;
        case 'n': g_jobs = atoi(optarg); break;
        case 'd': g_diff = atoi(optarg); break;
        case 'T': g_timeout_ms = (uint32_t)strtoul(optarg, NULL, 10); break;
        case 'u': g_user = optarg; break;
        case 'P': g_pass = optarg; break;
        case 'x': g_xor = 1; break;
        case 'o': req_csv = optarg; break;
        case 's': sum_csv = optarg; break;
        default:  usage(argv[0]); return 2;
        }
    }
    if (g_threads < 1 || g_jobs < 1 || g_diff < 1 || g_diff > 32) { usage(argv[0]); return 2; }

    hf_log_init("bench", HF_LOG_ERROR);
    signal(SIGPIPE, SIG_IGN);

    printf("HashForge 壓力測試：%s:%d，%d threads × %d jobs，difficulty %d，timeout %u ms%s\n",
           g_host, g_port, g_threads, g_jobs, g_diff, g_timeout_ms, g_xor ? "，XOR 加密" : "");

    thread_ctx_t *ctx = calloc((size_t)g_threads, sizeof(*ctx));
    pthread_t *tids = calloc((size_t)g_threads, sizeof(*tids));
    if (!ctx || !tids) { perror("calloc"); return 1; }

    /* barrier 多算主執行緒一份：主執行緒在大家都連上後開始計時 */
    pthread_barrier_init(&g_start, NULL, (unsigned)g_threads + 1);

    int created = 0;
    for (int i = 0; i < g_threads; i++) {
        ctx[i].id = i;
        ctx[i].results = calloc((size_t)g_jobs, sizeof(req_result_t));
        if (!ctx[i].results || pthread_create(&tids[i], NULL, worker, &ctx[i]) != 0) {
            fprintf(stderr, "建立第 %d 個 thread 失敗\n", i);
            return 1;
        }
        created++;
    }

    pthread_barrier_wait(&g_start);
    g_t_start_us = hf_now_us();
    int login_ok = 0;
    for (int i = 0; i < g_threads; i++) if (ctx[i].login_rc == HF_ST_OK) login_ok++;
    printf("%d / %d 條連線登入成功，開始送出工作…\n", login_ok, g_threads);

    for (int i = 0; i < created; i++) pthread_join(tids[i], NULL);
    double wall_s = (double)(hf_now_us() - g_t_start_us) / 1e6;

    /* ---------- 彙整（全部 join 之後才合併，量測期間沒有鎖）---------- */
    size_t total = 0, ok = 0, timeout = 0, busy = 0, other = 0, neterr = 0, badverify = 0;
    uint64_t hashes = 0;
    uint64_t *lat = malloc(sizeof(uint64_t) * (size_t)g_threads * (size_t)g_jobs);
    size_t nlat = 0;

    FILE *rf = req_csv ? fopen(req_csv, "w") : NULL;
    if (rf) fprintf(rf, "thread,job,status,latency_ms,hashes_tried,verified\n");

    for (int i = 0; i < g_threads; i++) {
        for (int j = 0; j < ctx[i].done; j++) {
            req_result_t *r = &ctx[i].results[j];
            total++;
            if (r->status == HF_ST_OK) {
                ok++;
                hashes += r->hashes;
                lat[nlat++] = r->latency_us;
                if (!r->verified) badverify++;
            } else if (r->status == HF_ST_TIMEOUT)     timeout++;
            else if (r->status == HF_ST_SERVER_BUSY)   busy++;
            else if (r->status < 0)                    neterr++;
            else                                       other++;
            if (rf) fprintf(rf, "%d,%d,%s,%.3f,%llu,%d\n", i, j, hf_sess_strerror(r->status),
                            r->latency_us / 1000.0, (unsigned long long)r->hashes, r->verified);
        }
    }
    if (rf) fclose(rf);

    hf_latency_summary_t ls;
    hf_latency_summarize(lat, nlat, &ls);
    double jobs_per_s = wall_s > 0 ? (double)ok / wall_s : 0;
    double mhash_per_s = wall_s > 0 ? (double)hashes / wall_s / 1e6 : 0;

    printf("\n========== 結果 ==========\n");
    printf("並行連線       %d（登入成功 %d）\n", g_threads, login_ok);
    printf("總請求         %zu\n", total);
    printf("  成功         %zu（client 驗證失敗 %zu）\n", ok, badverify);
    printf("  逾時         %zu\n", timeout);
    printf("  SERVER_BUSY  %zu\n", busy);
    printf("  網路錯誤     %zu\n", neterr);
    printf("  其他錯誤     %zu\n", other);
    printf("總耗時         %.2f 秒\n", wall_s);
    printf("Throughput     %.2f jobs/s，%.2f M hashes/s\n", jobs_per_s, mhash_per_s);
    printf("Latency（成功的 %zu 筆，ms）\n", ls.count);
    printf("  min %.1f  avg %.1f  p50 %.1f  p95 %.1f  p99 %.1f  max %.1f\n",
           ls.min_ms, ls.avg_ms, ls.p50_ms, ls.p95_ms, ls.p99_ms, ls.max_ms);
    if (req_csv) printf("每筆請求明細：%s\n", req_csv);

    if (sum_csv) {
        FILE *sf = fopen(sum_csv, "a+");
        if (sf) {
            fseek(sf, 0, SEEK_END);
            if (ftell(sf) == 0)
                fprintf(sf, "threads,jobs_per_thread,difficulty,total,ok,timeout,busy,neterr,verify_fail,"
                            "wall_s,jobs_per_s,mhash_per_s,lat_min_ms,lat_avg_ms,lat_p50_ms,lat_p95_ms,"
                            "lat_p99_ms,lat_max_ms\n");
            fprintf(sf, "%d,%d,%d,%zu,%zu,%zu,%zu,%zu,%zu,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f\n",
                    g_threads, g_jobs, g_diff, total, ok, timeout, busy, neterr, badverify,
                    wall_s, jobs_per_s, mhash_per_s, ls.min_ms, ls.avg_ms, ls.p50_ms,
                    ls.p95_ms, ls.p99_ms, ls.max_ms);
            fclose(sf);
            printf("總結已附加到：%s\n", sum_csv);
        }
    }

    int all_good = (ok == (size_t)g_threads * (size_t)g_jobs) && badverify == 0;
    printf("%s\n", all_good ? "PASS：所有工作成功且 client 驗證全部通過" : "注意：有失敗的請求，請看上方統計");

    for (int i = 0; i < g_threads; i++) free(ctx[i].results);
    free(ctx); free(tids); free(lat);
    pthread_barrier_destroy(&g_start);
    return all_good ? 0 : 1;
}
