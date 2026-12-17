/* main.c — Master process（負責人：B）
 *
 *   1. 讀參數、載入 users.txt
 *   2. 建立 listen socket、shared memory（shm_create）
 *   3. fork M 個礦工（miner_main）與 N 個 prefork 連線 workers
 *   4. 主迴圈：回收並重生死掉的子行程（SIGCHLD）、每秒印統計
 *   5. SIGINT / SIGTERM → graceful shutdown：
 *        設 shutting_down → 叫醒礦工 → SIGTERM 子行程 → 等待回收（逾時則 SIGKILL）
 *        → shm_destroy() 刪除 /dev/shm/hashforge_shm
 *
 * 用法：hf_server [-p port] [-w conn_workers] [-m miners] [-u users.txt] [-t timeout_ms] [-v] [-q]
 */
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "engine.h"
#include "hf_log.h"
#include "hf_net.h"
#include "server.h"

typedef struct {
    pid_t   pid;          /* 0 = 目前沒有在跑 */
    int64_t spawned_ms;   /* 上次 fork 的時間 */
    int64_t respawn_at;   /* pid == 0 時，何時可以重生（避免崩潰迴圈瘋狂 fork）*/
} hf_child_t;

enum { HF_ROLE_CONN, HF_ROLE_MINER };

static hf_server_cfg_t g_cfg = {
    .port               = HF_DEFAULT_PORT,
    .num_conn_workers   = HF_DEFAULT_CONN_WK,
    .num_miners         = 0,                 /* 0 = CPU 核心數 */
    .default_timeout_ms = HF_DEFAULT_JOB_TIMEOUT,
    .users_path         = HF_DEFAULT_USERS,
    .log_level          = HF_LOG_INFO,
    .quiet              = 0,
};

static hf_shm_t  *g_shm;
static int        g_listen_fd = -1;
static hf_child_t g_conn[MAX_CONN_WK];
static hf_child_t g_miner[MAX_MINERS];

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);            /* 被 signal 打斷就提早返回，正好是我們要的 */
}

/* ---------- 參數 ---------- */
static void usage(const char *prog)
{
    fprintf(stderr,
        "用法：%s [選項]\n"
        "  -p PORT     listen port（預設 %d）\n"
        "  -w N        連線 workers 數量（預設 %d，上限 %d）\n"
        "  -m M        礦工數量（預設 = CPU 核心數，上限 %d）\n"
        "  -u FILE     帳號檔（預設 %s）\n"
        "  -t MS       工作預設逾時（預設 %d ms）\n"
        "  -v          印出 DEBUG log\n"
        "  -q          不印每秒統計\n",
        prog, HF_DEFAULT_PORT, HF_DEFAULT_CONN_WK, MAX_CONN_WK, MAX_MINERS,
        HF_DEFAULT_USERS, HF_DEFAULT_JOB_TIMEOUT);
}

static int parse_int(const char *s, long lo, long hi, long *out)
{
    char *end;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || *s == '\0' || *end != '\0' || v < lo || v > hi) return -1;
    *out = v;
    return 0;
}

static int parse_args(int argc, char **argv)
{
    int opt;
    long v;
    while ((opt = getopt(argc, argv, "p:w:m:u:t:vqh")) != -1) {
        switch (opt) {
        case 'p':
            if (parse_int(optarg, 1, 65535, &v) < 0) goto bad;
            g_cfg.port = (uint16_t)v;
            break;
        case 'w':
            if (parse_int(optarg, 1, MAX_CONN_WK, &v) < 0) goto bad;
            g_cfg.num_conn_workers = (int)v;
            break;
        case 'm':
            if (parse_int(optarg, 1, MAX_MINERS, &v) < 0) goto bad;
            g_cfg.num_miners = (int)v;
            break;
        case 'u':
            g_cfg.users_path = optarg;
            break;
        case 't':
            if (parse_int(optarg, 100, HF_MAX_JOB_TIMEOUT, &v) < 0) goto bad;
            g_cfg.default_timeout_ms = (int)v;
            break;
        case 'v': g_cfg.log_level = HF_LOG_DEBUG; break;
        case 'q': g_cfg.quiet = 1; break;
        case 'h': usage(argv[0]); exit(0);
        default:  usage(argv[0]); return -1;
        }
    }
    if (g_cfg.num_miners == 0) {
        long n = sysconf(_SC_NPROCESSORS_ONLN);
        g_cfg.num_miners = (n < 1) ? 1 : (n > MAX_MINERS ? MAX_MINERS : (int)n);
    }
    return 0;
bad:
    fprintf(stderr, "參數 -%c 的值不合法：%s\n", opt, optarg);
    usage(argv[0]);
    return -1;
}

/* ---------- fork 子行程 ---------- */
static pid_t spawn(int role, int id)
{
    pid_t pid = fork();
    if (pid < 0) {
        hf_log_errno(role == HF_ROLE_CONN ? "fork(conn worker)" : "fork(miner)");
        return -1;
    }

    if (pid == 0) {                                   /* ---- 子行程 ---- */
        char tag[32];                                 /* hf_log_init 只取前 15 字元 */
        snprintf(tag, sizeof(tag), role == HF_ROLE_CONN ? "conn-%d" : "miner-%d", id);
        hf_log_init(tag, g_cfg.log_level);
        /* 設定 process 名稱，ps / pgrep 看得到是誰（例如 pgrep -x hf-miner-0）*/
        char pname[32];                               /* 核心只保留前 15 字元 */
        snprintf(pname, sizeof(pname), role == HF_ROLE_CONN ? "hf-conn-%d" : "hf-miner-%d", id);
        prctl(PR_SET_NAME, pname, 0, 0, 0);
        if (hf_signals_child() < 0) _exit(1);

        hf_shm_t *shm = shm_attach();
        if (!shm) {
            hf_log(HF_LOG_ERROR, "shm_attach 失敗");
            _exit(1);
        }
        if (role == HF_ROLE_CONN) {
            hf_conn_worker_main(id, g_listen_fd, shm, &g_cfg);
        } else {
            close(g_listen_fd);                       /* 礦工不需要 listen socket */
            miner_main(id);
        }
        _exit(0);
    }

    /* ---- master ---- */
    hf_child_t *c = (role == HF_ROLE_CONN) ? &g_conn[id] : &g_miner[id];
    c->pid        = pid;
    c->spawned_ms = now_ms();
    c->respawn_at = 0;
    if (role == HF_ROLE_MINER) g_shm->miner_pids[id] = pid;
    return pid;
}

static void describe_exit(int status, char *buf, size_t cap)
{
    if (WIFEXITED(status))
        snprintf(buf, cap, "exit code %d", WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        snprintf(buf, cap, "被 signal %d（%s）終止", WTERMSIG(status), strsignal(WTERMSIG(status)));
    else
        snprintf(buf, cap, "status 0x%x", status);
}

/* 依 pid 找出是哪個子行程；找不到回傳 NULL */
static hf_child_t *find_child(pid_t pid, int *role, int *id)
{
    for (int i = 0; i < g_cfg.num_conn_workers; i++)
        if (g_conn[i].pid == pid) { *role = HF_ROLE_CONN; *id = i; return &g_conn[i]; }
    for (int i = 0; i < g_cfg.num_miners; i++)
        if (g_miner[i].pid == pid) { *role = HF_ROLE_MINER; *id = i; return &g_miner[i]; }
    return NULL;
}

/* 回收所有已結束的子行程（WNOHANG），回傳回收的數量 */
static int reap_children(int stopping)
{
    int reaped = 0;
    for (;;) {
        int status;
        pid_t pid = waitpid(-1, &status, WNOHANG);
        if (pid == 0) break;
        if (pid < 0) {
            if (errno == EINTR) continue;
            if (errno != ECHILD) hf_log_errno("waitpid");
            break;
        }
        reaped++;

        int role, id;
        hf_child_t *c = find_child(pid, &role, &id);
        if (!c) continue;

        char why[96];
        describe_exit(status, why, sizeof(why));
        const char *name = (role == HF_ROLE_CONN) ? "連線 worker" : "礦工";

        c->pid = 0;
        if (role == HF_ROLE_MINER) g_shm->miner_pids[id] = 0;

        if (stopping) {
            hf_log(HF_LOG_DEBUG, "%s #%d（pid %d）已結束：%s", name, id, (int)pid, why);
            continue;
        }
        /* 正常運作中不應該有子行程結束：記錄並安排重生。
         * 若剛 fork 不到 1 秒就死掉，等 1 秒再重生，避免崩潰迴圈。 */
        int64_t now = now_ms();
        c->respawn_at = (now - c->spawned_ms < 1000) ? now + 1000 : now;
        hf_log(HF_LOG_WARN, "%s #%d（pid %d）意外結束：%s → 重生", name, id, (int)pid, why);

        /* 連線 worker 可能死在 engine_submit 之後、engine_release 之前：
         * 它的工作沒人會再等，請引擎釋放格子並讓礦工停手。
         * 必須在 waitpid 之後、重生之前呼叫，pid 才不會被新的 process 重複使用。 */
        if (role == HF_ROLE_CONN) {
            engine_cleanup_owner(pid);
            /* 它死前若正在服務連線，來不及把 active_conns 減回去，由 master 代為修正 */
            if (hf_conn_slot_reclaim(g_shm, id))
                hf_log(HF_LOG_INFO, "連線 worker #%d 死前持有 1 條連線，active_conns 已修正", id);
        }
    }
    return reaped;
}

static void respawn_pending(void)
{
    int64_t now = now_ms();
    for (int i = 0; i < g_cfg.num_miners; i++)
        if (g_miner[i].pid == 0 && g_miner[i].respawn_at && g_miner[i].respawn_at <= now)
            if (spawn(HF_ROLE_MINER, i) > 0)
                hf_log(HF_LOG_INFO, "礦工 #%d 已重生（pid %d）", i, (int)g_miner[i].pid);
    for (int i = 0; i < g_cfg.num_conn_workers; i++)
        if (g_conn[i].pid == 0 && g_conn[i].respawn_at && g_conn[i].respawn_at <= now)
            if (spawn(HF_ROLE_CONN, i) > 0)
                hf_log(HF_LOG_INFO, "連線 worker #%d 已重生（pid %d）", i, (int)g_conn[i].pid);
}

static int count_alive(void)
{
    int n = 0;
    for (int i = 0; i < g_cfg.num_conn_workers; i++) if (g_conn[i].pid > 0) n++;
    for (int i = 0; i < g_cfg.num_miners; i++)       if (g_miner[i].pid > 0) n++;
    return n;
}

static void signal_all(int sig)
{
    for (int i = 0; i < g_cfg.num_conn_workers; i++) if (g_conn[i].pid > 0) kill(g_conn[i].pid, sig);
    for (int i = 0; i < g_cfg.num_miners; i++)       if (g_miner[i].pid > 0) kill(g_miner[i].pid, sig);
}

/* ---------- 每秒統計 ---------- */
static void print_stats(void)
{
    static uint64_t last_hashes, last_reqs;
    static int64_t  last_ms;

    hf_stats_lock(g_shm);
    hf_stats_t s = g_shm->stats;          /* 複製一份，盡快放鎖 */
    hf_stats_unlock(g_shm);

    int64_t now = now_ms();
    double  dt  = last_ms ? (now - last_ms) / 1000.0 : 1.0;
    if (dt <= 0) dt = 1.0;

    int alive_miners = 0;
    for (int i = 0; i < g_cfg.num_miners; i++) if (g_miner[i].pid > 0) alive_miners++;

    if (!g_cfg.quiet && last_ms)
        hf_log(HF_LOG_INFO,
               "conns=%u reqs=%llu(+%.0f/s) solved=%llu timeout=%llu hashes=%.2fM/s miners=%d/%d",
               s.active_conns,
               (unsigned long long)s.total_requests, (s.total_requests - last_reqs) / dt,
               (unsigned long long)s.jobs_solved, (unsigned long long)s.jobs_timeout,
               (s.total_hashes - last_hashes) / dt / 1e6,
               alive_miners, g_cfg.num_miners);

    last_hashes = s.total_hashes;
    last_reqs   = s.total_requests;
    last_ms     = now;
}

/* ---------- graceful shutdown ---------- */
static void graceful_shutdown(void)
{
    hf_log(HF_LOG_INFO, "開始 graceful shutdown（再按一次 Ctrl+C 可強制結束）");

    /* 1. 通知所有人：不再接新工作，進行中的請求回覆 SHUTTING_DOWN */
    g_shm->shutting_down = 1;
    __sync_synchronize();

    /* 2. 叫醒在 work_cv 上睡覺的礦工，讓它們看到 shutting_down */
    if (pthread_mutex_lock(&g_shm->table_lock) == EOWNERDEAD)
        pthread_mutex_consistent(&g_shm->table_lock);
    pthread_cond_broadcast(&g_shm->work_cv);
    pthread_mutex_unlock(&g_shm->table_lock);

    /* 3. SIGTERM 讓阻塞在 accept() 的連線 workers 立刻醒來 */
    signal_all(SIGTERM);

    /* 4. 等待回收；逾時或第二次 Ctrl+C 就 SIGKILL */
    int64_t deadline = now_ms() + HF_SHUTDOWN_GRACE_S * 1000;
    int64_t last_log = 0;
    while (count_alive() > 0) {
        reap_children(1);
        if (count_alive() == 0) break;
        if (g_hf_stop >= 2 || now_ms() >= deadline) {
            hf_log(HF_LOG_WARN, "還有 %d 個子行程沒結束，送出 SIGKILL", count_alive());
            signal_all(SIGKILL);
            while (count_alive() > 0) {
                int status;
                pid_t pid = waitpid(-1, &status, 0);
                if (pid < 0) { if (errno == EINTR) continue; break; }
                int role, id;
                hf_child_t *c = find_child(pid, &role, &id);
                if (c) c->pid = 0;
            }
            break;
        }
        if (now_ms() - last_log >= 1000) {
            hf_log(HF_LOG_INFO, "等待 %d 個子行程結束…", count_alive());
            last_log = now_ms();
        }
        sleep_ms(100);
    }
    hf_log(HF_LOG_INFO, "所有子行程已回收");

    /* 5. 只有 master 負責銷毀 shared memory */
    close(g_listen_fd);
    shm_destroy();
    hf_log(HF_LOG_INFO, "shared memory %s 已刪除，server 結束", HF_SHM_NAME);
}

/* ---------- main ---------- */
int main(int argc, char **argv)
{
    hf_log_init("master", HF_LOG_INFO);
    if (parse_args(argc, argv) < 0) return 2;
    hf_log_init("master", g_cfg.log_level);

    if (hf_users_load(g_cfg.users_path) < 0) return 1;
    if (hf_conn_slots_init(g_cfg.num_conn_workers) < 0) return 1;
    if (hf_signals_master() < 0) return 1;

    g_listen_fd = hf_listen(g_cfg.port, HF_LISTEN_BACKLOG);
    if (g_listen_fd < 0) {
        hf_log(HF_LOG_ERROR, "無法 listen port %u", g_cfg.port);
        return 1;
    }
    /* listen socket 設 1 秒的 SO_RCVTIMEO：accept() 每秒至少醒來一次檢查 shutting_down，
     * 避免「檢查完旗標、還沒進 accept 時收到 signal」的競爭導致永遠睡著 */
    if (hf_set_timeout(g_listen_fd, 1000) < 0) {
        close(g_listen_fd);
        return 1;
    }

    if (shm_create() < 0) {
        hf_log(HF_LOG_ERROR, "shm_create 失敗（若上次異常結束，可先執行 make clean 或 rm /dev/shm%s）",
               HF_SHM_NAME);
        close(g_listen_fd);
        return 1;
    }
    g_shm = shm_attach();
    if (!g_shm) {
        hf_log(HF_LOG_ERROR, "shm_attach 失敗");
        shm_destroy();
        close(g_listen_fd);
        return 1;
    }
    if (g_shm->start_time == 0) g_shm->start_time = time(NULL);

    hf_log(HF_LOG_INFO, "HashForge server 啟動：port %u，%d 個連線 workers，%d 個礦工",
           g_cfg.port, g_cfg.num_conn_workers, g_cfg.num_miners);

    /* 先 fork 礦工，再 fork 連線 workers */
    int ok = 1;
    for (int i = 0; ok && i < g_cfg.num_miners; i++)
        if (spawn(HF_ROLE_MINER, i) < 0) ok = 0;
    for (int i = 0; ok && i < g_cfg.num_conn_workers; i++)
        if (spawn(HF_ROLE_CONN, i) < 0) ok = 0;
    if (!ok) {
        hf_log(HF_LOG_ERROR, "fork 失敗，關閉 server");
        graceful_shutdown();
        return 1;
    }

    /* 主迴圈：每 200 ms（或收到 signal 時）醒來一次 */
    int64_t last_print = 0;
    while (!g_hf_stop) {
        sleep_ms(200);
        g_hf_child_exit = 0;
        reap_children(0);
        if (g_hf_stop) break;
        respawn_pending();
        if (now_ms() - last_print >= 1000) {
            print_stats();
            last_print = now_ms();
        }
    }

    graceful_shutdown();
    return 0;
}
