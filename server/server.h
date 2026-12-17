/* server.h — Server 架構內部宣告（負責人：B）
 *
 * 只給 server/main.c、conn_worker.c、signals.c 使用，不是小組共用介面。
 */
#ifndef HF_SERVER_H
#define HF_SERVER_H

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include "hf_shm.h"

/* ---------- 預設值與各種期限 ---------- */
#define HF_DEFAULT_PORT         9600
#define HF_DEFAULT_CONN_WK      128
#define HF_DEFAULT_USERS        "users.txt"
#define HF_DEFAULT_JOB_TIMEOUT  30000    /* ms：SUBMIT_JOB 的 timeout_ms 為 0 時使用 */
#define HF_MAX_JOB_TIMEOUT      600000   /* ms：client 可指定的上限 */
#define HF_LISTEN_BACKLOG       1024

#define HF_PACKET_TIMEOUT_MS    5000     /* 封包開始傳送後，必須在此時間內傳完（request timeout）*/
#define HF_IDLE_TIMEOUT_MS      60000    /* 已登入的連線多久沒送任何封包就斷線（client 應定期 PING）*/
#define HF_LOGIN_TIMEOUT_MS     10000    /* 連上之後多久內必須完成登入 */
#define HF_MAX_PROTO_ERRORS     3        /* 同一連線累積幾次 checksum / header 錯誤就斷線 */
#define HF_MAX_AUTH_FAILS       3        /* 同一連線累積幾次登入失敗就斷線 */

#define HF_POLL_SLICE_MS        500      /* 等待時每隔多久檢查一次是否要關閉 */
#define HF_SHUTDOWN_GRACE_S     10       /* graceful shutdown 最多等子行程幾秒，之後 SIGKILL */

typedef struct {
    uint16_t    port;
    int         num_conn_workers;
    int         num_miners;
    int         default_timeout_ms;
    const char *users_path;
    int         log_level;
    int         quiet;                   /* 1 = master 不印每秒統計 */
} hf_server_cfg_t;

/* ---------- signals.c ---------- */
/* 收到 SIGINT/SIGTERM 的次數（master：第 2 次 Ctrl+C 會強制結束）*/
extern volatile sig_atomic_t g_hf_stop;
/* 收到 SIGCHLD（只有 master 使用）*/
extern volatile sig_atomic_t g_hf_child_exit;

int hf_signals_master(void);
int hf_signals_child(void);
int hf_should_stop(const hf_shm_t *shm);

/* ---------- conn_worker.c ---------- */
/* master 在 fork 之前呼叫，子行程繼承帳號表 */
int  hf_users_load(const char *path);
void hf_conn_worker_main(int worker_id, int listen_fd, hf_shm_t *shm,
                         const hf_server_cfg_t *cfg);
/* master 在 fork 之前呼叫：建立 n 格「這個 worker 是否正在服務連線」旗標（B 自用，不在 hf_shm_t 內）*/
int  hf_conn_slots_init(int n);
/* master 回收意外結束的連線 worker 後呼叫：若它死前正持有連線，把 active_conns 減回來。
 * 回傳 1 = 有修正，0 = 不需要 */
int  hf_conn_slot_reclaim(hf_shm_t *shm, int worker_id);

/* ---------- 統計鎖 ---------- */
/* stats.lock 若有設 ROBUST，持有者崩潰時會拿到 EOWNERDEAD；這裡統一處理 */
static inline void hf_stats_lock(hf_shm_t *shm)
{
    if (pthread_mutex_lock(&shm->stats.lock) == EOWNERDEAD)
        pthread_mutex_consistent(&shm->stats.lock);
}

static inline void hf_stats_unlock(hf_shm_t *shm)
{
    pthread_mutex_unlock(&shm->stats.lock);
}

#endif /* HF_SERVER_H */
