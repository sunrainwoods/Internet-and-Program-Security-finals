/* hf_shm.h — Shared memory 結構（負責人：C）
 *
 * 本檔內容直接照抄規格第 6 節的草稿，只補上必要的 #include，
 * 讓 B 的 server 架構可以先編譯。C 若要調整欄位，請先經過小組討論。
 *
 * Lock 順序固定為 table_lock → job.lock → stats.lock，不得反向。
 * 計算 SHA-256 時絕對不持有任何 lock。
 */
#ifndef HF_SHM_H
#define HF_SHM_H

#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HF_SHM_NAME   "/hashforge_shm"
#define HF_SHM_MAGIC  0x48465348u        /* 初始化完成後寫入 hf_shm_t.magic */
#define MAX_JOBS      256
#define MAX_DATA      256
#define CHUNK_SIZE    65536              /* 每次領取的 nonce 數量 */
#define MAX_MINERS    64
#define MAX_CONN_WK   512

enum job_state { JOB_FREE, JOB_RUNNING, JOB_SOLVED, JOB_TIMEOUT, JOB_CANCELLED };

typedef struct {
    pthread_mutex_t lock;            /* process-shared + robust，保護本工作所有欄位 */
    sem_t           done;            /* pshared=1，得標或逾時時 post */
    uint32_t        generation;      /* 格子每重用一次 +1，避免礦工誤用舊工作 */
    int             state;           /* enum job_state */
    uint32_t        job_id;
    pid_t           owner_pid;       /* 提交此工作的連線 worker pid，供異常崩潰時清理孤兒工作 */
    uint8_t         difficulty;
    uint16_t        data_len;
    uint8_t         data[MAX_DATA];
    uint64_t        next_nonce;      /* 下一段要發出去的起點（臨界區 #1）*/
    uint64_t        hashes_tried;
    uint64_t        nonce;           /* 得標結果（臨界區 #2）*/
    uint8_t         hash[32];
    int             winner;
    struct timespec start_time;
} hf_job_t;

typedef struct {
    pthread_mutex_t lock;            /* 保護統計數字 */
    uint64_t total_requests, jobs_solved, jobs_timeout, total_hashes;
    uint32_t active_conns;
} hf_stats_t;

typedef struct {
    uint32_t        magic;           /* 初始化完成後設為 HF_SHM_MAGIC */
    volatile int    shutting_down;
    pthread_mutex_t table_lock;      /* 保護 jobs[] 格子配置、work_cv */
    pthread_cond_t  work_cv;         /* process-shared，礦工沒工作時在此等待 */
    uint32_t        next_job_id;
    hf_job_t        jobs[MAX_JOBS];
    hf_stats_t      stats;
    pid_t           miner_pids[MAX_MINERS];
    time_t          miner_heartbeat[MAX_MINERS];
    time_t          start_time;
} hf_shm_t;

#ifdef __cplusplus
}
#endif
#endif /* HF_SHM_H */
