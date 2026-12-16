/* engine_fake.c — 假的挖礦引擎（負責人：B，只供開發測試用）
 *
 * 規格第 9 節：B 先用假的 engine 把 server 流程做出來，不必等 C。
 * 這份實作照 engine.h 的介面，但：
 *   - 不使用 jobs[]、礦工也不做事（miner_main 只更新 heartbeat）
 *   - engine_wait() 直接在連線 worker 自己的 process 裡單執行緒暴力找 nonce
 *     （答案是真的，client 驗證會通過；difficulty ≤ 20 左右速度可接受）
 *
 * 一旦 server/engine.c 存在，Makefile 就不會再編譯這個檔案。
 */
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "engine.h"
#include "hf_log.h"
#include "hf_pow.h"

static hf_shm_t *g_shm;

/* 每個連線 worker 同時只有一個工作，所以用 process 內的變數就夠了 */
static struct {
    int      used;
    uint32_t job_id;
    uint8_t  difficulty;
    uint16_t len;
    uint8_t  data[MAX_DATA];
} g_job;

static int init_mutex(pthread_mutex_t *m, int robust)
{
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
    if (robust) pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
    int r = pthread_mutex_init(m, &a);
    pthread_mutexattr_destroy(&a);
    return r;
}

int shm_create(void)
{
    shm_unlink(HF_SHM_NAME);                           /* 清掉上次異常結束的殘留 */
    int fd = shm_open(HF_SHM_NAME, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) { hf_log_errno("shm_open"); return -1; }
    if (ftruncate(fd, sizeof(hf_shm_t)) < 0) {
        hf_log_errno("ftruncate"); close(fd); shm_unlink(HF_SHM_NAME); return -1;
    }
    void *p = mmap(NULL, sizeof(hf_shm_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) { hf_log_errno("mmap"); shm_unlink(HF_SHM_NAME); return -1; }
    g_shm = p;
    memset(g_shm, 0, sizeof(*g_shm));

    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setpshared(&ca, PTHREAD_PROCESS_SHARED);
    if (init_mutex(&g_shm->table_lock, 1) || init_mutex(&g_shm->stats.lock, 1) ||
        pthread_cond_init(&g_shm->work_cv, &ca)) {
        hf_log(HF_LOG_ERROR, "初始化同步物件失敗");
        pthread_condattr_destroy(&ca);
        return -1;
    }
    pthread_condattr_destroy(&ca);

    g_shm->start_time = time(NULL);
    g_shm->magic      = HF_SHM_MAGIC;
    hf_log(HF_LOG_WARN, "使用 FAKE engine（server/fake/engine_fake.c），礦工不會真的挖礦");
    return 0;
}

hf_shm_t *shm_attach(void)
{
    /* fork 前已 mmap，子行程直接繼承 */
    return (g_shm && g_shm->magic == HF_SHM_MAGIC) ? g_shm : NULL;
}

void shm_destroy(void)
{
    if (!g_shm) return;
    pthread_mutex_destroy(&g_shm->table_lock);
    pthread_mutex_destroy(&g_shm->stats.lock);
    pthread_cond_destroy(&g_shm->work_cv);
    munmap(g_shm, sizeof(hf_shm_t));
    g_shm = NULL;
    if (shm_unlink(HF_SHM_NAME) < 0) hf_log_errno("shm_unlink");
}

int engine_submit(const uint8_t *data, uint16_t len, uint8_t difficulty, int *out_slot)
{
    if (g_shm->shutting_down) return HF_ST_SHUTTING_DOWN;
    if (len < 1 || len > MAX_DATA || difficulty < 1 || difficulty > 32) return HF_ST_BAD_REQUEST;
    if (g_job.used) return HF_ST_SERVER_BUSY;

    if (pthread_mutex_lock(&g_shm->table_lock) == EOWNERDEAD)
        pthread_mutex_consistent(&g_shm->table_lock);
    g_job.job_id = ++g_shm->next_job_id;
    pthread_mutex_unlock(&g_shm->table_lock);

    g_job.used       = 1;
    g_job.difficulty = difficulty;
    g_job.len        = len;
    memcpy(g_job.data, data, len);
    *out_slot = 0;
    return HF_ST_OK;
}

static int64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static void add_stats(uint64_t hashes, int solved)
{
    if (pthread_mutex_lock(&g_shm->stats.lock) == EOWNERDEAD)
        pthread_mutex_consistent(&g_shm->stats.lock);
    g_shm->stats.total_hashes += hashes;
    if (solved) g_shm->stats.jobs_solved++; else g_shm->stats.jobs_timeout++;
    pthread_mutex_unlock(&g_shm->stats.lock);
}

int engine_wait(int slot, int timeout_ms, hf_job_result_t *out)
{
    (void)slot;
    int64_t start = now_us(), deadline = start + (int64_t)timeout_ms * 1000;
    uint8_t hash[32];
    uint64_t tried = 0;

    for (uint64_t nonce = 0;; nonce++) {
        hf_pow_hash(g_job.data, g_job.len, nonce, hash);
        tried++;
        if (hf_pow_check(hash, g_job.difficulty)) {
            out->job_id       = g_job.job_id;
            out->nonce        = nonce;
            memcpy(out->hash, hash, 32);
            out->hashes_tried = tried;
            out->elapsed_us   = (uint32_t)(now_us() - start);
            out->winner_miner = 0;
            add_stats(tried, 1);
            return HF_ST_OK;
        }
        if ((nonce & 4095) == 4095) {                /* 每 4096 次檢查一次期限與關閉旗標 */
            if (g_shm->shutting_down) { add_stats(tried, 0); return HF_ST_SHUTTING_DOWN; }
            if (now_us() >= deadline) { add_stats(tried, 0); return HF_ST_TIMEOUT; }
        }
    }
}

void engine_release(int slot)
{
    (void)slot;
    g_job.used = 0;
}

void engine_cleanup_owner(pid_t owner_pid)
{
    /* fake engine 的工作存在連線 worker 自己的記憶體裡，process 死掉就一起消失，不用清理 */
    (void)owner_pid;
}

void miner_main(int miner_id)
{
    while (!g_shm->shutting_down) {
        g_shm->miner_heartbeat[miner_id] = time(NULL);
        struct timespec ts = { 0, 200 * 1000000L };
        nanosleep(&ts, NULL);
    }
}
