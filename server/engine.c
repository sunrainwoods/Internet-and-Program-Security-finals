/* engine.c — 挖礦引擎排程介面（負責人：C）
 *
 * 實作 include/engine.h 中的：
 *   - engine_submit()  ：在 jobs[] 找一個 FREE 格子，寫入工作並 broadcast work_cv 叫醒礦工
 *   - engine_wait()    ：用 sem_timedwait 分段等待結果、逾時或 shutting_down
 *   - engine_release() ：遞增 generation、重設為 JOB_FREE 歸還格子
 *
 * Lock 順序嚴格遵守：table_lock → job.lock → stats.lock
 */
#include <errno.h>
#include <semaphore.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "engine.h"
#include "engine_internal.h"
#include "hf_log.h"

#define HF_WAIT_SLICE_MS 200   /* sem_timedwait 每次最多等 200 ms，讓 graceful shutdown 迅速反應 */

static void drain_sem(sem_t *s)
{
    while (sem_trywait(s) == 0) {
        /* 消耗可能殘留的計數（例如 HF_UNSAFE 多得標者重複 sem_post）*/
    }
}

static void add_ms_to_timespec(struct timespec *ts, int64_t add_ms)
{
    int64_t ns = (int64_t)ts->tv_nsec + (add_ms % 1000) * 1000000LL;
    ts->tv_sec += (time_t)(add_ms / 1000 + ns / 1000000000LL);
    ts->tv_nsec = (long)(ns % 1000000000LL);
}

int engine_submit(const uint8_t *data, uint16_t len, uint8_t difficulty, int *out_slot)
{
    hf_shm_t *shm = shm_attach();
    if (!shm) {
        hf_log(HF_LOG_ERROR, "engine_submit: shm 尚未附掛");
        return HF_ST_SERVER_BUSY;
    }
    if (shm->shutting_down) return HF_ST_SHUTTING_DOWN;
    if (!data || !out_slot || len < 1 || len > MAX_DATA || difficulty < 1 || difficulty > 32) {
        return HF_ST_BAD_REQUEST;
    }

    hf_robust_lock(&shm->table_lock);

    if (shm->shutting_down) {
        hf_robust_unlock(&shm->table_lock);
        return HF_ST_SHUTTING_DOWN;
    }

    int slot = -1;
    for (int i = 0; i < MAX_JOBS; i++) {
        if (shm->jobs[i].state == JOB_FREE) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        hf_robust_unlock(&shm->table_lock);
        return HF_ST_SERVER_BUSY;
    }

    hf_job_t *job = &shm->jobs[slot];
    hf_robust_lock(&job->lock);

    drain_sem(&job->done);
    job->job_id       = ++shm->next_job_id;
    job->owner_pid    = getpid();
    job->difficulty   = difficulty;
    job->data_len     = len;
    memcpy(job->data, data, len);
    job->next_nonce   = 0;
    job->hashes_tried = 0;
    job->nonce        = 0;
    memset(job->hash, 0, sizeof(job->hash));
    job->winner       = -1;
    clock_gettime(CLOCK_MONOTONIC, &job->start_time);
    __sync_synchronize();
    job->state        = JOB_RUNNING;

    hf_robust_unlock(&job->lock);

    /* 在持有 table_lock 時 broadcast，避免礦工剛檢查完還沒睡著就漏接通知 */
    pthread_cond_broadcast(&shm->work_cv);
    hf_robust_unlock(&shm->table_lock);

    *out_slot = slot;
    return HF_ST_OK;
}

int engine_wait(int slot, int timeout_ms, hf_job_result_t *out)
{
    hf_shm_t *shm = shm_attach();
    if (!shm || slot < 0 || slot >= MAX_JOBS || !out) {
        return HF_ST_BAD_REQUEST;
    }

    hf_job_t *job = &shm->jobs[slot];
    if (timeout_ms < 1) timeout_ms = 1;

    int64_t deadline = hf_mono_ms() + (int64_t)timeout_ms;

    for (;;) {
        if (shm->shutting_down) break;

        int64_t rem = deadline - hf_mono_ms();
        if (rem <= 0) break;

        int64_t slice = (rem > HF_WAIT_SLICE_MS) ? HF_WAIT_SLICE_MS : rem;
        struct timespec abs_ts;
        clock_gettime(CLOCK_REALTIME, &abs_ts);
        add_ms_to_timespec(&abs_ts, slice);

        int r = sem_timedwait(&job->done, &abs_ts);
        if (r == 0) {
            /* 礦工宣告得標並 sem_post */
            break;
        }
        if (errno == EINTR || errno == ETIMEDOUT) {
            continue;
        }
        hf_log_errno("sem_timedwait");
        break;
    }

    hf_robust_lock(&job->lock);

    if (job->state == JOB_SOLVED) {
        out->job_id       = job->job_id;
        out->nonce        = job->nonce;
        memcpy(out->hash, job->hash, 32);
        out->hashes_tried = job->hashes_tried;
        out->elapsed_us   = hf_elapsed_us(&job->start_time);
        out->winner_miner = (job->winner >= 0) ? (uint16_t)job->winner : 0;
        hf_robust_unlock(&job->lock);
        return HF_ST_OK;
    }

    if (shm->shutting_down) {
        if (job->state == JOB_RUNNING) {
            job->state = JOB_CANCELLED;
        }
        hf_robust_unlock(&job->lock);
        return HF_ST_SHUTTING_DOWN;
    }

    /* 逾時：將狀態設為 JOB_TIMEOUT，讓其他礦工在下次檢查時立刻停下 */
    if (job->state == JOB_RUNNING) {
        job->state = JOB_TIMEOUT;
        hf_robust_lock(&shm->stats.lock);
        shm->stats.jobs_timeout++;
        hf_robust_unlock(&shm->stats.lock);
    }
    hf_robust_unlock(&job->lock);
    return HF_ST_TIMEOUT;
}

void engine_release(int slot)
{
    hf_shm_t *shm = shm_attach();
    if (!shm || slot < 0 || slot >= MAX_JOBS) return;

    hf_job_t *job = &shm->jobs[slot];

    /* 遵守 table_lock → job.lock 順序 */
    hf_robust_lock(&shm->table_lock);
    hf_robust_lock(&job->lock);

    if (job->state == JOB_RUNNING) {
        job->state = JOB_CANCELLED;
    }
    job->generation++;
    job->state     = JOB_FREE;
    job->owner_pid = 0;
    job->winner    = -1;
    drain_sem(&job->done);

    hf_robust_unlock(&job->lock);
    hf_robust_unlock(&shm->table_lock);
}

void engine_cleanup_owner(pid_t owner_pid)
{
    hf_shm_t *shm = shm_attach();
    if (!shm || owner_pid <= 0) return;

    /* 遵守 table_lock → job.lock 順序 */
    hf_robust_lock(&shm->table_lock);

    for (int i = 0; i < MAX_JOBS; i++) {
        hf_job_t *job = &shm->jobs[i];
        hf_robust_lock(&job->lock);
        if (job->state != JOB_FREE && job->owner_pid == owner_pid) {
            hf_log(HF_LOG_WARN,
                   "清理孤兒工作：slot %d（job %u，原 owner pid %d，狀態 %d）",
                   i, job->job_id, (int)owner_pid, job->state);
            job->state     = JOB_CANCELLED;
            job->generation++;
            __sync_synchronize();
            job->state     = JOB_FREE;
            job->owner_pid = 0;
            job->winner    = -1;
            drain_sem(&job->done);
        }
        hf_robust_unlock(&job->lock);
    }

    hf_robust_unlock(&shm->table_lock);
}
