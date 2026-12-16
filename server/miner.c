/* miner.c — 礦工 worker process 主迴圈（負責人：C）
 *
 * 每個礦工是獨立的 process（由 master fork 產生），從 shared memory 領取 nonce 區段：
 *   1. 在 table_lock 內找一個 JOB_RUNNING 工作；若無工作則在 work_cv 上等待
 *   2. 臨界區 #1（job.lock）：複製工作參數並領取 [next_nonce, next_nonce + CHUNK_SIZE)
 *   3. 不持有任何鎖，計算 SHA-256；每 4096 次檢查 job->state / generation / shutting_down
 *   4. 臨界區 #2（job.lock）：累加 hashes_tried；若找到解且仍為 RUNNING 則宣告得標並 sem_post
 *
 * 編譯旗標 -DHF_UNSAFE（E3、E4 對照實驗）：
 *   移除臨界區 #1 與 #2 的 job.lock，重現重複領取 nonce 區段與多位礦工重複得標的 race condition。
 */
#include <errno.h>
#include <sched.h>
#include <semaphore.h>
#include <string.h>
#include <time.h>

#include "engine.h"
#include "engine_internal.h"
#include "hf_log.h"
#include "hf_pow.h"

#define HF_MINER_IDLE_MIN_US 1000   /* 無工作時初始退避 1 ms，兼顧低延遲與低 CPU */
#define HF_MINER_IDLE_MAX_US 20000  /* 最長睡 20 ms，確保 SIGKILL/shutdown 反應迅速 */

/* 注意：Linux glibc 的 pthread_cond_t 不具 robust 特性。若礦工在 pthread_cond_wait /
 * pthread_cond_timedwait 期間被 SIGKILL（例如 E9 崩潰重生測試），glibc 內部的 G1/G2
 * waiter reference count 會永久殘留，導致後續 pthread_cond_broadcast() 與
 * pthread_cond_destroy() 永久卡死。因此礦工空閒時先解鎖 table_lock 再以短 nanosleep
 * 退避輪詢，確保任意時刻被 SIGKILL 都不會破壞跨行程同步物件。 */
static void sleep_us(long us)
{
    struct timespec ts = { us / 1000000L, (us % 1000000L) * 1000L };
    nanosleep(&ts, NULL);
}

#ifdef HF_UNSAFE
/* 放大 check-then-act 競爭視窗（微秒級，不影響整體測試時間，但讓 E3/E4 穩定重現）*/
static void unsafe_delay_us(long us)
{
    sched_yield();
    sleep_us(us);
}
#endif

/* 在 table_lock 內找一個 JOB_RUNNING 的格子；回傳找到的 slot 編號，或 -1。 */
static int find_running_slot(hf_shm_t *shm, int start_idx)
{
    hf_robust_lock(&shm->table_lock);

    int found = -1;
    if (!shm->shutting_down) {
        for (int i = 0; i < MAX_JOBS; i++) {
            int idx = (start_idx + i) % MAX_JOBS;
            if (shm->jobs[idx].state == JOB_RUNNING) {
                found = idx;
                break;
            }
        }
    }
    hf_robust_unlock(&shm->table_lock);
    return found;
}

void miner_main(int miner_id)
{
    hf_shm_t *shm = shm_attach();
    if (!shm) {
        hf_log(HF_LOG_ERROR, "miner #%d: shm_attach 失敗", miner_id);
        return;
    }

    hf_log(HF_LOG_DEBUG, "礦工 #%d 啟動", miner_id);
    int  rr      = (miner_id >= 0) ? (miner_id % MAX_JOBS) : 0;
    long idle_us = HF_MINER_IDLE_MIN_US;

    while (!shm->shutting_down) {
        if (miner_id >= 0 && miner_id < MAX_MINERS) {
            shm->miner_heartbeat[miner_id] = time(NULL);
        }

        int slot = find_running_slot(shm, rr);
        if (slot < 0) {
            sleep_us(idle_us);
            if (idle_us < HF_MINER_IDLE_MAX_US) {
                idle_us *= 2;
                if (idle_us > HF_MINER_IDLE_MAX_US) idle_us = HF_MINER_IDLE_MAX_US;
            }
            continue;
        }
        idle_us = HF_MINER_IDLE_MIN_US;

        hf_job_t *job = &shm->jobs[slot];

        /* ---------- 臨界區 #1：領取一段 nonce 範圍 ---------- */
        uint32_t my_gen     = 0;
        uint32_t my_job_id  = 0;
        uint8_t  my_diff    = 0;
        uint16_t my_len     = 0;
        uint8_t  my_data[MAX_DATA];
        uint64_t start_nonce = 0;

#ifndef HF_UNSAFE
        hf_robust_lock(&job->lock);
        if (job->state != JOB_RUNNING) {
            hf_robust_unlock(&job->lock);
            rr = (slot + 1) % MAX_JOBS;
            continue;
        }
        my_gen      = job->generation;
        my_job_id   = job->job_id;
        my_diff     = job->difficulty;
        my_len      = job->data_len;
        if (my_len > MAX_DATA) my_len = MAX_DATA;
        memcpy(my_data, job->data, my_len);
        start_nonce     = job->next_nonce;
        job->next_nonce = start_nonce + CHUNK_SIZE;
        hf_robust_unlock(&job->lock);
#else
        /* HF_UNSAFE（E3）：移除 job.lock，多個礦工會同時讀到相同的 next_nonce */
        if (job->state != JOB_RUNNING) {
            rr = (slot + 1) % MAX_JOBS;
            continue;
        }
        my_gen    = job->generation;
        my_job_id = job->job_id;
        my_diff   = job->difficulty;
        my_len    = job->data_len;
        if (my_len == 0 || my_len > MAX_DATA) {
            rr = (slot + 1) % MAX_JOBS;
            continue;
        }
        memcpy(my_data, job->data, my_len);
        start_nonce = job->next_nonce;
        unsafe_delay_us(200);
        uint64_t cur_next = job->next_nonce;
        if (cur_next > start_nonce) {
            hf_log(HF_LOG_WARN,
                   "[UNSAFE][DUP-CHUNK] job %u miner #%d 重複領取 nonce 區段 [%llu, %llu)（目前 next_nonce=%llu）",
                   my_job_id, miner_id,
                   (unsigned long long)start_nonce,
                   (unsigned long long)(start_nonce + CHUNK_SIZE),
                   (unsigned long long)cur_next);
        }
        job->next_nonce = start_nonce + CHUNK_SIZE;
#endif

        /* ---------- 計算 SHA-256（絕對不持有任何鎖）---------- */
        uint64_t tried       = 0;
        uint64_t flushed     = 0;
        uint8_t  hash[32];
        int      found       = 0;
        uint64_t found_nonce = 0;

        for (uint64_t i = 0; i < CHUNK_SIZE; i++) {
            uint64_t nonce = start_nonce + i;
            hf_pow_hash(my_data, my_len, nonce, hash);
            tried++;

            if (hf_pow_check(hash, my_diff)) {
                found       = 1;
                found_nonce = nonce;
                break;
            }

            /* 每算 4096 個 nonce 即時回報部分 hashes_tried，並檢查是否應提早停手 */
            if ((tried & 4095u) == 0) {
                if (miner_id >= 0 && miner_id < MAX_MINERS) {
                    shm->miner_heartbeat[miner_id] = time(NULL);
                }
                if (job->generation == my_gen) {
                    uint64_t delta = tried - flushed;
                    __atomic_fetch_add(&job->hashes_tried, delta, __ATOMIC_RELAXED);
                    flushed = tried;
                }
                if (shm->shutting_down || job->generation != my_gen || job->state != JOB_RUNNING) {
                    break;
                }
            }
        }

        /* ---------- 臨界區 #2：回報剩餘算力與宣告得標 ---------- */
        uint64_t rem_hashes = tried - flushed;
#ifndef HF_UNSAFE
        hf_robust_lock(&job->lock);
        int won = 0;
        if (job->generation == my_gen) {
            if (rem_hashes > 0) {
                __atomic_fetch_add(&job->hashes_tried, rem_hashes, __ATOMIC_RELAXED);
            }
            if (found && job->state == JOB_RUNNING) {
                job->state  = JOB_SOLVED;
                job->nonce  = found_nonce;
                memcpy(job->hash, hash, 32);
                job->winner = miner_id;
                won         = 1;
                sem_post(&job->done);
            }
        }
        hf_robust_lock(&shm->stats.lock);
        shm->stats.total_hashes += tried;
        if (won) shm->stats.jobs_solved++;
        hf_robust_unlock(&shm->stats.lock);
        hf_robust_unlock(&job->lock);

        if (won) {
            hf_log(HF_LOG_DEBUG, "礦工 #%d 解出 job %u（nonce=%llu）",
                   miner_id, my_job_id, (unsigned long long)found_nonce);
        }
#else
        /* HF_UNSAFE（E4）：移除 job.lock，check-then-act 可能產生多個得標者 */
        int won = 0;
        if (job->generation == my_gen) {
            if (rem_hashes > 0) {
                __atomic_fetch_add(&job->hashes_tried, rem_hashes, __ATOMIC_RELAXED);
            }
            if (found && job->state == JOB_RUNNING) {
                unsafe_delay_us(1000);
                int prev_winner = job->winner;
                if (prev_winner >= 0 && prev_winner != miner_id) {
                    hf_log(HF_LOG_WARN,
                           "[UNSAFE][DOUBLE-WINNER] job %u 已有得標者 miner #%d，但 miner #%d 也宣告得標（nonce=%llu）",
                           my_job_id, prev_winner, miner_id, (unsigned long long)found_nonce);
                }
                job->state  = JOB_SOLVED;
                job->nonce  = found_nonce;
                memcpy(job->hash, hash, 32);
                job->winner = miner_id;
                won         = 1;
                sem_post(&job->done);
            }
        }
        hf_robust_lock(&shm->stats.lock);
        shm->stats.total_hashes += tried;
        if (won) shm->stats.jobs_solved++;
        hf_robust_unlock(&shm->stats.lock);
#endif

        /* 下次從下一個 slot 開始掃，避免多工作時所有礦工都擠在同一個 slot */
        rr = (slot + 1) % MAX_JOBS;
    }

    hf_log(HF_LOG_DEBUG, "礦工 #%d 結束", miner_id);
}
