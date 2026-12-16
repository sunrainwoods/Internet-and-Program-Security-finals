/* engine_internal.h — 挖礦引擎內部共用工具（負責人：C）
 *
 * 只給 server/shm.c、server/engine.c、server/miner.c 使用，不是小組共用介面。
 *
 * Lock 順序嚴格遵守（規格 6.1）：
 *   table_lock → job.lock → stats.lock
 * 計算 SHA-256 時絕對不持有任何 lock。
 */
#ifndef HF_ENGINE_INTERNAL_H
#define HF_ENGINE_INTERNAL_H

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <time.h>

#include "hf_shm.h"

/* Robust mutex 上鎖：若前一個持有者在持鎖期間崩潰（EOWNERDEAD），
 * 呼叫 pthread_mutex_consistent() 恢復一致性後繼續使用。 */
static inline void hf_robust_lock(pthread_mutex_t *m)
{
    int r = pthread_mutex_lock(m);
    if (r == EOWNERDEAD) {
        pthread_mutex_consistent(m);
    }
}

static inline void hf_robust_unlock(pthread_mutex_t *m)
{
    pthread_mutex_unlock(m);
}

static inline int64_t hf_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static inline uint32_t hf_elapsed_us(const struct timespec *start)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t du = (int64_t)(now.tv_sec - start->tv_sec) * 1000000
               + (now.tv_nsec - start->tv_nsec) / 1000;
    if (du < 0) return 0;
    if (du > UINT32_MAX) return UINT32_MAX;
    return (uint32_t)du;
}

#endif /* HF_ENGINE_INTERNAL_H */
