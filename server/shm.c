/* shm.c — POSIX Shared Memory 與跨行程同步物件管理（負責人：C）
 *
 * 對應規格第 6 節與 7.2 節：
 *   - shm_create()  ：master 在 fork 前呼叫，建立 /dev/shm/hashforge_shm 與所有同步物件
 *   - shm_attach()  ：worker / master 取得 hf_shm_t 指標（支援 fork 繼承與獨立開啟）
 *   - shm_destroy() ：master 關閉、回收完所有子行程後銷毀同步物件並 shm_unlink
 */
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "engine.h"
#include "engine_internal.h"
#include "hf_log.h"

static hf_shm_t *g_shm = NULL;

static int init_pshared_mutex(pthread_mutex_t *m, int robust)
{
    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) return -1;

    int rc = 0;
    if (pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED) != 0) rc = -1;
    if (rc == 0 && robust) {
        if (pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST) != 0) rc = -1;
    }
    if (rc == 0) {
        if (pthread_mutex_init(m, &attr) != 0) rc = -1;
    }
    pthread_mutexattr_destroy(&attr);
    return rc;
}

static int init_pshared_cond(pthread_cond_t *cv)
{
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) return -1;

    int rc = 0;
    if (pthread_condattr_setpshared(&attr, PTHREAD_PROCESS_SHARED) != 0) rc = -1;
    if (rc == 0 && pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) != 0) rc = -1;
    if (rc == 0 && pthread_cond_init(cv, &attr) != 0) rc = -1;

    pthread_condattr_destroy(&attr);
    return rc;
}

int shm_create(void)
{
    /* 清掉上次異常結束可能殘留的 shared memory */
    if (shm_unlink(HF_SHM_NAME) < 0 && errno != ENOENT) {
        hf_log_errno("shm_unlink(stale)");
    }

    int fd = shm_open(HF_SHM_NAME, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) {
        hf_log_errno("shm_open");
        return -1;
    }

    if (ftruncate(fd, (off_t)sizeof(hf_shm_t)) < 0) {
        hf_log_errno("ftruncate");
        close(fd);
        shm_unlink(HF_SHM_NAME);
        return -1;
    }

    void *p = mmap(NULL, sizeof(hf_shm_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {
        hf_log_errno("mmap");
        shm_unlink(HF_SHM_NAME);
        return -1;
    }

    g_shm = (hf_shm_t *)p;
    memset(g_shm, 0, sizeof(*g_shm));

    if (init_pshared_mutex(&g_shm->table_lock, 1) < 0) {
        hf_log(HF_LOG_ERROR, "初始化 table_lock 失敗");
        goto fail_unmap;
    }
    if (init_pshared_cond(&g_shm->work_cv) < 0) {
        hf_log(HF_LOG_ERROR, "初始化 work_cv 失敗");
        pthread_mutex_destroy(&g_shm->table_lock);
        goto fail_unmap;
    }
    if (init_pshared_mutex(&g_shm->stats.lock, 1) < 0) {
        hf_log(HF_LOG_ERROR, "初始化 stats.lock 失敗");
        pthread_cond_destroy(&g_shm->work_cv);
        pthread_mutex_destroy(&g_shm->table_lock);
        goto fail_unmap;
    }

    int inited_jobs = 0;
    for (int i = 0; i < MAX_JOBS; i++) {
        hf_job_t *job = &g_shm->jobs[i];
        if (init_pshared_mutex(&job->lock, 1) < 0) {
            hf_log(HF_LOG_ERROR, "初始化 jobs[%d].lock 失敗", i);
            goto fail_jobs;
        }
        if (sem_init(&job->done, 1, 0) < 0) {
            hf_log_errno("sem_init");
            pthread_mutex_destroy(&job->lock);
            goto fail_jobs;
        }
        job->state      = JOB_FREE;
        job->owner_pid  = 0;
        job->generation = 0;
        job->winner     = -1;
        inited_jobs = i + 1;
    }

    g_shm->start_time = time(NULL);
    __sync_synchronize();
    g_shm->magic = HF_SHM_MAGIC;

#ifdef HF_UNSAFE
    hf_log(HF_LOG_WARN, "=== 已啟用 HF_UNSAFE 模式：挖礦臨界區已移除 lock（僅供 E3/E4 對照實驗）===");
#endif
    hf_log(HF_LOG_DEBUG, "shared memory %s 初始化完成（%zu bytes，%d 個工作槽）",
           HF_SHM_NAME, sizeof(hf_shm_t), MAX_JOBS);
    return 0;

fail_jobs:
    for (int j = 0; j < inited_jobs; j++) {
        sem_destroy(&g_shm->jobs[j].done);
        pthread_mutex_destroy(&g_shm->jobs[j].lock);
    }
    pthread_mutex_destroy(&g_shm->stats.lock);
    pthread_cond_destroy(&g_shm->work_cv);
    pthread_mutex_destroy(&g_shm->table_lock);
fail_unmap:
    munmap(g_shm, sizeof(hf_shm_t));
    g_shm = NULL;
    shm_unlink(HF_SHM_NAME);
    return -1;
}

hf_shm_t *shm_attach(void)
{
    /* 若 master 在 fork 前已呼叫 shm_create()，子行程直接繼承 mapping */
    if (g_shm != NULL) {
        return (g_shm->magic == HF_SHM_MAGIC) ? g_shm : NULL;
    }

    /* 獨立行程（例如測試工具）透過 shm_open 附掛 */
    int fd = shm_open(HF_SHM_NAME, O_RDWR, 0);
    if (fd < 0) {
        hf_log_errno("shm_open(attach)");
        return NULL;
    }

    void *p = mmap(NULL, sizeof(hf_shm_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {
        hf_log_errno("mmap(attach)");
        return NULL;
    }

    hf_shm_t *shm = (hf_shm_t *)p;
    if (shm->magic != HF_SHM_MAGIC) {
        hf_log(HF_LOG_ERROR, "shared memory magic 不符（0x%08x）", shm->magic);
        munmap(p, sizeof(hf_shm_t));
        return NULL;
    }

    g_shm = shm;
    return g_shm;
}

void shm_destroy(void)
{
    if (!g_shm) return;

    for (int i = 0; i < MAX_JOBS; i++) {
        sem_destroy(&g_shm->jobs[i].done);
        pthread_mutex_destroy(&g_shm->jobs[i].lock);
    }
    pthread_mutex_destroy(&g_shm->stats.lock);
    pthread_cond_destroy(&g_shm->work_cv);
    pthread_mutex_destroy(&g_shm->table_lock);

    g_shm->magic = 0;
    munmap(g_shm, sizeof(hf_shm_t));
    g_shm = NULL;

    if (shm_unlink(HF_SHM_NAME) < 0 && errno != ENOENT) {
        hf_log_errno("shm_unlink");
    }
}
