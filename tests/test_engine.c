/* test_engine.c — 挖礦引擎與 IPC 獨立測試工具（負責人：C）
 *
 * 不經過網路，直接呼叫 shm_create / engine_submit / engine_wait / engine_release / miner_main。
 *
 * 用法：
 *   tests/test_engine                       跑完整單元測試（功能、逾時、併發、robust mutex 恢復、清理）
 *   tests/test_engine e2 <M> <N> <diff>     E2：M 個礦工跑 N 筆難度 diff 的工作，印出 CSV 一列
 *   tests/test_engine e3 <M> <N> <diff>     E3：統計 M 個礦工跑 N 筆工作的總 hashes_tried（safe vs unsafe）
 *   tests/test_engine e4 <M> <N> <diff>     E4：低難度工作，觀察 HF_UNSAFE 是否出現重複得標
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "engine.h"
#include "hf_log.h"
#include "hf_pow.h"
#include "hf_proto.h"

static int g_fail = 0;

#define CHECK(name, cond) do {                                  \
        int ok_ = (cond);                                       \
        printf("%s %s\n", ok_ ? "PASS" : "FAIL", name);         \
        if (!ok_) g_fail = 1;                                   \
        fflush(stdout);                                         \
    } while (0)

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int spawn_miners(int count, pid_t *pids)
{
    for (int i = 0; i < count; i++) {
        pid_t pid = fork();
        if (pid < 0) return -1;
        if (pid == 0) {
            char tag[32];
            snprintf(tag, sizeof(tag), "miner-%d", i);
            hf_log_init(tag, HF_LOG_WARN);
            miner_main(i);
            _exit(0);
        }
        pids[i] = pid;
    }
    return 0;
}

static void stop_miners(hf_shm_t *shm, int count, pid_t *pids)
{
    shm->shutting_down = 1;
    __sync_synchronize();

    if (pthread_mutex_lock(&shm->table_lock) == EOWNERDEAD)
        pthread_mutex_consistent(&shm->table_lock);
    pthread_cond_broadcast(&shm->work_cv);
    pthread_mutex_unlock(&shm->table_lock);

    for (int i = 0; i < count; i++) {
        if (pids[i] > 0) {
            int st;
            waitpid(pids[i], &st, 0);
            pids[i] = 0;
        }
    }
}

static int verify_result(const uint8_t *data, uint16_t len, uint8_t diff, const hf_job_result_t *res)
{
    uint8_t expect[32];
    hf_pow_hash(data, len, res->nonce, expect);
    return memcmp(expect, res->hash, 32) == 0 && hf_pow_check(expect, diff);
}

/* ---------- 完整單元測試 ---------- */
static int run_unit_tests(void)
{
    hf_log_init("test_eng", HF_LOG_WARN);

    CHECK("shm_create 成功", shm_create() == 0);
    hf_shm_t *shm = shm_attach();
    CHECK("shm_attach 成功且 magic 正確", shm != NULL && shm->magic == HF_SHM_MAGIC);
    if (!shm) return 1;

    pid_t miners[4] = {0};
    CHECK("fork 4 個礦工", spawn_miners(4, miners) == 0);

    /* 1. 基本參數檢查 */
    int slot = -1;
    CHECK("difficulty=0 回 HF_ST_BAD_REQUEST",
          engine_submit((const uint8_t *)"abc", 3, 0, &slot) == HF_ST_BAD_REQUEST);
    CHECK("difficulty=33 回 HF_ST_BAD_REQUEST",
          engine_submit((const uint8_t *)"abc", 3, 33, &slot) == HF_ST_BAD_REQUEST);
    CHECK("len=0 回 HF_ST_BAD_REQUEST",
          engine_submit((const uint8_t *)"abc", 0, 12, &slot) == HF_ST_BAD_REQUEST);

    /* 2. 基本挖礦 + 驗證 */
    const uint8_t msg1[] = "hashforge-engine-unit-test-1";
    int st = engine_submit(msg1, (uint16_t)(sizeof(msg1) - 1), 16, &slot);
    CHECK("engine_submit(diff=16) 成功", st == HF_ST_OK && slot >= 0);
    hf_job_result_t res;
    memset(&res, 0, sizeof(res));
    st = engine_wait(slot, 15000, &res);
    engine_release(slot);
    CHECK("engine_wait 回 HF_ST_OK", st == HF_ST_OK);
    CHECK("PoW 答案驗證通過", verify_result(msg1, (uint16_t)(sizeof(msg1) - 1), 16, &res));
    CHECK("winner_miner 合法", res.winner_miner < 4);

    /* 3. 逾時測試（difficulty=32, timeout=500ms）*/
    const uint8_t msg2[] = "hashforge-timeout-test";
    st = engine_submit(msg2, (uint16_t)(sizeof(msg2) - 1), 32, &slot);
    CHECK("engine_submit(diff=32) 成功", st == HF_ST_OK);
    int64_t t0 = mono_ms();
    st = engine_wait(slot, 500, &res);
    int64_t dt = mono_ms() - t0;
    engine_release(slot);
    CHECK("difficulty=32 逾時回 HF_ST_TIMEOUT", st == HF_ST_TIMEOUT);
    CHECK("逾時時間落在合理範圍 (400~2000ms)", dt >= 400 && dt <= 2000);

    /* 4. 同時提交多筆工作（測試多 slot 與 generation 重用）*/
    int slots[8];
    int all_sub = 1;
    for (int i = 0; i < 8; i++) {
        char buf[32];
        int n = snprintf(buf, sizeof(buf), "batch-job-%d", i);
        if (engine_submit((const uint8_t *)buf, (uint16_t)n, 14, &slots[i]) != HF_ST_OK)
            all_sub = 0;
    }
    CHECK("同時提交 8 筆工作皆成功", all_sub);

    int all_ok = 1;
    for (int i = 0; i < 8; i++) {
        char buf[32];
        int n = snprintf(buf, sizeof(buf), "batch-job-%d", i);
        memset(&res, 0, sizeof(res));
        if (engine_wait(slots[i], 15000, &res) != HF_ST_OK ||
            !verify_result((const uint8_t *)buf, (uint16_t)n, 14, &res)) {
            all_ok = 0;
        }
        engine_release(slots[i]);
    }
    CHECK("8 筆併發工作全部解出且驗證通過", all_ok);

    /* 5. kill -9 其中一個礦工，驗證 robust mutex 不會卡死，其餘礦工繼續完成工作 */
    kill(miners[0], SIGKILL);
    waitpid(miners[0], NULL, 0);
    miners[0] = 0;

    const uint8_t msg3[] = "after-miner-sigkill";
    st = engine_submit(msg3, (uint16_t)(sizeof(msg3) - 1), 16, &slot);
    CHECK("SIGKILL 礦工後仍可提交工作", st == HF_ST_OK);
    st = engine_wait(slot, 15000, &res);
    engine_release(slot);
    CHECK("SIGKILL 礦工後其餘礦工正常解出",
          st == HF_ST_OK && verify_result(msg3, (uint16_t)(sizeof(msg3) - 1), 16, &res));

    /* 6. 孤兒工作清理測試（模擬連線 worker 提交後意外死亡，未呼叫 engine_release）*/
    pid_t orphan_pid = fork();
    if (orphan_pid == 0) {
        int oslot = -1;
        const uint8_t omsg[] = "orphan-job-data";
        int ost = engine_submit(omsg, (uint16_t)(sizeof(omsg) - 1), 32, &oslot);
        _exit(ost == HF_ST_OK ? 0 : 1);   /* 故意不呼叫 engine_release 就結束 */
    }
    int ost_w = 0;
    waitpid(orphan_pid, &ost_w, 0);
    CHECK("模擬連線 worker 提交後死亡（未釋放格子）", WIFEXITED(ost_w) && WEXITSTATUS(ost_w) == 0);

    int oslot = -1;
    uint32_t gen_before = 0;
    for (int i = 0; i < MAX_JOBS; i++) {
        if (shm->jobs[i].state != JOB_FREE && shm->jobs[i].owner_pid == orphan_pid) {
            oslot = i;
            gen_before = shm->jobs[i].generation;
            break;
        }
    }
    CHECK("孤兒工作有正確記錄 owner_pid 且仍佔用格子", oslot >= 0);

    engine_cleanup_owner(orphan_pid);
    CHECK("engine_cleanup_owner 釋放格子為 JOB_FREE、清零 owner_pid 並遞增 generation",
          oslot >= 0 &&
          shm->jobs[oslot].state == JOB_FREE &&
          shm->jobs[oslot].owner_pid == 0 &&
          shm->jobs[oslot].generation == gen_before + 1);

    /* 7. 關閉與清理 shared memory */
    stop_miners(shm, 4, miners);
    shm_destroy();
    struct stat sb;
    CHECK("/dev/shm/hashforge_shm 已清除", stat("/dev/shm/hashforge_shm", &sb) != 0);

    return g_fail;
}

/* ---------- E2：多礦工擴展性測試（輸出 CSV 一列）---------- */
static int run_e2(int n_miners, int n_jobs, int diff)
{
    hf_log_init("e2", HF_LOG_ERROR);
    if (shm_create() < 0) return 1;
    hf_shm_t *shm = shm_attach();
    if (!shm) { shm_destroy(); return 1; }

    pid_t pids[MAX_MINERS] = {0};
    if (spawn_miners(n_miners, pids) < 0) {
        stop_miners(shm, n_miners, pids);
        shm_destroy();
        return 1;
    }

    int64_t t0 = mono_ms();
    uint64_t total_hashes = 0;
    int solved = 0;

    for (int i = 0; i < n_jobs; i++) {
        char buf[64];
        int len = snprintf(buf, sizeof(buf), "hashforge-e2-m%d-job%d", n_miners, i);
        int slot = -1;
        if (engine_submit((const uint8_t *)buf, (uint16_t)len, (uint8_t)diff, &slot) != HF_ST_OK)
            break;
        hf_job_result_t res;
        memset(&res, 0, sizeof(res));
        int st = engine_wait(slot, 60000, &res);
        engine_release(slot);
        if (st == HF_ST_OK && verify_result((const uint8_t *)buf, (uint16_t)len, (uint8_t)diff, &res)) {
            solved++;
            total_hashes += res.hashes_tried;
        }
    }

    int64_t elapsed = mono_ms() - t0;
    if (elapsed <= 0) elapsed = 1;
    double sec = elapsed / 1000.0;

    printf("%d,%d,%d,%lld,%.2f,%llu,%.0f\n",
           n_miners, solved, diff, (long long)elapsed,
           solved / sec, (unsigned long long)total_hashes, total_hashes / sec);

    stop_miners(shm, n_miners, pids);
    shm_destroy();
    return (solved == n_jobs) ? 0 : 1;
}

/* ---------- E3 / E4：Safe vs Unsafe 對照 ---------- */
static int run_e3_e4(int mode, int n_miners, int n_jobs, int diff)
{
    hf_log_init(mode == 3 ? "e3" : "e4", HF_LOG_WARN);
    if (shm_create() < 0) return 1;
    hf_shm_t *shm = shm_attach();
    if (!shm) { shm_destroy(); return 1; }

    pid_t pids[MAX_MINERS] = {0};
    if (spawn_miners(n_miners, pids) < 0) {
        stop_miners(shm, n_miners, pids);
        shm_destroy();
        return 1;
    }

    uint64_t sum_job_hashes = 0;
    int solved = 0;
    for (int i = 0; i < n_jobs; i++) {
        char buf[64];
        int len = snprintf(buf, sizeof(buf), "hashforge-e%d-job%d", mode, i);
        int slot = -1;
        if (engine_submit((const uint8_t *)buf, (uint16_t)len, (uint8_t)diff, &slot) != HF_ST_OK)
            break;
        hf_job_result_t res;
        memset(&res, 0, sizeof(res));
        int st = engine_wait(slot, 60000, &res);
        /* 讓 E4 裡其他正在檢查的礦工有時間印出 [UNSAFE][DOUBLE-WINNER] */
        if (mode == 4) {
            struct timespec ts = { 0, 5 * 1000000L };
            nanosleep(&ts, NULL);
        }
        engine_release(slot);
        if (st == HF_ST_OK) {
            solved++;
            sum_job_hashes += res.hashes_tried;
        }
    }

    /* 讓所有礦工把最後一段 hashes 寫回 stats.total_hashes */
    stop_miners(shm, n_miners, pids);
    uint64_t total_hashes = shm->stats.total_hashes;
    uint64_t total_solved = shm->stats.jobs_solved;
    shm_destroy();

    printf("solved=%d/%d stats_jobs_solved=%llu job_hashes_tried=%llu total_hashes=%llu\n",
           solved, n_jobs,
           (unsigned long long)total_solved,
           (unsigned long long)sum_job_hashes,
           (unsigned long long)total_hashes);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2 || strcmp(argv[1], "test") == 0) {
        return run_unit_tests();
    }

    int m    = (argc >= 3) ? atoi(argv[2]) : 4;
    int jobs = (argc >= 4) ? atoi(argv[3]) : 8;
    int diff = (argc >= 5) ? atoi(argv[4]) : 20;
    if (m < 1) m = 1;
    if (m > MAX_MINERS) m = MAX_MINERS;

    if (strcmp(argv[1], "e2") == 0) return run_e2(m, jobs, diff);
    if (strcmp(argv[1], "e3") == 0) return run_e3_e4(3, m, jobs, diff);
    if (strcmp(argv[1], "e4") == 0) return run_e3_e4(4, m, jobs, diff);

    fprintf(stderr, "未知指令：%s\n", argv[1]);
    return 2;
}
