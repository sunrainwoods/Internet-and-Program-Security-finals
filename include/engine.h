/* engine.h — 挖礦引擎介面（規格 7.2；C 實作、B 呼叫，由 B、C 共同定義）
 *
 * 函式簽名照規格 7.2。下面標「約定」的部分是 B 依照規格第 4 節補上的行為說明，
 * C 實作時請照這些約定；若有不同意見請提出小組討論。
 */
#ifndef HF_ENGINE_H
#define HF_ENGINE_H

#include <stdint.h>
#include <sys/types.h>
#include "hf_shm.h"
#include "hf_proto.h"   /* hf_job_result_t、HF_ST_* */

#ifdef __cplusplus
extern "C" {
#endif

/* master 呼叫：建立並初始化 shared memory 與所有同步物件。成功回傳 0，失敗回傳 -1。
 * 約定：master 在 fork 任何子行程「之前」呼叫，子行程繼承 mapping。 */
int  shm_create(void);

/* worker 呼叫（master 也會呼叫一次取得指標）。失敗回傳 NULL */
hf_shm_t *shm_attach(void);

/* master 關閉時呼叫：銷毀同步物件、munmap、shm_unlink。
 * 約定：呼叫時所有子行程都已回收。 */
void shm_destroy(void);

/* 把工作放進 jobs[]，成功時 *out_slot 為格子編號。
 * 回傳 HF_ST_OK / HF_ST_SERVER_BUSY（工作表滿）/ HF_ST_BAD_REQUEST / HF_ST_SHUTTING_DOWN */
int  engine_submit(const uint8_t *data, uint16_t len, uint8_t difficulty, int *out_slot);

/* 等待工作結束，最多 timeout_ms 毫秒。回傳 HF_ST_OK（out 有效）/ HF_ST_TIMEOUT / HF_ST_SHUTTING_DOWN
 * 約定：shm->shutting_down 被設為 1 之後，engine_wait 必須在約 1 秒內回傳 HF_ST_SHUTTING_DOWN
 *      （例如 sem_timedwait 每 500 ms 醒來檢查一次），讓 graceful shutdown 不會卡住。 */
int  engine_wait(int slot, int timeout_ms, hf_job_result_t *out);

/* 釋放格子（generation++，state = FREE）。engine_wait 之後一定要呼叫 */
void engine_release(int slot);

/* 清理指定連線 worker 留下的孤兒工作：將其擁有的非 FREE 格子設為 JOB_FREE 並 generation++
 * （讓仍在算該工作的礦工立刻停手）。由 master 在 waitpid 回收死掉的連線 worker 之後、重生之前呼叫。 */
void engine_cleanup_owner(pid_t owner_pid);

/* 礦工 process 的主迴圈，直到 shm->shutting_down 才 return。
 * 約定：master 關閉時會先設 shutting_down = 1，再鎖 table_lock 並 pthread_cond_broadcast(work_cv)
 *      把等待中的礦工叫醒；礦工醒來後要檢查 shutting_down。 */
void miner_main(int miner_id);

/* 統計欄位分工（約定）：
 *   B（連線 worker）更新：total_requests、active_conns
 *   C（引擎 / 礦工）更新：jobs_solved、jobs_timeout、total_hashes
 * 一律在 stats.lock 內修改。 */

#ifdef __cplusplus
}
#endif
#endif /* HF_ENGINE_H */
