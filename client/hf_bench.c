/* hf_bench.c — 多執行緒壓力測試（骨架：待 A 實作）
 *
 * 預計用法：
 *   hf_bench -h HOST -p PORT -t THREADS(預設 100) -n JOBS_PER_THREAD -d DIFFICULTY -o result.csv
 *
 * 設計：
 *   - 每個 thread：連線 → 登入 → 送 n 個 SUBMIT_JOB → 每筆用 hf_pow_check 驗證答案
 *   - 計時用 clock_gettime(CLOCK_MONOTONIC)
 *   - 每個 thread 把 latency 存在自己的陣列（不上鎖），全部 join 後再合併
 *   - 輸出：成功/逾時/驗證失敗數、avg/p50/p95/p99/max latency、jobs/s、hashes/s
 */
#include "hf_log.h"

#include <pthread.h>
#include <stdio.h>

int main(void)
{
    hf_log_init("bench", HF_LOG_INFO);
    hf_log(HF_LOG_INFO, "hf_bench 尚未實作");
    return 0;
}
