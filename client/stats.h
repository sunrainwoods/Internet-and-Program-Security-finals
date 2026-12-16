/* stats.h — 壓測統計（hf_bench 使用，負責人：A）*/
#ifndef HF_CLIENT_STATS_H
#define HF_CLIENT_STATS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    size_t   count;
    double   min_ms, max_ms, avg_ms;
    double   p50_ms, p95_ms, p99_ms;
} hf_latency_summary_t;

/* 對 latency 陣列（微秒）排序並計算統計值。會就地排序 samples */
void hf_latency_summarize(uint64_t *samples_us, size_t n, hf_latency_summary_t *out);

#endif /* HF_CLIENT_STATS_H */
