/* stats.c — 壓測統計（負責人：A）*/
#include "stats.h"

#include <stdlib.h>
#include <string.h>

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* nearest-rank 百分位數：排序後取第 ceil(p/100 * n) 個 */
static double percentile(const uint64_t *sorted, size_t n, double p)
{
    size_t rank = (size_t)((p / 100.0) * (double)n + 0.999999);
    if (rank < 1) rank = 1;
    if (rank > n) rank = n;
    return (double)sorted[rank - 1] / 1000.0;
}

void hf_latency_summarize(uint64_t *samples_us, size_t n, hf_latency_summary_t *out)
{
    memset(out, 0, sizeof(*out));
    out->count = n;
    if (n == 0) return;

    qsort(samples_us, n, sizeof(uint64_t), cmp_u64);
    double sum = 0;
    for (size_t i = 0; i < n; i++) sum += (double)samples_us[i];

    out->min_ms = (double)samples_us[0] / 1000.0;
    out->max_ms = (double)samples_us[n - 1] / 1000.0;
    out->avg_ms = sum / (double)n / 1000.0;
    out->p50_ms = percentile(samples_us, n, 50);
    out->p95_ms = percentile(samples_us, n, 95);
    out->p99_ms = percentile(samples_us, n, 99);
}
