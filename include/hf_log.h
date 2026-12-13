/* hf_log.h — 日誌（libhfcommon.so，負責人：A）
 *
 * 格式：[2026-12-11 20:30:15.123][pid 1234][tid 1236][INFO ][master] 訊息
 * 每一行用一次 write() 寫出，多 process / 多 thread 同時寫也不會交錯。
 *
 * 注意：等級常數使用 HF_LOG_ 前綴，避免和 <syslog.h> 的 LOG_INFO 等巨集衝突。
 * 不可在 signal handler 裡呼叫 hf_log（不是 async-signal-safe）。
 */
#ifndef HF_LOG_H
#define HF_LOG_H

#ifdef __cplusplus
extern "C" {
#endif

enum hf_log_level {
    HF_LOG_DEBUG = 0,
    HF_LOG_INFO  = 1,
    HF_LOG_WARN  = 2,
    HF_LOG_ERROR = 3
};

/* 設定這個 process 的名稱標籤（例如 "master"、"conn-3"、"miner-0"）與最低輸出等級。
 * fork 之後子行程應重新呼叫一次。tag 最長 15 字元。 */
void hf_log_init(const char *tag, int min_level);

/* 額外把 log 同步寫到檔案（append 模式）；path 為 NULL 表示關閉。成功回傳 0 */
int  hf_log_set_file(const char *path);

void hf_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* 印出訊息並附上 strerror(errno)，例如 hf_log_errno("accept") */
void hf_log_errno(const char *what);

#ifdef __cplusplus
}
#endif
#endif /* HF_LOG_H */
