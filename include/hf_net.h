/* hf_net.h — socket 包裝（libhfcommon.so，負責人：A）
 *
 * 回傳值慣例：成功回傳 0（或 fd），失敗回傳負的 HF_ERR_* 碼。
 */
#ifndef HF_NET_H
#define HF_NET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* I/O 錯誤碼（負值）。和協定狀態碼（hf_proto.h 的 HF_ST_*）分開，避免混淆 */
#define HF_ERR_IO       (-100)  /* 系統呼叫失敗，詳見 errno */
#define HF_ERR_CLOSED   (-101)  /* 對方已關閉連線（recv 回傳 0）*/
#define HF_ERR_TIMEOUT  (-102)  /* 等待逾時 */
#define HF_ERR_NOMEM    (-103)  /* malloc 失敗 */
#define HF_ERR_BAD_LEN  (-104)  /* hf_recv_msg：length 欄位不合法。無法知道下一個封包從哪裡開始，
                                   呼叫者應回覆 BAD_HEADER 後立即關閉連線 */

/* 建立 listen socket（已設 SO_REUSEADDR），回傳 fd 或 HF_ERR_IO */
int hf_listen(uint16_t port, int backlog);

/* 連線到 host:port；timeout_ms <= 0 表示不設上限。回傳 fd 或負的錯誤碼 */
int hf_connect(const char *host, uint16_t port, int timeout_ms);

/* 送出完整 len bytes（處理部分寫入、EINTR；使用 MSG_NOSIGNAL 避免 SIGPIPE）
 * 回傳 0 或 HF_ERR_IO / HF_ERR_CLOSED */
int hf_send_all(int fd, const void *buf, size_t len);

/* 讀滿 len bytes 才回傳。timeout_ms <= 0 表示不設上限（整段讀取共用一個期限）
 * 回傳 0 或 HF_ERR_IO / HF_ERR_CLOSED / HF_ERR_TIMEOUT */
int hf_recv_exact(int fd, void *buf, size_t len, int timeout_ms);

/* 設定 SO_RCVTIMEO 與 SO_SNDTIMEO，回傳 0 或 HF_ERR_IO */
int hf_set_timeout(int fd, int ms);

#ifdef __cplusplus
}
#endif
#endif /* HF_NET_H */
