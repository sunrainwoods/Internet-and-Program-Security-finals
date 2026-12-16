/* signals.c — Signal 處理（負責人：B）
 *
 * 原則：handler 只設定旗標，不呼叫 printf / hf_log 等非 async-signal-safe 函式。
 *
 * 關閉流程由 master 統一指揮：
 *   Ctrl+C 會把 SIGINT 送給整個 process group，所以子行程「忽略 SIGINT」，
 *   改由 master 設定 shm->shutting_down 並送 SIGTERM，確保關閉順序一致。
 */
#include <string.h>

#include "hf_log.h"
#include "server.h"

volatile sig_atomic_t g_hf_stop       = 0;
volatile sig_atomic_t g_hf_child_exit = 0;

static void on_stop(int sig)
{
    (void)sig;
    if (g_hf_stop < 100) g_hf_stop = g_hf_stop + 1;   /* 只有 handler 會寫入 */
}

static void on_child(int sig)
{
    (void)sig;
    g_hf_child_exit = 1;
}

static int set_handler(int sig, void (*fn)(int), int flags)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = fn;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = flags;
    if (sigaction(sig, &sa, NULL) < 0) {
        hf_log(HF_LOG_ERROR, "sigaction(%s): %s", strsignal(sig), strerror(errno));
        return -1;
    }
    return 0;
}

int hf_signals_master(void)
{
    /* 不設 SA_RESTART：讓 master 的 nanosleep 被 signal 打斷，立刻處理 */
    if (set_handler(SIGINT,  on_stop,  0) < 0) return -1;
    if (set_handler(SIGTERM, on_stop,  0) < 0) return -1;
    if (set_handler(SIGCHLD, on_child, SA_NOCLDSTOP) < 0) return -1;
    if (set_handler(SIGPIPE, SIG_IGN,  0) < 0) return -1;
    return 0;
}

int hf_signals_child(void)
{
    g_hf_stop       = 0;
    g_hf_child_exit = 0;
    /* 不設 SA_RESTART：SIGTERM 會讓阻塞中的 accept() 回傳 EINTR */
    if (set_handler(SIGINT,  SIG_IGN, 0) < 0) return -1;
    if (set_handler(SIGTERM, on_stop, 0) < 0) return -1;
    if (set_handler(SIGCHLD, SIG_DFL, 0) < 0) return -1;
    if (set_handler(SIGPIPE, SIG_IGN, 0) < 0) return -1;
    return 0;
}

int hf_should_stop(const hf_shm_t *shm)
{
    return g_hf_stop || shm->shutting_down;
}
