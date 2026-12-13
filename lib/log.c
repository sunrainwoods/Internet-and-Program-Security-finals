/* log.c — hf_log 實作（已完成，B、C 可直接使用）*/
#include "hf_log.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static char g_tag[16]   = "main";
static int  g_min_level = HF_LOG_INFO;
static int  g_file_fd   = -1;

static const char *level_name(int lv)
{
    switch (lv) {
    case HF_LOG_DEBUG: return "DEBUG";
    case HF_LOG_INFO:  return "INFO ";
    case HF_LOG_WARN:  return "WARN ";
    case HF_LOG_ERROR: return "ERROR";
    default:           return "?????";
    }
}

void hf_log_init(const char *tag, int min_level)
{
    if (tag) {
        strncpy(g_tag, tag, sizeof(g_tag) - 1);
        g_tag[sizeof(g_tag) - 1] = '\0';
    }
    g_min_level = min_level;
}

int hf_log_set_file(const char *path)
{
    if (g_file_fd >= 0) {
        close(g_file_fd);
        g_file_fd = -1;
    }
    if (!path) return 0;
    g_file_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    return g_file_fd >= 0 ? 0 : -1;
}

static void vlog(int level, const char *fmt, va_list ap)
{
    if (level < g_min_level) return;

    int saved_errno = errno;
    char line[1024];

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    localtime_r(&ts.tv_sec, &tm);

    int n = snprintf(line, sizeof(line),
                     "[%04d-%02d-%02d %02d:%02d:%02d.%03ld][pid %d][tid %ld][%s][%s] ",
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec, ts.tv_nsec / 1000000,
                     (int)getpid(), (long)syscall(SYS_gettid),
                     level_name(level), g_tag);
    if (n < 0) n = 0;
    if ((size_t)n < sizeof(line))
        n += vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
    if ((size_t)n >= sizeof(line) - 1)
        n = (int)sizeof(line) - 2;            /* 過長就截斷 */
    line[n++] = '\n';

    /* 一次 write() 寫完整行：小於 PIPE_BUF 的寫入不會和其他 process 交錯 */
    int out = (level >= HF_LOG_WARN) ? STDERR_FILENO : STDOUT_FILENO;
    ssize_t r = write(out, line, (size_t)n);
    if (g_file_fd >= 0)
        r = write(g_file_fd, line, (size_t)n);
    (void)r;

    errno = saved_errno;
}

void hf_log(int level, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vlog(level, fmt, ap);
    va_end(ap);
}

void hf_log_errno(const char *what)
{
    int e = errno;
    hf_log(HF_LOG_ERROR, "%s: %s", what, strerror(e));
}
