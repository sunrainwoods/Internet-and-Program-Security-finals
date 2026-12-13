/* net.c — socket 包裝（libhfcommon.so，負責人：A）*/
#include "hf_net.h"
#include "hf_log.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* ---------- 時間工具 ---------- */
static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);   /* 不受系統時間調整影響 */
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* 等待 fd 可讀/可寫，直到 deadline（ms，CLOCK_MONOTONIC；<0 表示無限期）
 * 回傳 0 = 就緒、HF_ERR_TIMEOUT、HF_ERR_IO */
static int wait_fd(int fd, short events, int64_t deadline)
{
    for (;;) {
        int wait = -1;
        if (deadline >= 0) {
            int64_t left = deadline - now_ms();
            if (left <= 0) return HF_ERR_TIMEOUT;
            wait = (int)left;
        }
        struct pollfd p = { .fd = fd, .events = events };
        int r = poll(&p, 1, wait);
        if (r > 0) return 0;               /* 包含 POLLERR/POLLHUP，交給後續 recv/send 判斷 */
        if (r == 0) return HF_ERR_TIMEOUT;
        if (errno != EINTR) return HF_ERR_IO;
    }
}

/* ---------- 伺服端 ---------- */
int hf_listen(uint16_t port, int backlog)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        hf_log_errno("socket");
        return HF_ERR_IO;
    }

    int on = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0) {
        hf_log_errno("setsockopt(SO_REUSEADDR)");
        close(fd);
        return HF_ERR_IO;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port        = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        hf_log_errno("bind");
        close(fd);
        return HF_ERR_IO;
    }
    if (listen(fd, backlog) < 0) {
        hf_log_errno("listen");
        close(fd);
        return HF_ERR_IO;
    }
    return fd;
}

/* ---------- 用戶端 ---------- */

/* 對單一位址嘗試連線；timeout_ms > 0 時用 non-blocking connect + poll 控制等待時間 */
static int try_connect(const struct addrinfo *ai, int timeout_ms)
{
    int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
    if (fd < 0) return HF_ERR_IO;

    if (timeout_ms <= 0) {
        while (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return HF_ERR_IO;
        }
        return fd;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return HF_ERR_IO;
    }

    if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) {
        if (errno != EINPROGRESS && errno != EINTR) {
            close(fd);
            return HF_ERR_IO;
        }
        int r = wait_fd(fd, POLLOUT, now_ms() + timeout_ms);
        if (r != 0) {
            close(fd);
            if (r == HF_ERR_TIMEOUT) errno = ETIMEDOUT;
            return r;
        }
        int err = 0;
        socklen_t len = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0 || err != 0) {
            if (err) errno = err;
            close(fd);
            return HF_ERR_IO;
        }
    }

    /* 連線完成，改回 blocking（之後的 timeout 由 hf_recv_exact 的 poll 處理）*/
    if (fcntl(fd, F_SETFL, flags) < 0) {
        close(fd);
        return HF_ERR_IO;
    }
    return fd;
}

int hf_connect(const char *host, uint16_t port, int timeout_ms)
{
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;       /* IPv4 / IPv6 皆可 */
    hints.ai_socktype = SOCK_STREAM;

    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0) {
        hf_log(HF_LOG_ERROR, "getaddrinfo(%s): %s", host, gai_strerror(gai));
        errno = EHOSTUNREACH;
        return HF_ERR_IO;
    }

    int fd = HF_ERR_IO;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = try_connect(ai, timeout_ms);
        if (fd >= 0) break;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        hf_log(HF_LOG_WARN, "connect %s:%u 失敗：%s", host, (unsigned)port, strerror(errno));
        return fd;
    }

    /* 封包小、重視延遲：關閉 Nagle 演算法 */
    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    return fd;
}

/* ---------- 收送 ---------- */
int hf_send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t left = len;

    while (left > 0) {
        /* MSG_NOSIGNAL：對方已關閉時回傳 EPIPE，而不是讓整個 process 被 SIGPIPE 殺掉 */
        ssize_t n = send(fd, p, left, MSG_NOSIGNAL);
        if (n > 0) {
            p += n;
            left -= (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return HF_ERR_TIMEOUT; /* SO_SNDTIMEO 到期 */
        if (n < 0 && (errno == EPIPE || errno == ECONNRESET)) return HF_ERR_CLOSED;
        return HF_ERR_IO;
    }
    return 0;
}

int hf_recv_exact(int fd, void *buf, size_t len, int timeout_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    /* 整段讀取共用同一個期限：避免對方每次只送 1 byte 讓等待時間無限延長 */
    int64_t deadline = (timeout_ms > 0) ? now_ms() + timeout_ms : -1;

    while (got < len) {
        if (deadline >= 0) {
            int r = wait_fd(fd, POLLIN, deadline);
            if (r != 0) return r;
        }
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) return HF_ERR_CLOSED;                 /* 對方正常關閉 */
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return HF_ERR_TIMEOUT; /* SO_RCVTIMEO 到期 */
        if (errno == ECONNRESET) return HF_ERR_CLOSED;
        return HF_ERR_IO;
    }
    return 0;
}

int hf_set_timeout(int fd, int ms)
{
    struct timeval tv;
    if (ms < 0) ms = 0;                      /* 0 = 不設上限 */
    tv.tv_sec  = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
        hf_log_errno("setsockopt(SO_RCVTIMEO/SO_SNDTIMEO)");
        return HF_ERR_IO;
    }
    return 0;
}
