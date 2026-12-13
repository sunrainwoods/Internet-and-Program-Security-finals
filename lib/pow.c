/* pow.c — SHA-256、PoW、登入 proof（已完成，C 的礦工可直接使用）*/
#include "hf_pow.h"

#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <string.h>
#include <unistd.h>

void hf_sha256(const void *buf, size_t len, uint8_t out[32])
{
    SHA256((const unsigned char *)buf, len, out);
}

void hf_pow_hash(const uint8_t *data, uint16_t len, uint64_t nonce, uint8_t out[32])
{
    uint8_t buf[256 + 8];
    if (len > 256) len = 256;
    memcpy(buf, data, len);
    for (int i = 0; i < 8; i++)                       /* big-endian */
        buf[len + i] = (uint8_t)(nonce >> (56 - 8 * i));
    SHA256(buf, (size_t)len + 8, out);
}

int hf_pow_check(const uint8_t hash[32], int difficulty)
{
    if (difficulty < 0 || difficulty > 256) return 0;
    int full = difficulty / 8, rem = difficulty % 8;
    for (int i = 0; i < full; i++)
        if (hash[i] != 0) return 0;
    if (rem && (hash[full] >> (8 - rem)) != 0) return 0;
    return 1;
}

void hf_auth_proof(const uint8_t challenge[16], const char *password, uint8_t out[32])
{
    /* 用 EVP 介面分段餵資料（OpenSSL 3 已不建議使用 SHA256_Init 系列）*/
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int outlen = 0;
    if (!ctx) { memset(out, 0, 32); return; }
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, challenge, 16);
    EVP_DigestUpdate(ctx, password, strlen(password));
    EVP_DigestFinal_ex(ctx, out, &outlen);
    EVP_MD_CTX_free(ctx);
}

int hf_random_bytes(uint8_t *buf, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

void hf_hash_to_hex(const uint8_t hash[32], char out[65])
{
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i]     = hex[hash[i] >> 4];
        out[2 * i + 1] = hex[hash[i] & 0xF];
    }
    out[64] = '\0';
}
