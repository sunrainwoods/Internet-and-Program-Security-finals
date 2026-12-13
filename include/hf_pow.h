/* hf_pow.h — PoW 與雜湊（libhfcommon.so，負責人：A）
 *
 * Server 的礦工用它挖礦，Client 用它驗證答案；登入流程的 proof 也在這裡算，
 * 確保雙方用的是同一份實作。底層使用 OpenSSL libcrypto 的 SHA-256。
 */
#ifndef HF_POW_H
#define HF_POW_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* out = SHA256( data[0..len) || nonce )，nonce 以 8 bytes big-endian 附加在後面 */
void hf_pow_hash(const uint8_t *data, uint16_t len, uint64_t nonce, uint8_t out[32]);

/* hash 的前 difficulty 個 bit 全為 0 時回傳 1，否則回傳 0。difficulty 範圍 0–256 */
int  hf_pow_check(const uint8_t hash[32], int difficulty);

/* 一般 SHA-256 */
void hf_sha256(const void *buf, size_t len, uint8_t out[32]);

/* 登入 proof = SHA256( challenge[16] || password )。Client 與 Server 共用 */
void hf_auth_proof(const uint8_t challenge[16], const char *password, uint8_t out[32]);

/* 用 /dev/urandom 填入亂數（產生 challenge 用），成功回傳 0 */
int  hf_random_bytes(uint8_t *buf, size_t len);

/* 把 32 bytes hash 轉成 64 字元十六進位字串（out 至少 65 bytes）*/
void hf_hash_to_hex(const uint8_t hash[32], char out[65]);

#ifdef __cplusplus
}
#endif
#endif /* HF_POW_H */
