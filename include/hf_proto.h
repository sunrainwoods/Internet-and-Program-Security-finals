/* hf_proto.h — HashForge 自訂協定（libhfcommon.so，負責人：A）
 *
 * 對應規格第 5 節。修改本檔的常數或結構前，請先經過小組討論。
 * 所有多 byte 欄位在網路上一律為 big-endian；本檔的 C 結構是「解開後」的主機格式，
 * 不可直接 memcpy 到網路上，一律透過 hf_pack_* / hf_unpack_* 轉換。
 */
#ifndef HF_PROTO_H
#define HF_PROTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- 5.1 Header ---------- */
#define HF_HEADER_SIZE   20
#define HF_MAGIC         0x4846u          /* "HF" */
#define HF_VERSION       1
#define HF_MAX_PACKET    65536u           /* header + body */
#define HF_MAX_BODY      (HF_MAX_PACKET - HF_HEADER_SIZE)

#define HF_FLAG_XOR      0x01             /* body 已 XOR 加密（選做）*/

/* Header 各欄位的 offset */
#define HF_OFF_LENGTH    0
#define HF_OFF_MAGIC     4
#define HF_OFF_VERSION   6
#define HF_OFF_FLAGS     7
#define HF_OFF_OPCODE    8
#define HF_OFF_STATUS    10
#define HF_OFF_REQID     12
#define HF_OFF_CHECKSUM  16

/* ---------- 5.2 OpCode ---------- */
#define HF_RESP_BIT          0x8000u
enum hf_opcode {
    HF_OP_LOGIN_HELLO     = 0x0001,
    HF_OP_LOGIN_PROOF     = 0x0002,
    HF_OP_SUBMIT_JOB      = 0x0010,
    HF_OP_QUERY_STATS     = 0x0020,
    HF_OP_PING            = 0x0030,
    HF_OP_BYE             = 0x00F0,

    HF_OP_LOGIN_CHALLENGE = HF_OP_LOGIN_HELLO | HF_RESP_BIT,  /* 0x8001 */
    HF_OP_LOGIN_OK        = HF_OP_LOGIN_PROOF | HF_RESP_BIT,  /* 0x8002 */
    HF_OP_JOB_RESULT      = HF_OP_SUBMIT_JOB  | HF_RESP_BIT,  /* 0x8010 */
    HF_OP_STATS           = HF_OP_QUERY_STATS | HF_RESP_BIT,  /* 0x8020 */
    HF_OP_PONG            = HF_OP_PING        | HF_RESP_BIT,  /* 0x8030 */
    HF_OP_BYE_ACK         = HF_OP_BYE         | HF_RESP_BIT   /* 0x80F0 */
};

/* ---------- 5.4 狀態碼 ---------- */
enum hf_status {
    HF_ST_OK                = 0,
    HF_ST_BAD_CHECKSUM      = 1,
    HF_ST_BAD_HEADER        = 2,
    HF_ST_UNKNOWN_OPCODE    = 3,
    HF_ST_NOT_AUTHENTICATED = 4,
    HF_ST_AUTH_FAILED       = 5,
    HF_ST_BAD_REQUEST       = 6,
    HF_ST_SERVER_BUSY       = 7,
    HF_ST_TIMEOUT           = 8,
    HF_ST_SHUTTING_DOWN     = 9
};

/* ---------- 封包 ---------- */
typedef struct {
    uint16_t opcode;
    uint16_t status;
    uint32_t req_id;
    uint8_t  flags;
    uint32_t body_len;
    uint8_t *body;        /* hf_recv_msg 會 malloc；送出時由呼叫者提供 */
} hf_msg_t;

/* 送出封包：自動填 length、magic、version，並計算 checksum。
 * 若 m->flags 含 HF_FLAG_XOR，會先把 body 的「副本」加密再送出。
 * 回傳 0 或負的 HF_ERR_*（見 hf_net.h）*/
int  hf_send_msg(int fd, const hf_msg_t *m);

/* 接收封包：讀 length → 檢查範圍 → 讀滿 → 檢查 magic/version → 驗證 CRC32 → 必要時解密。
 * timeout_ms 是「整個封包」的期限；<= 0 表示不設上限。
 * 回傳值：
 *   0                    成功（呼叫者用完要 hf_msg_free）
 *   -HF_ST_BAD_CHECKSUM  CRC 不符。整個封包已讀完，連線仍可繼續使用
 *   -HF_ST_BAD_HEADER    magic / version 錯誤。整個封包已讀完，連線仍可繼續使用
 *   HF_ERR_BAD_LEN       length 不合法，無法同步下一個封包 → 回覆 BAD_HEADER 後關閉連線
 *   HF_ERR_*             I/O 錯誤（CLOSED / TIMEOUT / IO / NOMEM）
 * 前兩種協定錯誤時，m->req_id、m->opcode 仍會填入（讓 server 回覆時能帶上 req_id）。 */
int  hf_recv_msg(int fd, hf_msg_t *m, int timeout_ms);
void hf_msg_free(hf_msg_t *m);

/* CRC32（IEEE 802.3，與 zlib crc32 相同）。測試值："123456789" → 0xCBF43926 */
uint32_t hf_crc32(const void *buf, size_t len);

/* XOR 加解密（同一個函式，對稱）。選做功能，金鑰由小組決定 */
void hf_xor_crypt(uint8_t *buf, size_t len);

/* 狀態碼 / opcode 轉成可讀字串，供 log 使用 */
const char *hf_status_str(int status);
const char *hf_opcode_str(int opcode);

/* ---------- 5.3 Body 結構（主機格式）---------- */
#define HF_MAX_USERNAME   32
#define HF_CHALLENGE_LEN  16
#define HF_PROOF_LEN      32
#define HF_MAX_DATA       256
#define HF_HASH_LEN       32

typedef struct {
    uint8_t username_len;
    char    username[HF_MAX_USERNAME + 1];   /* 多 1 byte 放 '\0' */
} hf_login_hello_t;

typedef struct { uint8_t challenge[HF_CHALLENGE_LEN]; } hf_login_challenge_t;
typedef struct { uint8_t proof[HF_PROOF_LEN]; }         hf_login_proof_t;
typedef struct { uint32_t session_id; }                 hf_login_ok_t;

typedef struct {
    uint8_t  difficulty;      /* 1–32 */
    uint32_t timeout_ms;      /* 0 = server 預設 */
    uint16_t data_len;        /* 1–256 */
    uint8_t  data[HF_MAX_DATA];
} hf_submit_job_t;

/* engine.h 的 engine_wait() 也使用這個型別 */
typedef struct {
    uint32_t job_id;
    uint64_t nonce;
    uint8_t  hash[HF_HASH_LEN];
    uint64_t hashes_tried;
    uint32_t elapsed_us;
    uint16_t winner_miner;
} hf_job_result_t;

typedef struct {
    uint64_t total_requests;
    uint64_t jobs_solved;
    uint64_t jobs_timeout;
    uint64_t total_hashes;
    uint32_t active_conns;
    uint16_t alive_miners;
    uint16_t num_miners;
    uint32_t uptime_s;
} hf_stats_msg_t;

/* 各 body 的固定長度（bytes，網路格式）*/
#define HF_SUBMIT_JOB_HDR_SIZE  8     /* difficulty+reserved+timeout_ms+data_len，後接 data */
#define HF_JOB_RESULT_SIZE      58
#define HF_STATS_SIZE           44
#define HF_LOGIN_OK_SIZE        4

/* pack：寫入 out（呼叫者提供，大小至少 out_cap），回傳寫入的 bytes 數，失敗回傳 -1
 * unpack：從 body 解出結構，長度或欄位不合法回傳 -1（server 應回 BAD_REQUEST）*/
int hf_pack_login_hello(const hf_login_hello_t *in, uint8_t *out, size_t out_cap);
int hf_unpack_login_hello(const uint8_t *body, size_t len, hf_login_hello_t *out);

int hf_pack_login_challenge(const hf_login_challenge_t *in, uint8_t *out, size_t out_cap);
int hf_unpack_login_challenge(const uint8_t *body, size_t len, hf_login_challenge_t *out);

int hf_pack_login_proof(const hf_login_proof_t *in, uint8_t *out, size_t out_cap);
int hf_unpack_login_proof(const uint8_t *body, size_t len, hf_login_proof_t *out);

int hf_pack_login_ok(const hf_login_ok_t *in, uint8_t *out, size_t out_cap);
int hf_unpack_login_ok(const uint8_t *body, size_t len, hf_login_ok_t *out);

int hf_pack_submit_job(const hf_submit_job_t *in, uint8_t *out, size_t out_cap);
int hf_unpack_submit_job(const uint8_t *body, size_t len, hf_submit_job_t *out);

int hf_pack_job_result(const hf_job_result_t *in, uint8_t *out, size_t out_cap);
int hf_unpack_job_result(const uint8_t *body, size_t len, hf_job_result_t *out);

int hf_pack_stats(const hf_stats_msg_t *in, uint8_t *out, size_t out_cap);
int hf_unpack_stats(const uint8_t *body, size_t len, hf_stats_msg_t *out);

#ifdef __cplusplus
}
#endif
#endif /* HF_PROTO_H */
