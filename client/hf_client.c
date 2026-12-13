/* hf_client.c — 互動式 client（骨架：待 A 實作）
 *
 * 預計功能：
 *   hf_client -h HOST -p PORT -u USER -P PASS
 *   指令：submit <difficulty> <data> | stats | ping | quit
 *   選項：--corrupt  故意送出 checksum 錯誤的封包（E5）
 *         --xor      啟用 payload XOR 加密
 */
#include "hf_log.h"
#include "hf_proto.h"

#include <stdio.h>

int main(void)
{
    hf_log_init("client", HF_LOG_INFO);
    hf_log(HF_LOG_INFO, "hf_client 尚未實作（protocol v%d, header %d bytes）",
           HF_VERSION, HF_HEADER_SIZE);
    return 0;
}
