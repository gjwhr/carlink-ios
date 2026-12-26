#include "Bridge.h"
#include <spake2/spake2.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

void *cl_spake2_new(int role, const uint8_t *myName, size_t myLen,
                    const uint8_t *theirName, size_t theirLen) {
    enum spake2_role_t r = (role == 0) ? spake2_role_alice : spake2_role_bob;
    return (void *)SPAKE2_CTX_new(r, myName, myLen, theirName, theirLen);
}

int cl_spake2_msg(void *ctx, const uint8_t *pwd, size_t pwdLen,
                  uint8_t *out, size_t *outLen) {
    if (!ctx) return 0;
    size_t n = 0;
    int ok = SPAKE2_generate_msg((struct spake2_ctx_st *)ctx, out, &n,
                                 SPAKE2_MAX_MSG_SIZE, pwd, pwdLen);
    if (outLen) *outLen = n;
    return ok == 1 ? 1 : 0;
}

int cl_spake2_process(void *ctx, const uint8_t *peer, size_t peerLen,
                      uint8_t *out, size_t *outLen) {
    if (!ctx) return 0;
    size_t n = 0;
    int ok = SPAKE2_process_msg((struct spake2_ctx_st *)ctx, out, &n,
                                SPAKE2_MAX_KEY_SIZE, peer, peerLen);
    if (outLen) *outLen = n;
    return ok == 1 ? 1 : 0;
}

void cl_spake2_free(void *ctx) {
    if (ctx) SPAKE2_CTX_free((struct spake2_ctx_st *)ctx);
}

int cl_inflate_raw(const uint8_t *src, size_t srcLen,
                   uint8_t *dst, size_t *dstLen) {
    if (!src || !dst || !dstLen) return 0;
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return 0;
    zs.next_in = (Bytef *)src;
    zs.avail_in = (uInt)srcLen;
    zs.next_out = (Bytef *)dst;
    zs.avail_out = (uInt)(*dstLen);
    int ret = inflate(&zs, Z_FINISH);
    *dstLen = (size_t)zs.total_out;
    inflateEnd(&zs);
    return (ret == Z_STREAM_END || ret == Z_OK) ? 1 : 0;
}