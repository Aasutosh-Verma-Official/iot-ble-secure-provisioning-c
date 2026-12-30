#include "ble_crypto.h"
#include <string.h>

/* =========================================================================
 * Constant-time utilities
 * ========================================================================= */
int ble_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t diff = 0u;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)diff;
}

void ble_ct_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}

/* =========================================================================
 * SHA-256 (FIPS 180-4)
 * ========================================================================= */
static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static inline void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = load_be32(block + i * 4);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void ble_sha256_init(ble_sha256_ctx_t *ctx)
{
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0u;
    ctx->buf_len = 0u;
}

void ble_sha256_update(ble_sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    if (len == 0u || data == NULL) {
        return;
    }
    ctx->bitlen += (uint64_t)len * 8u;
    size_t offset = 0u;

    if (ctx->buf_len > 0u) {
        size_t need = 64u - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == 64u) {
            sha256_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0u;
        }
    }

    while (offset + 64u <= len) {
        sha256_transform(ctx->state, data + offset);
        offset += 64u;
    }

    if (offset < len) {
        ctx->buf_len = len - offset;
        memcpy(ctx->buf, data + offset, ctx->buf_len);
    }
}

void ble_sha256_final(ble_sha256_ctx_t *ctx, uint8_t digest[BLE_SHA256_DIGEST_LEN])
{
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        sha256_transform(ctx->state, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(ctx->bitlen >> (56 - 8 * i));
    }
    sha256_transform(ctx->state, ctx->buf);
    for (int i = 0; i < 8; i++) {
        store_be32(digest + i * 4, ctx->state[i]);
    }
    ble_ct_zero(ctx, sizeof(*ctx));
}

void ble_sha256(const uint8_t *data, size_t len, uint8_t digest[BLE_SHA256_DIGEST_LEN])
{
    ble_sha256_ctx_t ctx;
    ble_sha256_init(&ctx);
    ble_sha256_update(&ctx, data, len);
    ble_sha256_final(&ctx, digest);
}

/* =========================================================================
 * HMAC-SHA256 (RFC 4231)
 * ========================================================================= */
void ble_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len,
                     uint8_t out[BLE_SHA256_DIGEST_LEN])
{
    uint8_t k_pad[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];

    memset(k_pad, 0, sizeof(k_pad));
    if (key_len > 64u) {
        ble_sha256(key, key_len, k_pad);
    } else if (key_len > 0u && key != NULL) {
        memcpy(k_pad, key, key_len);
    }

    for (size_t i = 0; i < 64u; i++) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5cu);
    }

    ble_sha256_ctx_t ctx;
    ble_sha256_init(&ctx);
    ble_sha256_update(&ctx, ipad, 64u);
    ble_sha256_update(&ctx, data, data_len);
    ble_sha256_final(&ctx, inner);

    ble_sha256_init(&ctx);
    ble_sha256_update(&ctx, opad, 64u);
    ble_sha256_update(&ctx, inner, 32u);
    ble_sha256_final(&ctx, out);

    ble_ct_zero(k_pad, sizeof(k_pad));
    ble_ct_zero(ipad, sizeof(ipad));
    ble_ct_zero(opad, sizeof(opad));
    ble_ct_zero(inner, sizeof(inner));
}

/* =========================================================================
 * HKDF-SHA256 (RFC 5869)
 * ========================================================================= */
void ble_hkdf_extract(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len,
                      uint8_t prk[BLE_SHA256_DIGEST_LEN])
{
    uint8_t zero_salt[32];
    if (salt == NULL || salt_len == 0u) {
        memset(zero_salt, 0, sizeof(zero_salt));
        ble_hmac_sha256(zero_salt, sizeof(zero_salt), ikm, ikm_len, prk);
    } else {
        ble_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    }
}

int ble_hkdf_expand(const uint8_t prk[BLE_SHA256_DIGEST_LEN],
                    const uint8_t *info, size_t info_len,
                    uint8_t *okm, size_t okm_len)
{
    if (okm_len == 0u) {
        return 0;
    }
    if (okm == NULL || okm_len > 255u * BLE_SHA256_DIGEST_LEN) {
        return -1;
    }

    uint8_t t_prev[32];
    size_t t_prev_len = 0u;
    size_t offset = 0u;
    uint8_t counter = 1u;

    /* Streaming HMAC without heap allocation: ipad/opad inline */
    uint8_t ipad[64], opad[64];
    memset(ipad, 0x36, 64u);
    memset(opad, 0x5c, 64u);
    for (size_t i = 0; i < 32u; i++) {
        ipad[i] ^= prk[i];
        opad[i] ^= prk[i];
    }

    while (offset < okm_len) {
        ble_sha256_ctx_t ctx;
        uint8_t inner[32];

        ble_sha256_init(&ctx);
        ble_sha256_update(&ctx, ipad, 64u);
        if (t_prev_len > 0u) {
            ble_sha256_update(&ctx, t_prev, t_prev_len);
        }
        if (info != NULL && info_len > 0u) {
            ble_sha256_update(&ctx, info, info_len);
        }
        ble_sha256_update(&ctx, &counter, 1u);
        ble_sha256_final(&ctx, inner);

        ble_sha256_init(&ctx);
        ble_sha256_update(&ctx, opad, 64u);
        ble_sha256_update(&ctx, inner, 32u);
        ble_sha256_final(&ctx, t_prev);
        t_prev_len = 32u;

        size_t take = okm_len - offset;
        if (take > 32u) {
            take = 32u;
        }
        memcpy(okm + offset, t_prev, take);
        offset += take;
        counter++;
        ble_ct_zero(inner, sizeof(inner));
    }

    ble_ct_zero(t_prev, sizeof(t_prev));
    ble_ct_zero(ipad, sizeof(ipad));
    ble_ct_zero(opad, sizeof(opad));
    return 0;
}

int ble_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                    const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *okm, size_t okm_len)
{
    uint8_t prk[32];
    ble_hkdf_extract(salt, salt_len, ikm, ikm_len, prk);
    int rc = ble_hkdf_expand(prk, info, info_len, okm, okm_len);
    ble_ct_zero(prk, sizeof(prk));
    return rc;
}

void ble_pbkdf2_hmac_sha256(const uint8_t *password, size_t password_len,
                            const uint8_t *salt, size_t salt_len,
                            uint32_t iterations,
                            uint8_t out[BLE_SHA256_DIGEST_LEN])
{
    uint8_t salt_blk[68];
    uint8_t u[32];
    uint8_t acc[32];
    size_t sl = (salt_len > 64u) ? 64u : salt_len;
    if (sl > 0u && salt != NULL) {
        memcpy(salt_blk, salt, sl);
    }
    salt_blk[sl + 0] = 0u;
    salt_blk[sl + 1] = 0u;
    salt_blk[sl + 2] = 0u;
    salt_blk[sl + 3] = 1u;

    ble_hmac_sha256(password, password_len, salt_blk, sl + 4u, u);
    memcpy(acc, u, 32u);
    for (uint32_t iter = 1u; iter < iterations; iter++) {
        ble_hmac_sha256(password, password_len, u, 32u, u);
        for (size_t i = 0; i < 32u; i++) {
            acc[i] ^= u[i];
        }
    }
    memcpy(out, acc, 32u);
    ble_ct_zero(u, sizeof(u));
    ble_ct_zero(acc, sizeof(acc));
}

/* =========================================================================
 * AES-128 (FIPS 197) + AES-128-CCM (NIST SP 800-38C / RFC 3610)
 * ========================================================================= */
static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t AES_RCON[10] = {
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static inline uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

void ble_aes128_init(ble_aes128_ctx_t *ctx, const uint8_t key[BLE_AES128_KEY_LEN])
{
    for (int i = 0; i < 4; i++) {
        ctx->rk[i] = load_be32(key + 4 * i);
    }
    for (int i = 4; i < 44; i++) {
        uint32_t temp = ctx->rk[i - 1];
        if ((i % 4) == 0) {
            temp = ((uint32_t)AES_SBOX[(temp >> 16) & 0xffu] << 24) |
                   ((uint32_t)AES_SBOX[(temp >>  8) & 0xffu] << 16) |
                   ((uint32_t)AES_SBOX[(temp      ) & 0xffu] <<  8) |
                   ((uint32_t)AES_SBOX[(temp >> 24) & 0xffu]);
            temp ^= ((uint32_t)AES_RCON[(i / 4) - 1] << 24);
        }
        ctx->rk[i] = ctx->rk[i - 4] ^ temp;
    }
}

void ble_aes128_encrypt_block(const ble_aes128_ctx_t *ctx,
                              const uint8_t in[BLE_AES128_BLOCK_LEN],
                              uint8_t out[BLE_AES128_BLOCK_LEN])
{
    uint8_t s[16];
    memcpy(s, in, 16u);

    /* Initial AddRoundKey */
    for (int c = 0; c < 4; c++) {
        uint32_t rk = ctx->rk[c];
        s[4*c + 0] ^= (uint8_t)(rk >> 24);
        s[4*c + 1] ^= (uint8_t)(rk >> 16);
        s[4*c + 2] ^= (uint8_t)(rk >> 8);
        s[4*c + 3] ^= (uint8_t)(rk);
    }

    for (int round = 1; round <= 10; round++) {
        /* SubBytes + ShiftRows */
        uint8_t t[16];
        t[0]  = AES_SBOX[s[0]];  t[4]  = AES_SBOX[s[4]];  t[8]  = AES_SBOX[s[8]];  t[12] = AES_SBOX[s[12]];
        t[1]  = AES_SBOX[s[5]];  t[5]  = AES_SBOX[s[9]];  t[9]  = AES_SBOX[s[13]]; t[13] = AES_SBOX[s[1]];
        t[2]  = AES_SBOX[s[10]]; t[6]  = AES_SBOX[s[14]]; t[10] = AES_SBOX[s[2]];  t[14] = AES_SBOX[s[6]];
        t[3]  = AES_SBOX[s[15]]; t[7]  = AES_SBOX[s[3]];  t[11] = AES_SBOX[s[7]];  t[15] = AES_SBOX[s[11]];

        if (round < 10) {
            /* MixColumns */
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = t[4*c + 0], a1 = t[4*c + 1], a2 = t[4*c + 2], a3 = t[4*c + 3];
                uint8_t u = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                s[4*c + 0] = (uint8_t)(a0 ^ u ^ xtime((uint8_t)(a0 ^ a1)));
                s[4*c + 1] = (uint8_t)(a1 ^ u ^ xtime((uint8_t)(a1 ^ a2)));
                s[4*c + 2] = (uint8_t)(a2 ^ u ^ xtime((uint8_t)(a2 ^ a3)));
                s[4*c + 3] = (uint8_t)(a3 ^ u ^ xtime((uint8_t)(a3 ^ a0)));
            }
        } else {
            memcpy(s, t, 16u);
        }

        /* AddRoundKey */
        for (int c = 0; c < 4; c++) {
            uint32_t rk = ctx->rk[4 * round + c];
            s[4*c + 0] ^= (uint8_t)(rk >> 24);
            s[4*c + 1] ^= (uint8_t)(rk >> 16);
            s[4*c + 2] ^= (uint8_t)(rk >> 8);
            s[4*c + 3] ^= (uint8_t)(rk);
        }
    }
    memcpy(out, s, 16u);
}

static int ccm_validate_params(size_t nonce_len, size_t tag_len, size_t pt_len)
{
    if (nonce_len < 7u || nonce_len > 13u) {
        return -1;
    }
    if (tag_len < 4u || tag_len > 16u || (tag_len & 1u) != 0u) {
        return -1;
    }
    size_t L = 15u - nonce_len;
    if (L < 8u && ((uint64_t)pt_len >= (1ULL << (8u * L)))) {
        return -1;
    }
    return 0;
}

static void ccm_compute_cbc_mac(const ble_aes128_ctx_t *aes,
                                const uint8_t *nonce, size_t nonce_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *pt, size_t pt_len,
                                size_t tag_len,
                                uint8_t mac_out[16])
{
    size_t L = 15u - nonce_len;
    uint8_t blk[16];
    uint8_t x[16];

    /* B_0 */
    memset(blk, 0, 16u);
    uint8_t flags = (uint8_t)((L - 1u) | (((tag_len - 2u) / 2u) << 3) | ((aad_len > 0u) ? 0x40u : 0u));
    blk[0] = flags;
    memcpy(blk + 1, nonce, nonce_len);
    uint64_t rem_len = (uint64_t)pt_len;
    for (size_t i = 0; i < L; i++) {
        blk[15u - i] = (uint8_t)(rem_len & 0xffu);
        rem_len >>= 8;
    }
    ble_aes128_encrypt_block(aes, blk, x);

    /* AAD */
    if (aad_len > 0u) {
        size_t pos = 0u;
        memset(blk, 0, 16u);
        if (aad_len < 0xFF00u) {
            blk[0] = (uint8_t)(aad_len >> 8);
            blk[1] = (uint8_t)(aad_len & 0xffu);
            pos = 2u;
        } else {
            blk[0] = 0xFFu; blk[1] = 0xFEu;
            store_be32(blk + 2, (uint32_t)aad_len);
            pos = 6u;
        }
        size_t aad_off = 0u;
        while (aad_off < aad_len) {
            size_t take = 16u - pos;
            if (take > aad_len - aad_off) {
                take = aad_len - aad_off;
            }
            memcpy(blk + pos, aad + aad_off, take);
            aad_off += take;
            pos += take;
            if (pos == 16u || aad_off == aad_len) {
                for (size_t j = 0; j < 16u; j++) {
                    x[j] ^= blk[j];
                }
                ble_aes128_encrypt_block(aes, x, x);
                memset(blk, 0, 16u);
                pos = 0u;
            }
        }
    }

    /* Plaintext blocks */
    size_t pt_off = 0u;
    while (pt_off < pt_len) {
        memset(blk, 0, 16u);
        size_t take = pt_len - pt_off;
        if (take > 16u) {
            take = 16u;
        }
        memcpy(blk, pt + pt_off, take);
        for (size_t j = 0; j < 16u; j++) {
            x[j] ^= blk[j];
        }
        ble_aes128_encrypt_block(aes, x, x);
        pt_off += take;
    }

    memcpy(mac_out, x, 16u);
    ble_ct_zero(blk, sizeof(blk));
    ble_ct_zero(x, sizeof(x));
}

static void ccm_ctr_crypt(const ble_aes128_ctx_t *aes,
                          const uint8_t *nonce, size_t nonce_len,
                          const uint8_t *in, uint8_t *out, size_t len,
                          uint8_t s0_out[16])
{
    size_t L = 15u - nonce_len;
    uint8_t a[16];
    uint8_t s[16];

    memset(a, 0, 16u);
    a[0] = (uint8_t)(L - 1u);
    memcpy(a + 1, nonce, nonce_len);
    ble_aes128_encrypt_block(aes, a, s0_out);

    uint64_t ctr = 1u;
    size_t off = 0u;
    while (off < len) {
        uint64_t c = ctr;
        for (size_t i = 0; i < L; i++) {
            a[15u - i] = (uint8_t)(c & 0xffu);
            c >>= 8;
        }
        ble_aes128_encrypt_block(aes, a, s);
        size_t take = len - off;
        if (take > 16u) {
            take = 16u;
        }
        for (size_t j = 0; j < take; j++) {
            out[off + j] = (uint8_t)(in[off + j] ^ s[j]);
        }
        off += take;
        ctr++;
    }
    ble_ct_zero(a, sizeof(a));
    ble_ct_zero(s, sizeof(s));
}

int ble_aes128_ccm_encrypt(const uint8_t key[BLE_AES128_KEY_LEN],
                           const uint8_t *nonce, size_t nonce_len,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t *ct,
                           uint8_t *tag, size_t tag_len)
{
    if (key == NULL || nonce == NULL || tag == NULL) {
        return -1;
    }
    if (pt_len > 0u && (pt == NULL || ct == NULL)) {
        return -1;
    }
    if (aad_len > 0u && aad == NULL) {
        return -1;
    }
    if (ccm_validate_params(nonce_len, tag_len, pt_len) != 0) {
        return -1;
    }

    ble_aes128_ctx_t aes;
    uint8_t mac[16], s0[16];
    ble_aes128_init(&aes, key);
    ccm_compute_cbc_mac(&aes, nonce, nonce_len, aad, aad_len, pt, pt_len, tag_len, mac);
    ccm_ctr_crypt(&aes, nonce, nonce_len, pt, ct, pt_len, s0);
    for (size_t i = 0; i < tag_len; i++) {
        tag[i] = (uint8_t)(mac[i] ^ s0[i]);
    }
    ble_ct_zero(&aes, sizeof(aes));
    ble_ct_zero(mac, sizeof(mac));
    ble_ct_zero(s0, sizeof(s0));
    return 0;
}

int ble_aes128_ccm_decrypt(const uint8_t key[BLE_AES128_KEY_LEN],
                           const uint8_t *nonce, size_t nonce_len,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t *tag, size_t tag_len,
                           uint8_t *pt)
{
    if (key == NULL || nonce == NULL || tag == NULL) {
        return -1;
    }
    if (ct_len > 0u && (ct == NULL || pt == NULL)) {
        return -1;
    }
    if (aad_len > 0u && aad == NULL) {
        return -1;
    }
    if (ccm_validate_params(nonce_len, tag_len, ct_len) != 0) {
        return -1;
    }

    ble_aes128_ctx_t aes;
    uint8_t mac[16], s0[16], expected_tag[16];
    ble_aes128_init(&aes, key);
    ccm_ctr_crypt(&aes, nonce, nonce_len, ct, pt, ct_len, s0);
    ccm_compute_cbc_mac(&aes, nonce, nonce_len, aad, aad_len, pt, ct_len, tag_len, mac);
    for (size_t i = 0; i < tag_len; i++) {
        expected_tag[i] = (uint8_t)(mac[i] ^ s0[i]);
    }
    int mismatch = ble_ct_memcmp(expected_tag, tag, tag_len);
    ble_ct_zero(&aes, sizeof(aes));
    ble_ct_zero(mac, sizeof(mac));
    ble_ct_zero(s0, sizeof(s0));
    ble_ct_zero(expected_tag, sizeof(expected_tag));
    if (mismatch != 0) {
        if (pt != NULL && ct_len > 0u) {
            ble_ct_zero(pt, ct_len);
        }
        return -1;
    }
    return 0;
}

/* =========================================================================
 * X25519 (RFC 7748) - Constant-time Montgomery ladder in pure C99
 * ========================================================================= */
typedef int64_t fe25519[16];

static void fe_set0(fe25519 o)
{
    for (int i = 0; i < 16; i++) o[i] = 0;
}

static void fe_set1(fe25519 o)
{
    fe_set0(o);
    o[0] = 1;
}

static void fe_unpack(fe25519 o, const uint8_t n[32])
{
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2*i] + ((int64_t)n[2*i + 1] << 8);
    }
    o[15] &= 0x7fff; /* RFC 7748: clear MSB of u-coordinate */
}

static void fe_carry(fe25519 o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536LL;
    }
}

static void fe_cswap(fe25519 p, fe25519 q, int64_t b)
{
    int64_t mask = ~(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void fe_add(fe25519 o, const fe25519 a, const fe25519 b)
{
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void fe_sub(fe25519 o, const fe25519 a, const fe25519 b)
{
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void fe_mul(fe25519 o, const fe25519 a, const fe25519 b)
{
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; i++) o[i] = t[i];
    fe_carry(o);
    fe_carry(o);
}

static void fe_sq(fe25519 o, const fe25519 a)
{
    fe_mul(o, a, a);
}

static void fe_inv(fe25519 o, const fe25519 i)
{
    fe25519 c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        fe_sq(c, c);
        if (a != 2 && a != 4) {
            fe_mul(c, c, i);
        }
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}

static void fe_pack(uint8_t o[32], const fe25519 n)
{
    fe25519 m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i]     = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
    }
}

static const fe25519 FE_121665 = { 0xdb41, 1, 0,0,0,0,0,0,0,0,0,0,0,0,0,0 };

int ble_x25519(uint8_t out[BLE_X25519_KEY_LEN],
               const uint8_t scalar[BLE_X25519_KEY_LEN],
               const uint8_t u_coord[BLE_X25519_KEY_LEN])
{
    uint8_t z[32];
    memcpy(z, scalar, 32u);
    z[0]  &= 248u;
    z[31] &= 127u;
    z[31] |= 64u;

    fe25519 x, a, b, c, d, e, f;
    fe_unpack(x, u_coord);
    fe_set1(a);
    fe_set0(b);
    for (int i = 0; i < 16; i++) b[i] = x[i];
    fe_set0(c);
    fe_set1(d);

    for (int i = 254; i >= 0; i--) {
        int64_t r = (z[i >> 3] >> (i & 7)) & 1;
        fe_cswap(a, b, r);
        fe_cswap(c, d, r);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_add(c, b, d);
        fe_sub(b, b, d);
        fe_sq(d, e);
        fe_sq(f, a);
        fe_mul(a, c, a);
        fe_mul(c, b, e);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_sq(b, a);
        fe_sub(c, d, f);
        fe_mul(a, c, FE_121665);
        fe_add(a, a, d);
        fe_mul(c, c, a);
        fe_mul(a, d, f);
        fe_mul(d, b, x);
        fe_sq(b, e);
        fe_cswap(a, b, r);
        fe_cswap(c, d, r);
    }

    fe_inv(c, c);
    fe_mul(a, a, c);
    fe_pack(out, a);

    ble_ct_zero(z, sizeof(z));

    /* Reject all-zero low-order shared secret */
    volatile uint8_t nz = 0u;
    for (size_t i = 0; i < 32u; i++) {
        nz |= out[i];
    }
    return (nz == 0u) ? -1 : 0;
}

int ble_x25519_public_key(uint8_t pub[BLE_X25519_KEY_LEN],
                          const uint8_t priv[BLE_X25519_KEY_LEN])
{
    uint8_t basepoint[32];
    memset(basepoint, 0, sizeof(basepoint));
    basepoint[0] = 9u;
    return ble_x25519(pub, priv, basepoint);
}

/* =========================================================================
 * Deterministic SHA-256 CTR DRBG (for reproducible tests & simulations)
 * ========================================================================= */
void ble_drbg_seed(ble_drbg_t *drbg, const uint8_t seed[32])
{
    memcpy(drbg->key, seed, 32u);
    drbg->counter = 1u;
}

void ble_drbg_bytes(ble_drbg_t *drbg, uint8_t *out, size_t len)
{
    uint8_t ctr_buf[8];
    uint8_t blk[32];
    size_t off = 0u;
    while (off < len) {
        uint64_t c = drbg->counter++;
        for (int i = 0; i < 8; i++) {
            ctr_buf[7 - i] = (uint8_t)(c & 0xffu);
            c >>= 8;
        }
        ble_hmac_sha256(drbg->key, 32u, ctr_buf, 8u, blk);
        size_t take = len - off;
        if (take > 32u) take = 32u;
        memcpy(out + off, blk, take);
        off += take;
    }
    ble_ct_zero(blk, sizeof(blk));
}
