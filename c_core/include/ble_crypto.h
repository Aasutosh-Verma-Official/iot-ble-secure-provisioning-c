#ifndef BLE_CRYPTO_H
#define BLE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BLE_SHA256_DIGEST_LEN  32u
#define BLE_SHA256_BLOCK_LEN   64u
#define BLE_AES128_KEY_LEN     16u
#define BLE_AES128_BLOCK_LEN   16u
#define BLE_X25519_KEY_LEN     32u

/* Constant-time helpers */
int ble_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);
void ble_ct_zero(void *ptr, size_t len);

/* SHA-256 (FIPS 180-4) */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[BLE_SHA256_BLOCK_LEN];
    size_t   buf_len;
} ble_sha256_ctx_t;

void ble_sha256_init(ble_sha256_ctx_t *ctx);
void ble_sha256_update(ble_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void ble_sha256_final(ble_sha256_ctx_t *ctx, uint8_t digest[BLE_SHA256_DIGEST_LEN]);
void ble_sha256(const uint8_t *data, size_t len, uint8_t digest[BLE_SHA256_DIGEST_LEN]);

/* HMAC-SHA256 (RFC 4231) */
void ble_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len,
                     uint8_t out[BLE_SHA256_DIGEST_LEN]);

/* HKDF-SHA256 (RFC 5869) */
void ble_hkdf_extract(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len,
                      uint8_t prk[BLE_SHA256_DIGEST_LEN]);
int ble_hkdf_expand(const uint8_t prk[BLE_SHA256_DIGEST_LEN],
                    const uint8_t *info, size_t info_len,
                    uint8_t *okm, size_t okm_len);
int ble_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                    const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *okm, size_t okm_len);

/* Iterated HMAC-based setup-code KDF (PBKDF2-HMAC-SHA256 single block) */
void ble_pbkdf2_hmac_sha256(const uint8_t *password, size_t password_len,
                            const uint8_t *salt, size_t salt_len,
                            uint32_t iterations,
                            uint8_t out[BLE_SHA256_DIGEST_LEN]);

/* AES-128 & AES-128-CCM (FIPS 197, NIST SP 800-38C, RFC 3610) */
typedef struct {
    uint32_t rk[44];
} ble_aes128_ctx_t;

void ble_aes128_init(ble_aes128_ctx_t *ctx, const uint8_t key[BLE_AES128_KEY_LEN]);
void ble_aes128_encrypt_block(const ble_aes128_ctx_t *ctx,
                              const uint8_t in[BLE_AES128_BLOCK_LEN],
                              uint8_t out[BLE_AES128_BLOCK_LEN]);

int ble_aes128_ccm_encrypt(const uint8_t key[BLE_AES128_KEY_LEN],
                           const uint8_t *nonce, size_t nonce_len,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t *ct,
                           uint8_t *tag, size_t tag_len);

int ble_aes128_ccm_decrypt(const uint8_t key[BLE_AES128_KEY_LEN],
                           const uint8_t *nonce, size_t nonce_len,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t *tag, size_t tag_len,
                           uint8_t *pt);

/* X25519 (RFC 7748) */
int ble_x25519(uint8_t out[BLE_X25519_KEY_LEN],
               const uint8_t scalar[BLE_X25519_KEY_LEN],
               const uint8_t u_coord[BLE_X25519_KEY_LEN]);
int ble_x25519_public_key(uint8_t pub[BLE_X25519_KEY_LEN],
                          const uint8_t priv[BLE_X25519_KEY_LEN]);

/* Deterministic ChaCha-free SHA-256 CTR DRBG for reproducible simulations */
typedef struct {
    uint8_t  key[32];
    uint64_t counter;
} ble_drbg_t;

void ble_drbg_seed(ble_drbg_t *drbg, const uint8_t seed[32]);
void ble_drbg_bytes(ble_drbg_t *drbg, uint8_t *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* BLE_CRYPTO_H */
