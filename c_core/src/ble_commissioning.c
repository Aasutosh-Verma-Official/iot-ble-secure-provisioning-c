#include "ble_commissioning.h"
#include <string.h>

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)(v >> 8);
}

static uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
    }
}

static uint64_t get_le64(const uint8_t *p)
{
    uint64_t v = 0u;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i] << (8 * i));
    }
    return v;
}

static void serialize_dac_body(const ble_dac_t *dac, uint8_t out[44])
{
    put_le16(out + 0, dac->vendor_id);
    put_le16(out + 2, dac->product_id);
    put_le64(out + 4, dac->device_id);
    memcpy(out + 12, dac->att_pub, 32u);
}

void ble_paa_sign_dac(const uint8_t paa_root_key[32], ble_dac_t *dac)
{
    uint8_t body[44];
    serialize_dac_body(dac, body);
    ble_hmac_sha256(paa_root_key, 32u, body, sizeof(body), dac->paa_mac);
}

int ble_paa_verify_dac(const uint8_t paa_root_key[32], const ble_dac_t *dac)
{
    uint8_t body[44];
    uint8_t expected[32];
    serialize_dac_body(dac, body);
    ble_hmac_sha256(paa_root_key, 32u, body, sizeof(body), expected);
    int mismatch = ble_ct_memcmp(expected, dac->paa_mac, 32u);
    ble_ct_zero(expected, sizeof(expected));
    return (mismatch == 0) ? BLE_OK : BLE_ERR_CERT_INVALID;
}

uint64_t ble_comm_backoff_ms(uint32_t failed_attempts)
{
    if (failed_attempts < 3u) return 0u;
    if (failed_attempts == 3u) return 5000u;
    if (failed_attempts == 4u) return 15000u;
    if (failed_attempts == 5u) return 60000u;
    if (failed_attempts == 6u) return 300000u;
    if (failed_attempts == 7u) return 900000u;
    return 3600000u; /* Hard lockout: 1 hour per attempt */
}

static void persist_lockout(ble_comm_device_t *dev)
{
    if (dev->storage == NULL) return;
    uint8_t buf[12];
    put_le32(buf, dev->failed_attempts);
    put_le64(buf + 4, dev->lockout_until_ms);
    (void)ble_storage_write(dev->storage, BLE_SLOT_LOCKOUT_STATE, buf, sizeof(buf));
}

static int validate_setup_code(const char code[BLE_SETUP_CODE_LEN])
{
    if (code == NULL) return -1;
    for (size_t i = 0; i < BLE_SETUP_CODE_LEN; i++) {
        if (code[i] < '0' || code[i] > '9') {
            return -1;
        }
    }
    return 0;
}

int ble_comm_device_init(ble_comm_device_t *dev,
                         ble_secure_storage_t *storage,
                         uint16_t vendor_id, uint16_t product_id, uint64_t device_id,
                         const uint8_t paa_root_key[32],
                         const char setup_code[BLE_SETUP_CODE_LEN],
                         const uint8_t seed[32])
{
    if (dev == NULL || storage == NULL || paa_root_key == NULL || seed == NULL) {
        return BLE_ERR_INVALID_ARG;
    }
    if (validate_setup_code(setup_code) != 0) {
        return BLE_ERR_INVALID_ARG;
    }

    memset(dev, 0, sizeof(*dev));
    dev->storage = storage;
    dev->state = BLE_STATE_UNPROVISIONED;
    ble_drbg_seed(&dev->drbg, seed);

    /* Generate factory device attestation keypair and sign DAC */
    ble_drbg_bytes(&dev->drbg, dev->att_priv, BLE_X25519_KEY_LEN);
    if (ble_x25519_public_key(dev->dac.att_pub, dev->att_priv) != 0) {
        return BLE_ERR_CRYPTO;
    }
    dev->dac.vendor_id = vendor_id;
    dev->dac.product_id = product_id;
    dev->dac.device_id = device_id;
    ble_paa_sign_dac(paa_root_key, &dev->dac);

    /* Derive setup-code verifier w = PBKDF2-HMAC-SHA256(setup_code, salt, 1000) */
    ble_drbg_bytes(&dev->drbg, dev->setup_salt, BLE_SALT_LEN);
    ble_pbkdf2_hmac_sha256((const uint8_t *)setup_code, BLE_SETUP_CODE_LEN,
                           dev->setup_salt, BLE_SALT_LEN,
                           BLE_PAKE_KDF_ITERS, dev->setup_verifier);

    /* Record factory device metadata in simulated flash */
    uint8_t meta[12];
    put_le16(meta + 0, vendor_id);
    put_le16(meta + 2, product_id);
    put_le64(meta + 4, device_id);
    (void)ble_storage_write(dev->storage, BLE_SLOT_DEVICE_META, meta, sizeof(meta));

    return BLE_OK;
}

void ble_comm_phone_init(ble_comm_phone_t *phone,
                         const uint8_t paa_root_key[32],
                         const uint8_t seed[32])
{
    if (phone == NULL) return;
    memset(phone, 0, sizeof(*phone));
    memcpy(phone->paa_root_key, paa_root_key, 32u);
    ble_drbg_seed(&phone->drbg, seed);
}

/* =========================================================================
 * Step 1: Device Attestation
 * ATT_REQ:  [type(1) | att_nonce(16) | phone_att_ephem_pub(32)] = 49 bytes
 * ATT_RESP: [type(1) | dac_body(44) | paa_mac(32) | att_proof(32)] = 109 bytes
 * ========================================================================= */
int ble_comm_phone_build_att_req(ble_comm_phone_t *phone, uint8_t *out, size_t max_len, size_t *out_len)
{
    if (phone == NULL || out == NULL || out_len == NULL || max_len < 49u) {
        return BLE_ERR_INVALID_ARG;
    }
    ble_drbg_bytes(&phone->drbg, phone->att_nonce, BLE_NONCE_16_LEN);
    ble_drbg_bytes(&phone->drbg, phone->att_ephem_priv, BLE_X25519_KEY_LEN);
    if (ble_x25519_public_key(phone->att_ephem_pub, phone->att_ephem_priv) != 0) {
        return BLE_ERR_CRYPTO;
    }
    out[0] = BLE_MSG_ATT_REQ;
    memcpy(out + 1, phone->att_nonce, BLE_NONCE_16_LEN);
    memcpy(out + 17, phone->att_ephem_pub, BLE_X25519_KEY_LEN);
    *out_len = 49u;
    return BLE_OK;
}

int ble_comm_device_handle_att_req(ble_comm_device_t *dev, const uint8_t *in, size_t in_len,
                                   uint8_t *out, size_t max_len, size_t *out_len)
{
    if (dev == NULL || in == NULL || out == NULL || out_len == NULL) {
        return BLE_ERR_INVALID_ARG;
    }
    if (dev->state == BLE_STATE_LOCKED_OUT) {
        return BLE_ERR_LOCKED_OUT;
    }
    if (dev->state != BLE_STATE_UNPROVISIONED && dev->state != BLE_STATE_COMMISSIONING) {
        return BLE_ERR_BAD_STATE;
    }
    if (in_len != 49u || in[0] != BLE_MSG_ATT_REQ || max_len < 109u) {
        return BLE_ERR_BAD_FORMAT;
    }

    const uint8_t *att_nonce = in + 1;
    const uint8_t *phone_pub = in + 17;

    uint8_t dh[32];
    if (ble_x25519(dh, dev->att_priv, phone_pub) != 0) {
        return BLE_ERR_CRYPTO;
    }

    uint8_t dac_body[44];
    serialize_dac_body(&dev->dac, dac_body);

    uint8_t proof_input[9u + 16u + 44u];
    memcpy(proof_input, "ATT-PROOF", 9u);
    memcpy(proof_input + 9, att_nonce, 16u);
    memcpy(proof_input + 25, dac_body, 44u);

    uint8_t att_proof[32];
    ble_hmac_sha256(dh, 32u, proof_input, sizeof(proof_input), att_proof);
    ble_ct_zero(dh, sizeof(dh));

    out[0] = BLE_MSG_ATT_RESP;
    memcpy(out + 1, dac_body, 44u);
    memcpy(out + 45, dev->dac.paa_mac, 32u);
    memcpy(out + 77, att_proof, 32u);
    *out_len = 109u;
    dev->state = BLE_STATE_COMMISSIONING;
    return BLE_OK;
}

int ble_comm_phone_verify_att_resp(ble_comm_phone_t *phone, const uint8_t *in, size_t in_len)
{
    if (phone == NULL || in == NULL) return BLE_ERR_INVALID_ARG;
    if (in_len != 109u || in[0] != BLE_MSG_ATT_RESP) return BLE_ERR_BAD_FORMAT;

    ble_dac_t dac;
    dac.vendor_id = get_le16(in + 1);
    dac.product_id = get_le16(in + 3);
    dac.device_id = get_le64(in + 5);
    memcpy(dac.att_pub, in + 13, 32u);
    memcpy(dac.paa_mac, in + 45, 32u);

    if (ble_paa_verify_dac(phone->paa_root_key, &dac) != BLE_OK) {
        return BLE_ERR_CERT_INVALID;
    }

    uint8_t dh[32];
    if (ble_x25519(dh, phone->att_ephem_priv, dac.att_pub) != 0) {
        return BLE_ERR_CRYPTO;
    }

    uint8_t proof_input[9u + 16u + 44u];
    memcpy(proof_input, "ATT-PROOF", 9u);
    memcpy(proof_input + 9, phone->att_nonce, 16u);
    memcpy(proof_input + 25, in + 1, 44u);

    uint8_t expected_proof[32];
    ble_hmac_sha256(dh, 32u, proof_input, sizeof(proof_input), expected_proof);
    ble_ct_zero(dh, sizeof(dh));

    int mismatch = ble_ct_memcmp(expected_proof, in + 77, 32u);
    ble_ct_zero(expected_proof, sizeof(expected_proof));
    if (mismatch != 0) {
        return BLE_ERR_AUTH_FAILED;
    }

    phone->verified_dac = dac;
    phone->dac_verified = 1u;
    return BLE_OK;
}

/* =========================================================================
 * Step 2: Setup-code PAKE (PASE-like) + HKDF Session Keys
 * PAKE_1: [type(1) | phone_ephem_pub(32)] = 33 bytes
 * PAKE_2: [type(1) | dev_ephem_pub(32) | setup_salt(16)] = 49 bytes
 * PAKE_3: [type(1) | cP(32)] = 33 bytes
 * PAKE_4: [type(1) | cD(32)] = 33 bytes
 * ========================================================================= */
static void compute_pake_transcript(uint64_t device_id,
                                    const uint8_t salt[16],
                                    const uint8_t phone_pub[32],
                                    const uint8_t dev_pub[32],
                                    uint8_t out[32])
{
    uint8_t id_le[8];
    put_le64(id_le, device_id);
    ble_sha256_ctx_t ctx;
    ble_sha256_init(&ctx);
    ble_sha256_update(&ctx, (const uint8_t *)"BLE-PAKE-v1", 11u);
    ble_sha256_update(&ctx, id_le, 8u);
    ble_sha256_update(&ctx, salt, 16u);
    ble_sha256_update(&ctx, phone_pub, 32u);
    ble_sha256_update(&ctx, dev_pub, 32u);
    ble_sha256_final(&ctx, out);
}

static void derive_pake_keys(const uint8_t verifier[32],
                             const uint8_t dh[32],
                             const uint8_t transcript[32],
                             uint8_t confirm_key[32],
                             uint8_t c2d_key[16],
                             uint8_t d2c_key[16])
{
    uint8_t ikm[64];
    memcpy(ikm, dh, 32u);
    memcpy(ikm + 32, transcript, 32u);

    uint8_t prk[32];
    ble_hkdf_extract(verifier, 32u, ikm, sizeof(ikm), prk);

    uint8_t okm[64];
    (void)ble_hkdf_expand(prk, (const uint8_t *)"BLE-COMM-KEYS-v1", 16u, okm, sizeof(okm));
    memcpy(confirm_key, okm + 0, 32u);
    memcpy(c2d_key,     okm + 32, 16u);
    memcpy(d2c_key,     okm + 48, 16u);

    ble_ct_zero(ikm, sizeof(ikm));
    ble_ct_zero(prk, sizeof(prk));
    ble_ct_zero(okm, sizeof(okm));
}

int ble_comm_phone_build_pake1(ble_comm_phone_t *phone, uint8_t *out, size_t max_len, size_t *out_len)
{
    if (phone == NULL || out == NULL || out_len == NULL || max_len < 33u) {
        return BLE_ERR_INVALID_ARG;
    }
    if (!phone->dac_verified) {
        return BLE_ERR_BAD_STATE;
    }
    ble_drbg_bytes(&phone->drbg, phone->phone_ephem_priv, BLE_X25519_KEY_LEN);
    if (ble_x25519_public_key(phone->phone_ephem_pub, phone->phone_ephem_priv) != 0) {
        return BLE_ERR_CRYPTO;
    }
    out[0] = BLE_MSG_PAKE_1;
    memcpy(out + 1, phone->phone_ephem_pub, 32u);
    *out_len = 33u;
    return BLE_OK;
}

int ble_comm_device_handle_pake1(ble_comm_device_t *dev, uint64_t now_ms,
                                 const uint8_t *in, size_t in_len,
                                 uint8_t *out, size_t max_len, size_t *out_len)
{
    if (dev == NULL || in == NULL || out == NULL || out_len == NULL) {
        return BLE_ERR_INVALID_ARG;
    }
    if (dev->state == BLE_STATE_LOCKED_OUT) {
        if (now_ms < dev->lockout_until_ms) {
            return BLE_ERR_LOCKED_OUT;
        }
        /* Lockout window elapsed; allow one attempt before re-locking on failure */
        dev->state = BLE_STATE_COMMISSIONING;
    }
    if (now_ms < dev->lockout_until_ms) {
        return BLE_ERR_RATE_LIMITED;
    }
    if (dev->state != BLE_STATE_UNPROVISIONED && dev->state != BLE_STATE_COMMISSIONING) {
        return BLE_ERR_BAD_STATE;
    }
    if (in_len != 33u || in[0] != BLE_MSG_PAKE_1 || max_len < 49u) {
        return BLE_ERR_BAD_FORMAT;
    }

    memcpy(dev->phone_ephem_pub, in + 1, 32u);
    ble_drbg_bytes(&dev->drbg, dev->dev_ephem_priv, BLE_X25519_KEY_LEN);
    if (ble_x25519_public_key(dev->dev_ephem_pub, dev->dev_ephem_priv) != 0) {
        return BLE_ERR_CRYPTO;
    }

    uint8_t dh[32];
    if (ble_x25519(dh, dev->dev_ephem_priv, dev->phone_ephem_pub) != 0) {
        return BLE_ERR_CRYPTO;
    }

    compute_pake_transcript(dev->dac.device_id, dev->setup_salt,
                            dev->phone_ephem_pub, dev->dev_ephem_pub,
                            dev->transcript);
    derive_pake_keys(dev->setup_verifier, dh, dev->transcript,
                     dev->confirm_key, dev->comm_c2d_key, dev->comm_d2c_key);
    ble_ct_zero(dh, sizeof(dh));

    dev->pake_active = 1u;
    dev->pake_verified = 0u;
    dev->state = BLE_STATE_COMMISSIONING;

    out[0] = BLE_MSG_PAKE_2;
    memcpy(out + 1, dev->dev_ephem_pub, 32u);
    memcpy(out + 33, dev->setup_salt, BLE_SALT_LEN);
    *out_len = 49u;
    return BLE_OK;
}

int ble_comm_phone_handle_pake2(ble_comm_phone_t *phone,
                                const char setup_code[BLE_SETUP_CODE_LEN],
                                const uint8_t *in, size_t in_len,
                                uint8_t *out, size_t max_len, size_t *out_len)
{
    if (phone == NULL || in == NULL || out == NULL || out_len == NULL) {
        return BLE_ERR_INVALID_ARG;
    }
    if (validate_setup_code(setup_code) != 0) {
        return BLE_ERR_INVALID_ARG;
    }
    if (in_len != 49u || in[0] != BLE_MSG_PAKE_2 || max_len < 33u) {
        return BLE_ERR_BAD_FORMAT;
    }

    memcpy(phone->dev_ephem_pub, in + 1, 32u);
    memcpy(phone->setup_salt, in + 33, BLE_SALT_LEN);

    uint8_t verifier[32];
    ble_pbkdf2_hmac_sha256((const uint8_t *)setup_code, BLE_SETUP_CODE_LEN,
                           phone->setup_salt, BLE_SALT_LEN,
                           BLE_PAKE_KDF_ITERS, verifier);

    uint8_t dh[32];
    if (ble_x25519(dh, phone->phone_ephem_priv, phone->dev_ephem_pub) != 0) {
        ble_ct_zero(verifier, sizeof(verifier));
        return BLE_ERR_CRYPTO;
    }

    compute_pake_transcript(phone->verified_dac.device_id, phone->setup_salt,
                            phone->phone_ephem_pub, phone->dev_ephem_pub,
                            phone->transcript);
    derive_pake_keys(verifier, dh, phone->transcript,
                     phone->confirm_key, phone->comm_c2d_key, phone->comm_d2c_key);
    ble_ct_zero(verifier, sizeof(verifier));
    ble_ct_zero(dh, sizeof(dh));

    uint8_t c_in[5u + 32u];
    memcpy(c_in, "PHONE", 5u);
    memcpy(c_in + 5, phone->transcript, 32u);
    out[0] = BLE_MSG_PAKE_3;
    ble_hmac_sha256(phone->confirm_key, 32u, c_in, sizeof(c_in), out + 1);
    *out_len = 33u;
    return BLE_OK;
}

int ble_comm_device_handle_pake3(ble_comm_device_t *dev, uint64_t now_ms,
                                 const uint8_t *in, size_t in_len,
                                 uint8_t *out, size_t max_len, size_t *out_len)
{
    if (dev == NULL || in == NULL || out == NULL || out_len == NULL) {
        return BLE_ERR_INVALID_ARG;
    }
    if (!dev->pake_active) {
        return BLE_ERR_BAD_STATE;
    }
    if (in_len != 33u || in[0] != BLE_MSG_PAKE_3 || max_len < 33u) {
        return BLE_ERR_BAD_FORMAT;
    }

    uint8_t c_in[5u + 32u];
    memcpy(c_in, "PHONE", 5u);
    memcpy(c_in + 5, dev->transcript, 32u);
    uint8_t expected_cP[32];
    ble_hmac_sha256(dev->confirm_key, 32u, c_in, sizeof(c_in), expected_cP);

    int mismatch = ble_ct_memcmp(expected_cP, in + 1, 32u);
    ble_ct_zero(expected_cP, sizeof(expected_cP));

    if (mismatch != 0) {
        dev->pake_active = 0u;
        dev->pake_verified = 0u;
        ble_ct_zero(dev->dev_ephem_priv, sizeof(dev->dev_ephem_priv));
        ble_ct_zero(dev->confirm_key, sizeof(dev->confirm_key));
        ble_ct_zero(dev->comm_c2d_key, sizeof(dev->comm_c2d_key));
        ble_ct_zero(dev->comm_d2c_key, sizeof(dev->comm_d2c_key));

        dev->failed_attempts++;
        uint64_t delay = ble_comm_backoff_ms(dev->failed_attempts);
        dev->lockout_until_ms = now_ms + delay;
        if (dev->failed_attempts >= BLE_LOCKOUT_THRESHOLD) {
            dev->state = BLE_STATE_LOCKED_OUT;
        }
        persist_lockout(dev);
        return (dev->state == BLE_STATE_LOCKED_OUT) ? BLE_ERR_LOCKED_OUT : BLE_ERR_AUTH_FAILED;
    }

    /* Setup code verified! Reset failed attempts and send cD */
    dev->failed_attempts = 0u;
    dev->lockout_until_ms = 0u;
    dev->pake_verified = 1u;
    dev->comm_tx_ctr = 1u;
    dev->comm_rx_ctr = 1u;
    dev->wifi_received = 0u;

    uint8_t d_in[6u + 32u];
    memcpy(d_in, "DEVICE", 6u);
    memcpy(d_in + 6, dev->transcript, 32u);
    out[0] = BLE_MSG_PAKE_4;
    ble_hmac_sha256(dev->confirm_key, 32u, d_in, sizeof(d_in), out + 1);
    *out_len = 33u;
    return BLE_OK;
}

int ble_comm_phone_verify_pake4(ble_comm_phone_t *phone, const uint8_t *in, size_t in_len)
{
    if (phone == NULL || in == NULL) return BLE_ERR_INVALID_ARG;
    if (in_len != 33u || in[0] != BLE_MSG_PAKE_4) return BLE_ERR_BAD_FORMAT;

    uint8_t d_in[6u + 32u];
    memcpy(d_in, "DEVICE", 6u);
    memcpy(d_in + 6, phone->transcript, 32u);
    uint8_t expected_cD[32];
    ble_hmac_sha256(phone->confirm_key, 32u, d_in, sizeof(d_in), expected_cD);

    int mismatch = ble_ct_memcmp(expected_cD, in + 1, 32u);
    ble_ct_zero(expected_cD, sizeof(expected_cD));
    if (mismatch != 0) {
        return BLE_ERR_AUTH_FAILED;
    }
    phone->comm_tx_ctr = 1u;
    phone->comm_rx_ctr = 1u;
    return BLE_OK;
}

/* =========================================================================
 * Helper: Commissioning AES-128-CCM framing
 * Wire format: [type(1) | ctr(4) | pt_len(1) | ciphertext(pt_len) | tag(16)]
 * ========================================================================= */
static void make_comm_nonce(uint8_t dir, uint32_t ctr, uint8_t nonce[BLE_CCM_NONCE_LEN])
{
    memset(nonce, 0, BLE_CCM_NONCE_LEN);
    nonce[0] = 0xC0u;
    nonce[1] = dir;
    put_le32(nonce + 9, ctr);
}

static int wrap_comm_msg(uint8_t msg_type, uint8_t dir, uint32_t *ctr,
                         const uint8_t key[16],
                         const uint8_t *pt, size_t pt_len,
                         uint8_t *out, size_t max_len, size_t *out_len)
{
    size_t total = 6u + pt_len + BLE_CCM_TAG_LEN;
    if (pt_len > 128u || max_len < total) return BLE_ERR_INVALID_ARG;
    uint32_t c = (*ctr)++;
    out[0] = msg_type;
    put_le32(out + 1, c);
    out[5] = (uint8_t)pt_len;

    uint8_t nonce[BLE_CCM_NONCE_LEN];
    make_comm_nonce(dir, c, nonce);
    if (ble_aes128_ccm_encrypt(key, nonce, sizeof(nonce), out, 6u,
                               pt, pt_len, out + 6, out + 6 + pt_len, BLE_CCM_TAG_LEN) != 0) {
        return BLE_ERR_CRYPTO;
    }
    *out_len = total;
    return BLE_OK;
}

static int unwrap_comm_msg(uint8_t expected_type, uint8_t dir, uint32_t *expected_ctr,
                           const uint8_t key[16],
                           const uint8_t *in, size_t in_len,
                           uint8_t *pt_out, size_t max_pt, size_t *pt_len_out)
{
    if (in_len < 6u + BLE_CCM_TAG_LEN || in[0] != expected_type) {
        return BLE_ERR_BAD_FORMAT;
    }
    uint32_t ctr = get_le32(in + 1);
    uint8_t pt_len = in[5];
    if (ctr != *expected_ctr) {
        return BLE_ERR_AUTH_FAILED;
    }
    if (in_len != 6u + (size_t)pt_len + BLE_CCM_TAG_LEN || pt_len > max_pt) {
        return BLE_ERR_BAD_FORMAT;
    }
    uint8_t nonce[BLE_CCM_NONCE_LEN];
    make_comm_nonce(dir, ctr, nonce);
    if (ble_aes128_ccm_decrypt(key, nonce, sizeof(nonce), in, 6u,
                               in + 6, pt_len, in + 6 + pt_len, BLE_CCM_TAG_LEN, pt_out) != 0) {
        return BLE_ERR_AUTH_FAILED;
    }
    (*expected_ctr)++;
    *pt_len_out = pt_len;
    return BLE_OK;
}

/* =========================================================================
 * Step 3: Encrypted Wi-Fi Credential Delivery
 * ========================================================================= */
int ble_comm_phone_build_wifi_cred(ble_comm_phone_t *phone,
                                   const char *ssid, const char *psk,
                                   uint8_t *out, size_t max_len, size_t *out_len)
{
    if (phone == NULL || ssid == NULL || psk == NULL || out == NULL || out_len == NULL) {
        return BLE_ERR_INVALID_ARG;
    }
    size_t sl = strlen(ssid);
    size_t pl = strlen(psk);
    if (sl == 0u || sl > BLE_WIFI_SSID_MAX || pl < 8u || pl > BLE_WIFI_PSK_MAX) {
        return BLE_ERR_INVALID_ARG;
    }
    uint8_t pt[2u + BLE_WIFI_SSID_MAX + BLE_WIFI_PSK_MAX];
    pt[0] = (uint8_t)sl;
    pt[1] = (uint8_t)pl;
    memcpy(pt + 2, ssid, sl);
    memcpy(pt + 2 + sl, psk, pl);

    int rc = wrap_comm_msg(BLE_MSG_WIFI_CRED, 0x01u, &phone->comm_tx_ctr,
                           phone->comm_c2d_key, pt, 2u + sl + pl, out, max_len, out_len);
    ble_ct_zero(pt, sizeof(pt));
    return rc;
}

int ble_comm_device_handle_wifi_cred(ble_comm_device_t *dev,
                                     const uint8_t *in, size_t in_len,
                                     uint8_t *out, size_t max_len, size_t *out_len)
{
    if (dev == NULL || in == NULL || out == NULL || out_len == NULL) {
        return BLE_ERR_INVALID_ARG;
    }
    if (!dev->pake_verified || dev->state != BLE_STATE_COMMISSIONING) {
        return BLE_ERR_BAD_STATE;
    }
    uint8_t pt[128];
    size_t pt_len = 0u;
    int rc = unwrap_comm_msg(BLE_MSG_WIFI_CRED, 0x01u, &dev->comm_rx_ctr,
                             dev->comm_c2d_key, in, in_len, pt, sizeof(pt), &pt_len);
    if (rc != BLE_OK) return rc;

    if (pt_len < 2u) {
        ble_ct_zero(pt, sizeof(pt));
        return BLE_ERR_BAD_FORMAT;
    }
    uint8_t sl = pt[0];
    uint8_t pl = pt[1];
    if (sl == 0u || sl > BLE_WIFI_SSID_MAX || pl < 8u || pl > BLE_WIFI_PSK_MAX ||
        pt_len != 2u + (size_t)sl + (size_t)pl) {
        ble_ct_zero(pt, sizeof(pt));
        return BLE_ERR_BAD_FORMAT;
    }

    memset(&dev->wifi, 0, sizeof(dev->wifi));
    dev->wifi.ssid_len = sl;
    dev->wifi.psk_len = pl;
    memcpy(dev->wifi.ssid, pt + 2, sl);
    memcpy(dev->wifi.psk, pt + 2 + sl, pl);
    dev->wifi_received = 1u;

    if (ble_storage_write(dev->storage, BLE_SLOT_WIFI_CREDS, pt, pt_len) != 0) {
        ble_ct_zero(pt, sizeof(pt));
        return BLE_ERR_STORAGE;
    }
    ble_ct_zero(pt, sizeof(pt));

    uint8_t ack[2] = { 0x01u, sl };
    return wrap_comm_msg(BLE_MSG_WIFI_ACK, 0x02u, &dev->comm_tx_ctr,
                         dev->comm_d2c_key, ack, sizeof(ack), out, max_len, out_len);
}

int ble_comm_phone_verify_wifi_ack(ble_comm_phone_t *phone, const uint8_t *in, size_t in_len)
{
    if (phone == NULL || in == NULL) return BLE_ERR_INVALID_ARG;
    uint8_t pt[16];
    size_t pt_len = 0u;
    int rc = unwrap_comm_msg(BLE_MSG_WIFI_ACK, 0x02u, &phone->comm_rx_ctr,
                             phone->comm_d2c_key, in, in_len, pt, sizeof(pt), &pt_len);
    if (rc != BLE_OK) return rc;
    return (pt_len == 2u && pt[0] == 0x01u) ? BLE_OK : BLE_ERR_BAD_FORMAT;
}

/* =========================================================================
 * Step 4: Operational Credential Installation + Local Control Key Derivation
 * ========================================================================= */
static void derive_operational_keys(const uint8_t op_master[32],
                                    uint64_t fabric_id, uint64_t node_id,
                                    uint32_t session_id,
                                    uint8_t c2d_key[16],
                                    uint8_t d2c_key[16],
                                    uint8_t resume_key[32])
{
    uint8_t salt[20];
    put_le64(salt + 0, fabric_id);
    put_le64(salt + 8, node_id);
    put_le32(salt + 16, session_id);

    uint8_t okm[64];
    (void)ble_hkdf_sha256(salt, sizeof(salt), op_master, 32u,
                          (const uint8_t *)"BLE-OP-CTRL-v1", 14u, okm, sizeof(okm));
    memcpy(c2d_key,    okm + 0, 16u);
    memcpy(d2c_key,    okm + 16, 16u);
    memcpy(resume_key, okm + 32, 32u);
    ble_ct_zero(okm, sizeof(okm));
}

int ble_comm_phone_build_op_cred(ble_comm_phone_t *phone,
                                 uint64_t fabric_id, uint64_t node_id,
                                 uint32_t session_id, const uint8_t op_master_key[32],
                                 uint8_t *out, size_t max_len, size_t *out_len)
{
    if (phone == NULL || op_master_key == NULL || out == NULL || out_len == NULL) {
        return BLE_ERR_INVALID_ARG;
    }
    uint8_t pt[52];
    put_le64(pt + 0, fabric_id);
    put_le64(pt + 8, node_id);
    put_le32(pt + 16, session_id);
    memcpy(pt + 20, op_master_key, 32u);

    derive_operational_keys(op_master_key, fabric_id, node_id, session_id,
                            phone->ctrl_c2d_key, phone->ctrl_d2c_key, phone->resume_key);

    int rc = wrap_comm_msg(BLE_MSG_OP_CRED, 0x01u, &phone->comm_tx_ctr,
                           phone->comm_c2d_key, pt, sizeof(pt), out, max_len, out_len);
    ble_ct_zero(pt, sizeof(pt));
    return rc;
}

int ble_comm_device_handle_op_cred(ble_comm_device_t *dev,
                                   const uint8_t *in, size_t in_len,
                                   uint8_t *out, size_t max_len, size_t *out_len)
{
    if (dev == NULL || in == NULL || out == NULL || out_len == NULL) {
        return BLE_ERR_INVALID_ARG;
    }
    if (!dev->pake_verified || !dev->wifi_received || dev->state != BLE_STATE_COMMISSIONING) {
        return BLE_ERR_BAD_STATE;
    }
    uint8_t pt[64];
    size_t pt_len = 0u;
    int rc = unwrap_comm_msg(BLE_MSG_OP_CRED, 0x01u, &dev->comm_rx_ctr,
                             dev->comm_c2d_key, in, in_len, pt, sizeof(pt), &pt_len);
    if (rc != BLE_OK) return rc;
    if (pt_len != 52u) {
        ble_ct_zero(pt, sizeof(pt));
        return BLE_ERR_BAD_FORMAT;
    }

    dev->op.fabric_id  = get_le64(pt + 0);
    dev->op.node_id    = get_le64(pt + 8);
    dev->op.session_id = get_le32(pt + 16);
    memcpy(dev->op.op_master_key, pt + 20, 32u);

    derive_operational_keys(dev->op.op_master_key, dev->op.fabric_id, dev->op.node_id,
                            dev->op.session_id,
                            dev->ctrl_c2d_key, dev->ctrl_d2c_key, dev->resume_key);

    if (ble_storage_write(dev->storage, BLE_SLOT_OP_CREDS, pt, pt_len) != 0 ||
        ble_storage_write(dev->storage, BLE_SLOT_RESUME_KEY, dev->resume_key, 32u) != 0) {
        ble_ct_zero(pt, sizeof(pt));
        return BLE_ERR_STORAGE;
    }
    ble_ct_zero(pt, sizeof(pt));

    uint8_t ack[4];
    put_le32(ack, dev->op.session_id);
    rc = wrap_comm_msg(BLE_MSG_OP_ACK, 0x02u, &dev->comm_tx_ctr,
                       dev->comm_d2c_key, ack, sizeof(ack), out, max_len, out_len);
    if (rc == BLE_OK) {
        dev->state = BLE_STATE_OPERATIONAL;
        /* Wipe ephemeral commissioning keys */
        ble_ct_zero(dev->dev_ephem_priv, sizeof(dev->dev_ephem_priv));
        ble_ct_zero(dev->confirm_key, sizeof(dev->confirm_key));
        ble_ct_zero(dev->comm_c2d_key, sizeof(dev->comm_c2d_key));
        ble_ct_zero(dev->comm_d2c_key, sizeof(dev->comm_d2c_key));
        dev->pake_active = 0u;
    }
    return rc;
}

int ble_comm_phone_verify_op_ack(ble_comm_phone_t *phone, const uint8_t *in, size_t in_len)
{
    if (phone == NULL || in == NULL) return BLE_ERR_INVALID_ARG;
    uint8_t pt[16];
    size_t pt_len = 0u;
    int rc = unwrap_comm_msg(BLE_MSG_OP_ACK, 0x02u, &phone->comm_rx_ctr,
                             phone->comm_d2c_key, in, in_len, pt, sizeof(pt), &pt_len);
    if (rc != BLE_OK) return rc;
    return (pt_len == 4u) ? BLE_OK : BLE_ERR_BAD_FORMAT;
}

void ble_comm_device_factory_reset(ble_comm_device_t *dev)
{
    if (dev == NULL) return;
    dev->state = BLE_STATE_RESETTING;
    ble_ct_zero(&dev->wifi, sizeof(dev->wifi));
    ble_ct_zero(&dev->op, sizeof(dev->op));
    ble_ct_zero(dev->ctrl_c2d_key, sizeof(dev->ctrl_c2d_key));
    ble_ct_zero(dev->ctrl_d2c_key, sizeof(dev->ctrl_d2c_key));
    ble_ct_zero(dev->resume_key, sizeof(dev->resume_key));
    ble_ct_zero(dev->comm_c2d_key, sizeof(dev->comm_c2d_key));
    ble_ct_zero(dev->comm_d2c_key, sizeof(dev->comm_d2c_key));
    ble_ct_zero(dev->confirm_key, sizeof(dev->confirm_key));
    ble_ct_zero(dev->dev_ephem_priv, sizeof(dev->dev_ephem_priv));
    dev->pake_active = 0u;
    dev->pake_verified = 0u;
    dev->wifi_received = 0u;
    dev->failed_attempts = 0u;
    dev->lockout_until_ms = 0u;
    if (dev->storage != NULL) {
        ble_storage_factory_reset(dev->storage);
    }
    dev->state = BLE_STATE_UNPROVISIONED;
}
