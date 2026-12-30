/*
 * Native C99 unit & official test-vector suite for iot-ble-secure-provisioning-c
 * Covers: FIPS 180-4 (SHA-256), RFC 4231 (HMAC-SHA256), RFC 5869 (HKDF-SHA256),
 * FIPS 197 (AES-128), RFC 3610 & NIST SP 800-38C (AES-128-CCM), RFC 7748 (X25519),
 * GATT/ATT fragmentation + 60,000-frame fuzzing, Matter-style commissioning,
 * encrypted local control, replay window, lockout, resumption, and factory reset.
 * All keys and vectors in this file are TEST-ONLY.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ble_crypto.h"
#include "ble_storage.h"
#include "ble_gatt.h"
#include "ble_commissioning.h"
#include "ble_control.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); } \
} while (0)

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t from_hex(const char *hex, uint8_t *out, size_t max_len)
{
    size_t n = 0u;
    while (*hex && n < max_len) {
        while (*hex == ' ' || *hex == '\n' || *hex == '\t') hex++;
        if (!*hex) break;
        int hi = hex_val(hex[0]);
        int lo = hex_val(hex[1]);
        if (hi < 0 || lo < 0) break;
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return n;
}

static int eq_hex(const uint8_t *buf, size_t len, const char *hex)
{
    uint8_t exp[128];
    size_t elen = from_hex(hex, exp, sizeof(exp));
    return (elen == len && memcmp(buf, exp, len) == 0);
}

static void test_sha256_vectors(void)
{
    uint8_t d[32];

    ble_sha256((const uint8_t *)"", 0u, d);
    CHECK(eq_hex(d, 32u, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
          "SHA-256 empty string");

    ble_sha256((const uint8_t *)"abc", 3u, d);
    CHECK(eq_hex(d, 32u, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
          "SHA-256 'abc'");

    const char *m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    ble_sha256((const uint8_t *)m2, strlen(m2), d);
    CHECK(eq_hex(d, 32u, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
          "SHA-256 448-bit message");

    ble_sha256_ctx_t ctx;
    ble_sha256_init(&ctx);
    uint8_t block[1000];
    memset(block, 'a', sizeof(block));
    for (int i = 0; i < 1000; i++) ble_sha256_update(&ctx, block, sizeof(block));
    ble_sha256_final(&ctx, d);
    CHECK(eq_hex(d, 32u, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
          "SHA-256 1M 'a's");
}

static void test_hmac_vectors(void)
{
    uint8_t k[131], m[152], out[32];

    memset(k, 0x0b, 20u);
    ble_hmac_sha256(k, 20u, (const uint8_t *)"Hi There", 8u, out);
    CHECK(eq_hex(out, 32u, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
          "RFC 4231 Case 1");

    ble_hmac_sha256((const uint8_t *)"Jefe", 4u,
                    (const uint8_t *)"what do ya want for nothing?", 28u, out);
    CHECK(eq_hex(out, 32u, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
          "RFC 4231 Case 2");

    memset(k, 0xaa, 20u);
    memset(m, 0xdd, 50u);
    ble_hmac_sha256(k, 20u, m, 50u, out);
    CHECK(eq_hex(out, 32u, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
          "RFC 4231 Case 3");

    size_t kl = from_hex("0102030405060708090a0b0c0d0e0f10111213141516171819", k, sizeof(k));
    memset(m, 0xcd, 50u);
    ble_hmac_sha256(k, kl, m, 50u, out);
    CHECK(eq_hex(out, 32u, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
          "RFC 4231 Case 4");

    memset(k, 0xaa, 131u);
    const char *m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    ble_hmac_sha256(k, 131u, (const uint8_t *)m6, strlen(m6), out);
    CHECK(eq_hex(out, 32u, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
          "RFC 4231 Case 6");

    const char *m7 = "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    ble_hmac_sha256(k, 131u, (const uint8_t *)m7, strlen(m7), out);
    CHECK(eq_hex(out, 32u, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
          "RFC 4231 Case 7");
}

static void test_hkdf_vectors(void)
{
    uint8_t ikm[80], salt[80], info[80], prk[32], okm[82];

    memset(ikm, 0x0b, 22u);
    size_t sl = from_hex("000102030405060708090a0b0c", salt, sizeof(salt));
    size_t il = from_hex("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info));
    ble_hkdf_extract(salt, sl, ikm, 22u, prk);
    CHECK(eq_hex(prk, 32u, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
          "RFC 5869 Case 1 PRK");
    CHECK(ble_hkdf_expand(prk, info, il, okm, 42u) == 0, "RFC 5869 Case 1 expand rc");
    CHECK(eq_hex(okm, 42u, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
          "RFC 5869 Case 1 OKM");

    for (size_t i = 0; i < 80u; i++) {
        ikm[i]  = (uint8_t)i;
        salt[i] = (uint8_t)(0x60u + i);
        info[i] = (uint8_t)(0xb0u + i);
    }
    CHECK(ble_hkdf_sha256(salt, 80u, ikm, 80u, info, 80u, okm, 82u) == 0, "RFC 5869 Case 2 rc");
    CHECK(eq_hex(okm, 82u,
          "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
          "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
          "cc30c58179ec3e87c14c01d5c1f3434f1d87"),
          "RFC 5869 Case 2 OKM");

    memset(ikm, 0x0b, 22u);
    CHECK(ble_hkdf_sha256(NULL, 0u, ikm, 22u, NULL, 0u, okm, 42u) == 0, "RFC 5869 Case 3 rc");
    CHECK(eq_hex(okm, 42u, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
          "RFC 5869 Case 3 OKM");
}

static void test_aes_ccm_vectors(void)
{
    uint8_t key[16], nonce[13], aad[32], pt[32], ct[32], dec[32], tag[16];

    from_hex("000102030405060708090a0b0c0d0e0f", key, 16u);
    from_hex("00112233445566778899aabbccddeeff", pt, 16u);
    ble_aes128_ctx_t aes;
    ble_aes128_init(&aes, key);
    ble_aes128_encrypt_block(&aes, pt, ct);
    CHECK(eq_hex(ct, 16u, "69c4e0d86a7b0430d8cdb78070b4c55a"), "FIPS 197 AES-128 block");

    /* RFC 3610 Packet Vector #1 */
    from_hex("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF", key, 16u);
    from_hex("00000003020100A0A1A2A3A4A5", nonce, 13u);
    from_hex("0001020304050607", aad, 8u);
    from_hex("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E", pt, 23u);
    CHECK(ble_aes128_ccm_encrypt(key, nonce, 13u, aad, 8u, pt, 23u, ct, tag, 8u) == 0,
          "RFC 3610 Vector #1 encrypt rc");
    CHECK(eq_hex(ct, 23u, "588C979A61C663D2F066D0C2C0F989806D5F6B61DAC384"),
          "RFC 3610 Vector #1 ciphertext");
    CHECK(eq_hex(tag, 8u, "17E8D12CFDF926E0"),
          "RFC 3610 Vector #1 tag");
    CHECK(ble_aes128_ccm_decrypt(key, nonce, 13u, aad, 8u, ct, 23u, tag, 8u, dec) == 0 &&
          memcmp(dec, pt, 23u) == 0, "RFC 3610 Vector #1 decrypt");

    /* RFC 3610 Packet Vector #2 */
    from_hex("00000004030201A0A1A2A3A4A5", nonce, 13u);
    from_hex("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", pt, 24u);
    CHECK(ble_aes128_ccm_encrypt(key, nonce, 13u, aad, 8u, pt, 24u, ct, tag, 8u) == 0,
          "RFC 3610 Vector #2 encrypt rc");
    CHECK(eq_hex(ct, 24u, "72C91A36E135F8CF291CA894085C87E3CC15C439C9E43A3B"),
          "RFC 3610 Vector #2 ciphertext");
    CHECK(eq_hex(tag, 8u, "A091D56E10400916"),
          "RFC 3610 Vector #2 tag");

    /* RFC 3610 Packet Vector #4 */
    from_hex("00000006050403A0A1A2A3A4A5", nonce, 13u);
    from_hex("000102030405060708090A0B", aad, 12u);
    from_hex("0C0D0E0F101112131415161718191A1B1C1D1E", pt, 19u);
    CHECK(ble_aes128_ccm_encrypt(key, nonce, 13u, aad, 12u, pt, 19u, ct, tag, 8u) == 0,
          "RFC 3610 Vector #4 encrypt rc");
    CHECK(eq_hex(ct, 19u, "A28C6865939A9A79FAAA5C4C2A9D4A91CDAC8C"),
          "RFC 3610 Vector #4 ciphertext");
    CHECK(eq_hex(tag, 8u, "96C861B9C9E61EF1"),
          "RFC 3610 Vector #4 tag");

    /* NIST SP 800-38C Appendix C.1 Example 1 */
    from_hex("404142434445464748494a4b4c4d4e4f", key, 16u);
    from_hex("10111213141516", nonce, 7u);
    from_hex("0001020304050607", aad, 8u);
    from_hex("20212223", pt, 4u);
    CHECK(ble_aes128_ccm_encrypt(key, nonce, 7u, aad, 8u, pt, 4u, ct, tag, 4u) == 0,
          "NIST SP 800-38C Ex 1 encrypt rc");
    CHECK(eq_hex(ct, 4u, "7162015b") && eq_hex(tag, 4u, "4dac255d"),
          "NIST SP 800-38C Ex 1 ct+tag");

    /* NIST SP 800-38C Appendix C.2 Example 2 */
    from_hex("1011121314151617", nonce, 8u);
    from_hex("000102030405060708090a0b0c0d0e0f", aad, 16u);
    from_hex("202122232425262728292a2b2c2d2e2f", pt, 16u);
    CHECK(ble_aes128_ccm_encrypt(key, nonce, 8u, aad, 16u, pt, 16u, ct, tag, 6u) == 0,
          "NIST SP 800-38C Ex 2 encrypt rc");
    CHECK(eq_hex(ct, 16u, "d2a1f0e051ea5f62081a7792073d593d") &&
          eq_hex(tag, 6u, "1fc64fbfaccd"),
          "NIST SP 800-38C Ex 2 ct+tag");

    /* Tamper check must fail and zero plaintext */
    tag[0] ^= 0x01u;
    memset(dec, 0xAA, 16u);
    CHECK(ble_aes128_ccm_decrypt(key, nonce, 8u, aad, 16u, ct, 16u, tag, 6u, dec) != 0,
          "AES-CCM tampered tag rejected");
    int all_zero = 1;
    for (int i = 0; i < 16; i++) if (dec[i] != 0u) all_zero = 0;
    CHECK(all_zero, "AES-CCM failed decrypt zeroes plaintext");
}

static void test_x25519_vectors(void)
{
    uint8_t s[32], u[32], out[32];

    from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", s, 32u);
    from_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u, 32u);
    CHECK(ble_x25519(out, s, u) == 0, "RFC 7748 5.2 V1 rc");
    CHECK(eq_hex(out, 32u, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
          "RFC 7748 5.2 V1 output");

    from_hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", s, 32u);
    from_hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", u, 32u);
    CHECK(ble_x25519(out, s, u) == 0, "RFC 7748 5.2 V2 rc");
    CHECK(eq_hex(out, 32u, "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
          "RFC 7748 5.2 V2 output");

    memset(s, 0, 32u); s[0] = 9u;
    memset(u, 0, 32u); u[0] = 9u;
    CHECK(ble_x25519(out, s, u) == 0, "RFC 7748 iter 1 rc");
    CHECK(eq_hex(out, 32u, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"),
          "RFC 7748 iter 1 output");
    memcpy(u, s, 32u);
    memcpy(s, out, 32u);
    for (int i = 1; i < 1000; i++) {
        (void)ble_x25519(out, s, u);
        memcpy(u, s, 32u);
        memcpy(s, out, 32u);
    }
    CHECK(eq_hex(s, 32u, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"),
          "RFC 7748 iter 1000 output");

    uint8_t a_priv[32], a_pub[32], b_priv[32], b_pub[32], k1[32], k2[32];
    from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_priv, 32u);
    from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b_priv, 32u);
    CHECK(ble_x25519_public_key(a_pub, a_priv) == 0 &&
          eq_hex(a_pub, 32u, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
          "RFC 7748 6.1 Alice pub");
    CHECK(ble_x25519_public_key(b_pub, b_priv) == 0 &&
          eq_hex(b_pub, 32u, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
          "RFC 7748 6.1 Bob pub");
    CHECK(ble_x25519(k1, a_priv, b_pub) == 0 && ble_x25519(k2, b_priv, a_pub) == 0 &&
          memcmp(k1, k2, 32u) == 0 &&
          eq_hex(k1, 32u, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
          "RFC 7748 6.1 shared secret");

    memset(u, 0, 32u);
    CHECK(ble_x25519(out, a_priv, u) != 0, "X25519 rejects all-zero low-order point");
}

static uint32_t rng_next(uint32_t *s)
{
    uint32_t x = *s;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    *s = x;
    return x;
}

static void test_gatt_and_fuzz(void)
{
    ble_gatt_server_t srv;
    ble_gatt_init(&srv);

    uint8_t pdu[200], reasm[BLE_MAX_PDU_SIZE];
    for (size_t i = 0; i < sizeof(pdu); i++) pdu[i] = (uint8_t)(i * 7u + 3u);
    uint8_t frames[32][BLE_ATT_MTU_MAX];
    uint16_t flens[32];
    int nf = ble_gatt_fragment_pdu(BLE_HDL_PROV_TX, 23u, pdu, sizeof(pdu),
                                   &frames[0][0], 32u, BLE_ATT_MTU_MAX, flens);
    CHECK(nf > 10, "GATT fragments 200B over MTU=23 into >10 frames");
    size_t rlen = 0u;
    uint16_t rh = 0u;
    int last_rc = 0;
    for (int i = 0; i < nf; i++) {
        last_rc = ble_gatt_process_att_frame(&srv, frames[i], flens[i], &rh, reasm, sizeof(reasm), &rlen);
        if (i < nf - 1) CHECK(last_rc == BLE_GATT_OK, "GATT intermediate fragment OK");
    }
    CHECK(last_rc == BLE_GATT_COMPLETE && rh == BLE_HDL_PROV_TX &&
          rlen == sizeof(pdu) && memcmp(reasm, pdu, sizeof(pdu)) == 0,
          "GATT reassembled 200B PDU exact match");

    uint16_t neg = 0u;
    CHECK(ble_gatt_set_mtu(&srv, 64u, &neg) == BLE_GATT_OK && neg == 64u, "GATT MTU negotiation");
    uint32_t rng = 42u;
    uint32_t unsafe = 0u;
    uint32_t rejected = 0u;
    uint8_t f[300];
    for (uint32_t i = 0; i < 60000u; i++) {
        uint32_t mode = i % 5u;
        size_t flen = 0u;
        if (mode == 0u) {
            flen = (size_t)(rng_next(&rng) % 280u);
            for (size_t j = 0; j < flen; j++) f[j] = (uint8_t)rng_next(&rng);
        } else if (mode == 1u) {
            flen = 65u + (size_t)(rng_next(&rng) % 150u);
            f[0] = BLE_ATT_OP_WRITE_REQ; f[1] = 0x11u; f[2] = 0x00u;
            for (size_t j = 3; j < flen; j++) f[j] = (uint8_t)rng_next(&rng);
        } else if (mode == 2u) {
            flen = 10u;
            f[0] = BLE_ATT_OP_WRITE_REQ; f[1] = 0x15u; f[2] = 0x00u;
            f[3] = BLE_FRAG_SINGLE; f[4] = 0u; f[5] = 3u; f[6] = 0u;
            f[7] = 1u; f[8] = 2u; f[9] = 3u;
        } else if (mode == 3u) {
            flen = 12u;
            f[0] = BLE_ATT_OP_WRITE_REQ; f[1] = 0x11u; f[2] = 0x00u;
            f[3] = BLE_FRAG_SINGLE; f[4] = 0u; f[5] = 50u; f[6] = 0u;
            memset(f + 7, 0x33, 5u);
        } else {
            flen = 14u;
            f[0] = BLE_ATT_OP_WRITE_REQ; f[1] = 0x11u; f[2] = 0x00u;
            f[3] = BLE_FRAG_CONT | BLE_FRAG_END; f[4] = 3u;
            memset(f + 5, 0x44, 9u);
        }
        int rc = ble_gatt_process_att_frame(&srv, f, flen, &rh, reasm, sizeof(reasm), &rlen);
        if (rc < 0) {
            rejected++;
        } else if (mode != 0u || (rc == BLE_GATT_COMPLETE && (rlen == 0u || rlen > BLE_MAX_PDU_SIZE))) {
            unsafe++;
        }
    }
    CHECK(unsafe == 0u, "60,000-frame GATT fuzz: 0 unsafe accepts");
    CHECK(rejected > 59000u, "60,000-frame GATT fuzz: malformed frames strictly rejected");
}

static void test_commissioning_and_control(void)
{
    ble_replay_window_t win;
    ble_replay_init(&win);
    CHECK(ble_replay_check_and_accept(&win, 0u) == BLE_CTRL_ERR_REPLAY, "Replay rejects counter 0");
    CHECK(ble_replay_check_and_accept(&win, 1u) == BLE_CTRL_OK, "Replay accepts counter 1");
    CHECK(ble_replay_check_and_accept(&win, 1u) == BLE_CTRL_ERR_REPLAY, "Replay rejects duplicate 1");
    CHECK(ble_replay_check_and_accept(&win, 10u) == BLE_CTRL_OK, "Replay accepts counter 10");
    CHECK(ble_replay_check_and_accept(&win, 5u) == BLE_CTRL_OK, "Replay accepts out-of-order 5");
    CHECK(ble_replay_check_and_accept(&win, 5u) == BLE_CTRL_ERR_REPLAY, "Replay rejects duplicate 5");
    CHECK(ble_replay_check_and_accept(&win, 100u) == BLE_CTRL_OK, "Replay jumps to 100");
    CHECK(ble_replay_check_and_accept(&win, 36u) == BLE_CTRL_ERR_REPLAY, "Replay rejects stale 36");
    CHECK(ble_replay_check_and_accept(&win, 37u) == BLE_CTRL_OK, "Replay accepts edge 37");

    ble_secure_storage_t st;
    ble_storage_init(&st);
    uint8_t paa_key[32], dseed[32], pseed[32], cseed[32], op_key[32];
    for (size_t i = 0; i < 32u; i++) {
        paa_key[i] = (uint8_t)(0x10u + i);
        dseed[i]   = (uint8_t)(0x20u + i);
        pseed[i]   = (uint8_t)(0x30u + i);
        cseed[i]   = (uint8_t)(0x40u + i);
        op_key[i]  = (uint8_t)(0x50u + i);
    }

    ble_comm_device_t dev;
    ble_comm_phone_t phone;
    CHECK(ble_comm_device_init(&dev, &st, 0xFFF1u, 0x8001u, 0x10203040ULL,
                               paa_key, "20202021", dseed) == BLE_OK, "Device init");
    ble_comm_phone_init(&phone, paa_key, pseed);

    uint8_t m1[128], m2[128], m3[128], m4[128];
    size_t l1 = 0u, l2 = 0u, l3 = 0u, l4 = 0u;
    CHECK(ble_comm_phone_build_att_req(&phone, m1, sizeof(m1), &l1) == BLE_OK, "ATT req");
    CHECK(ble_comm_device_handle_att_req(&dev, m1, l1, m2, sizeof(m2), &l2) == BLE_OK, "ATT resp");
    CHECK(ble_comm_phone_verify_att_resp(&phone, m2, l2) == BLE_OK, "ATT verify");
    CHECK(ble_comm_phone_build_pake1(&phone, m1, sizeof(m1), &l1) == BLE_OK, "PAKE1");
    CHECK(ble_comm_device_handle_pake1(&dev, 1000u, m1, l1, m2, sizeof(m2), &l2) == BLE_OK, "PAKE2");
    CHECK(ble_comm_phone_handle_pake2(&phone, "20202021", m2, l2, m3, sizeof(m3), &l3) == BLE_OK, "PAKE3");
    CHECK(ble_comm_device_handle_pake3(&dev, 1020u, m3, l3, m4, sizeof(m4), &l4) == BLE_OK, "PAKE4");
    CHECK(ble_comm_phone_verify_pake4(&phone, m4, l4) == BLE_OK, "PAKE verify");
    CHECK(ble_comm_phone_build_wifi_cred(&phone, "TestWiFi", "TestNetKey99", m1, sizeof(m1), &l1) == BLE_OK, "WiFi build");
    CHECK(ble_comm_device_handle_wifi_cred(&dev, m1, l1, m2, sizeof(m2), &l2) == BLE_OK, "WiFi handle");
    CHECK(ble_comm_phone_verify_wifi_ack(&phone, m2, l2) == BLE_OK, "WiFi ack");
    CHECK(ble_comm_phone_build_op_cred(&phone, 0xA1ULL, 0x01ULL, 0x7777u, op_key, m1, sizeof(m1), &l1) == BLE_OK, "Op build");
    CHECK(ble_comm_device_handle_op_cred(&dev, m1, l1, m2, sizeof(m2), &l2) == BLE_OK, "Op handle");
    CHECK(ble_comm_phone_verify_op_ack(&phone, m2, l2) == BLE_OK, "Op ack");
    CHECK(dev.state == BLE_STATE_OPERATIONAL, "Device state is OPERATIONAL");
    CHECK(strcmp(dev.wifi.ssid, "TestWiFi") == 0, "WiFi SSID provisioned");

    ble_control_device_t ctrl;
    ble_control_phone_t pctrl;
    CHECK(ble_control_device_bind(&ctrl, &dev) == BLE_CTRL_OK, "Control device bind");
    ble_control_phone_bind(&pctrl, &phone, 0x7777u, cseed);

    uint8_t cf[BLE_CTRL_MAX_FRAME], rf[BLE_CTRL_MAX_FRAME];
    size_t cfl = 0u, rfl = 0u;
    uint8_t pwr = 0u, bri = 0u, stat = 0u;
    CHECK(ble_control_phone_encrypt_cmd(&pctrl, BLE_CMD_SET_BRIGHTNESS, 75u, cf, sizeof(cf), &cfl) == BLE_CTRL_OK, "Encrypt cmd");
    CHECK(ble_control_device_handle_frame(&ctrl, &dev, cf, cfl, rf, sizeof(rf), &rfl) == BLE_CTRL_OK, "Handle cmd");
    CHECK(ble_control_phone_decrypt_resp(&pctrl, rf, rfl, &pwr, &bri, &stat) == BLE_CTRL_OK &&
          pwr == 1u && bri == 75u && stat == 0u, "Decrypt response matches power=1, bri=75");

    CHECK(ble_control_device_handle_frame(&ctrl, &dev, cf, cfl, rf, sizeof(rf), &rfl) == BLE_CTRL_ERR_REPLAY,
          "Control rejects replayed frame");

    cf[10] ^= 0x80u;
    CHECK(ble_control_device_handle_frame(&ctrl, &dev, cf, cfl, rf, sizeof(rf), &rfl) == BLE_CTRL_ERR_TAMPER,
          "Control rejects tampered frame");

    cf[8] = 0x00u;
    CHECK(ble_control_device_handle_frame(&ctrl, &dev, cf, cfl, rf, sizeof(rf), &rfl) == BLE_CTRL_ERR_DOWNGRADE,
          "Control rejects unencrypted downgrade");

    CHECK(ble_control_phone_build_resume_req(&pctrl, m1, sizeof(m1), &l1) == BLE_CTRL_OK, "Resume req");
    CHECK(ble_control_device_handle_resume_req(&ctrl, &dev, m1, l1, m2, sizeof(m2), &l2) == BLE_CTRL_OK, "Resume handle");
    CHECK(ble_control_phone_handle_resume_resp(&pctrl, m2, l2) == BLE_CTRL_OK, "Resume resp");
    CHECK(ctrl.session_epoch == 2u && pctrl.session_epoch == 2u, "Session epoch incremented to 2");

    CHECK(ble_control_phone_encrypt_cmd(&pctrl, BLE_CMD_DECOMMISSION, 0u, cf, sizeof(cf), &cfl) == BLE_CTRL_OK, "Decomm cmd");
    CHECK(ble_control_device_handle_frame(&ctrl, &dev, cf, cfl, rf, sizeof(rf), &rfl) == BLE_CTRL_OK, "Decomm handle");
    CHECK(dev.state == BLE_STATE_UNPROVISIONED && st.factory_resets == 1u && st.total_erases >= 3u,
          "Factory reset returns to UNPROVISIONED and erases flash slots");

    ble_comm_phone_init(&phone, paa_key, pseed);
    (void)ble_comm_phone_build_att_req(&phone, m1, sizeof(m1), &l1);
    (void)ble_comm_device_handle_att_req(&dev, m1, l1, m2, sizeof(m2), &l2);
    (void)ble_comm_phone_verify_att_resp(&phone, m2, l2);
    uint64_t t_ms = 1000u;
    for (int a = 0; a < 8; a++) {
        (void)ble_comm_phone_build_pake1(&phone, m1, sizeof(m1), &l1);
        CHECK(ble_comm_device_handle_pake1(&dev, t_ms, m1, l1, m2, sizeof(m2), &l2) == BLE_OK, "PAKE1 before lockout");
        (void)ble_comm_phone_handle_pake2(&phone, "99999999", m2, l2, m3, sizeof(m3), &l3);
        int rc = ble_comm_device_handle_pake3(&dev, t_ms + 10u, m3, l3, m4, sizeof(m4), &l4);
        CHECK(rc == BLE_ERR_AUTH_FAILED || rc == BLE_ERR_LOCKED_OUT, "Wrong code rejected");
        t_ms = dev.lockout_until_ms + 10u;
    }
    CHECK(dev.state == BLE_STATE_LOCKED_OUT, "Device locked out after 8 wrong codes");
}

int main(void)
{
    test_sha256_vectors();
    test_hmac_vectors();
    test_hkdf_vectors();
    test_aes_ccm_vectors();
    test_x25519_vectors();
    test_gatt_and_fuzz();
    test_commissioning_and_control();

    printf("C test suite: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
