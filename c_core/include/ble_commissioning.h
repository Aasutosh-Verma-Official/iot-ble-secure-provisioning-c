#ifndef BLE_COMMISSIONING_H
#define BLE_COMMISSIONING_H

#include <stddef.h>
#include <stdint.h>
#include "ble_crypto.h"
#include "ble_storage.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BLE_SETUP_CODE_LEN       8u
#define BLE_SALT_LEN             16u
#define BLE_NONCE_16_LEN         16u
#define BLE_CCM_NONCE_LEN        13u
#define BLE_CCM_TAG_LEN          16u
#define BLE_WIFI_SSID_MAX        32u
#define BLE_WIFI_PSK_MAX         64u
#define BLE_PAKE_KDF_ITERS       1000u
#define BLE_LOCKOUT_THRESHOLD    8u

/* Device lifecycle states */
typedef enum {
    BLE_STATE_UNPROVISIONED  = 0,
    BLE_STATE_COMMISSIONING  = 1,
    BLE_STATE_OPERATIONAL    = 2,
    BLE_STATE_LOCKED_OUT     = 3,
    BLE_STATE_RESETTING      = 4
} ble_device_state_t;

/* Commissioning protocol message types */
#define BLE_MSG_ATT_REQ          0x10u
#define BLE_MSG_ATT_RESP         0x11u
#define BLE_MSG_PAKE_1           0x20u
#define BLE_MSG_PAKE_2           0x21u
#define BLE_MSG_PAKE_3           0x22u
#define BLE_MSG_PAKE_4           0x23u
#define BLE_MSG_WIFI_CRED        0x30u
#define BLE_MSG_WIFI_ACK         0x31u
#define BLE_MSG_OP_CRED          0x40u
#define BLE_MSG_OP_ACK           0x41u

/* Error codes */
#define BLE_OK                   0
#define BLE_ERR_INVALID_ARG     -1
#define BLE_ERR_BAD_STATE       -2
#define BLE_ERR_BAD_FORMAT      -3
#define BLE_ERR_AUTH_FAILED     -4
#define BLE_ERR_LOCKED_OUT      -5
#define BLE_ERR_RATE_LIMITED    -6
#define BLE_ERR_CRYPTO          -7
#define BLE_ERR_STORAGE         -8
#define BLE_ERR_CERT_INVALID    -9

/* Signed Device Attestation Certificate (DAC) issued by PAA root */
typedef struct {
    uint16_t vendor_id;
    uint16_t product_id;
    uint64_t device_id;
    uint8_t  att_pub[BLE_X25519_KEY_LEN];
    uint8_t  paa_mac[BLE_SHA256_DIGEST_LEN]; /* Authenticated by PAA root key */
} ble_dac_t;

/* Wi-Fi credentials payload */
typedef struct {
    uint8_t ssid_len;
    uint8_t psk_len;
    char    ssid[BLE_WIFI_SSID_MAX + 1];
    char    psk[BLE_WIFI_PSK_MAX + 1];
} ble_wifi_creds_t;

/* Operational credentials installed upon successful commissioning */
typedef struct {
    uint64_t fabric_id;
    uint64_t node_id;
    uint32_t session_id;
    uint8_t  op_master_key[32];
} ble_op_creds_t;

/* Device commissioning context (zero heap) */
typedef struct {
    ble_device_state_t    state;
    ble_dac_t             dac;
    uint8_t               att_priv[BLE_X25519_KEY_LEN];
    uint8_t               setup_salt[BLE_SALT_LEN];
    uint8_t               setup_verifier[BLE_SHA256_DIGEST_LEN]; /* w = PBKDF2(code, salt, 1000) */

    /* Ephemeral PAKE state */
    uint8_t               pake_active;
    uint8_t               pake_verified;
    uint8_t               dev_ephem_priv[BLE_X25519_KEY_LEN];
    uint8_t               dev_ephem_pub[BLE_X25519_KEY_LEN];
    uint8_t               phone_ephem_pub[BLE_X25519_KEY_LEN];
    uint8_t               transcript[BLE_SHA256_DIGEST_LEN];
    uint8_t               confirm_key[BLE_SHA256_DIGEST_LEN];
    uint8_t               comm_c2d_key[BLE_AES128_KEY_LEN];
    uint8_t               comm_d2c_key[BLE_AES128_KEY_LEN];
    uint32_t              comm_tx_ctr;
    uint32_t              comm_rx_ctr;
    uint8_t               wifi_received;

    /* Rate limiting & lockout */
    uint32_t              failed_attempts;
    uint64_t              lockout_until_ms;

    /* Provisioned outputs */
    ble_wifi_creds_t      wifi;
    ble_op_creds_t        op;
    uint8_t               ctrl_c2d_key[BLE_AES128_KEY_LEN];
    uint8_t               ctrl_d2c_key[BLE_AES128_KEY_LEN];
    uint8_t               resume_key[32];

    ble_drbg_t            drbg;
    ble_secure_storage_t *storage;
} ble_comm_device_t;

/* Phone / Commissioner context (zero heap) */
typedef struct {
    uint8_t  paa_root_key[32];
    uint8_t  att_nonce[BLE_NONCE_16_LEN];
    uint8_t  att_ephem_priv[BLE_X25519_KEY_LEN];
    uint8_t  att_ephem_pub[BLE_X25519_KEY_LEN];
    ble_dac_t verified_dac;
    uint8_t  dac_verified;

    uint8_t  phone_ephem_priv[BLE_X25519_KEY_LEN];
    uint8_t  phone_ephem_pub[BLE_X25519_KEY_LEN];
    uint8_t  dev_ephem_pub[BLE_X25519_KEY_LEN];
    uint8_t  setup_salt[BLE_SALT_LEN];
    uint8_t  transcript[BLE_SHA256_DIGEST_LEN];
    uint8_t  confirm_key[BLE_SHA256_DIGEST_LEN];
    uint8_t  comm_c2d_key[BLE_AES128_KEY_LEN];
    uint8_t  comm_d2c_key[BLE_AES128_KEY_LEN];
    uint32_t comm_tx_ctr;
    uint32_t comm_rx_ctr;

    uint8_t  ctrl_c2d_key[BLE_AES128_KEY_LEN];
    uint8_t  ctrl_d2c_key[BLE_AES128_KEY_LEN];
    uint8_t  resume_key[32];

    ble_drbg_t drbg;
} ble_comm_phone_t;

/* Factory provisioning & initialization */
void ble_paa_sign_dac(const uint8_t paa_root_key[32], ble_dac_t *dac);
int  ble_paa_verify_dac(const uint8_t paa_root_key[32], const ble_dac_t *dac);

int  ble_comm_device_init(ble_comm_device_t *dev,
                          ble_secure_storage_t *storage,
                          uint16_t vendor_id, uint16_t product_id, uint64_t device_id,
                          const uint8_t paa_root_key[32],
                          const char setup_code[BLE_SETUP_CODE_LEN],
                          const uint8_t seed[32]);

void ble_comm_phone_init(ble_comm_phone_t *phone,
                         const uint8_t paa_root_key[32],
                         const uint8_t seed[32]);

/* Step 1: Device Attestation */
int ble_comm_phone_build_att_req(ble_comm_phone_t *phone, uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_device_handle_att_req(ble_comm_device_t *dev, const uint8_t *in, size_t in_len,
                                   uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_phone_verify_att_resp(ble_comm_phone_t *phone, const uint8_t *in, size_t in_len);

/* Step 2: Setup-code PAKE (PASE-like) with lockout */
int ble_comm_phone_build_pake1(ble_comm_phone_t *phone, uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_device_handle_pake1(ble_comm_device_t *dev, uint64_t now_ms,
                                 const uint8_t *in, size_t in_len,
                                 uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_phone_handle_pake2(ble_comm_phone_t *phone,
                                const char setup_code[BLE_SETUP_CODE_LEN],
                                const uint8_t *in, size_t in_len,
                                uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_device_handle_pake3(ble_comm_device_t *dev, uint64_t now_ms,
                                 const uint8_t *in, size_t in_len,
                                 uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_phone_verify_pake4(ble_comm_phone_t *phone, const uint8_t *in, size_t in_len);

/* Step 3: Encrypted Wi-Fi Credential Delivery */
int ble_comm_phone_build_wifi_cred(ble_comm_phone_t *phone,
                                   const char *ssid, const char *psk,
                                   uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_device_handle_wifi_cred(ble_comm_device_t *dev,
                                     const uint8_t *in, size_t in_len,
                                     uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_phone_verify_wifi_ack(ble_comm_phone_t *phone, const uint8_t *in, size_t in_len);

/* Step 4: Operational Credential Installation */
int ble_comm_phone_build_op_cred(ble_comm_phone_t *phone,
                                 uint64_t fabric_id, uint64_t node_id,
                                 uint32_t session_id, const uint8_t op_master_key[32],
                                 uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_device_handle_op_cred(ble_comm_device_t *dev,
                                   const uint8_t *in, size_t in_len,
                                   uint8_t *out, size_t max_len, size_t *out_len);
int ble_comm_phone_verify_op_ack(ble_comm_phone_t *phone, const uint8_t *in, size_t in_len);

/* Factory reset / wipe */
void ble_comm_device_factory_reset(ble_comm_device_t *dev);

/* Helper: backoff delay in ms for a given failed attempt count */
uint64_t ble_comm_backoff_ms(uint32_t failed_attempts);

#ifdef __cplusplus
}
#endif

#endif /* BLE_COMMISSIONING_H */
