#ifndef BLE_CONTROL_H
#define BLE_CONTROL_H

#include <stddef.h>
#include <stdint.h>
#include "ble_commissioning.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Local control command opcodes */
#define BLE_CMD_SET_POWER        0x01u
#define BLE_CMD_SET_BRIGHTNESS   0x02u
#define BLE_CMD_GET_STATUS       0x03u
#define BLE_CMD_DECOMMISSION     0x04u

/* Frame flags */
#define BLE_CTRL_FLAG_ENCRYPTED  0x01u

/* Control frame header: session_id(4) + counter(4) + flags(1) + payload_len(1) = 10B */
#define BLE_CTRL_HDR_LEN         10u
#define BLE_CTRL_TAG_LEN         16u
#define BLE_CTRL_MAX_PAYLOAD     64u
#define BLE_CTRL_MAX_FRAME       (BLE_CTRL_HDR_LEN + BLE_CTRL_MAX_PAYLOAD + BLE_CTRL_TAG_LEN)

/* Error codes */
#define BLE_CTRL_OK              0
#define BLE_CTRL_ERR_UNAUTH     -10
#define BLE_CTRL_ERR_REPLAY     -11
#define BLE_CTRL_ERR_TAMPER     -12
#define BLE_CTRL_ERR_DOWNGRADE  -13
#define BLE_CTRL_ERR_FORMAT     -14
#define BLE_CTRL_ERR_STATE      -15
#define BLE_CTRL_ERR_SESSION    -16

/* 64-bit sliding replay window */
typedef struct {
    uint8_t  initialized;
    uint32_t max_counter;
    uint64_t window_mask; /* bit 0 = max_counter, bit k = max_counter - k */
} ble_replay_window_t;

typedef struct {
    uint8_t             power_on;
    uint8_t             brightness; /* 0..100 */
    uint32_t            session_id;
    uint32_t            session_epoch;
    uint32_t            tx_counter;
    ble_replay_window_t rx_window;
    uint32_t            cmds_accepted;
    uint32_t            replays_blocked;
    uint32_t            tampers_blocked;
    uint32_t            downgrades_blocked;
    uint32_t            resumptions_ok;
} ble_control_device_t;

typedef struct {
    uint32_t session_id;
    uint32_t session_epoch;
    uint32_t tx_counter;
    uint8_t  c2d_key[BLE_AES128_KEY_LEN];
    uint8_t  d2c_key[BLE_AES128_KEY_LEN];
    uint8_t  resume_key[32];
    uint8_t  pending_client_nonce[16];
    ble_drbg_t drbg;
} ble_control_phone_t;

/* Replay window primitives (exposed for direct unit testing) */
void ble_replay_init(ble_replay_window_t *win);
int  ble_replay_check_and_accept(ble_replay_window_t *win, uint32_t counter);

/* Initialize control contexts after commissioning succeeds */
int  ble_control_device_bind(ble_control_device_t *ctrl, const ble_comm_device_t *comm);
void ble_control_phone_bind(ble_control_phone_t *pctrl, const ble_comm_phone_t *pcomm,
                            uint32_t session_id, const uint8_t seed[32]);

/* Encrypted local control frames */
int  ble_control_phone_encrypt_cmd(ble_control_phone_t *pctrl,
                                   uint8_t opcode, uint8_t value,
                                   uint8_t *out_frame, size_t max_len, size_t *out_len);

int  ble_control_device_handle_frame(ble_control_device_t *ctrl,
                                     ble_comm_device_t *comm,
                                     const uint8_t *in_frame, size_t in_len,
                                     uint8_t *out_resp, size_t max_resp, size_t *out_resp_len);

int  ble_control_phone_decrypt_resp(const ble_control_phone_t *pctrl,
                                    const uint8_t *in_resp, size_t in_len,
                                    uint8_t *out_power, uint8_t *out_brightness,
                                    uint8_t *out_status);

/* Session resumption */
int  ble_control_phone_build_resume_req(ble_control_phone_t *pctrl,
                                        uint8_t *out, size_t max_len, size_t *out_len);
int  ble_control_device_handle_resume_req(ble_control_device_t *ctrl,
                                          ble_comm_device_t *comm,
                                          const uint8_t *in, size_t in_len,
                                          uint8_t *out, size_t max_len, size_t *out_len);
int  ble_control_phone_handle_resume_resp(ble_control_phone_t *pctrl,
                                          const uint8_t *in, size_t in_len);

#ifdef __cplusplus
}
#endif

#endif /* BLE_CONTROL_H */
