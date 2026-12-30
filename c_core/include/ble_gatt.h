#ifndef BLE_GATT_H
#define BLE_GATT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BLE_ATT_MTU_MIN          23u
#define BLE_ATT_MTU_MAX          247u
#define BLE_ATT_HDR_LEN          3u   /* opcode(1) + handle(2) */
#define BLE_MAX_PDU_SIZE         512u
#define BLE_MAX_CHAR_VAL_LEN     256u
#define BLE_GATT_MAX_CHARS       6u

/* ATT opcodes supported by this GATT server */
#define BLE_ATT_OP_MTU_REQ       0x02u
#define BLE_ATT_OP_MTU_RSP       0x03u
#define BLE_ATT_OP_READ_REQ      0x0Au
#define BLE_ATT_OP_READ_RSP      0x0Bu
#define BLE_ATT_OP_WRITE_REQ     0x12u
#define BLE_ATT_OP_WRITE_RSP     0x13u
#define BLE_ATT_OP_WRITE_CMD     0x52u
#define BLE_ATT_OP_NOTIFY        0x1Bu
#define BLE_ATT_OP_ERROR_RSP     0x01u

/* GATT Service UUIDs (16-bit) */
#define BLE_SVC_PROVISIONING_UUID  0xFFF6u
#define BLE_SVC_CONTROL_UUID       0xFFF7u

/* GATT Characteristic handles */
#define BLE_HDL_PROV_TX          0x0011u  /* Write: phone -> device commissioning PDU */
#define BLE_HDL_PROV_RX          0x0013u  /* Notify: device -> phone commissioning PDU */
#define BLE_HDL_PROV_STATE       0x0015u  /* Read: device state & MTU */
#define BLE_HDL_CTRL_CMD         0x0021u  /* Write: encrypted control command */
#define BLE_HDL_CTRL_RESP        0x0023u  /* Notify: encrypted control response */
#define BLE_HDL_CTRL_RESUME      0x0025u  /* Write: session resumption */

/* BTP-style fragment flags inside characteristic value */
#define BLE_FRAG_BEGIN           0x01u
#define BLE_FRAG_CONT            0x02u
#define BLE_FRAG_END             0x04u
#define BLE_FRAG_SINGLE          (BLE_FRAG_BEGIN | BLE_FRAG_END)

/* GATT/ATT status codes */
#define BLE_GATT_OK              0
#define BLE_GATT_COMPLETE        1
#define BLE_GATT_ERR_MALFORMED  -1
#define BLE_GATT_ERR_MTU        -2
#define BLE_GATT_ERR_HANDLE     -3
#define BLE_GATT_ERR_PERM       -4
#define BLE_GATT_ERR_SEQ        -5
#define BLE_GATT_ERR_OVERFLOW   -6
#define BLE_GATT_ERR_STATE      -7
#define BLE_GATT_ERR_TRUNCATED  -8

/* Characteristic permission flags */
#define BLE_PERM_READ            0x01u
#define BLE_PERM_WRITE           0x02u
#define BLE_PERM_NOTIFY          0x04u

typedef struct {
    uint16_t handle;
    uint16_t service_uuid;
    uint16_t char_uuid;
    uint8_t  perms;
    uint8_t  value[64];
    uint16_t value_len;
} ble_gatt_char_t;

typedef struct {
    uint8_t  active;
    uint16_t handle;
    uint8_t  next_seq;
    uint16_t expected_len;
    uint16_t received_len;
    uint8_t  buf[BLE_MAX_PDU_SIZE];
} ble_reasm_t;

typedef struct {
    uint16_t        mtu;
    ble_gatt_char_t chars[BLE_GATT_MAX_CHARS];
    ble_reasm_t     reasm;
    uint32_t        frames_rx;
    uint32_t        frames_rejected;
    uint32_t        pdus_reassembled;
} ble_gatt_server_t;

void ble_gatt_init(ble_gatt_server_t *srv);
int  ble_gatt_set_mtu(ble_gatt_server_t *srv, uint16_t requested_mtu, uint16_t *negotiated_mtu);
void ble_gatt_reset_reasm(ble_gatt_server_t *srv);
int  ble_gatt_update_state_char(ble_gatt_server_t *srv, uint8_t device_state, uint16_t mtu);

/* Fragment a PDU into ATT WRITE_REQ frames sized for the negotiated MTU.
 * Returns number of frames written, or negative error code. */
int  ble_gatt_fragment_pdu(uint16_t handle, uint16_t mtu,
                           const uint8_t *pdu, size_t pdu_len,
                           uint8_t *out_frames, size_t max_frames,
                           size_t frame_stride, uint16_t *out_frame_lens);

/* Process one incoming raw ATT frame.
 * Returns:
 *   BLE_GATT_COMPLETE (1) when a full reassembled PDU is ready in out_pdu/out_pdu_len
 *   BLE_GATT_OK       (0) when an ATT control frame or intermediate fragment succeeded
 *   < 0 on validation failure (strictly rejected). */
int  ble_gatt_process_att_frame(ble_gatt_server_t *srv,
                                const uint8_t *frame, size_t frame_len,
                                uint16_t *out_handle,
                                uint8_t *out_pdu, size_t max_pdu_len,
                                size_t *out_pdu_len);

#ifdef __cplusplus
}
#endif

#endif /* BLE_GATT_H */
