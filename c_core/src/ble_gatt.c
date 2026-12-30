#include "ble_gatt.h"
#include "ble_crypto.h"
#include <string.h>

static ble_gatt_char_t *find_char(ble_gatt_server_t *srv, uint16_t handle)
{
    for (size_t i = 0; i < BLE_GATT_MAX_CHARS; i++) {
        if (srv->chars[i].handle == handle) {
            return &srv->chars[i];
        }
    }
    return NULL;
}

void ble_gatt_init(ble_gatt_server_t *srv)
{
    if (srv == NULL) return;
    memset(srv, 0, sizeof(*srv));
    srv->mtu = BLE_ATT_MTU_MIN;

    /* Provisioning Service (0xFFF6) */
    srv->chars[0].handle = BLE_HDL_PROV_TX;
    srv->chars[0].service_uuid = BLE_SVC_PROVISIONING_UUID;
    srv->chars[0].char_uuid = 0x0001u;
    srv->chars[0].perms = BLE_PERM_WRITE;

    srv->chars[1].handle = BLE_HDL_PROV_RX;
    srv->chars[1].service_uuid = BLE_SVC_PROVISIONING_UUID;
    srv->chars[1].char_uuid = 0x0002u;
    srv->chars[1].perms = BLE_PERM_NOTIFY;

    srv->chars[2].handle = BLE_HDL_PROV_STATE;
    srv->chars[2].service_uuid = BLE_SVC_PROVISIONING_UUID;
    srv->chars[2].char_uuid = 0x0003u;
    srv->chars[2].perms = BLE_PERM_READ;

    /* Control Service (0xFFF7) */
    srv->chars[3].handle = BLE_HDL_CTRL_CMD;
    srv->chars[3].service_uuid = BLE_SVC_CONTROL_UUID;
    srv->chars[3].char_uuid = 0x0011u;
    srv->chars[3].perms = BLE_PERM_WRITE;

    srv->chars[4].handle = BLE_HDL_CTRL_RESP;
    srv->chars[4].service_uuid = BLE_SVC_CONTROL_UUID;
    srv->chars[4].char_uuid = 0x0012u;
    srv->chars[4].perms = BLE_PERM_NOTIFY;

    srv->chars[5].handle = BLE_HDL_CTRL_RESUME;
    srv->chars[5].service_uuid = BLE_SVC_CONTROL_UUID;
    srv->chars[5].char_uuid = 0x0013u;
    srv->chars[5].perms = BLE_PERM_WRITE | BLE_PERM_NOTIFY;

    ble_gatt_update_state_char(srv, 0u, srv->mtu);
}

int ble_gatt_set_mtu(ble_gatt_server_t *srv, uint16_t requested_mtu, uint16_t *negotiated_mtu)
{
    if (srv == NULL || requested_mtu < BLE_ATT_MTU_MIN) {
        return BLE_GATT_ERR_MTU;
    }
    uint16_t neg = (requested_mtu > BLE_ATT_MTU_MAX) ? BLE_ATT_MTU_MAX : requested_mtu;
    srv->mtu = neg;
    if (negotiated_mtu != NULL) {
        *negotiated_mtu = neg;
    }
    ble_gatt_update_state_char(srv, srv->chars[2].value[0], srv->mtu);
    return BLE_GATT_OK;
}

void ble_gatt_reset_reasm(ble_gatt_server_t *srv)
{
    if (srv == NULL) return;
    ble_ct_zero(&srv->reasm, sizeof(srv->reasm));
}

int ble_gatt_update_state_char(ble_gatt_server_t *srv, uint8_t device_state, uint16_t mtu)
{
    if (srv == NULL) return BLE_GATT_ERR_MALFORMED;
    srv->chars[2].value[0] = device_state;
    srv->chars[2].value[1] = (uint8_t)(mtu & 0xffu);
    srv->chars[2].value[2] = (uint8_t)(mtu >> 8);
    srv->chars[2].value_len = 3u;
    return BLE_GATT_OK;
}

int ble_gatt_fragment_pdu(uint16_t handle, uint16_t mtu,
                          const uint8_t *pdu, size_t pdu_len,
                          uint8_t *out_frames, size_t max_frames,
                          size_t frame_stride, uint16_t *out_frame_lens)
{
    if (pdu == NULL || out_frames == NULL || out_frame_lens == NULL) {
        return BLE_GATT_ERR_MALFORMED;
    }
    if (mtu < BLE_ATT_MTU_MIN || mtu > BLE_ATT_MTU_MAX || frame_stride < mtu) {
        return BLE_GATT_ERR_MTU;
    }
    if (pdu_len == 0u || pdu_len > BLE_MAX_PDU_SIZE) {
        return BLE_GATT_ERR_OVERFLOW;
    }

    size_t max_val_len = (size_t)mtu - BLE_ATT_HDR_LEN; /* >= 20 bytes */
    size_t off = 0u;
    size_t count = 0u;
    uint8_t seq = 0u;

    while (off < pdu_len) {
        if (count >= max_frames) {
            return BLE_GATT_ERR_OVERFLOW;
        }
        uint8_t *f = out_frames + count * frame_stride;
        f[0] = BLE_ATT_OP_WRITE_REQ;
        f[1] = (uint8_t)(handle & 0xffu);
        f[2] = (uint8_t)(handle >> 8);

        size_t hdr_len = (off == 0u) ? 4u : 2u;
        size_t cap = max_val_len - hdr_len;
        size_t rem = pdu_len - off;
        size_t take = (rem > cap) ? cap : rem;

        uint8_t flags = 0u;
        if (off == 0u) {
            flags |= BLE_FRAG_BEGIN;
        } else {
            flags |= BLE_FRAG_CONT;
        }
        if (off + take == pdu_len) {
            flags |= BLE_FRAG_END;
        }

        f[3] = flags;
        f[4] = seq;
        if (off == 0u) {
            f[5] = (uint8_t)(pdu_len & 0xffu);
            f[6] = (uint8_t)(pdu_len >> 8);
            memcpy(f + 7, pdu + off, take);
        } else {
            memcpy(f + 5, pdu + off, take);
        }

        out_frame_lens[count] = (uint16_t)(BLE_ATT_HDR_LEN + hdr_len + take);
        off += take;
        seq++;
        count++;
    }
    return (int)count;
}

int ble_gatt_process_att_frame(ble_gatt_server_t *srv,
                               const uint8_t *frame, size_t frame_len,
                               uint16_t *out_handle,
                               uint8_t *out_pdu, size_t max_pdu_len,
                               size_t *out_pdu_len)
{
    if (srv == NULL || frame == NULL || frame_len == 0u) {
        if (srv != NULL) srv->frames_rejected++;
        return BLE_GATT_ERR_MALFORMED;
    }
    srv->frames_rx++;

    /* Strictly enforce negotiated ATT MTU */
    if (frame_len > srv->mtu) {
        srv->frames_rejected++;
        ble_gatt_reset_reasm(srv);
        return BLE_GATT_ERR_MTU;
    }

    uint8_t opcode = frame[0];

    /* Handle Exchange MTU Request */
    if (opcode == BLE_ATT_OP_MTU_REQ) {
        if (frame_len != 3u) {
            srv->frames_rejected++;
            return BLE_GATT_ERR_MALFORMED;
        }
        uint16_t req_mtu = (uint16_t)frame[1] | ((uint16_t)frame[2] << 8);
        uint16_t neg = 0u;
        int rc = ble_gatt_set_mtu(srv, req_mtu, &neg);
        if (rc != BLE_GATT_OK) {
            srv->frames_rejected++;
        }
        return rc;
    }

    /* Handle Read Request (only on readable characteristics) */
    if (opcode == BLE_ATT_OP_READ_REQ) {
        if (frame_len != 3u) {
            srv->frames_rejected++;
            return BLE_GATT_ERR_MALFORMED;
        }
        uint16_t handle = (uint16_t)frame[1] | ((uint16_t)frame[2] << 8);
        ble_gatt_char_t *ch = find_char(srv, handle);
        if (ch == NULL) {
            srv->frames_rejected++;
            return BLE_GATT_ERR_HANDLE;
        }
        if ((ch->perms & BLE_PERM_READ) == 0u) {
            srv->frames_rejected++;
            return BLE_GATT_ERR_PERM;
        }
        if (out_handle) *out_handle = handle;
        if (out_pdu && out_pdu_len && max_pdu_len >= ch->value_len) {
            memcpy(out_pdu, ch->value, ch->value_len);
            *out_pdu_len = ch->value_len;
        }
        return BLE_GATT_OK;
    }

    /* Only WRITE_REQ and WRITE_CMD carry characteristic payloads */
    if (opcode != BLE_ATT_OP_WRITE_REQ && opcode != BLE_ATT_OP_WRITE_CMD) {
        srv->frames_rejected++;
        return BLE_GATT_ERR_MALFORMED;
    }

    if (frame_len < BLE_ATT_HDR_LEN + 2u) {
        srv->frames_rejected++;
        ble_gatt_reset_reasm(srv);
        return BLE_GATT_ERR_TRUNCATED;
    }

    uint16_t handle = (uint16_t)frame[1] | ((uint16_t)frame[2] << 8);
    ble_gatt_char_t *ch = find_char(srv, handle);
    if (ch == NULL) {
        srv->frames_rejected++;
        ble_gatt_reset_reasm(srv);
        return BLE_GATT_ERR_HANDLE;
    }
    if ((ch->perms & BLE_PERM_WRITE) == 0u) {
        srv->frames_rejected++;
        ble_gatt_reset_reasm(srv);
        return BLE_GATT_ERR_PERM;
    }

    const uint8_t *val = frame + BLE_ATT_HDR_LEN;
    size_t val_len = frame_len - BLE_ATT_HDR_LEN;
    uint8_t flags = val[0];
    uint8_t seq = val[1];

    /* Reject unknown flag bits */
    if ((flags & ~(BLE_FRAG_BEGIN | BLE_FRAG_CONT | BLE_FRAG_END)) != 0u) {
        srv->frames_rejected++;
        ble_gatt_reset_reasm(srv);
        return BLE_GATT_ERR_MALFORMED;
    }

    /* BEGIN and CONT are mutually exclusive */
    if ((flags & BLE_FRAG_BEGIN) && (flags & BLE_FRAG_CONT)) {
        srv->frames_rejected++;
        ble_gatt_reset_reasm(srv);
        return BLE_GATT_ERR_MALFORMED;
    }
    if (!(flags & BLE_FRAG_BEGIN) && !(flags & BLE_FRAG_CONT)) {
        srv->frames_rejected++;
        ble_gatt_reset_reasm(srv);
        return BLE_GATT_ERR_MALFORMED;
    }

    if (flags & BLE_FRAG_BEGIN) {
        if (seq != 0u || val_len < 4u) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_TRUNCATED;
        }
        uint16_t total_len = (uint16_t)val[2] | ((uint16_t)val[3] << 8);
        size_t chunk_len = val_len - 4u;
        if (total_len == 0u || total_len > BLE_MAX_PDU_SIZE || chunk_len == 0u || chunk_len > total_len) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_OVERFLOW;
        }
        if ((flags & BLE_FRAG_END) && chunk_len != total_len) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_TRUNCATED;
        }
        if (!(flags & BLE_FRAG_END) && chunk_len == total_len) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_MALFORMED;
        }
        ble_gatt_reset_reasm(srv);
        srv->reasm.active = 1u;
        srv->reasm.handle = handle;
        srv->reasm.expected_len = total_len;
        srv->reasm.received_len = (uint16_t)chunk_len;
        srv->reasm.next_seq = 1u;
        memcpy(srv->reasm.buf, val + 4, chunk_len);
    } else {
        /* Continuation fragment */
        if (!srv->reasm.active || srv->reasm.handle != handle) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_STATE;
        }
        if (seq != srv->reasm.next_seq) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_SEQ;
        }
        size_t chunk_len = val_len - 2u;
        if (chunk_len == 0u || (size_t)srv->reasm.received_len + chunk_len > srv->reasm.expected_len) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_OVERFLOW;
        }
        memcpy(srv->reasm.buf + srv->reasm.received_len, val + 2, chunk_len);
        srv->reasm.received_len = (uint16_t)(srv->reasm.received_len + chunk_len);
        srv->reasm.next_seq++;

        if ((flags & BLE_FRAG_END) && srv->reasm.received_len != srv->reasm.expected_len) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_TRUNCATED;
        }
        if (!(flags & BLE_FRAG_END) && srv->reasm.received_len == srv->reasm.expected_len) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_MALFORMED;
        }
    }

    if (flags & BLE_FRAG_END) {
        if (out_pdu == NULL || out_pdu_len == NULL || max_pdu_len < srv->reasm.expected_len) {
            srv->frames_rejected++;
            ble_gatt_reset_reasm(srv);
            return BLE_GATT_ERR_OVERFLOW;
        }
        if (out_handle) *out_handle = handle;
        memcpy(out_pdu, srv->reasm.buf, srv->reasm.expected_len);
        *out_pdu_len = srv->reasm.expected_len;
        srv->pdus_reassembled++;
        ble_gatt_reset_reasm(srv);
        return BLE_GATT_COMPLETE;
    }

    return BLE_GATT_OK;
}
