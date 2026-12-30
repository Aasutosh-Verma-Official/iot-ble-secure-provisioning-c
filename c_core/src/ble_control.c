#include "ble_control.h"
#include <string.h>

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

static void make_ctrl_nonce(uint32_t session_id, uint32_t epoch, uint8_t dir,
                            uint32_t counter, uint8_t nonce[BLE_CCM_NONCE_LEN])
{
    put_le32(nonce + 0, session_id);
    put_le32(nonce + 4, epoch);
    nonce[8] = dir;
    put_le32(nonce + 9, counter);
}

/* =========================================================================
 * 64-bit sliding replay window
 * ========================================================================= */
void ble_replay_init(ble_replay_window_t *win)
{
    if (win == NULL) return;
    win->initialized = 0u;
    win->max_counter = 0u;
    win->window_mask = 0u;
}

int ble_replay_check_and_accept(ble_replay_window_t *win, uint32_t counter)
{
    if (win == NULL || counter == 0u) {
        return BLE_CTRL_ERR_REPLAY;
    }
    if (!win->initialized) {
        win->initialized = 1u;
        win->max_counter = counter;
        win->window_mask = 1ULL;
        return BLE_CTRL_OK;
    }
    if (counter > win->max_counter) {
        uint32_t shift = counter - win->max_counter;
        if (shift >= 64u) {
            win->window_mask = 1ULL;
        } else {
            win->window_mask = (win->window_mask << shift) | 1ULL;
        }
        win->max_counter = counter;
        return BLE_CTRL_OK;
    }
    uint32_t diff = win->max_counter - counter;
    if (diff >= 64u) {
        return BLE_CTRL_ERR_REPLAY;
    }
    uint64_t bit = 1ULL << diff;
    if (win->window_mask & bit) {
        return BLE_CTRL_ERR_REPLAY;
    }
    win->window_mask |= bit;
    return BLE_CTRL_OK;
}

/* =========================================================================
 * Bind control contexts after commissioning
 * ========================================================================= */
int ble_control_device_bind(ble_control_device_t *ctrl, const ble_comm_device_t *comm)
{
    if (ctrl == NULL || comm == NULL || comm->state != BLE_STATE_OPERATIONAL) {
        return BLE_CTRL_ERR_STATE;
    }
    memset(ctrl, 0, sizeof(*ctrl));
    ctrl->session_id = comm->op.session_id;
    ctrl->session_epoch = 1u;
    ctrl->tx_counter = 1u;
    ble_replay_init(&ctrl->rx_window);
    return BLE_CTRL_OK;
}

void ble_control_phone_bind(ble_control_phone_t *pctrl, const ble_comm_phone_t *pcomm,
                            uint32_t session_id, const uint8_t seed[32])
{
    if (pctrl == NULL || pcomm == NULL) return;
    memset(pctrl, 0, sizeof(*pctrl));
    pctrl->session_id = session_id;
    pctrl->session_epoch = 1u;
    pctrl->tx_counter = 1u;
    memcpy(pctrl->c2d_key, pcomm->ctrl_c2d_key, BLE_AES128_KEY_LEN);
    memcpy(pctrl->d2c_key, pcomm->ctrl_d2c_key, BLE_AES128_KEY_LEN);
    memcpy(pctrl->resume_key, pcomm->resume_key, 32u);
    ble_drbg_seed(&pctrl->drbg, seed);
}

/* =========================================================================
 * Encrypted local control frames
 * ========================================================================= */
int ble_control_phone_encrypt_cmd(ble_control_phone_t *pctrl,
                                  uint8_t opcode, uint8_t value,
                                  uint8_t *out_frame, size_t max_len, size_t *out_len)
{
    if (pctrl == NULL || out_frame == NULL || out_len == NULL) {
        return BLE_CTRL_ERR_FORMAT;
    }
    const size_t pt_len = 2u;
    const size_t total = BLE_CTRL_HDR_LEN + pt_len + BLE_CTRL_TAG_LEN;
    if (max_len < total) return BLE_CTRL_ERR_FORMAT;

    uint32_t ctr = pctrl->tx_counter++;
    put_le32(out_frame + 0, pctrl->session_id);
    put_le32(out_frame + 4, ctr);
    out_frame[8] = BLE_CTRL_FLAG_ENCRYPTED;
    out_frame[9] = (uint8_t)pt_len;

    uint8_t pt[2] = { opcode, value };
    uint8_t nonce[BLE_CCM_NONCE_LEN];
    make_ctrl_nonce(pctrl->session_id, pctrl->session_epoch, 0x01u, ctr, nonce);

    if (ble_aes128_ccm_encrypt(pctrl->c2d_key, nonce, sizeof(nonce),
                               out_frame, BLE_CTRL_HDR_LEN,
                               pt, pt_len,
                               out_frame + BLE_CTRL_HDR_LEN,
                               out_frame + BLE_CTRL_HDR_LEN + pt_len,
                               BLE_CTRL_TAG_LEN) != 0) {
        return BLE_CTRL_ERR_FORMAT;
    }
    *out_len = total;
    return BLE_CTRL_OK;
}

int ble_control_device_handle_frame(ble_control_device_t *ctrl,
                                    ble_comm_device_t *comm,
                                    const uint8_t *in_frame, size_t in_len,
                                    uint8_t *out_resp, size_t max_resp, size_t *out_resp_len)
{
    if (ctrl == NULL || comm == NULL || in_frame == NULL) {
        return BLE_CTRL_ERR_FORMAT;
    }
    if (comm->state != BLE_STATE_OPERATIONAL) {
        ctrl->downgrades_blocked++;
        return BLE_CTRL_ERR_STATE;
    }
    if (in_len < BLE_CTRL_HDR_LEN) {
        ctrl->tampers_blocked++;
        return BLE_CTRL_ERR_FORMAT;
    }

    uint32_t sid = get_le32(in_frame + 0);
    uint32_t ctr = get_le32(in_frame + 4);
    uint8_t flags = in_frame[8];
    uint8_t pt_len = in_frame[9];

    /* Reject plaintext / downgrade attempts before anything else */
    if ((flags & BLE_CTRL_FLAG_ENCRYPTED) == 0u || flags != BLE_CTRL_FLAG_ENCRYPTED) {
        ctrl->downgrades_blocked++;
        return BLE_CTRL_ERR_DOWNGRADE;
    }
    if (sid != ctrl->session_id) {
        ctrl->tampers_blocked++;
        return BLE_CTRL_ERR_SESSION;
    }
    if (pt_len == 0u || pt_len > BLE_CTRL_MAX_PAYLOAD ||
        in_len != BLE_CTRL_HDR_LEN + (size_t)pt_len + BLE_CTRL_TAG_LEN) {
        ctrl->tampers_blocked++;
        return BLE_CTRL_ERR_FORMAT;
    }

    /* Authenticate BEFORE updating replay window (prevents DoS by unauthenticated high counters) */
    uint8_t pt[BLE_CTRL_MAX_PAYLOAD];
    uint8_t nonce[BLE_CCM_NONCE_LEN];
    make_ctrl_nonce(ctrl->session_id, ctrl->session_epoch, 0x01u, ctr, nonce);
    if (ble_aes128_ccm_decrypt(comm->ctrl_c2d_key, nonce, sizeof(nonce),
                               in_frame, BLE_CTRL_HDR_LEN,
                               in_frame + BLE_CTRL_HDR_LEN, pt_len,
                               in_frame + BLE_CTRL_HDR_LEN + pt_len, BLE_CTRL_TAG_LEN,
                               pt) != 0) {
        ctrl->tampers_blocked++;
        return BLE_CTRL_ERR_TAMPER;
    }

    /* Now check and advance replay window */
    if (ble_replay_check_and_accept(&ctrl->rx_window, ctr) != BLE_CTRL_OK) {
        ble_ct_zero(pt, sizeof(pt));
        ctrl->replays_blocked++;
        return BLE_CTRL_ERR_REPLAY;
    }

    if (pt_len < 2u) {
        ble_ct_zero(pt, sizeof(pt));
        return BLE_CTRL_ERR_FORMAT;
    }

    uint8_t opcode = pt[0];
    uint8_t val = pt[1];
    uint8_t status = 0x00u;
    uint8_t do_decomm = 0u;

    switch (opcode) {
        case BLE_CMD_SET_POWER:
            ctrl->power_on = (val != 0u) ? 1u : 0u;
            break;
        case BLE_CMD_SET_BRIGHTNESS:
            ctrl->brightness = (val > 100u) ? 100u : val;
            if (ctrl->brightness > 0u) ctrl->power_on = 1u;
            break;
        case BLE_CMD_GET_STATUS:
            break;
        case BLE_CMD_DECOMMISSION:
            do_decomm = 1u;
            break;
        default:
            status = 0xFFu;
            break;
    }
    ctrl->cmds_accepted++;
    ble_ct_zero(pt, sizeof(pt));

    /* Build encrypted response before wiping keys on decommission */
    if (out_resp != NULL && out_resp_len != NULL) {
        const size_t rpt_len = 3u;
        const size_t rtotal = BLE_CTRL_HDR_LEN + rpt_len + BLE_CTRL_TAG_LEN;
        if (max_resp < rtotal) return BLE_CTRL_ERR_FORMAT;

        uint32_t rctr = ctrl->tx_counter++;
        put_le32(out_resp + 0, ctrl->session_id);
        put_le32(out_resp + 4, rctr);
        out_resp[8] = BLE_CTRL_FLAG_ENCRYPTED;
        out_resp[9] = (uint8_t)rpt_len;

        uint8_t rpt[3] = { ctrl->power_on, ctrl->brightness, status };
        uint8_t rnonce[BLE_CCM_NONCE_LEN];
        make_ctrl_nonce(ctrl->session_id, ctrl->session_epoch, 0x02u, rctr, rnonce);
        (void)ble_aes128_ccm_encrypt(comm->ctrl_d2c_key, rnonce, sizeof(rnonce),
                                     out_resp, BLE_CTRL_HDR_LEN,
                                     rpt, rpt_len,
                                     out_resp + BLE_CTRL_HDR_LEN,
                                     out_resp + BLE_CTRL_HDR_LEN + rpt_len,
                                     BLE_CTRL_TAG_LEN);
        *out_resp_len = rtotal;
    }

    if (do_decomm) {
        ctrl->power_on = 0u;
        ctrl->brightness = 0u;
        ble_replay_init(&ctrl->rx_window);
        ble_comm_device_factory_reset(comm);
    }

    return BLE_CTRL_OK;
}

int ble_control_phone_decrypt_resp(const ble_control_phone_t *pctrl,
                                   const uint8_t *in_resp, size_t in_len,
                                   uint8_t *out_power, uint8_t *out_brightness,
                                   uint8_t *out_status)
{
    if (pctrl == NULL || in_resp == NULL) return BLE_CTRL_ERR_FORMAT;
    if (in_len != BLE_CTRL_HDR_LEN + 3u + BLE_CTRL_TAG_LEN) return BLE_CTRL_ERR_FORMAT;
    uint32_t sid = get_le32(in_resp + 0);
    uint32_t ctr = get_le32(in_resp + 4);
    if (sid != pctrl->session_id || in_resp[8] != BLE_CTRL_FLAG_ENCRYPTED || in_resp[9] != 3u) {
        return BLE_CTRL_ERR_TAMPER;
    }
    uint8_t rpt[3];
    uint8_t nonce[BLE_CCM_NONCE_LEN];
    make_ctrl_nonce(pctrl->session_id, pctrl->session_epoch, 0x02u, ctr, nonce);
    if (ble_aes128_ccm_decrypt(pctrl->d2c_key, nonce, sizeof(nonce),
                               in_resp, BLE_CTRL_HDR_LEN,
                               in_resp + BLE_CTRL_HDR_LEN, 3u,
                               in_resp + BLE_CTRL_HDR_LEN + 3u, BLE_CTRL_TAG_LEN,
                               rpt) != 0) {
        return BLE_CTRL_ERR_TAMPER;
    }
    if (out_power) *out_power = rpt[0];
    if (out_brightness) *out_brightness = rpt[1];
    if (out_status) *out_status = rpt[2];
    return BLE_CTRL_OK;
}

/* =========================================================================
 * Session Resumption (fast reconnect without re-running full PAKE)
 * RESUME_REQ:  [sid(4) | client_nonce(16) | mac(32)] = 52 bytes
 * RESUME_RESP: [sid(4) | new_epoch(4) | server_nonce(16) | mac(32)] = 56 bytes
 * ========================================================================= */
static void derive_resumed_keys(const uint8_t resume_key[32],
                                uint32_t session_id, uint32_t new_epoch,
                                const uint8_t c_nonce[16], const uint8_t s_nonce[16],
                                uint8_t c2d_key[16], uint8_t d2c_key[16])
{
    uint8_t salt[40];
    put_le32(salt + 0, session_id);
    put_le32(salt + 4, new_epoch);
    memcpy(salt + 8, c_nonce, 16u);
    memcpy(salt + 24, s_nonce, 16u);

    uint8_t okm[32];
    (void)ble_hkdf_sha256(salt, sizeof(salt), resume_key, 32u,
                          (const uint8_t *)"BLE-RESUME-v1", 13u, okm, sizeof(okm));
    memcpy(c2d_key, okm + 0, 16u);
    memcpy(d2c_key, okm + 16, 16u);
    ble_ct_zero(okm, sizeof(okm));
}

int ble_control_phone_build_resume_req(ble_control_phone_t *pctrl,
                                       uint8_t *out, size_t max_len, size_t *out_len)
{
    if (pctrl == NULL || out == NULL || out_len == NULL || max_len < 52u) {
        return BLE_CTRL_ERR_FORMAT;
    }
    ble_drbg_bytes(&pctrl->drbg, pctrl->pending_client_nonce, 16u);
    put_le32(out + 0, pctrl->session_id);
    memcpy(out + 4, pctrl->pending_client_nonce, 16u);
    ble_hmac_sha256(pctrl->resume_key, 32u, out, 20u, out + 20);
    *out_len = 52u;
    return BLE_CTRL_OK;
}

int ble_control_device_handle_resume_req(ble_control_device_t *ctrl,
                                         ble_comm_device_t *comm,
                                         const uint8_t *in, size_t in_len,
                                         uint8_t *out, size_t max_len, size_t *out_len)
{
    if (ctrl == NULL || comm == NULL || in == NULL || out == NULL || out_len == NULL) {
        return BLE_CTRL_ERR_FORMAT;
    }
    if (comm->state != BLE_STATE_OPERATIONAL) return BLE_CTRL_ERR_STATE;
    if (in_len != 52u || max_len < 56u) return BLE_CTRL_ERR_FORMAT;

    uint32_t sid = get_le32(in + 0);
    if (sid != ctrl->session_id) return BLE_CTRL_ERR_SESSION;

    uint8_t expected_mac[32];
    ble_hmac_sha256(comm->resume_key, 32u, in, 20u, expected_mac);
    int mismatch = ble_ct_memcmp(expected_mac, in + 20, 32u);
    ble_ct_zero(expected_mac, sizeof(expected_mac));
    if (mismatch != 0) {
        ctrl->tampers_blocked++;
        return BLE_CTRL_ERR_UNAUTH;
    }

    uint32_t new_epoch = ctrl->session_epoch + 1u;
    uint8_t s_nonce[16];
    ble_drbg_bytes(&comm->drbg, s_nonce, 16u);

    derive_resumed_keys(comm->resume_key, sid, new_epoch, in + 4, s_nonce,
                        comm->ctrl_c2d_key, comm->ctrl_d2c_key);
    ctrl->session_epoch = new_epoch;
    ctrl->tx_counter = 1u;
    ble_replay_init(&ctrl->rx_window);
    ctrl->resumptions_ok++;

    uint8_t epoch_buf[4];
    put_le32(epoch_buf, new_epoch);
    (void)ble_storage_write(comm->storage, BLE_SLOT_REPLAY_EPOCH, epoch_buf, sizeof(epoch_buf));

    put_le32(out + 0, sid);
    put_le32(out + 4, new_epoch);
    memcpy(out + 8, s_nonce, 16u);
    /* Bind client_nonce into response MAC to prevent replay */
    uint8_t mac_in[40];
    memcpy(mac_in, out, 24u);
    memcpy(mac_in + 24, in + 4, 16u);
    ble_hmac_sha256(comm->resume_key, 32u, mac_in, sizeof(mac_in), out + 24);
    *out_len = 56u;
    return BLE_CTRL_OK;
}

int ble_control_phone_handle_resume_resp(ble_control_phone_t *pctrl,
                                         const uint8_t *in, size_t in_len)
{
    if (pctrl == NULL || in == NULL || in_len != 56u) return BLE_CTRL_ERR_FORMAT;
    uint32_t sid = get_le32(in + 0);
    uint32_t new_epoch = get_le32(in + 4);
    if (sid != pctrl->session_id || new_epoch <= pctrl->session_epoch) {
        return BLE_CTRL_ERR_SESSION;
    }

    uint8_t mac_in[40];
    memcpy(mac_in, in, 24u);
    memcpy(mac_in + 24, pctrl->pending_client_nonce, 16u);
    uint8_t expected_mac[32];
    ble_hmac_sha256(pctrl->resume_key, 32u, mac_in, sizeof(mac_in), expected_mac);
    int mismatch = ble_ct_memcmp(expected_mac, in + 24, 32u);
    ble_ct_zero(expected_mac, sizeof(expected_mac));
    if (mismatch != 0) return BLE_CTRL_ERR_UNAUTH;

    derive_resumed_keys(pctrl->resume_key, sid, new_epoch,
                        pctrl->pending_client_nonce, in + 8,
                        pctrl->c2d_key, pctrl->d2c_key);
    pctrl->session_epoch = new_epoch;
    pctrl->tx_counter = 1u;
    return BLE_CTRL_OK;
}
