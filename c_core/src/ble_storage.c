#include "ble_storage.h"
#include "ble_crypto.h"
#include <string.h>

void ble_storage_init(ble_secure_storage_t *st)
{
    if (st == NULL) return;
    memset(st, 0, sizeof(*st));
}

int ble_storage_write(ble_secure_storage_t *st, ble_flash_slot_id_t slot,
                      const uint8_t *data, size_t len)
{
    if (st == NULL || data == NULL || (unsigned)slot >= BLE_FLASH_SLOTS) {
        return -1;
    }
    if (len == 0u || len > BLE_FLASH_SLOT_MAX_LEN) {
        return -1;
    }
    ble_flash_slot_t *s = &st->slots[slot];
    if (s->erase_count >= BLE_FLASH_MAX_ERASES) {
        return -2;
    }
    /* Writing to an already-populated flash page requires an erase cycle */
    if (s->valid) {
        ble_ct_zero(s->data, sizeof(s->data));
        s->erase_count++;
        st->total_erases++;
    }
    memcpy(s->data, data, len);
    s->len = (uint16_t)len;
    s->valid = 1u;
    s->write_count++;
    st->total_writes++;
    return 0;
}

int ble_storage_read(const ble_secure_storage_t *st, ble_flash_slot_id_t slot,
                     uint8_t *out, size_t max_len, size_t *out_len)
{
    if (st == NULL || out == NULL || out_len == NULL || (unsigned)slot >= BLE_FLASH_SLOTS) {
        return -1;
    }
    const ble_flash_slot_t *s = &st->slots[slot];
    if (!s->valid || s->len > max_len) {
        return -1;
    }
    memcpy(out, s->data, s->len);
    *out_len = s->len;
    return 0;
}

int ble_storage_erase(ble_secure_storage_t *st, ble_flash_slot_id_t slot)
{
    if (st == NULL || (unsigned)slot >= BLE_FLASH_SLOTS) {
        return -1;
    }
    ble_flash_slot_t *s = &st->slots[slot];
    if (s->valid) {
        ble_ct_zero(s->data, sizeof(s->data));
        s->len = 0u;
        s->valid = 0u;
        s->erase_count++;
        st->total_erases++;
    }
    return 0;
}

void ble_storage_factory_reset(ble_secure_storage_t *st)
{
    if (st == NULL) return;
    for (unsigned i = 0; i < BLE_FLASH_SLOTS; i++) {
        if (i == (unsigned)BLE_SLOT_DEVICE_META) {
            continue; /* Factory DAC/device metadata survives factory reset */
        }
        ble_storage_erase(st, (ble_flash_slot_id_t)i);
    }
    st->factory_resets++;
}

uint32_t ble_storage_max_slot_wear(const ble_secure_storage_t *st)
{
    if (st == NULL) return 0u;
    uint32_t mx = 0u;
    for (unsigned i = 0; i < BLE_FLASH_SLOTS; i++) {
        if (st->slots[i].erase_count > mx) {
            mx = st->slots[i].erase_count;
        }
    }
    return mx;
}
