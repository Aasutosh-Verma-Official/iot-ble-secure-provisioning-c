#ifndef BLE_STORAGE_H
#define BLE_STORAGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BLE_FLASH_SLOTS          6u
#define BLE_FLASH_SLOT_MAX_LEN   128u
#define BLE_FLASH_MAX_ERASES     100000u

typedef enum {
    BLE_SLOT_WIFI_CREDS     = 0,
    BLE_SLOT_OP_CREDS       = 1,
    BLE_SLOT_RESUME_KEY     = 2,
    BLE_SLOT_LOCKOUT_STATE  = 3,
    BLE_SLOT_REPLAY_EPOCH   = 4,
    BLE_SLOT_DEVICE_META    = 5
} ble_flash_slot_id_t;

typedef struct {
    uint8_t  valid;
    uint16_t len;
    uint32_t write_count;
    uint32_t erase_count;
    uint8_t  data[BLE_FLASH_SLOT_MAX_LEN];
} ble_flash_slot_t;

typedef struct {
    ble_flash_slot_t slots[BLE_FLASH_SLOTS];
    uint32_t         total_writes;
    uint32_t         total_erases;
    uint32_t         factory_resets;
} ble_secure_storage_t;

void ble_storage_init(ble_secure_storage_t *st);
int  ble_storage_write(ble_secure_storage_t *st, ble_flash_slot_id_t slot,
                       const uint8_t *data, size_t len);
int  ble_storage_read(const ble_secure_storage_t *st, ble_flash_slot_id_t slot,
                      uint8_t *out, size_t max_len, size_t *out_len);
int  ble_storage_erase(ble_secure_storage_t *st, ble_flash_slot_id_t slot);
void ble_storage_factory_reset(ble_secure_storage_t *st);
uint32_t ble_storage_max_slot_wear(const ble_secure_storage_t *st);

#ifdef __cplusplus
}
#endif

#endif /* BLE_STORAGE_H */
