/**
 * @file nfc_desfire.h
 * @brief MIFARE DESFire (D40/EV1/EV2) ISO14443-4 106 kbps emulation for ChameleonUltra
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef NFC_DESFIRE_H
#define NFC_DESFIRE_H

#include <stdbool.h>
#include <stdint.h>
#include "nfc_14a.h"
#include "tag_emulation.h"

#define NFC_DESFIRE_VERSION_LEN      28
#define NFC_DESFIRE_MAX_APPS         8
#define NFC_DESFIRE_MAX_FILES        16
#define NFC_DESFIRE_DATA_POOL_SIZE   2048

typedef struct __attribute__((packed)) {
    uint8_t aid[3];
    uint8_t key_settings[2];
    uint8_t reserved;
} nfc_desfire_app_t;

typedef struct __attribute__((packed)) {
    uint8_t  app_idx;
    uint8_t  file_id;
    uint8_t  file_type;        /* 0x00=std, 0x01=backup, 0x02=value, 0x03=linear, 0x04=cyclic */
    uint8_t  comm_mode;        /* 0x00=plain, 0x01=MACed, 0x03=encrypted */
    uint8_t  access_rights[2]; /* [0]=ar_low (RW/Chg), [1]=ar_high (R/W) */
    uint16_t data_offset;
    uint16_t data_len;
    int32_t  value;            /* used when file_type == 0x02 */
} nfc_desfire_file_t;

/**
 * Per-slot persistent data layout stored in FDS flash.
 * Fits well within m_tag_data_buffer_hf (4500 bytes).
 */
typedef struct __attribute__((packed)) {
    nfc_tag_14a_coll_res_entity_t res_coll;
    uint8_t            version[NFC_DESFIRE_VERSION_LEN];
    uint8_t            picc_key_settings[2];
    uint8_t            app_count;
    uint8_t            file_count;
    nfc_desfire_app_t  apps[NFC_DESFIRE_MAX_APPS];
    nfc_desfire_file_t files[NFC_DESFIRE_MAX_FILES];
    uint16_t           data_used;
    uint8_t            data_pool[NFC_DESFIRE_DATA_POOL_SIZE];
} nfc_tag_desfire_information_t;

/* Anti-collision resource — used by get_coll_res_data in app_cmd.c */
nfc_tag_14a_coll_res_reference_t *nfc_tag_desfire_get_coll_res(void);

/* tag_base_map callbacks */
int  nfc_tag_desfire_data_loadcb(tag_specific_type_t type, tag_data_buffer_t *buffer);
int  nfc_tag_desfire_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer);
bool nfc_tag_desfire_data_factory(uint8_t slot, tag_specific_type_t tag_type);

/* Host configuration helpers */
bool nfc_tag_desfire_get_version(uint8_t out_version[NFC_DESFIRE_VERSION_LEN]);
bool nfc_tag_desfire_set_version(const uint8_t version[NFC_DESFIRE_VERSION_LEN]);
bool nfc_tag_desfire_clear_data(uint8_t picc_ks0, uint8_t picc_ks1);
bool nfc_tag_desfire_add_app(const uint8_t aid[3], uint8_t ks0, uint8_t ks1);
bool nfc_tag_desfire_add_file(const uint8_t aid[3], uint8_t file_id, uint8_t file_type,
                              uint8_t comm_mode, uint8_t ar_low, uint8_t ar_high,
                              int32_t value, const uint8_t *data, uint16_t data_len);
bool nfc_tag_desfire_append_file_data(const uint8_t aid[3], uint8_t file_id,
                                      const uint8_t *chunk, uint16_t chunk_len);

#endif /* NFC_DESFIRE_H */
