/**
 * @file nfc_mfplus.h
 * @brief MIFARE Plus (S/X/SE/EV1/EV2) ISO14443-4 106 kbps & SL3 AES-128 emulation
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef NFC_MFPLUS_H
#define NFC_MFPLUS_H

#include <stdbool.h>
#include <stdint.h>
#include "nfc_14a.h"
#include "tag_emulation.h"

#define NFC_MFPLUS_VERSION_LEN      28
#define NFC_MFPLUS_KEY_LEN          16
#define NFC_MFPLUS_BLOCK_LEN        16
#define NFC_MFPLUS_MAX_KEYS         32   /* 16 sectors x Key A/B (0x4000..0x401F) */
#define NFC_MFPLUS_MAX_BLOCKS       128  /* 2 KB (32 sectors x 4 blocks) */

/**
 * Per-slot persistent data layout stored in FDS flash.
 * Fits cleanly within m_tag_data_buffer_hf (4500 bytes).
 */
typedef struct __attribute__((packed)) {
    nfc_tag_14a_coll_res_entity_t res_coll;
    uint8_t version[NFC_MFPLUS_VERSION_LEN];
    uint8_t security_level;
    uint8_t block_count;
    uint8_t reserved[2];
    uint8_t default_key[NFC_MFPLUS_KEY_LEN];
    uint8_t sector_keys[NFC_MFPLUS_MAX_KEYS][NFC_MFPLUS_KEY_LEN];
    uint8_t blocks[NFC_MFPLUS_MAX_BLOCKS][NFC_MFPLUS_BLOCK_LEN];
} nfc_tag_mfplus_information_t;

/* Anti-collision resource — used by get_coll_res_data in app_cmd.c */
nfc_tag_14a_coll_res_reference_t *nfc_tag_mfplus_get_coll_res(void);

/* tag_base_map callbacks */
int  nfc_tag_mfplus_data_loadcb(tag_specific_type_t type, tag_data_buffer_t *buffer);
int  nfc_tag_mfplus_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer);
bool nfc_tag_mfplus_data_factory(uint8_t slot, tag_specific_type_t tag_type);

/* Host configuration helpers */
bool nfc_tag_mfplus_get_config(uint8_t out_version[NFC_MFPLUS_VERSION_LEN],
                               uint8_t *out_sl, uint8_t *out_block_count);
bool nfc_tag_mfplus_set_config(const uint8_t version[NFC_MFPLUS_VERSION_LEN],
                               uint8_t sl, uint8_t block_count);
bool nfc_tag_mfplus_set_key(uint16_t key_block_no, const uint8_t key[NFC_MFPLUS_KEY_LEN]);
bool nfc_tag_mfplus_set_blocks(uint8_t start_block, uint8_t count, const uint8_t *data);
bool nfc_tag_mfplus_get_blocks(uint8_t start_block, uint8_t count, uint8_t *out_data);

#endif /* NFC_MFPLUS_H */
