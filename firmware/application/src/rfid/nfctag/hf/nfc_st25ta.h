/**
 * @file nfc_st25ta.h
 * @brief NFC Forum Type 4 Tag / ST25TA ISO14443-4 NDEF emulation (up to 3.5 KB NDEF)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef NFC_ST25TA_H
#define NFC_ST25TA_H

#include <stdbool.h>
#include <stdint.h>
#include "nfc_14a.h"
#include "tag_emulation.h"

#define NFC_ST25TA_CC_LEN          15
#define NFC_ST25TA_MAX_NDEF_FILE   3584  /* 2-byte NLEN + up to 3582 bytes NDEF message */

/**
 * Per-slot persistent data layout stored in FDS flash.
 * Fits within m_tag_data_buffer_hf (4500 bytes).
 */
typedef struct __attribute__((packed)) {
    nfc_tag_14a_coll_res_entity_t res_coll;
    uint8_t  cc_file[NFC_ST25TA_CC_LEN];
    uint8_t  read_only;
    uint16_t ndef_file_len; /* Total valid bytes in ndef_file (2 + NLEN) */
    uint8_t  ndef_file[NFC_ST25TA_MAX_NDEF_FILE];
} nfc_tag_st25ta_information_t;

/* Anti-collision resource — used by get_coll_res_data in app_cmd.c */
nfc_tag_14a_coll_res_reference_t *nfc_tag_st25ta_get_coll_res(void);

/* tag_base_map callbacks */
int  nfc_tag_st25ta_data_loadcb(tag_specific_type_t type, tag_data_buffer_t *buffer);
int  nfc_tag_st25ta_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer);
bool nfc_tag_st25ta_data_factory(uint8_t slot, tag_specific_type_t tag_type);

/* Host configuration helpers */
bool nfc_tag_st25ta_read_ndef(uint16_t offset, uint16_t req_len,
                              uint16_t *out_total_len, uint8_t *out_read_only,
                              uint8_t *out_buf, uint16_t *out_actual_len);
bool nfc_tag_st25ta_write_ndef(uint16_t offset, uint16_t total_len,
                               uint8_t read_only, const uint8_t *data,
                               uint16_t chunk_len);

#endif /* NFC_ST25TA_H */
