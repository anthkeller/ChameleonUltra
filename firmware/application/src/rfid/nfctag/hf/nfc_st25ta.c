/**
 * @file nfc_st25ta.c
 * @brief NFC Forum Type 4 Tag / ST25TA ISO14443-4 NDEF emulation
 *
 * Implements ISO7816-4 Type 4 Tag commands natively readable by iOS & Android:
 *  - SELECT NDEF Tag Application (AID D2760000850101)
 *  - SELECT Capability Container (E103), NDEF File (E104), and ST25TA System File (E101)
 *  - READ BINARY (00 B0 P1 P2 Le)
 *  - UPDATE BINARY (00 D6 P1 P2 Lc Data) when writable
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <string.h>
#include "nfc_st25ta.h"
#include "nfc_14a_4.h"
#include "nfc_14a.h"
#include "tag_emulation.h"
#include "tag_persistence.h"
#include "fds_util.h"

#define NRF_LOG_MODULE_NAME tag_st25ta
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

#define ST25TA_FILE_NONE  0
#define ST25TA_FILE_CC    1
#define ST25TA_FILE_NDEF  2
#define ST25TA_FILE_SYS   3

static const uint8_t NDEF_APP_AID[7] = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01};

/* Minimal 18-byte ST25TA System File (len=0x0012, GPO=0x00, event_cnt=0, RF_UID=7B, mem=3.5KB, product=0xC4) */
static const uint8_t ST25TA_SYS_FILE[18] = {
    0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0xE0, 0x00, 0x01, 0x02, 0x03, 0x04,
    0x0E, 0x00, 0xC4,
};

static nfc_tag_st25ta_information_t *m_tag_information = NULL;
static nfc_tag_14a_coll_res_reference_t m_shadow_coll_res;
static nfc_tag_14a_4_tcl_state_t m_tcl_session_state;

static bool    m_ndef_app_selected = false;
static uint8_t m_selected_file = ST25TA_FILE_NONE;

static void st25ta_set_sw(uint8_t sw1, uint8_t sw2) {
    m_tcl_session_state.m_resp_buf[0] = sw1;
    m_tcl_session_state.m_resp_buf[1] = sw2;
    m_tcl_session_state.m_resp_len = 2;
    m_tcl_session_state.m_response_ready = true;
}

static void st25ta_set_resp_with_sw(const uint8_t *data, uint16_t len, uint8_t sw1, uint8_t sw2) {
    uint16_t max_data = (uint16_t)(NFC_14A_4_MAX_APDU - 2);
    if (len > max_data) len = max_data;
    if (len > 0 && data != NULL) {
        memcpy(m_tcl_session_state.m_resp_buf, data, len);
    }
    m_tcl_session_state.m_resp_buf[len]     = sw1;
    m_tcl_session_state.m_resp_buf[len + 1] = sw2;
    m_tcl_session_state.m_resp_len = (uint16_t)(len + 2);
    m_tcl_session_state.m_response_ready = true;
}

nfc_tag_14a_coll_res_reference_t *nfc_tag_st25ta_get_coll_res(void) {
    if (m_tag_information == NULL) return NULL;
    m_shadow_coll_res.sak  = m_tag_information->res_coll.sak;
    m_shadow_coll_res.atqa = m_tag_information->res_coll.atqa;
    m_shadow_coll_res.uid  = m_tag_information->res_coll.uid;
    m_shadow_coll_res.size = &m_tag_information->res_coll.size;
    m_shadow_coll_res.ats  = &m_tag_information->res_coll.ats;
    return &m_shadow_coll_res;
}

static void nfc_tag_st25ta_state_handler(uint8_t *data, uint16_t szBytes) {
    if (!nfc_tag_14a_4_base_handler(&m_tcl_session_state, data, szBytes)) {
        return;
    }

    if (m_tag_information == NULL || m_tcl_session_state.m_apdu_len < 4) {
        st25ta_set_sw(0x67, 0x00);
        goto finish;
    }

    const uint8_t *apdu = m_tcl_session_state.m_apdu_buf;
    uint16_t apdu_len = m_tcl_session_state.m_apdu_len;
    const uint8_t ins = apdu[1];
    const uint8_t p1  = apdu[2];
    const uint8_t p2  = apdu[3];

    if (ins == 0xA4) {
        /* SELECT */
        if (apdu_len < 5) {
            st25ta_set_sw(0x67, 0x00);
            goto finish;
        }
        uint8_t lc = apdu[4];
        if (apdu_len < (uint16_t)(5 + lc)) {
            st25ta_set_sw(0x67, 0x00);
            goto finish;
        }

        if (p1 == 0x04) {
            /* SELECT by DF Name (AID) */
            if (lc == sizeof(NDEF_APP_AID) && memcmp(&apdu[5], NDEF_APP_AID, lc) == 0) {
                m_ndef_app_selected = true;
                m_selected_file = ST25TA_FILE_NONE;
                st25ta_set_sw(0x90, 0x00);
            } else {
                st25ta_set_sw(0x6A, 0x82);
            }
            goto finish;
        }

        if (p1 == 0x00 && lc == 2) {
            /* SELECT by File ID */
            uint16_t fid = (uint16_t)(((uint16_t)apdu[5] << 8) | apdu[6]);
            if (fid == 0xE103) {
                m_selected_file = ST25TA_FILE_CC;
                st25ta_set_sw(0x90, 0x00);
            } else if (fid == 0xE104) {
                m_selected_file = ST25TA_FILE_NDEF;
                st25ta_set_sw(0x90, 0x00);
            } else if (fid == 0xE101) {
                m_selected_file = ST25TA_FILE_SYS;
                st25ta_set_sw(0x90, 0x00);
            } else {
                st25ta_set_sw(0x6A, 0x82);
            }
            goto finish;
        }

        st25ta_set_sw(0x6A, 0x86);
        goto finish;
    }

    if (ins == 0xB0) {
        /* READ BINARY */
        if (m_selected_file == ST25TA_FILE_NONE) {
            st25ta_set_sw(0x69, 0x86);
            goto finish;
        }
        uint16_t offset = (uint16_t)(((uint16_t)p1 << 8) | p2);
        uint16_t le = (apdu_len >= 5) ? apdu[4] : 0;
        if (le == 0) le = 59; /* Match CC MLe */

        const uint8_t *file_ptr = NULL;
        uint16_t file_len = 0;

        if (m_selected_file == ST25TA_FILE_CC) {
            file_ptr = m_tag_information->cc_file;
            file_len = NFC_ST25TA_CC_LEN;
        } else if (m_selected_file == ST25TA_FILE_NDEF) {
            file_ptr = m_tag_information->ndef_file;
            file_len = NFC_ST25TA_MAX_NDEF_FILE;
        } else if (m_selected_file == ST25TA_FILE_SYS) {
            file_ptr = ST25TA_SYS_FILE;
            file_len = sizeof(ST25TA_SYS_FILE);
        }

        if (file_ptr == NULL || offset >= file_len) {
            st25ta_set_sw(0x6B, 0x00);
            goto finish;
        }
        uint16_t avail = (uint16_t)(file_len - offset);
        uint16_t to_send = (le < avail) ? le : avail;
        if (to_send > 59) to_send = 59;
        st25ta_set_resp_with_sw(&file_ptr[offset], to_send, 0x90, 0x00);
        goto finish;
    }

    if (ins == 0xD6) {
        /* UPDATE BINARY */
        if (m_selected_file != ST25TA_FILE_NDEF) {
            st25ta_set_sw(0x69, 0x82);
            goto finish;
        }
        if (m_tag_information->read_only) {
            st25ta_set_sw(0x69, 0x82);
            goto finish;
        }
        if (apdu_len < 5) {
            st25ta_set_sw(0x67, 0x00);
            goto finish;
        }
        uint16_t offset = (uint16_t)(((uint16_t)p1 << 8) | p2);
        uint8_t lc = apdu[4];
        if (apdu_len < (uint16_t)(5 + lc)) {
            st25ta_set_sw(0x67, 0x00);
            goto finish;
        }
        if ((uint32_t)offset + lc > NFC_ST25TA_MAX_NDEF_FILE) {
            st25ta_set_sw(0x6B, 0x00);
            goto finish;
        }
        if (lc > 0) {
            memcpy(&m_tag_information->ndef_file[offset], &apdu[5], lc);
            uint16_t end = (uint16_t)(offset + lc);
            if (end > m_tag_information->ndef_file_len) {
                m_tag_information->ndef_file_len = end;
            }
            /* Keep ndef_file_len synced with NLEN when bytes 0..1 are written */
            if (offset == 0 && lc >= 2) {
                uint16_t nlen = (uint16_t)(((uint16_t)m_tag_information->ndef_file[0] << 8) |
                                           m_tag_information->ndef_file[1]);
                if ((uint32_t)nlen + 2 <= NFC_ST25TA_MAX_NDEF_FILE) {
                    m_tag_information->ndef_file_len = (uint16_t)(nlen + 2);
                }
            }
        }
        st25ta_set_sw(0x90, 0x00);
        goto finish;
    }

    st25ta_set_sw(0x6D, 0x00);

finish:
    NRF_NFCT->FRAMEDELAYMAX = 135600;
    nfc_tag_14a_4_base_respond(&m_tcl_session_state);
}

static void nfc_tag_st25ta_reset_handler(void) {
    nfc_tag_14a_4_reset_state(&m_tcl_session_state);
    m_ndef_app_selected = false;
    m_selected_file = ST25TA_FILE_NONE;
}

int nfc_tag_st25ta_data_loadcb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    if (type != TAG_TYPE_ST25TA) return 0;
    if (buffer->length < sizeof(nfc_tag_st25ta_information_t)) return 0;

    m_tag_information = (nfc_tag_st25ta_information_t *)buffer->buffer;
    if (m_tag_information->ndef_file_len > NFC_ST25TA_MAX_NDEF_FILE) {
        m_tag_information->ndef_file_len = 2;
    }
    nfc_tag_st25ta_reset_handler();

    nfc_tag_14a_handler_t handler = {
        .get_coll_res = nfc_tag_st25ta_get_coll_res,
        .cb_state     = nfc_tag_st25ta_state_handler,
        .cb_reset     = nfc_tag_st25ta_reset_handler,
    };
    nfc_tag_14a_set_handler(&handler);
    NRF_LOG_INFO("Loaded ST25TA Type 4 NDEF slot (%u bytes)", m_tag_information->ndef_file_len);
    return sizeof(nfc_tag_st25ta_information_t);
}

int nfc_tag_st25ta_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    if (type != TAG_TYPE_ST25TA) return 0;
    return sizeof(nfc_tag_st25ta_information_t);
}

bool nfc_tag_st25ta_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    if (tag_type != TAG_TYPE_ST25TA) return false;

    static nfc_tag_st25ta_information_t info;
    memset(&info, 0, sizeof(info));

    /* STMicroelectronics 7-byte UID (02 E0 ...), ATQA 42 00, SAK 20 */
    info.res_coll.size = NFC_TAG_14A_UID_DOUBLE_SIZE;
    info.res_coll.uid[0] = 0x02;
    info.res_coll.uid[1] = 0xE0;
    info.res_coll.uid[2] = 0x00;
    info.res_coll.uid[3] = 0x01;
    info.res_coll.uid[4] = 0x02;
    info.res_coll.uid[5] = 0x03;
    info.res_coll.uid[6] = 0x04;
    info.res_coll.atqa[0] = 0x42;
    info.res_coll.atqa[1] = 0x00;
    info.res_coll.sak[0]  = 0x20;

    static const uint8_t default_ats[] = {0x05, 0x75, 0x80, 0x60, 0x02};
    info.res_coll.ats.length = sizeof(default_ats);
    memcpy(info.res_coll.ats.data, default_ats, sizeof(default_ats));

    /* NFC Forum Type 4 Tag v2.0 Capability Container: MLe=59B, MLc=52B, NDEF E104, max=3584B */
    static const uint8_t default_cc[NFC_ST25TA_CC_LEN] = {
        0x00, 0x0F, /* CCLEN = 15 */
        0x20,       /* Mapping Version 2.0 */
        0x00, 0x3B, /* MLe = 59 bytes */
        0x00, 0x34, /* MLc = 52 bytes */
        0x04, 0x06, /* NDEF File Control TLV (T=04, L=06) */
        0xE1, 0x04, /* File ID = E104 */
        0x0E, 0x00, /* Max NDEF size = 3584 bytes */
        0x00,       /* Read access: open */
        0x00,       /* Write access: open */
    };
    memcpy(info.cc_file, default_cc, sizeof(default_cc));
    info.read_only = 0;

    /* Default NDEF URI record: https://github.com/RfidResearchGroup/ChameleonUltra */
    static const char default_uri[] = "github.com/RfidResearchGroup/ChameleonUltra";
    const uint8_t uri_len = (uint8_t)(sizeof(default_uri) - 1);
    const uint8_t payload_len = (uint8_t)(1 + uri_len); /* 0x04 ("https://") + uri */
    const uint16_t ndef_msg_len = (uint16_t)(4 + payload_len); /* D1 01 payload_len 55 + payload */
    info.ndef_file[0] = (uint8_t)((ndef_msg_len >> 8) & 0xFF);
    info.ndef_file[1] = (uint8_t)(ndef_msg_len & 0xFF);
    info.ndef_file[2] = 0xD1; /* MB|ME|SR|TNF=0x01 (Well-Known) */
    info.ndef_file[3] = 0x01; /* Type Length = 1 */
    info.ndef_file[4] = payload_len;
    info.ndef_file[5] = 0x55; /* 'U' (URI) */
    info.ndef_file[6] = 0x04; /* "https://" prefix */
    memcpy(&info.ndef_file[7], default_uri, uri_len);
    info.ndef_file_len = (uint16_t)(2 + ndef_msg_len);

    fds_slot_record_map_t map_info;
    get_fds_map_by_slot_sense_type_for_dump(slot, TAG_SENSE_HF, &map_info);
    return fds_write_sync(map_info.id, map_info.key, sizeof(info), &info);
}

bool nfc_tag_st25ta_read_ndef(uint16_t offset, uint16_t req_len,
                              uint16_t *out_total_len, uint8_t *out_read_only,
                              uint8_t *out_buf, uint16_t *out_actual_len) {
    if (m_tag_information == NULL || out_total_len == NULL || out_actual_len == NULL) {
        return false;
    }
    uint16_t nlen = (uint16_t)(((uint16_t)m_tag_information->ndef_file[0] << 8) |
                               m_tag_information->ndef_file[1]);
    if (nlen > NFC_ST25TA_MAX_NDEF_FILE - 2) {
        nlen = 0;
    }
    *out_total_len = nlen;
    if (out_read_only != NULL) {
        *out_read_only = m_tag_information->read_only;
    }
    if (offset >= nlen) {
        *out_actual_len = 0;
        return true;
    }
    uint16_t avail = (uint16_t)(nlen - offset);
    uint16_t copy_len = (req_len < avail) ? req_len : avail;
    if (copy_len > 0 && out_buf != NULL) {
        memcpy(out_buf, &m_tag_information->ndef_file[2 + offset], copy_len);
    }
    *out_actual_len = copy_len;
    return true;
}

bool nfc_tag_st25ta_write_ndef(uint16_t offset, uint16_t total_len,
                               uint8_t read_only, const uint8_t *data,
                               uint16_t chunk_len) {
    if (m_tag_information == NULL) return false;
    if (total_len > NFC_ST25TA_MAX_NDEF_FILE - 2) return false;
    if ((uint32_t)offset + chunk_len > total_len) return false;

    m_tag_information->ndef_file[0] = (uint8_t)((total_len >> 8) & 0xFF);
    m_tag_information->ndef_file[1] = (uint8_t)(total_len & 0xFF);
    if (chunk_len > 0 && data != NULL) {
        memcpy(&m_tag_information->ndef_file[2 + offset], data, chunk_len);
    }
    m_tag_information->ndef_file_len = (uint16_t)(2 + total_len);
    m_tag_information->read_only = read_only ? 1 : 0;
    m_tag_information->cc_file[14] = m_tag_information->read_only ? 0xFF : 0x00;
    return true;
}
