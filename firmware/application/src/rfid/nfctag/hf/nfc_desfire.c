/**
 * @file nfc_desfire.c
 * @brief MIFARE DESFire (D40/EV1/EV2) ISO14443-4 106 kbps emulation for ChameleonUltra
 *
 * Implements an on-chip ISO14443-4 DESFire emulator supporting both ISO7816-4
 * wrapped APDUs (`90 <ins> 00 00 [Lc data...] [Le]`) and native DESFire frames
 * (`<ins> [data...]`), including multi-frame `0xAF` continuation for
 * GetVersion, GetApplicationIDs, and ReadData.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <string.h>
#include "nfc_desfire.h"
#include "nfc_14a_4.h"
#include "nfc_14a.h"
#include "tag_emulation.h"
#include "tag_persistence.h"
#include "fds_util.h"

#define NRF_LOG_MODULE_NAME tag_desfire
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

/* DESFire commands */
#define DF_CMD_GET_KEY_SETTINGS  0x45
#define DF_CMD_SELECT_APP        0x5A
#define DF_CMD_GET_VERSION       0x60
#define DF_CMD_GET_APP_IDS       0x6A
#define DF_CMD_GET_VALUE         0x6C
#define DF_CMD_GET_FREE_MEM      0x6E
#define DF_CMD_GET_FILE_IDS      0x6F
#define DF_CMD_ADDITIONAL_FRAME  0xAF
#define DF_CMD_READ_DATA         0xBD
#define DF_CMD_GET_FILE_SETTINGS 0xF5

/* DESFire status codes */
#define DF_STATUS_OK                0x00
#define DF_STATUS_ILLEGAL_CMD       0x1C
#define DF_STATUS_LENGTH_ERROR      0x7E
#define DF_STATUS_PERMISSION_DENIED 0x9D
#define DF_STATUS_PARAMETER_ERROR   0x9E
#define DF_STATUS_APP_NOT_FOUND     0xA0
#define DF_STATUS_ADDITIONAL_FRAME  0xAF
#define DF_STATUS_BOUNDARY_ERROR    0xBE
#define DF_STATUS_FILE_NOT_FOUND    0xF0

/* Chunk size per DESFire frame (comfortably below 64B FIFO/FSC limits) */
#define DF_FRAME_CHUNK_SIZE 55

static nfc_tag_desfire_information_t *m_tag_information = NULL;
static nfc_tag_14a_coll_res_reference_t m_shadow_coll_res;
static nfc_tag_14a_4_tcl_state_t m_tcl_session_state;

/* Active session state (reset on field off / DESELECT) */
static int8_t  m_selected_app = -1; /* -1 = PICC master (000000) */
static uint8_t m_pending_cmd  = 0;
static uint8_t m_pending_step = 0;
static uint16_t m_pending_offset = 0;
static uint16_t m_pending_remaining = 0;

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

static int8_t find_app_index(const uint8_t aid[3]) {
    if (m_tag_information == NULL) return -1;
    for (uint8_t i = 0; i < m_tag_information->app_count && i < NFC_DESFIRE_MAX_APPS; i++) {
        if (memcmp(m_tag_information->apps[i].aid, aid, 3) == 0) {
            return (int8_t)i;
        }
    }
    return -1;
}

static int8_t find_file_index(uint8_t app_idx, uint8_t file_id) {
    if (m_tag_information == NULL) return -1;
    for (uint8_t i = 0; i < m_tag_information->file_count && i < NFC_DESFIRE_MAX_FILES; i++) {
        if (m_tag_information->files[i].app_idx == app_idx &&
                m_tag_information->files[i].file_id == file_id) {
            return (int8_t)i;
        }
    }
    return -1;
}

static void clear_pending_tx(void) {
    m_pending_cmd = 0;
    m_pending_step = 0;
    m_pending_offset = 0;
    m_pending_remaining = 0;
}

static void build_desfire_response(bool iso_wrapped, uint8_t status,
                                   const uint8_t *payload, uint16_t payload_len) {
    uint16_t max_payload = (uint16_t)(NFC_14A_4_MAX_APDU - 2);
    if (payload_len > max_payload) {
        payload_len = max_payload;
    }

    if (iso_wrapped) {
        if (payload_len > 0 && payload != NULL) {
            memcpy(m_tcl_session_state.m_resp_buf, payload, payload_len);
        }
        m_tcl_session_state.m_resp_buf[payload_len]     = 0x91;
        m_tcl_session_state.m_resp_buf[payload_len + 1] = status;
        m_tcl_session_state.m_resp_len = payload_len + 2;
    } else {
        m_tcl_session_state.m_resp_buf[0] = status;
        if (payload_len > 0 && payload != NULL) {
            memcpy(&m_tcl_session_state.m_resp_buf[1], payload, payload_len);
        }
        m_tcl_session_state.m_resp_len = payload_len + 1;
    }
    m_tcl_session_state.m_response_ready = true;
}

/* ------------------------------------------------------------------ */
/*  Anti-collision resource                                            */
/* ------------------------------------------------------------------ */

nfc_tag_14a_coll_res_reference_t *nfc_tag_desfire_get_coll_res(void) {
    if (m_tag_information == NULL) return NULL;
    m_shadow_coll_res.sak  = m_tag_information->res_coll.sak;
    m_shadow_coll_res.atqa = m_tag_information->res_coll.atqa;
    m_shadow_coll_res.uid  = m_tag_information->res_coll.uid;
    m_shadow_coll_res.size = &m_tag_information->res_coll.size;
    m_shadow_coll_res.ats  = &m_tag_information->res_coll.ats;
    return &m_shadow_coll_res;
}

/* ------------------------------------------------------------------ */
/*  State handler                                                      */
/* ------------------------------------------------------------------ */

static void nfc_tag_desfire_state_handler(uint8_t *data, uint16_t szBytes) {
    if (!nfc_tag_14a_4_base_handler(&m_tcl_session_state, data, szBytes)) {
        return;
    }

    if (m_tag_information == NULL || m_tcl_session_state.m_apdu_len == 0) {
        build_desfire_response(true, DF_STATUS_ILLEGAL_CMD, NULL, 0);
        NRF_NFCT->FRAMEDELAYMAX = 135600;
        nfc_tag_14a_4_base_respond(&m_tcl_session_state);
        return;
    }

    const uint8_t *apdu = m_tcl_session_state.m_apdu_buf;
    uint16_t apdu_len = m_tcl_session_state.m_apdu_len;

    bool iso_wrapped = false;
    uint8_t cmd = 0;
    const uint8_t *params = NULL;
    uint16_t params_len = 0;

    /* Detect ISO7816-4 wrapped DESFire APDU: 90 <INS> 00 00 [Lc <data>] [Le] */
    if (apdu_len >= 4 && apdu[0] == 0x90 && apdu[2] == 0x00 && apdu[3] == 0x00) {
        iso_wrapped = true;
        cmd = apdu[1];
        if (apdu_len >= 5) {
            if (apdu_len == 5) {
                /* Case 2: Le only, no Lc/data */
                params_len = 0;
            } else {
                uint8_t lc = apdu[4];
                if ((uint16_t)(5 + lc) <= apdu_len) {
                    params = &apdu[5];
                    params_len = lc;
                } else {
                    build_desfire_response(true, DF_STATUS_LENGTH_ERROR, NULL, 0);
                    NRF_NFCT->FRAMEDELAYMAX = 135600;
                    nfc_tag_14a_4_base_respond(&m_tcl_session_state);
                    return;
                }
            }
        }
    } else {
        /* Native DESFire frame: <CMD> [params...] */
        iso_wrapped = false;
        cmd = apdu[0];
        params = (apdu_len > 1) ? &apdu[1] : NULL;
        params_len = (apdu_len > 1) ? (apdu_len - 1) : 0;
    }

    if (cmd != DF_CMD_ADDITIONAL_FRAME) {
        clear_pending_tx();
    }

    switch (cmd) {
        case DF_CMD_GET_VERSION: {
            m_pending_cmd = DF_CMD_GET_VERSION;
            m_pending_step = 1;
            build_desfire_response(iso_wrapped, DF_STATUS_ADDITIONAL_FRAME,
                                   &m_tag_information->version[0], 7);
            break;
        }

        case DF_CMD_GET_FREE_MEM: {
            uint32_t free_bytes = (m_tag_information->data_used < NFC_DESFIRE_DATA_POOL_SIZE)
                                  ? (NFC_DESFIRE_DATA_POOL_SIZE - m_tag_information->data_used)
                                  : 0;
            uint8_t resp[3] = {
                (uint8_t)(free_bytes & 0xFF),
                (uint8_t)((free_bytes >> 8) & 0xFF),
                (uint8_t)((free_bytes >> 16) & 0xFF),
            };
            build_desfire_response(iso_wrapped, DF_STATUS_OK, resp, 3);
            break;
        }

        case DF_CMD_GET_KEY_SETTINGS: {
            if (m_selected_app < 0) {
                build_desfire_response(iso_wrapped, DF_STATUS_OK,
                                       m_tag_information->picc_key_settings, 2);
            } else {
                build_desfire_response(iso_wrapped, DF_STATUS_OK,
                                       m_tag_information->apps[m_selected_app].key_settings, 2);
            }
            break;
        }

        case DF_CMD_SELECT_APP: {
            if (params_len != 3) {
                build_desfire_response(iso_wrapped, DF_STATUS_LENGTH_ERROR, NULL, 0);
                break;
            }
            if (params[0] == 0x00 && params[1] == 0x00 && params[2] == 0x00) {
                m_selected_app = -1;
                build_desfire_response(iso_wrapped, DF_STATUS_OK, NULL, 0);
            } else {
                int8_t idx = find_app_index(params);
                if (idx >= 0) {
                    m_selected_app = idx;
                    build_desfire_response(iso_wrapped, DF_STATUS_OK, NULL, 0);
                } else {
                    build_desfire_response(iso_wrapped, DF_STATUS_APP_NOT_FOUND, NULL, 0);
                }
            }
            break;
        }

        case DF_CMD_GET_APP_IDS: {
            if (m_selected_app >= 0) {
                build_desfire_response(iso_wrapped, DF_STATUS_PERMISSION_DENIED, NULL, 0);
                break;
            }
            uint8_t aids[NFC_DESFIRE_MAX_APPS * 3];
            uint16_t count = m_tag_information->app_count;
            if (count > NFC_DESFIRE_MAX_APPS) count = NFC_DESFIRE_MAX_APPS;
            for (uint16_t i = 0; i < count; i++) {
                memcpy(&aids[i * 3], m_tag_information->apps[i].aid, 3);
            }
            build_desfire_response(iso_wrapped, DF_STATUS_OK, aids, count * 3);
            break;
        }

        case DF_CMD_GET_FILE_IDS: {
            if (m_selected_app < 0) {
                build_desfire_response(iso_wrapped, DF_STATUS_PERMISSION_DENIED, NULL, 0);
                break;
            }
            uint8_t fids[NFC_DESFIRE_MAX_FILES];
            uint16_t out_len = 0;
            for (uint8_t i = 0; i < m_tag_information->file_count && i < NFC_DESFIRE_MAX_FILES; i++) {
                if (m_tag_information->files[i].app_idx == (uint8_t)m_selected_app) {
                    fids[out_len++] = m_tag_information->files[i].file_id;
                }
            }
            build_desfire_response(iso_wrapped, DF_STATUS_OK, fids, out_len);
            break;
        }

        case DF_CMD_GET_FILE_SETTINGS: {
            if (m_selected_app < 0) {
                build_desfire_response(iso_wrapped, DF_STATUS_PERMISSION_DENIED, NULL, 0);
                break;
            }
            if (params_len != 1) {
                build_desfire_response(iso_wrapped, DF_STATUS_LENGTH_ERROR, NULL, 0);
                break;
            }
            int8_t fidx = find_file_index((uint8_t)m_selected_app, params[0]);
            if (fidx < 0) {
                build_desfire_response(iso_wrapped, DF_STATUS_FILE_NOT_FOUND, NULL, 0);
                break;
            }
            const nfc_desfire_file_t *f = &m_tag_information->files[fidx];
            if (f->file_type == 0x02) {
                /* Value file settings: 17 bytes */
                uint8_t resp[17] = {0};
                resp[0] = f->file_type;
                resp[1] = f->comm_mode;
                resp[2] = f->access_rights[0];
                resp[3] = f->access_rights[1];
                /* Upper limit = 0x7FFFFFFF */
                resp[8]  = 0xFF;
                resp[9]  = 0xFF;
                resp[10] = 0xFF;
                resp[11] = 0x7F;
                build_desfire_response(iso_wrapped, DF_STATUS_OK, resp, sizeof(resp));
            } else {
                /* Standard / Backup data file settings: 7 bytes */
                uint8_t resp[7];
                resp[0] = f->file_type;
                resp[1] = f->comm_mode;
                resp[2] = f->access_rights[0];
                resp[3] = f->access_rights[1];
                resp[4] = (uint8_t)(f->data_len & 0xFF);
                resp[5] = (uint8_t)((f->data_len >> 8) & 0xFF);
                resp[6] = 0x00;
                build_desfire_response(iso_wrapped, DF_STATUS_OK, resp, sizeof(resp));
            }
            break;
        }

        case DF_CMD_READ_DATA: {
            if (m_selected_app < 0) {
                build_desfire_response(iso_wrapped, DF_STATUS_PERMISSION_DENIED, NULL, 0);
                break;
            }
            if (params_len != 7) {
                build_desfire_response(iso_wrapped, DF_STATUS_LENGTH_ERROR, NULL, 0);
                break;
            }
            int8_t fidx = find_file_index((uint8_t)m_selected_app, params[0]);
            if (fidx < 0) {
                build_desfire_response(iso_wrapped, DF_STATUS_FILE_NOT_FOUND, NULL, 0);
                break;
            }
            const nfc_desfire_file_t *f = &m_tag_information->files[fidx];
            uint32_t offset = params[1] | ((uint32_t)params[2] << 8) | ((uint32_t)params[3] << 16);
            uint32_t req_len = params[4] | ((uint32_t)params[5] << 8) | ((uint32_t)params[6] << 16);
            if (offset > f->data_len) {
                build_desfire_response(iso_wrapped, DF_STATUS_BOUNDARY_ERROR, NULL, 0);
                break;
            }
            uint16_t avail = (uint16_t)(f->data_len - offset);
            uint16_t total_len = (req_len == 0 || req_len > avail) ? avail : (uint16_t)req_len;
            uint16_t pool_start = (uint16_t)(f->data_offset + offset);
            if ((uint32_t)pool_start + total_len > NFC_DESFIRE_DATA_POOL_SIZE) {
                build_desfire_response(iso_wrapped, DF_STATUS_BOUNDARY_ERROR, NULL, 0);
                break;
            }
            uint16_t chunk = (total_len > DF_FRAME_CHUNK_SIZE) ? DF_FRAME_CHUNK_SIZE : total_len;
            if (total_len > chunk) {
                m_pending_cmd = DF_CMD_READ_DATA;
                m_pending_offset = pool_start + chunk;
                m_pending_remaining = total_len - chunk;
                build_desfire_response(iso_wrapped, DF_STATUS_ADDITIONAL_FRAME,
                                       &m_tag_information->data_pool[pool_start], chunk);
            } else {
                build_desfire_response(iso_wrapped, DF_STATUS_OK,
                                       &m_tag_information->data_pool[pool_start], chunk);
            }
            break;
        }

        case DF_CMD_GET_VALUE: {
            if (m_selected_app < 0) {
                build_desfire_response(iso_wrapped, DF_STATUS_PERMISSION_DENIED, NULL, 0);
                break;
            }
            if (params_len != 1) {
                build_desfire_response(iso_wrapped, DF_STATUS_LENGTH_ERROR, NULL, 0);
                break;
            }
            int8_t fidx = find_file_index((uint8_t)m_selected_app, params[0]);
            if (fidx < 0) {
                build_desfire_response(iso_wrapped, DF_STATUS_FILE_NOT_FOUND, NULL, 0);
                break;
            }
            const nfc_desfire_file_t *f = &m_tag_information->files[fidx];
            if (f->file_type != 0x02) {
                build_desfire_response(iso_wrapped, DF_STATUS_PERMISSION_DENIED, NULL, 0);
                break;
            }
            uint32_t v = (uint32_t)f->value;
            uint8_t resp[4] = {
                (uint8_t)(v & 0xFF),
                (uint8_t)((v >> 8) & 0xFF),
                (uint8_t)((v >> 16) & 0xFF),
                (uint8_t)((v >> 24) & 0xFF),
            };
            build_desfire_response(iso_wrapped, DF_STATUS_OK, resp, 4);
            break;
        }

        case DF_CMD_ADDITIONAL_FRAME: {
            if (m_pending_cmd == DF_CMD_GET_VERSION) {
                if (m_pending_step == 1) {
                    m_pending_step = 2;
                    build_desfire_response(iso_wrapped, DF_STATUS_ADDITIONAL_FRAME,
                                           &m_tag_information->version[7], 7);
                } else if (m_pending_step == 2) {
                    clear_pending_tx();
                    build_desfire_response(iso_wrapped, DF_STATUS_OK,
                                           &m_tag_information->version[14], 14);
                } else {
                    clear_pending_tx();
                    build_desfire_response(iso_wrapped, DF_STATUS_PARAMETER_ERROR, NULL, 0);
                }
            } else if (m_pending_cmd == DF_CMD_READ_DATA && m_pending_remaining > 0) {
                uint16_t chunk = (m_pending_remaining > DF_FRAME_CHUNK_SIZE)
                                 ? DF_FRAME_CHUNK_SIZE
                                 : m_pending_remaining;
                uint16_t start = m_pending_offset;
                m_pending_offset += chunk;
                m_pending_remaining -= chunk;
                if (m_pending_remaining > 0) {
                    build_desfire_response(iso_wrapped, DF_STATUS_ADDITIONAL_FRAME,
                                           &m_tag_information->data_pool[start], chunk);
                } else {
                    clear_pending_tx();
                    build_desfire_response(iso_wrapped, DF_STATUS_OK,
                                           &m_tag_information->data_pool[start], chunk);
                }
            } else {
                clear_pending_tx();
                build_desfire_response(iso_wrapped, DF_STATUS_PARAMETER_ERROR, NULL, 0);
            }
            break;
        }

        default: {
            build_desfire_response(iso_wrapped, DF_STATUS_ILLEGAL_CMD, NULL, 0);
            break;
        }
    }

    NRF_NFCT->FRAMEDELAYMAX = 135600; /* 10 ms */
    nfc_tag_14a_4_base_respond(&m_tcl_session_state);
}

/* ------------------------------------------------------------------ */
/*  Reset handler                                                      */
/* ------------------------------------------------------------------ */

static void nfc_tag_desfire_reset_handler(void) {
    nfc_tag_14a_4_reset_state(&m_tcl_session_state);
    m_selected_app = -1;
    clear_pending_tx();
}

/* ------------------------------------------------------------------ */
/*  Data load / save / factory callbacks                               */
/* ------------------------------------------------------------------ */

int nfc_tag_desfire_data_loadcb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    int info_size = (int)sizeof(nfc_tag_desfire_information_t);
    if (buffer->length < info_size) {
        NRF_LOG_ERROR("DESFire loadcb: buffer too small (%d < %d)",
                      buffer->length, info_size);
        return info_size;
    }
    m_tag_information = (nfc_tag_desfire_information_t *)buffer->buffer;
    nfc_tag_desfire_reset_handler();

    nfc_tag_14a_handler_t handler = {
        .get_coll_res = nfc_tag_desfire_get_coll_res,
        .cb_state     = nfc_tag_desfire_state_handler,
        .cb_reset     = nfc_tag_desfire_reset_handler,
    };
    nfc_tag_14a_set_handler(&handler);
    return info_size;
}

int nfc_tag_desfire_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    (void)type;
    (void)buffer;
    return (int)sizeof(nfc_tag_desfire_information_t);
}

bool nfc_tag_desfire_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    if (tag_type != TAG_TYPE_DESFIRE) return false;

    static nfc_tag_desfire_information_t info;
    memset(&info, 0, sizeof(info));

    /* Standard 7-byte NXP DESFire EV2 anti-collision parameters (106 kbps only) */
    info.res_coll.size    = NFC_TAG_14A_UID_DOUBLE_SIZE;
    info.res_coll.atqa[0] = 0x44;
    info.res_coll.atqa[1] = 0x03;
    info.res_coll.sak[0]  = 0x20;
    info.res_coll.uid[0]  = 0x04;
    info.res_coll.uid[1]  = 0x52;
    info.res_coll.uid[2]  = 0x46;
    info.res_coll.uid[3]  = 0x49;
    info.res_coll.uid[4]  = 0x44;
    info.res_coll.uid[5]  = 0x00;
    info.res_coll.uid[6]  = 0x01;

    /* ATS advertising 106 kbps only (TA(1)=0x00, no higher bitrates) */
    static const uint8_t default_ats[] = {
        0x06, 0x75, 0x00, 0x81, 0x02, 0x80
    };
    info.res_coll.ats.length = sizeof(default_ats);
    memcpy(info.res_coll.ats.data, default_ats, sizeof(default_ats));

    /* Default 28-byte DESFire EV2 4KB GetVersion payload */
    static const uint8_t default_version[NFC_DESFIRE_VERSION_LEN] = {
        /* HW: NXP, DESFire, subtype 0x01, v18.0 (EV2), 4KB (0x18), ISO14443-4 */
        0x04, 0x01, 0x01, 0x12, 0x00, 0x18, 0x05,
        /* SW: NXP, DESFire, subtype 0x01, v2.0, 4KB, ISO14443-4 */
        0x04, 0x01, 0x01, 0x02, 0x00, 0x18, 0x05,
        /* 7-byte UID matching res_coll */
        0x04, 0x52, 0x46, 0x49, 0x44, 0x00, 0x01,
        /* 5-byte batch + prod week/year (W01/2025) */
        0x10, 0x20, 0x30, 0x40, 0x50, 0x01, 0x25,
    };
    memcpy(info.version, default_version, sizeof(default_version));

    info.picc_key_settings[0] = 0x0F; /* Free listing, changeable config */
    info.picc_key_settings[1] = 0x81; /* AES-128, 1 master key */

    fds_slot_record_map_t map_info;
    get_fds_map_by_slot_sense_type_for_dump(slot, TAG_SENSE_HF, &map_info);
    return fds_write_sync(map_info.id, map_info.key, sizeof(info), &info);
}

/* ------------------------------------------------------------------ */
/*  Host configuration helpers                                         */
/* ------------------------------------------------------------------ */

bool nfc_tag_desfire_get_version(uint8_t out_version[NFC_DESFIRE_VERSION_LEN]) {
    if (m_tag_information == NULL || out_version == NULL) return false;
    memcpy(out_version, m_tag_information->version, NFC_DESFIRE_VERSION_LEN);
    return true;
}

bool nfc_tag_desfire_set_version(const uint8_t version[NFC_DESFIRE_VERSION_LEN]) {
    if (m_tag_information == NULL || version == NULL) return false;
    memcpy(m_tag_information->version, version, NFC_DESFIRE_VERSION_LEN);
    return true;
}

bool nfc_tag_desfire_clear_data(uint8_t picc_ks0, uint8_t picc_ks1) {
    if (m_tag_information == NULL) return false;
    m_tag_information->picc_key_settings[0] = picc_ks0;
    m_tag_information->picc_key_settings[1] = picc_ks1;
    m_tag_information->app_count = 0;
    m_tag_information->file_count = 0;
    m_tag_information->data_used = 0;
    memset(m_tag_information->apps, 0, sizeof(m_tag_information->apps));
    memset(m_tag_information->files, 0, sizeof(m_tag_information->files));
    memset(m_tag_information->data_pool, 0, sizeof(m_tag_information->data_pool));
    m_selected_app = -1;
    clear_pending_tx();
    return true;
}

bool nfc_tag_desfire_add_app(const uint8_t aid[3], uint8_t ks0, uint8_t ks1) {
    if (m_tag_information == NULL || aid == NULL) return false;
    if (find_app_index(aid) >= 0) return false;
    if (m_tag_information->app_count >= NFC_DESFIRE_MAX_APPS) return false;

    nfc_desfire_app_t *app = &m_tag_information->apps[m_tag_information->app_count++];
    memcpy(app->aid, aid, 3);
    app->key_settings[0] = ks0;
    app->key_settings[1] = ks1;
    app->reserved = 0;
    return true;
}

bool nfc_tag_desfire_add_file(const uint8_t aid[3], uint8_t file_id, uint8_t file_type,
                              uint8_t comm_mode, uint8_t ar_low, uint8_t ar_high,
                              int32_t value, const uint8_t *data, uint16_t data_len) {
    if (m_tag_information == NULL || aid == NULL) return false;
    int8_t app_idx = find_app_index(aid);
    if (app_idx < 0) return false;
    if (find_file_index((uint8_t)app_idx, file_id) >= 0) return false;
    if (m_tag_information->file_count >= NFC_DESFIRE_MAX_FILES) return false;
    if ((uint32_t)m_tag_information->data_used + data_len > NFC_DESFIRE_DATA_POOL_SIZE) {
        return false;
    }

    nfc_desfire_file_t *f = &m_tag_information->files[m_tag_information->file_count++];
    f->app_idx = (uint8_t)app_idx;
    f->file_id = file_id;
    f->file_type = file_type;
    f->comm_mode = comm_mode;
    f->access_rights[0] = ar_low;
    f->access_rights[1] = ar_high;
    f->data_offset = m_tag_information->data_used;
    f->data_len = data_len;
    f->value = value;

    if (data_len > 0 && data != NULL) {
        memcpy(&m_tag_information->data_pool[f->data_offset], data, data_len);
        m_tag_information->data_used += data_len;
    }
    return true;
}

bool nfc_tag_desfire_append_file_data(const uint8_t aid[3], uint8_t file_id,
                                      const uint8_t *chunk, uint16_t chunk_len) {
    if (m_tag_information == NULL || aid == NULL || chunk == NULL || chunk_len == 0) {
        return false;
    }
    int8_t app_idx = find_app_index(aid);
    if (app_idx < 0) return false;
    int8_t fidx = find_file_index((uint8_t)app_idx, file_id);
    if (fidx < 0) return false;

    /* Only allow appending to the most recently allocated file at the tail of data_pool */
    nfc_desfire_file_t *f = &m_tag_information->files[fidx];
    if ((uint32_t)(f->data_offset + f->data_len) != m_tag_information->data_used) {
        return false;
    }
    if ((uint32_t)m_tag_information->data_used + chunk_len > NFC_DESFIRE_DATA_POOL_SIZE) {
        return false;
    }
    memcpy(&m_tag_information->data_pool[m_tag_information->data_used], chunk, chunk_len);
    m_tag_information->data_used += chunk_len;
    f->data_len += chunk_len;
    return true;
}
