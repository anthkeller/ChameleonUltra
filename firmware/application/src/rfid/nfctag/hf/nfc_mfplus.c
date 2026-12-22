/**
 * @file nfc_mfplus.c
 * @brief MIFARE Plus (S/X/SE/EV1/EV2) ISO14443-4 106 kbps & SL3 AES-128 emulation
 *
 * Implements an on-chip ISO14443-4 MIFARE Plus emulator supporting:
 *  - NXP AN10833 ATS historical bytes & 3-frame GetVersion (native & ISO7816-4 wrapped)
 *  - SL3 FirstAuthenticate (0x70 / 0x72) with hardware AES-128 CBC and NXP session key derivation
 *  - SL3 ResetAuth (0x78)
 *  - SL3 Read Plain (0x32 / 0x33 / 0x37) with AES-128 CMAC response authentication
 *  - SL3 Write Plain (0xA2 / 0xA3) with AES-128 CMAC response authentication
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <stdlib.h>
#include <string.h>
#include <nrf_crypto_aes.h>
#include "nrf_drv_rng.h"
#include "nfc_mfplus.h"
#include "nfc_14a_4.h"
#include "nfc_14a.h"
#include "tag_emulation.h"
#include "tag_persistence.h"
#include "fds_util.h"

#define NRF_LOG_MODULE_NAME tag_mfplus
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

/* MIFARE Plus commands */
#define MFP_CMD_READ_PLAIN_MAC_RESP     0x32
#define MFP_CMD_READ_PLAIN_MAC_BOTH     0x33
#define MFP_CMD_READ_PLAIN_NOMAC        0x37
#define MFP_CMD_GET_VERSION             0x60
#define MFP_CMD_FIRST_AUTH              0x70
#define MFP_CMD_FIRST_AUTH_CONT         0x72
#define MFP_CMD_FOLLOWING_AUTH          0x76
#define MFP_CMD_RESET_AUTH              0x78
#define MFP_CMD_WRITE_PLAIN_MAC_CMD     0xA2
#define MFP_CMD_WRITE_PLAIN_MAC_BOTH    0xA3
#define MFP_CMD_ADDITIONAL_FRAME        0xAF

/* MIFARE Plus status codes */
#define MFP_SC_OK                       0x90
#define MFP_SC_AUTH_ERROR               0x06
#define MFP_SC_CMD_OVERFLOW             0x07
#define MFP_SC_INVALID_MAC              0x08
#define MFP_SC_BLOCK_NOT_EXIST          0x09
#define MFP_SC_NOT_EXISTING_BLOCK       0x0A
#define MFP_SC_CMD_INVALID              0x0B
#define MFP_SC_LENGTH_ERROR             0x0C
#define MFP_SC_GEN_ERROR                0x0F

static nfc_tag_mfplus_information_t *m_tag_information = NULL;
static nfc_tag_14a_coll_res_reference_t m_shadow_coll_res;
static nfc_tag_14a_4_tcl_state_t m_tcl_session_state;
static nrf_crypto_aes_context_t m_aes_ctx;

/* Active session state (reset on field off / DESELECT / ResetAuth) */
static uint8_t  m_ver_step = 0;
static bool     m_ver_wrapped = false;
static uint8_t  m_auth_step = 0; /* 0=idle, 1=sent RndB waiting for 0x72 */
static bool     m_authed = false;
static uint16_t m_authed_key_blk = 0;
static uint8_t  m_auth_key[16];
static uint8_t  m_rnd_b[16];
static uint8_t  m_pcd_cap2[6];
static uint8_t  m_ti[4];
static uint8_t  m_k_enc[16];
static uint8_t  m_k_mac[16];
static uint16_t m_r_ctr = 0;
static uint16_t m_w_ctr = 0;
static uint32_t m_rng_counter = 0x5A3C19E7U;

/* ------------------------------------------------------------------ */
/*  Crypto & RNG helpers                                               */
/* ------------------------------------------------------------------ */

static void mfplus_random_bytes(uint8_t *out, size_t len) {
    uint8_t avail = 0;
    nrf_drv_rng_bytes_available(&avail);
    size_t hw = (avail < len) ? avail : len;
    if (hw > 0) {
        if (nrf_drv_rng_rand(out, (uint8_t)hw) != NRF_SUCCESS) {
            hw = 0;
        }
    }
    for (size_t i = hw; i < len; i++) {
        m_rng_counter = m_rng_counter * 1664525U + 1013904223U;
        out[i] = (uint8_t)(m_rng_counter >> 24);
    }
}

static bool mfplus_aes_cbc(nrf_crypto_operation_t op, const uint8_t key[16],
                           const uint8_t iv_in[16], const uint8_t *in,
                           size_t len, uint8_t *out) {
    uint8_t iv[16];
    uint8_t key_copy[16];
    if (iv_in != NULL) {
        memcpy(iv, iv_in, 16);
    } else {
        memset(iv, 0, 16);
    }
    memcpy(key_copy, key, 16);
    size_t out_len = len;
    ret_code_t err = nrf_crypto_aes_crypt(
        &m_aes_ctx, &g_nrf_crypto_aes_cbc_128_info, op,
        key_copy, iv, (uint8_t *)in, len, out, &out_len);
    return err == NRF_SUCCESS && out_len == len;
}

static bool mfplus_aes_cmac_trunc8(const uint8_t key[16], const uint8_t *msg,
                                   size_t len, uint8_t out_mac8[8]) {
    uint8_t iv[16] = {0};
    uint8_t key_copy[16];
    uint8_t full_mac[16] = {0};
    size_t mac_len = sizeof(full_mac);
    memcpy(key_copy, key, 16);
    ret_code_t err = nrf_crypto_aes_crypt(
        &m_aes_ctx, &g_nrf_crypto_aes_cmac_128_info, NRF_CRYPTO_MAC_CALCULATE,
        key_copy, iv, (uint8_t *)msg, len, full_mac, &mac_len);
    if (err != NRF_SUCCESS || mac_len != 16) {
        return false;
    }
    /* MIFARE Plus SL3 truncates CMAC by taking odd-indexed bytes 1,3,5,7,9,11,13,15 */
    for (int i = 0; i < 8; i++) {
        out_mac8[i] = full_mac[2 * i + 1];
    }
    return true;
}

static void mfplus_derive_session_keys(const uint8_t key[16],
                                       const uint8_t rnd_a[16],
                                       const uint8_t rnd_b[16]) {
    uint8_t sv1[16];
    uint8_t sv2[16];
    /* NXP MF1P(H)x2101 Section 12.6 session key derivation */
    memcpy(&sv1[0], &rnd_a[11], 5);
    memcpy(&sv1[5], &rnd_b[11], 5);
    for (int i = 0; i < 5; i++) {
        sv1[10 + i] = (uint8_t)(rnd_a[4 + i] ^ rnd_b[4 + i]);
    }
    sv1[15] = 0x11;

    memcpy(&sv2[0], &rnd_a[7], 5);
    memcpy(&sv2[5], &rnd_b[7], 5);
    for (int i = 0; i < 5; i++) {
        sv2[10 + i] = (uint8_t)(rnd_a[i] ^ rnd_b[i]);
    }
    sv2[15] = 0x22;

    mfplus_aes_cbc(NRF_CRYPTO_ENCRYPT, key, NULL, sv1, 16, m_k_enc);
    mfplus_aes_cbc(NRF_CRYPTO_ENCRYPT, key, NULL, sv2, 16, m_k_mac);
}

static const uint8_t *mfplus_lookup_key(uint16_t key_block_no) {
    if (m_tag_information == NULL) return NULL;
    if (key_block_no >= 0x4000 && key_block_no < (0x4000 + NFC_MFPLUS_MAX_KEYS)) {
        return m_tag_information->sector_keys[key_block_no - 0x4000];
    }
    return m_tag_information->default_key;
}

static void mfplus_reset_session(void) {
    m_ver_step = 0;
    m_ver_wrapped = false;
    m_auth_step = 0;
    m_authed = false;
    m_authed_key_blk = 0;
    m_r_ctr = 0;
    m_w_ctr = 0;
}

static void mfplus_set_response(const uint8_t *resp, uint16_t len) {
    if (len > NFC_14A_4_MAX_APDU) {
        len = NFC_14A_4_MAX_APDU;
    }
    if (len > 0 && resp != NULL) {
        memcpy(m_tcl_session_state.m_resp_buf, resp, len);
    }
    m_tcl_session_state.m_resp_len = len;
    m_tcl_session_state.m_response_ready = true;
}

static void mfplus_set_status(uint8_t sc) {
    mfplus_set_response(&sc, 1);
}

static void mfplus_send_version_chunk(bool wrapped, uint8_t step) {
    uint8_t buf[20];
    uint16_t len = 0;
    uint8_t df_status = 0xAF;

    if (step == 0) {
        memcpy(buf, &m_tag_information->version[0], 7);
        len = 7;
        m_ver_step = 1;
        m_ver_wrapped = wrapped;
    } else if (step == 1) {
        memcpy(buf, &m_tag_information->version[7], 7);
        len = 7;
        m_ver_step = 2;
        m_ver_wrapped = wrapped;
    } else {
        memcpy(buf, &m_tag_information->version[14], 14);
        len = 14;
        df_status = 0x00;
        m_ver_step = 0;
    }

    if (wrapped) {
        buf[len++] = 0x91;
        buf[len++] = df_status;
        mfplus_set_response(buf, len);
    } else {
        uint8_t native[20];
        native[0] = df_status;
        memcpy(&native[1], buf, len);
        mfplus_set_response(native, (uint16_t)(len + 1));
    }
}

/* ------------------------------------------------------------------ */
/*  Anti-collision resource                                            */
/* ------------------------------------------------------------------ */

nfc_tag_14a_coll_res_reference_t *nfc_tag_mfplus_get_coll_res(void) {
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

static void nfc_tag_mfplus_state_handler(uint8_t *data, uint16_t szBytes) {
    if (!nfc_tag_14a_4_base_handler(&m_tcl_session_state, data, szBytes)) {
        return;
    }

    if (m_tag_information == NULL || m_tcl_session_state.m_apdu_len == 0) {
        mfplus_set_status(MFP_SC_CMD_INVALID);
        NRF_NFCT->FRAMEDELAYMAX = 135600;
        nfc_tag_14a_4_base_respond(&m_tcl_session_state);
        return;
    }

    const uint8_t *apdu = m_tcl_session_state.m_apdu_buf;
    uint16_t apdu_len = m_tcl_session_state.m_apdu_len;

    /* ISO7816-4 wrapped GetVersion (90 60 00 00 00 / 90 AF 00 00 00) */
    if (apdu_len >= 4 && apdu[0] == 0x90 && apdu[2] == 0x00 && apdu[3] == 0x00) {
        if (apdu[1] == MFP_CMD_GET_VERSION) {
            mfplus_send_version_chunk(true, 0);
            goto finish;
        }
        if (apdu[1] == MFP_CMD_ADDITIONAL_FRAME && m_ver_step > 0 && m_ver_wrapped) {
            mfplus_send_version_chunk(true, m_ver_step);
            goto finish;
        }
    }

    const uint8_t cmd = apdu[0];

    switch (cmd) {
        case MFP_CMD_GET_VERSION:
            mfplus_send_version_chunk(false, 0);
            break;

        case MFP_CMD_ADDITIONAL_FRAME:
            if (m_ver_step > 0 && !m_ver_wrapped) {
                mfplus_send_version_chunk(false, m_ver_step);
            } else {
                mfplus_set_status(MFP_SC_CMD_INVALID);
            }
            break;

        case MFP_CMD_RESET_AUTH:
            mfplus_reset_session();
            mfplus_set_status(MFP_SC_OK);
            break;

        case MFP_CMD_FIRST_AUTH: {
            /* Format: 0x70 || BNr_lo || BNr_hi || LenCap || [PCDCap2[LenCap]] */
            m_ver_step = 0;
            if (apdu_len < 4) {
                mfplus_set_status(MFP_SC_LENGTH_ERROR);
                break;
            }
            uint16_t key_blk = (uint16_t)(apdu[1] | ((uint16_t)apdu[2] << 8));
            uint8_t len_cap = apdu[3];
            if (len_cap > 6 || apdu_len < (uint16_t)(4 + len_cap)) {
                mfplus_set_status(MFP_SC_LENGTH_ERROR);
                break;
            }
            const uint8_t *key = mfplus_lookup_key(key_blk);
            if (key == NULL) {
                mfplus_set_status(MFP_SC_BLOCK_NOT_EXIST);
                break;
            }
            memcpy(m_auth_key, key, 16);
            memset(m_pcd_cap2, 0, sizeof(m_pcd_cap2));
            if (len_cap > 0) {
                memcpy(m_pcd_cap2, &apdu[4], len_cap);
            }
            mfplus_random_bytes(m_rnd_b, 16);

            uint8_t resp[17];
            resp[0] = MFP_SC_OK;
            if (!mfplus_aes_cbc(NRF_CRYPTO_ENCRYPT, m_auth_key, NULL, m_rnd_b, 16, &resp[1])) {
                mfplus_set_status(MFP_SC_GEN_ERROR);
                break;
            }
            m_authed_key_blk = key_blk;
            m_auth_step = 1;
            mfplus_set_response(resp, sizeof(resp));
            break;
        }

        case MFP_CMD_FIRST_AUTH_CONT: {
            /* Format: 0x72 || E(K, RndA[16] || RndB'[16]) */
            if (m_auth_step != 1) {
                mfplus_set_status(MFP_SC_CMD_INVALID);
                break;
            }
            m_auth_step = 0;
            if (apdu_len != 33) {
                mfplus_set_status(MFP_SC_LENGTH_ERROR);
                break;
            }
            uint8_t dec[32];
            if (!mfplus_aes_cbc(NRF_CRYPTO_DECRYPT, m_auth_key, NULL, &apdu[1], 32, dec)) {
                mfplus_set_status(MFP_SC_AUTH_ERROR);
                break;
            }
            /* Verify RndB' == rotl1(RndB) */
            uint8_t expected_rnd_b_rot[16];
            memcpy(&expected_rnd_b_rot[0], &m_rnd_b[1], 15);
            expected_rnd_b_rot[15] = m_rnd_b[0];
            if (memcmp(&dec[16], expected_rnd_b_rot, 16) != 0) {
                mfplus_reset_session();
                mfplus_set_status(MFP_SC_AUTH_ERROR);
                break;
            }

            const uint8_t *rnd_a = &dec[0];
            mfplus_random_bytes(m_ti, 4);
            mfplus_derive_session_keys(m_auth_key, rnd_a, m_rnd_b);
            m_r_ctr = 0;
            m_w_ctr = 0;
            m_authed = true;

            /* Plaintext: TI[4] || RndA'[16] || PICCCap2[6] || PCDCap2[6] */
            uint8_t plain[32];
            memcpy(&plain[0], m_ti, 4);
            memcpy(&plain[4], &rnd_a[1], 15);
            plain[19] = rnd_a[0];
            memset(&plain[20], 0, 6); /* PICCCap2 */
            memcpy(&plain[26], m_pcd_cap2, 6);

            uint8_t resp[33];
            resp[0] = MFP_SC_OK;
            if (!mfplus_aes_cbc(NRF_CRYPTO_ENCRYPT, m_auth_key, NULL, plain, 32, &resp[1])) {
                mfplus_reset_session();
                mfplus_set_status(MFP_SC_GEN_ERROR);
                break;
            }
            mfplus_set_response(resp, sizeof(resp));
            break;
        }

        case MFP_CMD_READ_PLAIN_MAC_RESP:
        case MFP_CMD_READ_PLAIN_MAC_BOTH:
        case MFP_CMD_READ_PLAIN_NOMAC: {
            if (!m_authed) {
                mfplus_set_status(MFP_SC_AUTH_ERROR);
                break;
            }
            /* 0x33 includes 8-byte MAC on command (12 bytes total); 0x32/0x37 are 4 bytes */
            uint16_t min_len = (cmd == MFP_CMD_READ_PLAIN_MAC_BOTH) ? 12 : 4;
            if (apdu_len < min_len) {
                mfplus_set_status(MFP_SC_LENGTH_ERROR);
                break;
            }
            uint16_t bnr = (uint16_t)(apdu[1] | ((uint16_t)apdu[2] << 8));
            uint8_t count = apdu[3];
            if (count == 0 || count > 3) {
                mfplus_set_status(MFP_SC_LENGTH_ERROR);
                break;
            }
            if ((uint32_t)bnr + count > m_tag_information->block_count ||
                (uint32_t)bnr + count > NFC_MFPLUS_MAX_BLOCKS) {
                mfplus_set_status(MFP_SC_BLOCK_NOT_EXIST);
                break;
            }

            m_r_ctr++;

            uint8_t resp[1 + 3 * NFC_MFPLUS_BLOCK_LEN + 8];
            uint16_t data_len = (uint16_t)(count * NFC_MFPLUS_BLOCK_LEN);
            resp[0] = MFP_SC_OK;
            memcpy(&resp[1], m_tag_information->blocks[bnr], data_len);

            if (cmd == MFP_CMD_READ_PLAIN_NOMAC) {
                mfplus_set_response(resp, (uint16_t)(1 + data_len));
            } else {
                /* CMAC input: SC(0x90) || R_Ctr_LE[2] || TI[4] || Data[data_len] */
                uint8_t mac_in[7 + 3 * NFC_MFPLUS_BLOCK_LEN];
                mac_in[0] = MFP_SC_OK;
                mac_in[1] = (uint8_t)(m_r_ctr & 0xFF);
                mac_in[2] = (uint8_t)((m_r_ctr >> 8) & 0xFF);
                memcpy(&mac_in[3], m_ti, 4);
                memcpy(&mac_in[7], &resp[1], data_len);
                mfplus_aes_cmac_trunc8(m_k_mac, mac_in, (size_t)(7 + data_len), &resp[1 + data_len]);
                mfplus_set_response(resp, (uint16_t)(1 + data_len + 8));
            }
            break;
        }

        case MFP_CMD_WRITE_PLAIN_MAC_CMD:
        case MFP_CMD_WRITE_PLAIN_MAC_BOTH: {
            if (!m_authed) {
                mfplus_set_status(MFP_SC_AUTH_ERROR);
                break;
            }
            /* Format: cmd || BNr[2 LE] || Data[16] || MAC[8] */
            if (apdu_len < 27) {
                mfplus_set_status(MFP_SC_LENGTH_ERROR);
                break;
            }
            uint16_t bnr = (uint16_t)(apdu[1] | ((uint16_t)apdu[2] << 8));
            if (bnr == 0 || bnr >= m_tag_information->block_count || bnr >= NFC_MFPLUS_MAX_BLOCKS) {
                mfplus_set_status(MFP_SC_BLOCK_NOT_EXIST);
                break;
            }
            memcpy(m_tag_information->blocks[bnr], &apdu[3], NFC_MFPLUS_BLOCK_LEN);
            m_w_ctr++;

            if (cmd == MFP_CMD_WRITE_PLAIN_MAC_CMD) {
                mfplus_set_status(MFP_SC_OK);
            } else {
                uint8_t mac_in[7];
                mac_in[0] = MFP_SC_OK;
                mac_in[1] = (uint8_t)(m_w_ctr & 0xFF);
                mac_in[2] = (uint8_t)((m_w_ctr >> 8) & 0xFF);
                memcpy(&mac_in[3], m_ti, 4);
                uint8_t resp[9];
                resp[0] = MFP_SC_OK;
                mfplus_aes_cmac_trunc8(m_k_mac, mac_in, sizeof(mac_in), &resp[1]);
                mfplus_set_response(resp, sizeof(resp));
            }
            break;
        }

        default:
            mfplus_set_status(MFP_SC_CMD_INVALID);
            break;
    }

finish:
    NRF_NFCT->FRAMEDELAYMAX = 135600;
    nfc_tag_14a_4_base_respond(&m_tcl_session_state);
}

static void nfc_tag_mfplus_reset_handler(void) {
    nfc_tag_14a_4_reset_state(&m_tcl_session_state);
    mfplus_reset_session();
}

/* ------------------------------------------------------------------ */
/*  tag_base_map callbacks                                             */
/* ------------------------------------------------------------------ */

int nfc_tag_mfplus_data_loadcb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    if (type != TAG_TYPE_MIFARE_PLUS) return 0;
    if (buffer->length < sizeof(nfc_tag_mfplus_information_t)) return 0;

    m_tag_information = (nfc_tag_mfplus_information_t *)buffer->buffer;
    if (m_tag_information->block_count == 0 || m_tag_information->block_count > NFC_MFPLUS_MAX_BLOCKS) {
        m_tag_information->block_count = NFC_MFPLUS_MAX_BLOCKS;
    }

    mfplus_reset_session();
    nfc_tag_14a_4_reset_state(&m_tcl_session_state);

    nfc_tag_14a_handler_t handler = {
        .get_coll_res = nfc_tag_mfplus_get_coll_res,
        .cb_state = nfc_tag_mfplus_state_handler,
        .cb_reset = nfc_tag_mfplus_reset_handler,
    };
    nfc_tag_14a_set_handler(&handler);
    NRF_LOG_INFO("Loaded MIFARE Plus slot (SL%u, %u blocks)",
                 m_tag_information->security_level, m_tag_information->block_count);
    return sizeof(nfc_tag_mfplus_information_t);
}

int nfc_tag_mfplus_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    if (type != TAG_TYPE_MIFARE_PLUS) return 0;
    return sizeof(nfc_tag_mfplus_information_t);
}

bool nfc_tag_mfplus_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    if (tag_type != TAG_TYPE_MIFARE_PLUS) return false;

    static nfc_tag_mfplus_information_t info;
    memset(&info, 0, sizeof(info));

    /* Default 7-byte NXP UID, ATQA 44 00, SAK 20 (ISO14443-4 SL3) */
    info.res_coll.size = NFC_TAG_14A_UID_DOUBLE_SIZE;
    info.res_coll.uid[0] = 0x04;
    info.res_coll.uid[1] = 0x11;
    info.res_coll.uid[2] = 0x22;
    info.res_coll.uid[3] = 0x33;
    info.res_coll.uid[4] = 0x44;
    info.res_coll.uid[5] = 0x55;
    info.res_coll.uid[6] = 0x66;
    info.res_coll.atqa[0] = 0x44;
    info.res_coll.atqa[1] = 0x00;
    info.res_coll.sak[0] = 0x20;

    /* NXP AN10833 MIFARE Plus EV1 2K ATS: TL=0C T0=75 TA=77 TB=80 TC=02 + C1 05 2F 2F 01 BC D6 */
    static const uint8_t default_ats[] = {
        0x0C, 0x75, 0x77, 0x80, 0x02,
        0xC1, 0x05, 0x2F, 0x2F, 0x01, 0xBC, 0xD6
    };
    info.res_coll.ats.length = sizeof(default_ats);
    memcpy(info.res_coll.ats.data, default_ats, sizeof(default_ats));

    /* Default NXP MIFARE Plus EV1 2K GetVersion (28 bytes) */
    static const uint8_t default_version[NFC_MFPLUS_VERSION_LEN] = {
        /* HW: NXP, MIFARE Plus EV1, subtype 01, v1.1, 2KB (0x16), ISO14443-4 */
        0x04, 0x02, 0x01, 0x01, 0x01, 0x16, 0x05,
        /* SW: NXP, MIFARE Plus EV1, subtype 01, v1.1, 2KB (0x16), ISO14443-4 */
        0x04, 0x02, 0x01, 0x01, 0x01, 0x16, 0x05,
        /* UID (7) + Batch (5) + CW + Year */
        0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0xC1, 0x05, 0x2F, 0x2F, 0x01,
        0x01, 0x26,
    };
    memcpy(info.version, default_version, sizeof(default_version));
    info.security_level = 3;
    info.block_count = NFC_MFPLUS_MAX_BLOCKS;

    /* Factory default AES-128 keys: all 0xFF (NXP transport default) */
    memset(info.default_key, 0xFF, sizeof(info.default_key));
    memset(info.sector_keys, 0xFF, sizeof(info.sector_keys));

    /* Populate Block 0 manufacturer block with UID */
    memcpy(info.blocks[0], info.res_coll.uid, 7);

    fds_slot_record_map_t map_info;
    get_fds_map_by_slot_sense_type_for_dump(slot, TAG_SENSE_HF, &map_info);
    return fds_write_sync(map_info.id, map_info.key, sizeof(info), &info);
}

/* ------------------------------------------------------------------ */
/*  Host configuration helpers                                         */
/* ------------------------------------------------------------------ */

bool nfc_tag_mfplus_get_config(uint8_t out_version[NFC_MFPLUS_VERSION_LEN],
                               uint8_t *out_sl, uint8_t *out_block_count) {
    if (m_tag_information == NULL || out_version == NULL) return false;
    memcpy(out_version, m_tag_information->version, NFC_MFPLUS_VERSION_LEN);
    if (out_sl != NULL) *out_sl = m_tag_information->security_level;
    if (out_block_count != NULL) *out_block_count = m_tag_information->block_count;
    return true;
}

bool nfc_tag_mfplus_set_config(const uint8_t version[NFC_MFPLUS_VERSION_LEN],
                               uint8_t sl, uint8_t block_count) {
    if (m_tag_information == NULL || version == NULL) return false;
    if (block_count == 0 || block_count > NFC_MFPLUS_MAX_BLOCKS) return false;
    memcpy(m_tag_information->version, version, NFC_MFPLUS_VERSION_LEN);
    m_tag_information->security_level = sl;
    m_tag_information->block_count = block_count;
    return true;
}

bool nfc_tag_mfplus_set_key(uint16_t key_block_no, const uint8_t key[NFC_MFPLUS_KEY_LEN]) {
    if (m_tag_information == NULL || key == NULL) return false;
    if (key_block_no == 0xFFFF) {
        memcpy(m_tag_information->default_key, key, NFC_MFPLUS_KEY_LEN);
        return true;
    }
    if (key_block_no >= 0x4000 && key_block_no < (0x4000 + NFC_MFPLUS_MAX_KEYS)) {
        memcpy(m_tag_information->sector_keys[key_block_no - 0x4000], key, NFC_MFPLUS_KEY_LEN);
        return true;
    }
    return false;
}

bool nfc_tag_mfplus_set_blocks(uint8_t start_block, uint8_t count, const uint8_t *data) {
    if (m_tag_information == NULL || data == NULL || count == 0) return false;
    if ((uint16_t)start_block + count > NFC_MFPLUS_MAX_BLOCKS) return false;
    memcpy(m_tag_information->blocks[start_block], data, (size_t)count * NFC_MFPLUS_BLOCK_LEN);
    return true;
}

bool nfc_tag_mfplus_get_blocks(uint8_t start_block, uint8_t count, uint8_t *out_data) {
    if (m_tag_information == NULL || out_data == NULL || count == 0) return false;
    if ((uint16_t)start_block + count > NFC_MFPLUS_MAX_BLOCKS) return false;
    memcpy(out_data, m_tag_information->blocks[start_block], (size_t)count * NFC_MFPLUS_BLOCK_LEN);
    return true;
}
