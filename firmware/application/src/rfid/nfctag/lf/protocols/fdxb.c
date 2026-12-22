#include "fdxb.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "nordic_common.h"
#include "nrf_pwm.h"
#include "protocols.h"
#include "t55xx.h"
#include "tag_base_type.h"
#include "utils/diphase.h"

/*
 * ISO 11784 / 11785 FDX-B animal/livestock LF transponder protocol
 * Differential Biphase (inverted), RF/32, 128 bits per frame.
 *
 * Frame layout (128 bits):
 *   Bits   0..10  : Header 00000000001 (ten 0-bits followed by one 1-bit)
 *   Bits  11..82  : 8 data bytes (64 bits), each sent LSB-first + control bit '1'
 *   Bits  83..100 : 2 CRC-16/Kermit bytes (poly 0x8408, init 0x0000), each LSB-first + '1'
 *   Bits 101..127 : 3 extended trailer bytes, each LSB-first + control bit '1'
 *
 * Stored tag payload (11 bytes):
 *   bytes[0..7]  : 64-bit ISO 11784 data (national ID, country code, flags)
 *   bytes[8..10] : 24-bit extended trailer
 */

#define FDXB_RAW_BITS (128)
#define FDXB_PWM_SIZE (FDXB_RAW_BITS * 2 * 2) /* 2 half-bits * 2 passes for loop phase */
#define FDXB_T55XX_BLOCK_COUNT (5)            /* config + 4 data blocks (128 bits) */

/* Edge timing thresholds for RF/32 (1T=32, 1.5T=48, 2T=64 carrier cycles) */
#define FDXB_READ_TIME1_BASE (0x20)
#define FDXB_READ_TIME2_BASE (0x30)
#define FDXB_READ_TIME3_BASE (0x40)
#define FDXB_READ_JITTER     (0x08)

static nrf_pwm_values_wave_form_t m_fdxb_pwm_seq_vals[FDXB_PWM_SIZE] = {};

static const nrf_pwm_sequence_t m_fdxb_pwm_seq = {
    .values.p_wave_form = m_fdxb_pwm_seq_vals,
    .length = NRF_PWM_VALUES_LENGTH(m_fdxb_pwm_seq_vals),
    .repeats = 0,
    .end_delay = 0,
};

typedef struct {
    uint8_t data[FDXB_DATA_SIZE];
    uint8_t bits[FDXB_RAW_BITS];
    uint8_t bit_count;
    diphase *modem;
} fdxb_codec;

static uint16_t fdxb_crc16_kermit(const uint8_t *data, size_t len) {
    uint16_t crc = 0x0000;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            if (crc & 0x0001) {
                crc = (uint16_t)((crc >> 1) ^ 0x8408);
            } else {
                crc >>= 1;
            }
        }
    }
    return crc;
}

static void fdxb_build_frame(const uint8_t data[FDXB_DATA_SIZE], uint8_t frame[FDXB_RAW_BITS]) {
    int pos = 0;
    /* 11-bit header: 00000000001 */
    for (int i = 0; i < 10; i++) {
        frame[pos++] = 0;
    }
    frame[pos++] = 1;

    /* 8 data bytes, LSB-first, each followed by control bit 1 */
    for (int i = 0; i < 8; i++) {
        for (int b = 0; b < 8; b++) {
            frame[pos++] = (uint8_t)((data[i] >> b) & 0x01);
        }
        frame[pos++] = 1;
    }

    /* 2 CRC-16/Kermit bytes, LSB-first, each followed by control bit 1 */
    uint16_t crc = fdxb_crc16_kermit(data, 8);
    uint8_t crc_bytes[2] = { (uint8_t)(crc & 0xFF), (uint8_t)((crc >> 8) & 0xFF) };
    for (int i = 0; i < 2; i++) {
        for (int b = 0; b < 8; b++) {
            frame[pos++] = (uint8_t)((crc_bytes[i] >> b) & 0x01);
        }
        frame[pos++] = 1;
    }

    /* 3 extended trailer bytes, LSB-first, each followed by control bit 1 */
    for (int i = 0; i < 3; i++) {
        for (int b = 0; b < 8; b++) {
            frame[pos++] = (uint8_t)((data[8 + i] >> b) & 0x01);
        }
        frame[pos++] = 1;
    }
}

static bool fdxb_get_time(uint8_t interval, uint8_t base) {
    return interval >= (base - FDXB_READ_JITTER) &&
           interval <= (base + FDXB_READ_JITTER);
}

static uint8_t fdxb_period(uint8_t interval) {
    if (fdxb_get_time(interval, FDXB_READ_TIME1_BASE)) return 0;
    if (fdxb_get_time(interval, FDXB_READ_TIME2_BASE)) return 1;
    if (fdxb_get_time(interval, FDXB_READ_TIME3_BASE)) return 2;
    return 3;
}

static fdxb_codec *fdxb_alloc(void) {
    fdxb_codec *c = calloc(1, sizeof(fdxb_codec));
    if (c == NULL) return NULL;
    c->modem = calloc(1, sizeof(diphase));
    if (c->modem == NULL) {
        free(c);
        return NULL;
    }
    c->modem->rp = fdxb_period;
    return c;
}

static void fdxb_free(fdxb_codec *d) {
    if (d == NULL) return;
    if (d->modem) {
        free(d->modem);
        d->modem = NULL;
    }
    free(d);
}

static uint8_t *fdxb_get_data(fdxb_codec *d) {
    return d->data;
}

static void fdxb_decoder_start(fdxb_codec *d, uint8_t format) {
    (void)format;
    memset(d->data, 0, sizeof(d->data));
    memset(d->bits, 0, sizeof(d->bits));
    d->bit_count = 0;
    diphase_reset(d->modem);
}

static bool fdxb_try_decode(fdxb_codec *d) {
    /* Header must be 00000000001 */
    for (int i = 0; i < 10; i++) {
        if (d->bits[i] != 0) return false;
    }
    if (d->bits[10] != 1) return false;

    /* Verify all 13 control bits are 1 */
    for (int grp = 0; grp < 13; grp++) {
        if (d->bits[11 + grp * 9 + 8] != 1) return false;
    }

    /* Extract 8 data bytes (LSB-first) */
    uint8_t payload[8] = {0};
    for (int i = 0; i < 8; i++) {
        uint8_t b = 0;
        for (int bit = 0; bit < 8; bit++) {
            b |= (uint8_t)(d->bits[11 + i * 9 + bit] << bit);
        }
        payload[i] = b;
    }

    /* Extract 16-bit CRC (LSB-first) and verify */
    uint8_t crc_lo = 0, crc_hi = 0;
    for (int bit = 0; bit < 8; bit++) {
        crc_lo |= (uint8_t)(d->bits[11 + 8 * 9 + bit] << bit);
        crc_hi |= (uint8_t)(d->bits[11 + 9 * 9 + bit] << bit);
    }
    uint16_t rx_crc = (uint16_t)(crc_lo | ((uint16_t)crc_hi << 8));
    if (rx_crc != fdxb_crc16_kermit(payload, 8)) {
        return false;
    }

    /* Extract 3 trailer bytes */
    uint8_t trailer[3] = {0};
    for (int i = 0; i < 3; i++) {
        uint8_t b = 0;
        for (int bit = 0; bit < 8; bit++) {
            b |= (uint8_t)(d->bits[11 + (10 + i) * 9 + bit] << bit);
        }
        trailer[i] = b;
    }

    memcpy(&d->data[0], payload, 8);
    memcpy(&d->data[8], trailer, 3);
    return true;
}

static bool fdxb_push_bit(fdxb_codec *d, bool bit) {
    if (d->bit_count < FDXB_RAW_BITS) {
        d->bits[d->bit_count++] = (uint8_t)bit;
    } else {
        memmove(d->bits, d->bits + 1, FDXB_RAW_BITS - 1);
        d->bits[FDXB_RAW_BITS - 1] = (uint8_t)bit;
    }
    if (d->bit_count < FDXB_RAW_BITS) {
        return false;
    }
    return fdxb_try_decode(d);
}

static bool fdxb_decoder_feed(fdxb_codec *d, uint16_t interval) {
    bool bits[2] = {0};
    int8_t bitlen = 0;
    diphase_feed(d->modem, (uint8_t)interval, bits, &bitlen);
    if (bitlen == -1) {
        d->bit_count = 0;
        return false;
    }
    for (int i = 0; i < bitlen; i++) {
        if (fdxb_push_bit(d, bits[i])) {
            return true;
        }
    }
    return false;
}

/*
 * Diphase RF/32 PWM modulator (16 carrier cycles per half-bit at 125 kHz base:
 * counter_top = 15, channel_0 = 16 for HIGH or 0 for LOW).
 */
static const nrf_pwm_sequence_t *fdxb_modulator(fdxb_codec *d, uint8_t *buf) {
    (void)d;
    uint8_t frame[FDXB_RAW_BITS];
    fdxb_build_frame(buf, frame);

    bool level = false;
    int out = 0;
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < FDXB_RAW_BITS; i++) {
            bool bit = frame[i] != 0;
            level = !level;
            m_fdxb_pwm_seq_vals[out].channel_0 = level ? 16 : 0;
            m_fdxb_pwm_seq_vals[out].counter_top = 15;
            out++;

            if (!bit) {
                level = !level;
            }
            m_fdxb_pwm_seq_vals[out].channel_0 = level ? 16 : 0;
            m_fdxb_pwm_seq_vals[out].counter_top = 15;
            out++;
        }
    }

    return &m_fdxb_pwm_seq;
}

const protocol fdxb = {
    .tag_type = TAG_TYPE_FDXB,
    .data_size = FDXB_DATA_SIZE,
    .alloc = (codec_alloc)fdxb_alloc,
    .free = (codec_free)fdxb_free,
    .get_data = (codec_get_data)fdxb_get_data,
    .modulator = (modulator)fdxb_modulator,
    .decoder = {
        .start = (decoder_start)fdxb_decoder_start,
        .feed = (decoder_feed)fdxb_decoder_feed,
    },
};

uint8_t fdxb_t55xx_writer(uint8_t *uid, uint32_t *blks) {
    uint8_t frame[FDXB_RAW_BITS];
    fdxb_build_frame(uid, frame);

    blks[0] = T5577_FDXB_CONFIG;
    for (int blk = 0; blk < 4; blk++) {
        uint32_t word = 0;
        for (int bit = 0; bit < 32; bit++) {
            word = (word << 1) | (frame[blk * 32 + bit] & 0x01);
        }
        blks[1 + blk] = word;
    }
    return FDXB_T55XX_BLOCK_COUNT;
}
