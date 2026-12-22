#include "awid.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "nrf_pwm.h"
#include "t55xx.h"
#include "tag_base_type.h"

/*
 * AWID 125 kHz LF protocol (FSK2a at RF/50, 96-bit frame)
 *
 * Frame layout (96 bits, MSB first):
 *   Bits  0..7  : Preamble 0x01 (00000001)
 *   Bits  8..95 : 22 x 4-bit blocks, each containing 3 data bits + 1 odd parity bit
 *                 (sum of 4 bits is odd, preventing 00000001 false preambles).
 *
 * Stored tag payload (12 bytes):
 *   Full 96-bit raw frame (bytes[0] == 0x01), supporting all AWID bit-lengths
 *   (26-bit, 34-bit, 37-bit, 50-bit).
 */

#define AWID_FRAME_BITS      (96)
#define AWID_BUFFER_BITS     (104)
#define AWID_PREAMBLE_BITS   (8)
#define AWID_PREAMBLE        (0x01)
#define AWID_FSK_BITRATE     (50)
#define AWID_PHASE_COUNT     (2)
#define AWID_PHASE_OFFSET    (25)
#define AWID_GOERTZEL_15625  (1.41421356237f)
#define AWID_GOERTZEL_12500  (1.61803398875f)
#define AWID_PWM_MAX_ENTRIES (AWID_FRAME_BITS * 7)
#define AWID_T55XX_BLOCK_COUNT (4) /* config + 3 data blocks (96 bits) */

static nrf_pwm_values_wave_form_t m_awid_pwm_seq_vals[AWID_PWM_MAX_ENTRIES] = {};

static nrf_pwm_sequence_t m_awid_pwm_seq = {
    .values.p_wave_form = m_awid_pwm_seq_vals,
    .length = 0,
    .repeats = 0,
    .end_delay = 0,
};

typedef struct {
    uint16_t samples[AWID_FSK_BITRATE];
    uint8_t sample_count;
} awid_fsk_demod;

typedef struct {
    uint8_t encoded_bits[AWID_BUFFER_BITS];
    uint8_t encoded_bit_count;
    awid_fsk_demod demod;
} awid_phase;

typedef struct {
    uint8_t data[AWID_DATA_SIZE];
    uint8_t candidate[AWID_DATA_SIZE];
    bool has_candidate;
    uint8_t input_sample_count;
    awid_phase phases[AWID_PHASE_COUNT];
} awid_codec;

static bool awid_preamble_valid(const uint8_t *frame) {
    for (uint8_t i = 0; i < AWID_PREAMBLE_BITS; i++) {
        uint8_t expected = (uint8_t)((AWID_PREAMBLE >> (7 - i)) & 0x01);
        if (frame[i] != expected) return false;
    }
    return true;
}

static float awid_goertzel_power(float coeff, const uint16_t *samples, float mean) {
    float z1 = 0.0f;
    float z2 = 0.0f;
    for (uint8_t i = 0; i < AWID_FSK_BITRATE; i++) {
        float z0 = coeff * z1 - z2 + ((float)samples[i] - mean);
        z2 = z1;
        z1 = z0;
    }
    return z1 * z1 + z2 * z2 - coeff * z1 * z2;
}

static bool awid_fsk_feed(awid_fsk_demod *demod, uint16_t sample, bool *bit) {
    demod->samples[demod->sample_count++] = sample;
    if (demod->sample_count < AWID_FSK_BITRATE) {
        return false;
    }

    uint32_t sum = 0;
    for (uint8_t i = 0; i < AWID_FSK_BITRATE; i++) {
        sum += demod->samples[i];
    }
    float mean = (float)sum / (float)AWID_FSK_BITRATE;
    float fc8_power = awid_goertzel_power(AWID_GOERTZEL_15625, demod->samples, mean);
    float fc10_power = awid_goertzel_power(AWID_GOERTZEL_12500, demod->samples, mean);

    *bit = fc10_power > fc8_power;
    demod->sample_count = 0;
    return true;
}

static bool awid_decode_frame(const awid_phase *phase, uint8_t *output) {
    if (phase->encoded_bit_count < AWID_BUFFER_BITS ||
            !awid_preamble_valid(phase->encoded_bits) ||
            !awid_preamble_valid(phase->encoded_bits + AWID_FRAME_BITS)) {
        return false;
    }

    /* Verify odd parity across all 22 4-bit blocks following preamble */
    for (uint8_t blk = 0; blk < 22; blk++) {
        uint8_t base = (uint8_t)(AWID_PREAMBLE_BITS + blk * 4);
        uint8_t parity = phase->encoded_bits[base] ^
                         phase->encoded_bits[base + 1] ^
                         phase->encoded_bits[base + 2] ^
                         phase->encoded_bits[base + 3];
        if (parity != 1) {
            return false;
        }
    }

    /* Pack the validated 96-bit frame into 12 bytes */
    memset(output, 0, AWID_DATA_SIZE);
    for (uint8_t i = 0; i < AWID_FRAME_BITS; i++) {
        if (phase->encoded_bits[i]) {
            output[i / 8] |= (uint8_t)(1U << (7 - (i % 8)));
        }
    }
    return true;
}

static void awid_push_bit(awid_phase *phase, bool bit) {
    if (phase->encoded_bit_count < AWID_BUFFER_BITS) {
        phase->encoded_bits[phase->encoded_bit_count++] = (uint8_t)bit;
        return;
    }
    memmove(phase->encoded_bits, phase->encoded_bits + 1, AWID_BUFFER_BITS - 1);
    phase->encoded_bits[AWID_BUFFER_BITS - 1] = (uint8_t)bit;
}

static bool awid_phase_feed(awid_phase *phase, uint16_t sample, uint8_t *data) {
    bool bit = false;
    if (!awid_fsk_feed(&phase->demod, sample, &bit)) {
        return false;
    }
    awid_push_bit(phase, bit);
    return awid_decode_frame(phase, data);
}

static void *awid_alloc(void) {
    return calloc(1, sizeof(awid_codec));
}

static void awid_free(void *codec_ptr) {
    free(codec_ptr);
}

static uint8_t *awid_get_data(void *codec_ptr) {
    awid_codec *codec = (awid_codec *)codec_ptr;
    return codec == NULL ? NULL : codec->data;
}

static void awid_decoder_start(void *codec_ptr, uint8_t format) {
    (void)format;
    awid_codec *codec = (awid_codec *)codec_ptr;
    if (codec != NULL) {
        memset(codec, 0, sizeof(*codec));
    }
}

static bool awid_decoder_feed(void *codec_ptr, uint16_t sample) {
    awid_codec *codec = (awid_codec *)codec_ptr;
    if (codec == NULL) return false;

    uint8_t decoded[AWID_DATA_SIZE];
    bool found = awid_phase_feed(&codec->phases[0], sample, decoded);
    if (codec->input_sample_count >= AWID_PHASE_OFFSET) {
        found = awid_phase_feed(&codec->phases[1], sample, decoded) || found;
    } else {
        codec->input_sample_count++;
    }

    if (!found) return false;

    if (codec->has_candidate && memcmp(codec->candidate, decoded, AWID_DATA_SIZE) == 0) {
        memcpy(codec->data, decoded, AWID_DATA_SIZE);
        return true;
    }
    memcpy(codec->candidate, decoded, AWID_DATA_SIZE);
    codec->has_candidate = true;
    return false;
}

/*
 * Phase-accumulated FSK2a RF/50 PWM modulator (same principle as pyramid.c):
 * bit 0 -> fc/8 (counter_top=8), bit 1 -> fc/10 (counter_top=10).
 */
static const nrf_pwm_sequence_t *awid_modulator(void *codec_ptr, uint8_t *buf) {
    (void)codec_ptr;
    uint32_t out = 0;
    uint32_t ticks = 0;

    for (uint8_t i = 0; i < AWID_FRAME_BITS; i++) {
        bool bit = ((buf[i / 8] >> (7 - (i % 8))) & 0x01) != 0;
        uint16_t top = bit ? 10 : 8;
        uint32_t target_ticks = (uint32_t)(i + 1) * AWID_FSK_BITRATE;
        while (ticks + top <= target_ticks + (top / 2) && out < AWID_PWM_MAX_ENTRIES) {
            m_awid_pwm_seq_vals[out].channel_0 = top / 2;
            m_awid_pwm_seq_vals[out].counter_top = top;
            out++;
            ticks += top;
        }
    }

    m_awid_pwm_seq.length = out * 4;
    return &m_awid_pwm_seq;
}

const protocol awid = {
    .tag_type = TAG_TYPE_AWID,
    .data_size = AWID_DATA_SIZE,
    .alloc = awid_alloc,
    .free = awid_free,
    .get_data = awid_get_data,
    .modulator = (modulator)awid_modulator,
    .decoder = {
        .start = awid_decoder_start,
        .feed = awid_decoder_feed,
    },
};

uint8_t awid_t55xx_writer(uint8_t *data, uint32_t *blks) {
    blks[0] = T5577_AWID_CONFIG;
    for (int blk = 0; blk < 3; blk++) {
        blks[1 + blk] = ((uint32_t)data[blk * 4] << 24) |
                        ((uint32_t)data[blk * 4 + 1] << 16) |
                        ((uint32_t)data[blk * 4 + 2] << 8) |
                        (uint32_t)data[blk * 4 + 3];
    }
    return AWID_T55XX_BLOCK_COUNT;
}
