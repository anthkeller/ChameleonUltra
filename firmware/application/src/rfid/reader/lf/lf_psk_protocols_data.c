#include <limits.h>
#include <string.h>

#include "bsp_time.h"
#include "lf_125khz_radio.h"
#include "lf_indala_psk.h"
#include "lf_reader_data.h"
#include "lf_reader_generic.h"
#include "protocols/psk_protocols.h"

#define NRF_LOG_MODULE_NAME psk_reader
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

extern int16_t g_lf_psk_samples[INDALA_PSK_CAPTURE_SAMPLES];

static const uint8_t PHASE_ROTATION[] = {
    20, 12, 28, 36, 44, 16, 112, 0
};
#define PHASE_ROTATION_COUNT (sizeof(PHASE_ROTATION) / sizeof(PHASE_ROTATION[0]))
#define PSK_TRIES_PER_PHASE 8
#define PSK_CAPTURE_TIMEOUT_MS (200u + (INDALA_PSK_CAPTURE_SAMPLES / 125u) * 2u)

#define PSK_STRADDLE_AMP 2048
#define PSK_STRADDLE_DIV 8

// Keri MS 33-bit preamble: 1110 + 28 zeros + 1 (0xE0000000 + MSB 1 of byte 4)
#define KERI_PREAMBLE_BITS 33
static const uint8_t KERI_PREAMBLE[KERI_PREAMBLE_BITS] = {
    1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1
};

// NexWatch 32-bit preamble: 0x56 (01010110) + 24 zeros
#define NEXWATCH_PREAMBLE_BITS 32
static const uint8_t NEXWATCH_PREAMBLE[NEXWATCH_PREAMBLE_BITS] = {
    0, 1, 0, 1, 0, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0
};

// IDTECK preamble ("IDTK") rejected to prevent cross-protocol false positives.
#define IDTECK_PREAMBLE_BITS 32
static const uint8_t IDTECK_PREAMBLE[IDTECK_PREAMBLE_BITS] = {
    0, 1, 0, 0, 1, 0, 0, 1,
    0, 1, 0, 0, 0, 1, 0, 0,
    0, 1, 0, 1, 0, 1, 0, 0,
    0, 1, 0, 0, 1, 0, 1, 1
};

static void psk_baseband_in_place(int16_t *y, size_t n) {
    int32_t sum = 0;
    for (size_t i = 0; i < n; i++) {
        sum += y[i];
    }
    const int32_t mean = sum / (int32_t)n;
    for (size_t i = 0; i < n; i++) {
        int32_t v = (int32_t)y[i] - mean;
        y[i] = (int16_t)((i & 1u) ? -v : v);
    }
}

static int32_t psk_bit_integrator(const int16_t *y, size_t n, size_t a) {
    int32_t box = 0;
    for (size_t j = 0; j < INDALA_PSK_BIT_SAMPLES; j++) {
        box += y[a + j];
    }
    int32_t v = 4 * box - y[a] - y[a + INDALA_PSK_BIT_SAMPLES - 1];
    if (a > 0) {
        v += y[a - 1];
    }
    if (a + INDALA_PSK_BIT_SAMPLES < n) {
        v += y[a + INDALA_PSK_BIT_SAMPLES];
    }
    return v;
}

static bool psk_preamble_match(const uint8_t *bits, size_t i, bool inverted,
                               const uint8_t *pattern, size_t pattern_bits) {
    for (size_t j = 0; j < pattern_bits; j++) {
        uint8_t want = inverted ? (uint8_t)(1u - pattern[j]) : pattern[j];
        if (bits[i + j] != want) {
            return false;
        }
    }
    return true;
}

static bool psk1_decode_frame(int16_t *samples, size_t n,
                              const uint8_t *preamble, size_t preamble_bits,
                              size_t frame_bits, uint8_t *out_bytes) {
    if (samples == NULL || out_bytes == NULL ||
        n < INDALA_PSK_BIT_SAMPLES * (frame_bits + 4)) {
        return false;
    }
    if (n > INDALA_PSK_CAPTURE_SAMPLES) {
        n = INDALA_PSK_CAPTURE_SAMPLES;
    }
    psk_baseband_in_place(samples, n);

    int32_t integ[INDALA_PSK_MAX_BITS];
    uint8_t bits[INDALA_PSK_MAX_BITS];
    uint8_t best_word[96];
    int32_t best_amp = -1;
    int32_t best_min = 0;
    bool found = false;
    bool rejected = false;

    for (size_t off = 0; off < INDALA_PSK_BIT_SAMPLES; off++) {
        size_t nb = (n - off) / INDALA_PSK_BIT_SAMPLES;
        if (nb > INDALA_PSK_MAX_BITS) {
            nb = INDALA_PSK_MAX_BITS;
        }
        for (size_t k = 0; k < nb; k++) {
            integ[k] = psk_bit_integrator(samples, n, off + k * INDALA_PSK_BIT_SAMPLES);
            bits[k] = (integ[k] > 0) ? 1u : 0u;
        }
        if (nb < frame_bits) {
            continue;
        }

        for (size_t i = 0; !rejected && i + IDTECK_PREAMBLE_BITS <= nb; i++) {
            if (psk_preamble_match(bits, i, false, IDTECK_PREAMBLE, IDTECK_PREAMBLE_BITS) ||
                psk_preamble_match(bits, i, true, IDTECK_PREAMBLE, IDTECK_PREAMBLE_BITS)) {
                rejected = true;
            }
        }

        for (size_t i = 0; i + frame_bits <= nb; i++) {
            for (uint8_t inv = 0; inv < 2; inv++) {
                if (!psk_preamble_match(bits, i, inv != 0, preamble, preamble_bits)) {
                    continue;
                }
                uint8_t cand[96];
                for (size_t k = 0; k < frame_bits; k++) {
                    cand[k] = inv ? (uint8_t)(1u - bits[i + k]) : bits[i + k];
                }
                int32_t amp = 0;
                int32_t mn = INT32_MAX;
                for (size_t k = 0; k < frame_bits; k++) {
                    int32_t v = integ[i + k];
                    v = (v < 0) ? -v : v;
                    amp += v;
                    if (v < mn) {
                        mn = v;
                    }
                }
                if (amp > best_amp) {
                    best_amp = amp;
                    best_min = mn;
                    memcpy(best_word, cand, frame_bits);
                    found = true;
                }
            }
        }
    }

    if (rejected || !found) {
        return false;
    }

    const int32_t mean_amp = best_amp / (int32_t)frame_bits;
    if (mean_amp >= PSK_STRADDLE_AMP &&
        best_min * PSK_STRADDLE_DIV < mean_amp) {
        return false;
    }

    const size_t frame_bytes = frame_bits / 8;
    for (size_t k = 0; k < frame_bytes; k++) {
        uint8_t byte = 0;
        for (size_t b = 0; b < 8; b++) {
            byte = (uint8_t)((byte << 1) | best_word[k * 8 + b]);
        }
        out_bytes[k] = byte;
    }
    return true;
}

static bool psk1_protocol_read(const uint8_t *preamble, size_t preamble_bits,
                               size_t frame_bytes, uint8_t *data, uint32_t timeout_ms) {
    bool ok = false;
    uint8_t cur[12] = {0};
    autotimer *p_at = bsp_obtain_timer(0);

    for (size_t pi = 0; pi < PHASE_ROTATION_COUNT && !ok; pi++) {
        const uint8_t phase = PHASE_ROTATION[pi];
        lf_125khz_radio_saadc_phase_set(phase);

        bool have_prev = false;
        uint8_t prev[12] = {0};

        for (uint8_t k = 0; k < PSK_TRIES_PER_PHASE && !ok; k++) {
            if (!NO_TIMEOUT_1MS(p_at, timeout_ms)) {
                break;
            }
            size_t got = 0;
            if (!raw_read_samples(g_lf_psk_samples, INDALA_PSK_CAPTURE_SAMPLES,
                                  PSK_CAPTURE_TIMEOUT_MS, &got)) {
                continue;
            }
            if (lf_capture_dropped() != 0) {
                continue;
            }
            if (!psk1_decode_frame(g_lf_psk_samples, got, preamble, preamble_bits,
                                   frame_bytes * 8, cur)) {
                continue;
            }
            if (have_prev && memcmp(prev, cur, frame_bytes) == 0) {
                ok = true;
            } else {
                memcpy(prev, cur, frame_bytes);
                have_prev = true;
            }
        }
    }
    bsp_return_timer(p_at);
    lf_125khz_radio_saadc_phase_set(0);

    if (ok) {
        memcpy(data, cur, frame_bytes);
    }
    return ok;
}

bool keri_read(uint8_t *data, uint32_t timeout_ms) {
    return psk1_protocol_read(KERI_PREAMBLE, KERI_PREAMBLE_BITS,
                              KERI_DATA_SIZE, data, timeout_ms);
}

bool nexwatch_read(uint8_t *data, uint32_t timeout_ms) {
    return psk1_protocol_read(NEXWATCH_PREAMBLE, NEXWATCH_PREAMBLE_BITS,
                              NEXWATCH_DATA_SIZE, data, timeout_ms);
}
