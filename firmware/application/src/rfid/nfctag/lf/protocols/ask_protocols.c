#include "ask_protocols.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "nordic_common.h"
#include "nrf_pwm.h"
#include "protocols.h"
#include "t55xx.h"
#include "tag_base_type.h"
#include "utils/manchester.h"

#define NRF_LOG_MODULE_NAME ask_protocols
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

#define ASK_MAX_DATA_BYTES (16)
#define ASK_MAX_RAW_BITS   (ASK_MAX_DATA_BYTES * 8)

// Shared PWM waveform buffer (only one LF tag is emulated at a time).
static nrf_pwm_values_wave_form_t m_ask_pwm_seq_vals[ASK_MAX_RAW_BITS] = {};
static nrf_pwm_sequence_t m_ask_pwm_seq = {
    .values.p_wave_form = m_ask_pwm_seq_vals,
    .length = NRF_PWM_VALUES_LENGTH(m_ask_pwm_seq_vals),
    .repeats = 0,
    .end_delay = 0,
};

typedef bool (*ask_validate_fn)(const uint8_t *frame, size_t len);

typedef struct {
    uint8_t data_size;       // Frame byte length (12 or 16)
    uint8_t clock_cycles;    // RF/N cycles per bit (32, 40, or 64)
    uint8_t time1;           // short/short interval
    uint8_t time2;           // short/long interval
    uint8_t time3;           // long/long interval
    uint8_t jitter;          // timing tolerance
    ask_validate_fn validate;
} ask_proto_cfg_t;

typedef struct {
    const ask_proto_cfg_t *cfg;
    uint8_t data[ASK_MAX_DATA_BYTES];
    uint8_t candidate[ASK_MAX_DATA_BYTES];
    uint8_t shift_reg[ASK_MAX_DATA_BYTES];
    uint16_t bit_count;
    bool has_candidate;
    manchester *modem;
} ask_codec_t;

static bool ask_in_range(uint8_t interval, uint8_t base, uint8_t jitter) {
    return interval >= (uint8_t)(base - jitter) && interval <= (uint8_t)(base + jitter);
}

static uint8_t rf32_period(uint8_t interval) {
    if (ask_in_range(interval, 32, 7)) return 0;
    if (ask_in_range(interval, 48, 7)) return 1;
    if (ask_in_range(interval, 64, 7)) return 2;
    return 3;
}

static uint8_t rf40_period(uint8_t interval) {
    if (ask_in_range(interval, 40, 9)) return 0;
    if (ask_in_range(interval, 60, 9)) return 1;
    if (ask_in_range(interval, 80, 9)) return 2;
    return 3;
}

static uint8_t rf64_period(uint8_t interval) {
    if (ask_in_range(interval, 64, 16)) return 0;
    if (ask_in_range(interval, 96, 16)) return 1;
    if (ask_in_range(interval, 128, 16)) return 2;
    return 3;
}

// --- Frame validators ---

// SecuraKey: 96-bit frame starting with 10-bit preamble 0111111111 (0x7F, 0b11xxxxxx)
static bool securakey_validate(const uint8_t *f, size_t len) {
    if (len != SECURAKEY_DATA_SIZE) return false;
    if (f[0] != 0x7F || (f[1] & 0xC0) != 0xC0) return false;
    // Reject degenerate all-0xFF tail
    bool non_ff = false;
    for (size_t i = 2; i < len; i++) {
        if (f[i] != 0xFF) {
            non_ff = true;
            break;
        }
    }
    return non_ff;
}

// Gallagher / Cardax: 96-bit frame with 16-bit sync 0x7FEA
static bool gallagher_validate(const uint8_t *f, size_t len) {
    return len == GALLAGHER_DATA_SIZE && f[0] == 0x7F && f[1] == 0xEA;
}

// Presco: 128-bit frame with 32-bit sync 0x10D00000
static bool presco_validate(const uint8_t *f, size_t len) {
    return len == PRESCO_DATA_SIZE &&
           f[0] == 0x10 && f[1] == 0xD0 && f[2] == 0x00 && f[3] == 0x00;
}

// Visa2000: 96-bit frame with 32-bit "VIS2" header (0x56495332) + XOR checksum at byte 8
static bool visa2000_validate(const uint8_t *f, size_t len) {
    if (len != VISA2000_DATA_SIZE) return false;
    if (f[0] != 0x56 || f[1] != 0x49 || f[2] != 0x53 || f[3] != 0x32) return false;
    uint8_t xsum = (uint8_t)(f[4] ^ f[5] ^ f[6] ^ f[7]);
    return f[8] == xsum;
}

// Noralsy: 96-bit frame with 16-bit sync 0xBB02
static bool noralsy_validate(const uint8_t *f, size_t len) {
    return len == NORALSY_DATA_SIZE && f[0] == 0xBB && f[1] == 0x02;
}

static const ask_proto_cfg_t m_securakey_cfg = {
    .data_size = SECURAKEY_DATA_SIZE,
    .clock_cycles = 40,
    .time1 = 40, .time2 = 60, .time3 = 80, .jitter = 9,
    .validate = securakey_validate,
};

static const ask_proto_cfg_t m_gallagher_cfg = {
    .data_size = GALLAGHER_DATA_SIZE,
    .clock_cycles = 32,
    .time1 = 32, .time2 = 48, .time3 = 64, .jitter = 7,
    .validate = gallagher_validate,
};

static const ask_proto_cfg_t m_presco_cfg = {
    .data_size = PRESCO_DATA_SIZE,
    .clock_cycles = 32,
    .time1 = 32, .time2 = 48, .time3 = 64, .jitter = 7,
    .validate = presco_validate,
};

static const ask_proto_cfg_t m_visa2000_cfg = {
    .data_size = VISA2000_DATA_SIZE,
    .clock_cycles = 64,
    .time1 = 64, .time2 = 96, .time3 = 128, .jitter = 16,
    .validate = visa2000_validate,
};

static const ask_proto_cfg_t m_noralsy_cfg = {
    .data_size = NORALSY_DATA_SIZE,
    .clock_cycles = 32,
    .time1 = 32, .time2 = 48, .time3 = 64, .jitter = 7,
    .validate = noralsy_validate,
};

// --- Generic codec implementation ---

static ask_codec_t *ask_alloc_with_cfg(const ask_proto_cfg_t *cfg, uint8_t (*rp)(uint8_t)) {
    ask_codec_t *codec = calloc(1, sizeof(ask_codec_t));
    if (codec == NULL) return NULL;
    codec->cfg = cfg;
    codec->modem = calloc(1, sizeof(manchester));
    if (codec->modem == NULL) {
        free(codec);
        return NULL;
    }
    codec->modem->rp = rp;
    return codec;
}

static void ask_free(ask_codec_t *d) {
    if (d == NULL) return;
    if (d->modem != NULL) {
        free(d->modem);
        d->modem = NULL;
    }
    free(d);
}

static uint8_t *ask_get_data(ask_codec_t *d) {
    return d->data;
}

static void ask_decoder_start(ask_codec_t *d, uint8_t format) {
    (void)format;
    memset(d->data, 0, sizeof(d->data));
    memset(d->candidate, 0, sizeof(d->candidate));
    memset(d->shift_reg, 0, sizeof(d->shift_reg));
    d->bit_count = 0;
    d->has_candidate = false;
    manchester_reset(d->modem);
}

static void ask_shift_bit(uint8_t *reg, size_t len, bool bit) {
    uint8_t carry = bit ? 1 : 0;
    for (size_t i = len; i > 0; i--) {
        uint8_t next_carry = (reg[i - 1] >> 7) & 1U;
        reg[i - 1] = (uint8_t)((reg[i - 1] << 1) | carry);
        carry = next_carry;
    }
}

static bool ask_decode_bit(ask_codec_t *d, bool bit) {
    const size_t len = d->cfg->data_size;
    const uint16_t raw_bits = (uint16_t)(len * 8);

    ask_shift_bit(d->shift_reg, len, bit);
    if (d->bit_count < raw_bits) {
        d->bit_count++;
    }
    if (d->bit_count < raw_bits) {
        return false;
    }

    if (!d->cfg->validate(d->shift_reg, len)) {
        return false;
    }

    if (d->has_candidate && memcmp(d->candidate, d->shift_reg, len) == 0) {
        memcpy(d->data, d->shift_reg, len);
        return true;
    }

    memcpy(d->candidate, d->shift_reg, len);
    d->has_candidate = true;
    memset(d->shift_reg, 0, len);
    d->bit_count = 0;
    return false;
}

static bool ask_decoder_feed(ask_codec_t *d, uint16_t interval) {
    bool bits[2] = {0};
    int8_t bitlen = 0;

    if (interval > (uint16_t)(d->cfg->time3 + d->cfg->jitter) &&
        interval <= (uint16_t)(d->cfg->time3 + d->cfg->time2 + d->cfg->jitter)) {
        interval = (uint16_t)(interval - d->cfg->time2);
        manchester_feed(d->modem, d->cfg->time2, bits, &bitlen);
        if (bitlen == -1) {
            memset(d->shift_reg, 0, d->cfg->data_size);
            d->bit_count = 0;
            return false;
        }
        for (int i = 0; i < bitlen; i++) {
            if (ask_decode_bit(d, bits[i])) {
                return true;
            }
        }
    }

    manchester_feed(d->modem, (uint8_t)(interval > 0xFF ? 0xFF : interval), bits, &bitlen);
    if (bitlen == -1) {
        memset(d->shift_reg, 0, d->cfg->data_size);
        d->bit_count = 0;
        if (d->modem->rp((uint8_t)(interval > 0xFF ? 0xFF : interval)) == 2) {
            manchester_reset(d->modem);
        }
        return false;
    }
    for (int i = 0; i < bitlen; i++) {
        if (ask_decode_bit(d, bits[i])) {
            return true;
        }
    }
    return false;
}

static const nrf_pwm_sequence_t *ask_modulator(ask_codec_t *d, uint8_t *buf) {
    const size_t bits = (size_t)d->cfg->data_size * 8;
    const uint16_t top = d->cfg->clock_cycles;
    const uint16_t half = top / 2;

    for (size_t i = 0; i < bits; i++) {
        bool bit = ((buf[i / 8] >> (7 - (i % 8))) & 1U) != 0;
        uint16_t msb = bit ? (uint16_t)(1U << 15) : 0U;
        m_ask_pwm_seq_vals[i].channel_0 = msb | half;
        m_ask_pwm_seq_vals[i].channel_1 = 0;
        m_ask_pwm_seq_vals[i].channel_2 = 0;
        m_ask_pwm_seq_vals[i].counter_top = top;
    }
    m_ask_pwm_seq.length = (uint16_t)(bits * 4);
    return &m_ask_pwm_seq;
}

static uint8_t ask_pack_t55xx(uint32_t config, const uint8_t *uid, size_t data_bytes, uint32_t *blks) {
    size_t data_blks = data_bytes / 4;
    blks[0] = config;
    for (size_t i = 0; i < data_blks; i++) {
        blks[1 + i] = ((uint32_t)uid[i * 4] << 24) |
                      ((uint32_t)uid[i * 4 + 1] << 16) |
                      ((uint32_t)uid[i * 4 + 2] << 8) |
                      (uint32_t)uid[i * 4 + 3];
    }
    return (uint8_t)(1 + data_blks);
}

// --- Per-protocol allocators & descriptors ---

static ask_codec_t *securakey_alloc(void) { return ask_alloc_with_cfg(&m_securakey_cfg, rf40_period); }
static ask_codec_t *gallagher_alloc(void) { return ask_alloc_with_cfg(&m_gallagher_cfg, rf32_period); }
static ask_codec_t *presco_alloc(void)    { return ask_alloc_with_cfg(&m_presco_cfg,    rf32_period); }
static ask_codec_t *visa2000_alloc(void)  { return ask_alloc_with_cfg(&m_visa2000_cfg,  rf64_period); }
static ask_codec_t *noralsy_alloc(void)   { return ask_alloc_with_cfg(&m_noralsy_cfg,   rf32_period); }

const protocol securakey = {
    .tag_type = TAG_TYPE_SECURAKEY,
    .data_size = SECURAKEY_DATA_SIZE,
    .alloc = (codec_alloc)securakey_alloc,
    .free = (codec_free)ask_free,
    .get_data = (codec_get_data)ask_get_data,
    .modulator = (modulator)ask_modulator,
    .decoder = {
        .start = (decoder_start)ask_decoder_start,
        .feed = (decoder_feed)ask_decoder_feed,
    },
};

const protocol gallagher = {
    .tag_type = TAG_TYPE_GALLAGHER,
    .data_size = GALLAGHER_DATA_SIZE,
    .alloc = (codec_alloc)gallagher_alloc,
    .free = (codec_free)ask_free,
    .get_data = (codec_get_data)ask_get_data,
    .modulator = (modulator)ask_modulator,
    .decoder = {
        .start = (decoder_start)ask_decoder_start,
        .feed = (decoder_feed)ask_decoder_feed,
    },
};

const protocol presco = {
    .tag_type = TAG_TYPE_PRESCO,
    .data_size = PRESCO_DATA_SIZE,
    .alloc = (codec_alloc)presco_alloc,
    .free = (codec_free)ask_free,
    .get_data = (codec_get_data)ask_get_data,
    .modulator = (modulator)ask_modulator,
    .decoder = {
        .start = (decoder_start)ask_decoder_start,
        .feed = (decoder_feed)ask_decoder_feed,
    },
};

const protocol visa2000 = {
    .tag_type = TAG_TYPE_VISA2000,
    .data_size = VISA2000_DATA_SIZE,
    .alloc = (codec_alloc)visa2000_alloc,
    .free = (codec_free)ask_free,
    .get_data = (codec_get_data)ask_get_data,
    .modulator = (modulator)ask_modulator,
    .decoder = {
        .start = (decoder_start)ask_decoder_start,
        .feed = (decoder_feed)ask_decoder_feed,
    },
};

const protocol noralsy = {
    .tag_type = TAG_TYPE_NORALSY,
    .data_size = NORALSY_DATA_SIZE,
    .alloc = (codec_alloc)noralsy_alloc,
    .free = (codec_free)ask_free,
    .get_data = (codec_get_data)ask_get_data,
    .modulator = (modulator)ask_modulator,
    .decoder = {
        .start = (decoder_start)ask_decoder_start,
        .feed = (decoder_feed)ask_decoder_feed,
    },
};

uint8_t securakey_t55xx_writer(uint8_t *uid, uint32_t *blks) {
    return ask_pack_t55xx(T5577_SECURAKEY_CONFIG, uid, SECURAKEY_DATA_SIZE, blks);
}

uint8_t gallagher_t55xx_writer(uint8_t *uid, uint32_t *blks) {
    return ask_pack_t55xx(T5577_GALLAGHER_CONFIG, uid, GALLAGHER_DATA_SIZE, blks);
}

uint8_t presco_t55xx_writer(uint8_t *uid, uint32_t *blks) {
    return ask_pack_t55xx(T5577_PRESCO_CONFIG, uid, PRESCO_DATA_SIZE, blks);
}

uint8_t visa2000_t55xx_writer(uint8_t *uid, uint32_t *blks) {
    return ask_pack_t55xx(T5577_VISA2000_CONFIG, uid, VISA2000_DATA_SIZE, blks);
}

uint8_t noralsy_t55xx_writer(uint8_t *uid, uint32_t *blks) {
    return ask_pack_t55xx(T5577_NORALSY_CONFIG, uid, NORALSY_DATA_SIZE, blks);
}
