#include "psk_protocols.h"

#include <stdlib.h>
#include <string.h>

#include "nordic_common.h"
#include "protocols.h"
#include "t55xx.h"
#include "tag_base_type.h"
#include "utils/psk1.h"

#define NRF_LOG_MODULE_NAME psk_protocols
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

#define KERI_RAW_BITS        (KERI_DATA_SIZE * 8)
#define NEXWATCH_RAW_BITS    (NEXWATCH_DATA_SIZE * 8)
#define PSK_MAX_DATA_SIZE    (NEXWATCH_DATA_SIZE)

typedef struct {
    uint8_t data[PSK_MAX_DATA_SIZE];
    uint8_t data_size;
} psk_codec_t;

static psk_codec_t *keri_alloc(void) {
    psk_codec_t *d = calloc(1, sizeof(psk_codec_t));
    if (d != NULL) d->data_size = KERI_DATA_SIZE;
    return d;
}

static psk_codec_t *nexwatch_alloc(void) {
    psk_codec_t *d = calloc(1, sizeof(psk_codec_t));
    if (d != NULL) d->data_size = NEXWATCH_DATA_SIZE;
    return d;
}

static void psk_free(psk_codec_t *d) {
    free(d);
}

static uint8_t *psk_get_data(psk_codec_t *d) {
    return d->data;
}

// Reading is done via ADC PSK1 demodulation (reader/lf/lf_psk_protocols_data.c).
static void psk_decoder_start(psk_codec_t *d, uint8_t format) {
    (void)d;
    (void)format;
}

static bool psk_decoder_feed(psk_codec_t *d, uint16_t val) {
    (void)d;
    (void)val;
    return false;
}

static const nrf_pwm_sequence_t *keri_modulator(psk_codec_t *d, uint8_t *buf) {
    (void)d;
    return lf_psk1_sequence(buf, KERI_RAW_BITS);
}

static const nrf_pwm_sequence_t *nexwatch_modulator(psk_codec_t *d, uint8_t *buf) {
    (void)d;
    return lf_psk1_sequence(buf, NEXWATCH_RAW_BITS);
}

const protocol keri = {
    .tag_type = TAG_TYPE_KERI,
    .data_size = KERI_DATA_SIZE,
    .alloc = (codec_alloc)keri_alloc,
    .free = (codec_free)psk_free,
    .get_data = (codec_get_data)psk_get_data,
    .modulator = (modulator)keri_modulator,
    .decoder = {
        .start = (decoder_start)psk_decoder_start,
        .feed = (decoder_feed)psk_decoder_feed,
    },
};

const protocol nexwatch = {
    .tag_type = TAG_TYPE_NEXWATCH,
    .data_size = NEXWATCH_DATA_SIZE,
    .alloc = (codec_alloc)nexwatch_alloc,
    .free = (codec_free)psk_free,
    .get_data = (codec_get_data)psk_get_data,
    .modulator = (modulator)nexwatch_modulator,
    .decoder = {
        .start = (decoder_start)psk_decoder_start,
        .feed = (decoder_feed)psk_decoder_feed,
    },
};

uint8_t keri_t55xx_writer(uint8_t *uid, uint32_t *blks) {
    blks[0] = T5577_KERI_CONFIG;
    blks[1] = ((uint32_t)uid[0] << 24) | ((uint32_t)uid[1] << 16) | ((uint32_t)uid[2] << 8) | uid[3];
    blks[2] = ((uint32_t)uid[4] << 24) | ((uint32_t)uid[5] << 16) | ((uint32_t)uid[6] << 8) | uid[7];
    return 3;
}

uint8_t nexwatch_t55xx_writer(uint8_t *uid, uint32_t *blks) {
    blks[0] = T5577_NEXWATCH_CONFIG;
    blks[1] = ((uint32_t)uid[0] << 24) | ((uint32_t)uid[1] << 16) | ((uint32_t)uid[2] << 8) | uid[3];
    blks[2] = ((uint32_t)uid[4] << 24) | ((uint32_t)uid[5] << 16) | ((uint32_t)uid[6] << 8) | uid[7];
    blks[3] = ((uint32_t)uid[8] << 24) | ((uint32_t)uid[9] << 16) | ((uint32_t)uid[10] << 8) | uid[11];
    return 4;
}
