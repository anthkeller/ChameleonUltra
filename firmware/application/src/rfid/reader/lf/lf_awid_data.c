#include <string.h>

#include "bsp_time.h"
#include "circular_buffer.h"
#include "lf_125khz_radio.h"
#include "lf_reader_data.h"
#include "nrfx_saadc.h"
#include "protocols/awid.h"
#include "protocols/protocols.h"

#define NRF_LOG_MODULE_NAME lf_awid
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

#define AWID_BUFFER_SIZE (6144)

static circular_buffer cb;

static void awid_saadc_cb(nrf_saadc_value_t *vals, size_t size) {
    for (size_t i = 0; i < size; i++) {
        uint16_t val = (uint16_t)vals[i];
        if (!cb_push_back(&cb, &val)) {
            return;
        }
    }
}

static void init_awid_hw(void) {
    lf_125khz_radio_saadc_enable(awid_saadc_cb);
}

static void uninit_awid_hw(void) {
    lf_125khz_radio_saadc_disable();
}

bool awid_read(uint8_t *data, uint32_t timeout_ms) {
    void *codec = awid.alloc();
    if (codec == NULL) return false;
    awid.decoder.start(codec, 0);

    cb_init(&cb, AWID_BUFFER_SIZE, sizeof(uint16_t));
    init_awid_hw();
    start_lf_125khz_radio();

    bool ok = false;
    autotimer *p_at = bsp_obtain_timer(0);
    while (!ok && NO_TIMEOUT_1MS(p_at, timeout_ms)) {
        uint16_t val = 0;
        while (!ok && NO_TIMEOUT_1MS(p_at, timeout_ms) && cb_pop_front(&cb, &val)) {
            if (awid.decoder.feed(codec, val)) {
                memcpy(data, awid.get_data(codec), awid.data_size);
                ok = true;
                break;
            }
        }
    }

    bsp_return_timer(p_at);
    stop_lf_125khz_radio();
    uninit_awid_hw();
    cb_free(&cb);

    awid.free(codec);
    return ok;
}
