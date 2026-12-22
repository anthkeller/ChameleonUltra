#include "lf_reader_data.h"

#include <string.h>

#include "bsp_time.h"
#include "circular_buffer.h"
#include "lf_125khz_radio.h"
#include "protocols/ask_protocols.h"
#include "protocols/protocols.h"

#define NRF_LOG_MODULE_NAME ask_reader
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

#define ASK_READER_BUFFER_SIZE (128)

static circular_buffer m_ask_cb;

static void ask_gpio_int0_cb(void) {
    uint32_t cntr = get_lf_counter_value();
    uint16_t val = (cntr > 0xff) ? 0xff : (uint16_t)(cntr & 0xff);
    cb_push_back(&m_ask_cb, &val);
    clear_lf_counter_value();
}

static bool lf_ask_protocol_read(const protocol *proto, uint8_t *data, uint32_t timeout_ms) {
    void *codec = proto->alloc();
    if (codec == NULL) {
        return false;
    }
    proto->decoder.start(codec, 0);

    cb_init(&m_ask_cb, ASK_READER_BUFFER_SIZE, sizeof(uint16_t));
    register_rio_callback(ask_gpio_int0_cb);
    lf_125khz_radio_gpiote_enable();
    start_lf_125khz_radio();

    bool ok = false;
    autotimer *p_at = bsp_obtain_timer(0);
    while (!ok && NO_TIMEOUT_1MS(p_at, timeout_ms)) {
        uint16_t val = 0;
        while (!ok && NO_TIMEOUT_1MS(p_at, timeout_ms) && cb_pop_front(&m_ask_cb, &val)) {
            if (proto->decoder.feed(codec, val)) {
                memcpy(data, proto->get_data(codec), proto->data_size);
                ok = true;
                break;
            }
        }
    }

    bsp_return_timer(p_at);
    stop_lf_125khz_radio();
    lf_125khz_radio_gpiote_disable();
    unregister_rio_callback();
    cb_free(&m_ask_cb);

    proto->free(codec);
    return ok;
}

bool securakey_read(uint8_t *data, uint32_t timeout_ms) {
    return lf_ask_protocol_read(&securakey, data, timeout_ms);
}

bool gallagher_read(uint8_t *data, uint32_t timeout_ms) {
    return lf_ask_protocol_read(&gallagher, data, timeout_ms);
}

bool presco_read(uint8_t *data, uint32_t timeout_ms) {
    return lf_ask_protocol_read(&presco, data, timeout_ms);
}

bool visa2000_read(uint8_t *data, uint32_t timeout_ms) {
    return lf_ask_protocol_read(&visa2000, data, timeout_ms);
}

bool noralsy_read(uint8_t *data, uint32_t timeout_ms) {
    return lf_ask_protocol_read(&noralsy, data, timeout_ms);
}
