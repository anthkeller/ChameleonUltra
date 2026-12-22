#pragma once

#include <stdint.h>

#include "protocols.h"

#define AWID_DATA_SIZE (12) /* Full 96-bit AWID FSK2a frame */

extern const protocol awid;

uint8_t awid_t55xx_writer(uint8_t *data, uint32_t *blks);
