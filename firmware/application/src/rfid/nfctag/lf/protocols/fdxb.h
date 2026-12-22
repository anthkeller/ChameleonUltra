#pragma once

#include <stdint.h>

#include "protocols.h"

#define FDXB_DATA_SIZE (11) /* 8 ISO 11784 data bytes + 3 extended trailer bytes */

extern const protocol fdxb;

uint8_t fdxb_t55xx_writer(uint8_t *uid, uint32_t *blks);
