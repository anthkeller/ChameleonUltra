#pragma once

#include <stdint.h>

#include "protocols.h"

#define KERI_DATA_SIZE     (8)
#define NEXWATCH_DATA_SIZE (12)

extern const protocol keri;
extern const protocol nexwatch;

uint8_t keri_t55xx_writer(uint8_t *uid, uint32_t *blks);
uint8_t nexwatch_t55xx_writer(uint8_t *uid, uint32_t *blks);
