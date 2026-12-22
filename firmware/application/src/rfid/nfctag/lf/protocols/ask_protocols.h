#pragma once

#include <stdint.h>

#include "protocols.h"

#define SECURAKEY_DATA_SIZE (12)
#define GALLAGHER_DATA_SIZE (12)
#define PRESCO_DATA_SIZE    (16)
#define VISA2000_DATA_SIZE  (12)
#define NORALSY_DATA_SIZE   (12)

extern const protocol securakey;
extern const protocol gallagher;
extern const protocol presco;
extern const protocol visa2000;
extern const protocol noralsy;

uint8_t securakey_t55xx_writer(uint8_t *uid, uint32_t *blks);
uint8_t gallagher_t55xx_writer(uint8_t *uid, uint32_t *blks);
uint8_t presco_t55xx_writer(uint8_t *uid, uint32_t *blks);
uint8_t visa2000_t55xx_writer(uint8_t *uid, uint32_t *blks);
uint8_t noralsy_t55xx_writer(uint8_t *uid, uint32_t *blks);
