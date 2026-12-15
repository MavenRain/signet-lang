#ifndef SIGNET_FIELD_H
#define SIGNET_FIELD_H

#include <stdint.h>
#include "safety/reply.h"

#define GOLD_P UINT64_C(18446744069414584321)

typedef struct {
  ReplyCode code;
  uint64_t value;
} GoldReply;

/* Operands and results are canonical. Check inputs at construction. */
uint64_t gold_add(uint64_t x, uint64_t y);
uint64_t gold_sub(uint64_t x, uint64_t y);
uint64_t gold_mul(uint64_t x, uint64_t y);
GoldReply gold_inv(uint64_t x);
void gold_encode(uint8_t out[8], uint64_t x);
GoldReply gold_decode(const uint8_t *src, size_t len);

#endif
