#ifndef SIGNET_PROTOCOL_FRAME_H
#define SIGNET_PROTOCOL_FRAME_H

#include "base/hash.h"
#include <string.h>

enum {
  H_POLICY = 28, H_POSSESSION, H_INSTANCE, H_PARTIAL, H_OFFLINE_PRESENT, H_SLOT,
  H_CALL_PART, H_CALL, H_EVENT, H_DRAW, H_MANIFEST
};
#define S5_FIELDS 20u

/* The lifetime of each compound literal is that of the enclosing block. */
static inline Slice s5_integer(uint8_t dest[4], uint32_t value) {
  s4_u32(dest,value);
  return (Slice){dest,4};
}

#define NUMBER(value) s5_integer((uint8_t[4]){0},(value))
#define DIGEST(d) ((Slice){(d).b,32})

static inline int same_digest(S4Digest x, S4Digest y) {
  return !memcmp(x.b,y.b,32);
}

int s5_hash(unsigned tag, unsigned count, const Slice *fields, S4Digest *out);
int s5_frame(unsigned expected, Slice wire, S4Digest *out);
int s5_key_path(Slice bytes);

#endif
