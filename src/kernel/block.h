#ifndef SIGNET_BLOCK_H
#define SIGNET_BLOCK_H

#include "kernel/base.h"
#include "base/hash.h"

#define BYTE_LIMIT S4_WIRE_LIMIT
enum {
  B_BYTES = 1, B_DIGEST, B_DIGEST_REPLY, B_MESSAGE, B_VECTOR, B_ROOT, B_PATH,
  B_OPENING, B_COMMITMENT, B_KEY, B_POLICY, B_SITE, B_REQUEST, B_SHARE, B_CERTIFICATE, B_VIEW,
  B_LEDGER, B_STEP, B_MANIFEST
};

/* First byte for the kind, two for the grade, five bits for the
   purpose and three for the depth. Form only after checking each. */
static inline unsigned block_shape(unsigned kind, unsigned n, unsigned purpose, unsigned depth) {
  return (kind << 24) | (n << 8) | (purpose << 3) | depth;
}
static inline unsigned block_kind(unsigned shape) { return shape >> 24; }
static inline unsigned block_grade(unsigned shape) { return (shape >> 8) & 65535u; }
static inline unsigned bytes_shape(unsigned cap) { return block_shape(B_BYTES, cap, 0, 0); }
static inline unsigned simple_shape(unsigned kind) { return block_shape(kind, 0, 0, 0); }

typedef struct {
  unsigned shape;
  ReplyCode code;
  unsigned n;
  uint8_t *data;
} Block;

const Cube *block(Kernel *k, unsigned shape, ReplyCode code, const uint8_t *data, unsigned n);
int read_block(Kernel *k, const Term *t, unsigned kind, Block *out);
const Cube *byte_term(Kernel *k, const Term *t);
int byte_name(const char *name);
int hash_name(const char *name);
const Cube *hash_term(Kernel *k, const Term *t);
int merkle_name(const char *name);
unsigned merkle_shape(Kernel *k, const Term *t);
const Cube *merkle_term(Kernel *k, const Term *t);
extern const Code path_reply;
unsigned protocol_kind(const Term *type);
int protocol_valid(Kernel *k, unsigned kind, Slice bytes);
int manifest_valid(Kernel *k, Slice bytes);

#endif
