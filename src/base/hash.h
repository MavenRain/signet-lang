#ifndef SIGNET_BASE_HASH_H
#define SIGNET_BASE_HASH_H

#include "safety/reply.h"

#define S4_VERSION 1u
#define S4_SUITE 3u
#define S4_FORMAT 2u
#define S4_CHECKER 2u
#define S4_PROFILE 2u
#define S5_FORMAT 3u
#define S5_CHECKER 3u
#define S5_PROFILE 3u
#define S6_FORMAT 4u
#define S6_CHECKER 4u
#define S6_PROFILE 4u
#define S4_MESSAGE_LIMIT 512u
#define S4_WIRE_LIMIT 1024u
#define S4_PERM_COST 32768u

enum {
  H_KEY = 1, H_LEAF, H_PAD, H_NODE, H_MESSAGE, H_COMMIT, H_REQUEST,
  H_RESPONSE, H_SHARE, H_COMBINE, H_EVIDENCE, H_RECORD, H_CHECKPOINT,
  H_PRESENT, H_RUN, H_PROPOSE, H_ACTUAL, H_TRACE, H_FRI, H_CHANNEL, H_CODE,
  H_TYPE, H_STATE, H_REGISTER, H_ISSUE, H_ABORT, H_OFFLINE,
  H_PROGRAM = 39
};

typedef struct { const uint8_t *data; size_t n; } Slice;
typedef struct { uint8_t b[32]; } S4Digest;

/* The caller supplies readable slices and separate output storage.
   A nonzero reply has no payload. The checker fixes the suite. */
ReplyCode s4_digest(Slice bytes, S4Digest *out);
ReplyCode s4_hash(unsigned tag, unsigned count, const Slice *parts, S4Digest *out);
ReplyCode s4_frame(unsigned expected, Slice input, S4Digest *out);
int s4_split(Slice input, unsigned tag, unsigned count, Slice *parts);
void s4_u32(uint8_t out[4], uint32_t x);
uint32_t s4_read32(const uint8_t in[4]);
int s4_canonical(Slice bytes);
int s4_tree_tag(unsigned purpose);

#if defined(SIGNET_PROFILE_2) || defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
/* Only the editor calls this with a fixed object role and a bounded
   buffer. Guest terms must use the checked layout and size limit. */
S4Digest s4_object(uint8_t role, const uint8_t *data, uint32_t size);
#endif
int s4_program_hash(uint8_t format, uint8_t checker, uint8_t profile,
                    uint8_t kind, const uint8_t *data, size_t size, S4Digest *out);

#endif
