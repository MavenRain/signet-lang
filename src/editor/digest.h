#ifndef SIGNET_DIGEST_H
#define SIGNET_DIGEST_H

#include <stdint.h>

/* Private to the local editor profile. See docs/PROTOCOL.md for tags. */
#define SG_VERSION 1
#define SG_SUITE 243
#define SG_CHECKER 1
#define SG_PROFILE 1
#define SG_FORMAT 1
#define SG_SCHEMA 1
enum { EVIDENCE_ID = 11, CHECKPOINT_ID = 13, CODE_ID = 21, TYPE_ID = 22, STATE_ID = 23 };

typedef struct {
  const unsigned char *p;
  unsigned n;
} Bytes;

typedef struct { unsigned char b[32]; } Digest;

Digest keccak256(Bytes input);
Digest identify(unsigned purpose, Bytes data);
int digest_eq(Digest a, Digest b);
void digest_hex(Digest id, char out[65]);

#endif
