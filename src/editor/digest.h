#ifndef SIGNET_DIGEST_H
#define SIGNET_DIGEST_H

#include <stdint.h>

/* Private to the local editor profile. See docs/PROTOCOL.md for tags. */
#if (defined(SIGNET_PROFILE_2) + defined(SIGNET_PROFILE_3) + defined(SIGNET_PROFILE_4)) > 1
#error "select only one editor profile"
#endif
#if defined(SIGNET_PROFILE_2) || defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
#include "base/hash.h"
#define SG_VERSION S4_VERSION
#define SG_SUITE S4_SUITE
#if defined(SIGNET_PROFILE_4)
#define SG_CHECKER S6_CHECKER
#define SG_PROFILE S6_PROFILE
#define SG_FORMAT S6_FORMAT
#elif defined(SIGNET_PROFILE_3)
#define SG_CHECKER S5_CHECKER
#define SG_PROFILE S5_PROFILE
#define SG_FORMAT S5_FORMAT
#else
#define SG_CHECKER S4_CHECKER
#define SG_PROFILE S4_PROFILE
#define SG_FORMAT S4_FORMAT
#endif
#else
#define SG_VERSION 1
#define SG_SUITE 243
#define SG_CHECKER 1
#define SG_PROFILE 1
#define SG_FORMAT 1
#endif
#define SG_SCHEMA 1
typedef enum {
  EVIDENCE_ID = 11, CHECKPOINT_ID = 13, CODE_ID = 21, TYPE_ID = 22, STATE_ID = 23
} ObjectRole;

typedef struct {
  const unsigned char *p;
  unsigned n;
} Bytes;

typedef struct { unsigned char b[32]; } Digest;

#if SG_FORMAT == 1
Digest keccak256(Bytes input);
#endif
Digest identify(ObjectRole purpose, Bytes data);
int digest_eq(Digest a, Digest b);
void digest_hex(Digest id, char out[65]);

#endif
