#ifndef SIGNET_USE_H
#define SIGNET_USE_H
#include "protocol/state.h"

/* Local repetition controls only. There is no public representation. */
#define S5_DRAWS 32u
typedef struct {
  S4Digest draws[S5_DRAWS],bindings[S5_DRAWS];
  uint32_t count,openings;
} S5Uses;
typedef enum {
  S5_ATTEMPTED, S5_NO_SOURCE, S5_REUSED, S5_NO_ROOM, S5_INCONSISTENT
} S5Use;
S5Use s5_take(S5Uses *pool, const S5Request *r, const S5Opening *o, Slice stream);
S5Use s5_trial(S5Uses *pool, Slice stream, const S5Policy *p, const S5Ledger *before,
               const S5Host *h, const S5Command *c, const S5Witness *w, S5Reply *result);
#endif
