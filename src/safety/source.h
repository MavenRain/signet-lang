#ifndef SIGNET_SOURCE_H
#define SIGNET_SOURCE_H

#include "front/check.h"

/* Limits for symbolic checking of the local scalar profile. */
#define SOURCE_STEPS 65536u
#define SOURCE_DEPTH 128u
#define SOURCE_FOLD 64u

typedef struct {
  uint64_t low, high;
} Range;

struct IrRecord {
  const char *name;
  size_t size;
  uint64_t words[];
};

typedef struct SourceProof {
  const char *name;
  Entry entry;
  Range output;
  unsigned steps, depth, folds;
  const struct IrRecord *record;
} SourceProof;

#endif
