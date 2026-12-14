#ifndef SIGNET_PROOF_H
#define SIGNET_PROOF_H

#include "safety/source.h"
#include "front/lower.h"

#define IR_LOCALS 2048u
#define IR_BYTES 65536u
#define IR_STEPS 65536u
#define REQUEST_STEPS 2048u

typedef struct Admission {
  SourceProof *proof;
  unsigned count;
  IrProgram program;
} Admission;

int certify(Machine *m, Admission *s);
int verify_entry(const IrFunc *fn, Diag *diag);

#endif
