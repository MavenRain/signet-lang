#ifndef SIGNET_STEPS_H
#define SIGNET_STEPS_H

#include "kernel/block.h"
#include "protocol/state.h"

int step_name(const char *name);
int ledger_shape(Kernel *k, unsigned kind, Slice b);
int read_ledger(Kernel *k, const Term *t, S5Ledger *l);
int read_step(Kernel *k, const Term *t, S5Reply *r);
const Cube *ledger_value(Kernel *k, const S5Ledger *l);
const Cube *step_value(Kernel *k, const S5Reply *r);
const Cube *step_observation(Kernel *k, const Term *t);

#endif
