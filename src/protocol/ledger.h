#ifndef SIGNET_LEDGER_H
#define SIGNET_LEDGER_H

#include "protocol/state.h"

int s5_shape(const S5Ledger *l);
int s5_rebuild(S5Ledger *l);
int s5_saved_certificate(const S5Ledger *l, const S5Slot *s, S5Certificate *out);
unsigned s5_lookup(const S5Ledger *l, uint32_t issuer, uint32_t id);

#endif
