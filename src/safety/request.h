#ifndef SIGNET_REQUEST_H
#define SIGNET_REQUEST_H

#include "safety/proof.h"
#include "safety/reply.h"

/* Returns zero only for a compiler or program failure. */
int entry_request(const IrFunc *f, WordState state, const char *hex, WordReply *out, Diag *diag);
int request_command(Machine *m, const char *name, const char *hex, FILE *out);

#endif
