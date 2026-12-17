#ifndef SIGNET_JSON_H
#define SIGNET_JSON_H

#include "front/check.h"

/* Report the completed prefix on any refusal. Only OK permits reading
   admission evidence. Keep the source and arena alive until written. */
int write_check_json(FILE *out, const Diag *diag, const DeclList *decls, const Machine *m, int ok);
const char *check_hint(const char *code);

#endif
