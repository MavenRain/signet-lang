#ifndef SIGNET_KERNEL_H
#define SIGNET_KERNEL_H

#include "front/core.h"

const char *front_name_owner(const Machine *m, const char *name);

/* Entries in the static context cannot be used as target words. */
int kernel_name(const Machine *m, const char *name);
int kernel_form_name(const char *name);
int kernel_type_form(const Machine *m, const Term *type);
int kernel_handles(const Machine *m, const Decl *d);
int kernel_check(Machine *m, const Decl *d, const Term **word);

#endif
