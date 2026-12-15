#ifndef SIGNET_KERNEL_BASE_H
#define SIGNET_KERNEL_BASE_H

#include "kernel/finite.h"

/* The legacy editor must keep its original grammar, including names. */
#if defined(SIGNET_EDITOR) && !defined(SIGNET_PROFILE_2) && !defined(SIGNET_PROFILE_3)
#define BASE_ENABLED 0
#else
#define BASE_ENABLED 1
#endif

#if defined(SIGNET_EDITOR) && !defined(SIGNET_PROFILE_3)
#define PROTOCOL_ENABLED 0
#else
#define PROTOCOL_ENABLED 1
#endif

int protocol_name(const char *name);
const Cube *protocol_term(Kernel *k, const Term *t);

const Code *base_code(const Term *t);
int block_form(const Term *t);
const CType *block_type(Kernel *k, const Term *t);
int base_name(const char *name);
const Cube *base_term(Kernel *k, const Term *t);

#endif
