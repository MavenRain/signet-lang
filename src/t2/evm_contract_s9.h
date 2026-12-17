#ifndef SIGNET_T2_EVM_CONTRACT_S9_H
#define SIGNET_T2_EVM_CONTRACT_S9_H

#include "t2/t2.h"

#include <stdio.h>

/* Build the self-contained Cancun EVM runtime for signet-t2-v2 (--s9) with
   embedded S9-v2 hybrid STARK/FRI verifier, zero external calls, zero reverts,
   and strict EIP-170 compliance (<= 24,576 bytes). */
int t2_build_runtime_s9(const T1Manifest *manif, const S5Policy *pol,
                        uint8_t **code_out, uint32_t *len_out, uint32_t *code_end_out,
                        FILE *err);

#endif
