/* The interface of a target back end. SHARED by the tcc kits. Each kit
   links one file that defines these names: src/wasm.c or src/evm.c. Shared
   files get each target fact from here, never from #ifdef. */
#ifndef LANG_TARGET_H
#define LANG_TARGET_H

#include <stdio.h>

#include "ir.h"

typedef enum {
  TARGET_PART_MAIN,   /* Wasm: the module bytes. EVM: creation code, hex. */
  TARGET_PART_RUNTIME /* Wasm: the module bytes. EVM: runtime code, hex. */
} TargetPart;

extern const char target_name[];

/* The test adapter alone can supply the old kit profile. */
typedef enum { TARGET_REFUSE, TARGET_CHECKED, TARGET_KIT } TargetProfile;
TargetProfile target_profile(const IrProgram *prog, FILE *err);
int target_ready(const IrProgram *prog, FILE *err);

/* Writes one `langc abi` line for FN: the name, then target data (EVM: the
   selector). Returns 1, or 0 after a message on ERR. */
int target_abi_line(const IrFunc *fn, FILE *out, FILE *err);

/* Writes PART of the target for PROG. Returns 1, or 0 after a message on ERR. */
int target_write(const IrProgram *prog, TargetPart part, FILE *out, FILE *err);

/* Prints the checked T1 manifest summary. Returns 0 ok, 1 refused, 2 IO error. */
int target_manifest(const void *m, const IrProgram *prog,
                    const uint8_t *source, size_t source_len,
                    const char *manifest_name, int include_protocol,
                    FILE *out, FILE *err);

/* Validates and emits a standalone T1 NAME.mjs or WASI .wasm before touching
   OUT_PATH. Returns 0 ok, 1 refused, 2 IO error. */
int target_build_t1(const void *m, const IrProgram *prog,
                    const uint8_t *source, size_t source_len,
                    const char *manifest_name, int include_protocol,
                    int for_wasi, const char *out_path, FILE *err);

/* Target T2 (local offline EVM): manifest summary, 7-entry ABI selectors,
   and deterministic audited creation+runtime JSON bundle or raw runtime hex.
   Returns 0 ok, 1 refused, 2 IO error. */
int target_manifest_t2(const void *m, const IrProgram *prog,
                       const char *manifest_name,
                       const char *policy_path, const char *policy_def,
                       FILE *out, FILE *err);
int target_manifest_t2_ex(const void *m, const IrProgram *prog,
                          const char *manifest_name,
                          const char *policy_path, const char *policy_def,
                          int is_s9, FILE *out, FILE *err);
int target_abi_t2(const void *m, const IrProgram *prog,
                  const char *manifest_name, FILE *out, FILE *err);
int target_abi_t2_ex(const void *m, const IrProgram *prog,
                     const char *manifest_name, int is_s9, FILE *out, FILE *err);
int target_build_t2(const void *m, const IrProgram *prog,
                    const char *manifest_name,
                    const char *policy_path, const char *policy_def,
                    int runtime_only, const char *out_path, FILE *err);
int target_build_t2_ex(const void *m, const IrProgram *prog,
                       const char *manifest_name,
                       const char *policy_path, const char *policy_def,
                       int runtime_only, int is_s9, const char *out_path, FILE *err);

#endif
