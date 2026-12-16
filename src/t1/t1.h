#ifndef SIGNET_T1_H
#define SIGNET_T1_H

#include "t1/manifest.h"
#include "t1/wasm_asm.h"
#include "ir.h"
#include "front/core.h"

#include <stdio.h>

enum {
  T1_OP_SCALAR         = 1,
  T1_OP_FIELD          = 2,
  T1_OP_HASH_FRAME     = 3,
  T1_OP_MERKLE         = 4,
  T1_OP_REGISTER       = 5,
  T1_OP_POSSESSION     = 6,
  T1_OP_COMMIT         = 7,
  T1_OP_REQUEST        = 8,
  T1_OP_SIGN_SHARE     = 9,
  T1_OP_CHECK_SHARE    = 10,
  T1_OP_COMBINE        = 11,
  T1_OP_START_LEDGER   = 12,
  T1_OP_WIRE_STEP      = 13,
  T1_OP_PROPOSE        = 14,
  T1_OP_APPLY_PROPOSAL = 15,
  T1_OP_VERIFIED_READ  = 16,
  T1_OP_LIVE_ISSUE     = 17,
  T1_OP_HOLDER_RECOVER = 18,
  T1_OP_DRAW_TRIAL     = 19
};

#define T1_REPLY_HDR 220u

/* Default fixture verifier ID for S6 (clearly marked: NOT an S8 STARK verifier). */
void t1_fixture_verifier_id(S4Digest *out);

/* Lookup an explicit Manifest definition in the checked kernel context.
   Returns 1 if found and valid, 0 if absent, -1 if present with wrong type/shape. */
int kernel_find_manifest(const Machine *m, const char *name, T1Manifest *out);

/* Build the checked T1Manifest for PROG (either from an explicit Manifest
   definition or synthesized from the certified scalar program). Refuses
   uncovered entries, targetT2 manifests on T1, or insufficient bounds. */
int t1_prepare_manifest(const Machine *m, const IrProgram *prog,
                        const uint8_t *source_bytes, size_t source_len,
                        const char *manifest_name, int require_protocol,
                        T1Manifest *out, FILE *err);

/* Emit the validated zero-trap T1 Wasm 1.0 module (0 imports for NAME.mjs,
   or minimal wasi_snapshot_preview1 imports when for_wasi != 0). */
int t1_emit_wasm(const IrProgram *prog, const T1Manifest *manifest,
                 int include_protocol, int for_wasi,
                 uint8_t *out, size_t cap, size_t *out_len,
                 WasmAudit *audit, FILE *err);

/* Emit one movable self-contained NAME.mjs with embedded validated Wasm
   for Node and Deno (zero sibling/repo/network dependencies). */
int t1_write_mjs(const IrProgram *prog, const T1Manifest *manifest,
                 const uint8_t *wasm, size_t wasm_len, const WasmAudit *audit,
                 int include_protocol, FILE *out, FILE *err);

#endif
