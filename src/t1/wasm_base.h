#ifndef SIGNET_T1_WASM_BASE_H
#define SIGNET_T1_WASM_BASE_H

#include "t1/wasm_asm.h"
#include "t1/manifest.h"

/* Fixed linear memory layout inside 2 Wasm pages (131072 bytes = 0x20000).
   Every region is statically disjoint; zero memory.grow is emitted. */
enum {
  M_ROUNDS  = 0x0000, /* 118 * 8 = 944 B Poseidon2 round constants */
  M_DIAG    = 0x03B0, /* 12 * 8 = 96 B Poseidon2 internal diagonal */
  M_MANIF   = 0x0410, /* 212 B embedded public T1Manifest */
  M_IN      = 0x1000, /* 16384 B public input buffer */
  M_OUT     = 0x5000, /* 8192 B public output buffer */
  M_WIT     = 0x7000, /* 8192 B private witness buffer (wiped on exit) */
  M_SPONGE  = 0x9000, /* 512 B sponge state + parts descriptors + num scratch */
  M_MROW    = 0x9200, /* 512 B Merkle row (16 * 32B) */
  M_MTMP    = 0x9400, /* 512 B Merkle leaf/node/path scratch */
  M_MPATHS  = 0x9800, /* 2560 B 16 * 160B canonical path envelopes */
  M_CALLP   = 0xA400, /* 1024 B CALL_PART digests + multi-block H_CHANNEL scratch */
  M_RUN_BUF = 0xA800, /* 512 B RUN / ACTUAL evidence framing scratch */
  M_PRIV    = 0x17000 /* 8192 B private unpacked scratch (wiped on exit) */
};

enum {
  G_STATUS = 0,
  G_PERMS  = 1,
  G_STEPS  = 2,
  G_MLEN   = 3
};

typedef struct {
  uint32_t fn_zero;
  uint32_t fn_copy;
  uint32_t fn_eq;
  uint32_t fn_load_be32;
  uint32_t fn_store_be32;
  uint32_t fn_load_be64;
  uint32_t fn_store_be64;
  uint32_t fn_canonical;
  uint32_t fn_gold_add;
  uint32_t fn_gold_sub;
  uint32_t fn_gold_mul;
  uint32_t fn_gold_inv;
  uint32_t fn_seventh;
  uint32_t fn_ext_mat;
  uint32_t fn_int_mat;
  uint32_t fn_permute;
  uint32_t fn_sponge_init;
  uint32_t fn_sponge_absorb;
  uint32_t fn_sponge_finish;
  uint32_t fn_framed;
  uint32_t fn_hash1;
  uint32_t fn_hash_at;
  uint32_t fn_merkle_ctx;
  uint32_t fn_merkle_build;
  uint32_t fn_merkle_verify;
  uint32_t fn_call_digest;
  uint32_t fn_run_digest;
  uint32_t fn_actual_digest;
  uint32_t fn_wipe_private;
} WBase;

/* Adds globals, read-only Poseidon2 + manifest data segments, and all base
   crypto functions to M. */
int wbase_add(WMod *m, const T1Manifest *manifest, uint8_t manifest_bytes[T1_MANIFEST_BYTES],
              uint8_t ro_rounds[118 * 8], uint8_t ro_diag[12 * 8], WBase *out);

#endif
