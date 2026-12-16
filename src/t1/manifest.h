#ifndef SIGNET_T1_MANIFEST_H
#define SIGNET_T1_MANIFEST_H

#include "protocol/state.h"

#define T1_TARGET_WASM 1u
#define T1_TARGET_EVM  2u

#define T1_INPUT_CAP   16384u
#define T1_OUTPUT_CAP  8192u
#define T1_MEMORY_CAP  131072u
#define T1_STEP_CAP    134217728u
#define T1_PERM_CAP    4096u

#define T1_MANIFEST_FIELDS 180u
#define T1_MANIFEST_BYTES  212u

/* Public checked target manifest. Never contains keys, openings,
   coins, signing state, or private witness data. */
typedef struct {
  uint32_t target;
  S5Site site;
  S4Digest policy;
  S4Digest root;
  uint32_t n;
  uint32_t t;
  S4Digest verifier;
  uint32_t input_cap;
  uint32_t output_cap;
  uint32_t memory_cap;
  uint32_t step_cap;
  uint32_t perm_cap;
  S4Digest digest;
} T1Manifest;

typedef struct {
  S4Digest manifest;
  uint32_t entry;
  S4Digest input_digest;
  uint32_t caller;
  uint32_t height;
  S4Digest before_state;
  S4Digest after_state;
  uint32_t code;
  uint32_t writes;
  uint32_t events;
  S4Digest output_digest;
  uint32_t perms;
  uint32_t steps;
} T1RunEvidence;

typedef struct {
  S4Digest instance;
  S4Digest policy;
  S4Digest calldata_digest;
  uint32_t caller;
  uint32_t height;
  S4Digest before_root;
  S4Digest after_root;
  uint32_t code;
  uint32_t writes;
  uint32_t events;
  uint32_t gas_limit;
  uint32_t proposal_ok;
  S4Digest event_digest;
  S4Digest reply_digest;
} T1ActualEvidence;

int t1_manifest_shape(const T1Manifest *m);
int t1_manifest_hash(const T1Manifest *m, S4Digest *out);
int t1_manifest_build(const T1Manifest *spec, T1Manifest *out);
int t1_manifest_valid(const T1Manifest *m);
unsigned t1_manifest_pack(const T1Manifest *m, uint8_t *out, size_t cap);
int t1_manifest_read(Slice input, T1Manifest *out);
int t1_manifest_matches(const T1Manifest *m, uint32_t target, const S5Site *site,
                        const S4Digest *policy, const S4Digest *root,
                        uint32_t n, uint32_t t, const S4Digest *verifier);

enum {
  T1_PROG_SOURCE = 1,
  T1_PROG_IR = 2,
  T1_PROG_T2_CODE = 3
};

int t1_call_digest(Slice bytes, S4Digest *out);
int t1_run_digest(const T1RunEvidence *e, S4Digest *out);
int t1_actual_digest(const T1ActualEvidence *e, S4Digest *out);
int t1_program_digest(uint8_t kind, const uint8_t *bytes, size_t len, S4Digest *out);

#endif
