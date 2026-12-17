#ifndef SIGNET_EXECUTION_H
#define SIGNET_EXECUTION_H
#include "proof/proof.h"
#include "t1/manifest.h"

typedef struct {
  const T1Manifest *manifest;
  const S5Policy *policy;
  const S5Ledger *before;
  S5Host host;
  Slice command,proposal;
  uint32_t gas,steps,perms;
  S5Reply reply;
  const S8Entry *authorization;
  const S8Batch *batch;
  Slice presentation;
} S8Call;

/* Separate bounded public S5 step claims from target-observed execution claims. */
typedef enum {
  S8_EXEC_STEP_ONLY = 1,
  S8_EXEC_T2_OBSERVED = 2
} S8ExecKind;

/* Independently supplied trusted manifest & verifier identity (never taken from prover). */
typedef struct {
  T1Manifest manifest;
  S4Digest expected_verifier;
  S4Digest expected_code_identity; /* required when kind == S8_EXEC_T2_OBSERVED */
} S8ExpectedManifest;

/* Independently authenticated host facts (never unverified caller-supplied counters). */
typedef struct {
  uint32_t caller;
  uint32_t height;
  S4Digest before_root;
  S4Digest after_root;
  uint32_t gas_used;
  uint32_t gas_limit;
  uint32_t steps;
  uint32_t perms;
  Slice raw_calldata; /* optional full calldata for S8_EXEC_T2_OBSERVED */
  Slice raw_reply;    /* optional exact reply bytes for S8_EXEC_T2_OBSERVED */
} S8HostFacts;

typedef struct S8ExecCheck {
  S8ExecKind kind;
  unsigned use_s9_v2;            /* 0 = S8 v1 proofs, 1 = S9-v2 proofs */
  unsigned require_real_verifier;/* 1 = reject all S6/S7 fixture verifier digests */
  unsigned has_proposal_before;  /* 1 = check proposal_before_root for StaleState before BadProof */
  S4Digest proposal_before_root;
  const S8ExpectedManifest *expected;
  const S8HostFacts *facts;
  S8Call call;
} S8ExecCheck;

int s8_is_fixture_verifier(const S4Digest *v);
int s8_execution(S8Claim *,unsigned,const S8Call *);
int s8_execution_checked(S8Claim *,unsigned,const S8ExecCheck *);
#endif
