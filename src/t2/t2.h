#ifndef SIGNET_T2_H
#define SIGNET_T2_H

#include "t1/manifest.h"
#include "t2/evm_asm.h"
#include "ir.h"
#include "front/core.h"

#include <stdio.h>

/* Fixed non-precompile 16-byte prefix for canonical uint32 actor ID -> EVM address:
   address(id) = 0x516e0000000000000000000000000000 | uint32(id).
   Never collides with EVM precompiles (0x01..0x11) and prevents truncation spoofing. */
#define T2_ADDR_PREFIX_HI UINT64_C(0x516e000000000000)

/* Proposal wire size on T2 (208 bytes):
   before_root(32), after_root(32), call_digest(32), statement(32),
   event_digest(32), code(4), selected(4), writes(4), events(4), proof_tag(32). */
#define T2_PROPOSAL_BYTES 208u

/* Peak static EVM linear memory (0x5000 = 20480 bytes). */
#define T2_PEAK_MEMORY 20480u

/* Pinned local EVM fork & tool identity. */
#define T2_FORK_NAME "Cancun"
#define T2_EVM_PIN   "1.14.12-stable"

/* Checked worst-case resource and gas bounds for one T2 instance under Cancun.
   Includes cold storage access, worst-case writes, log data, refusal paths at
   maximum envelope, and zero reliance on EVM gas refunds. */
typedef struct {
  uint32_t min_input_cap;
  uint32_t min_output_cap;
  uint32_t peak_memory;
  uint32_t worst_perms;
  uint32_t creation_gas;
  uint32_t issue_gas;
  uint32_t share_gas;
  uint32_t combine_gas;
  uint32_t abort_gas;
  uint32_t expire_gas;
  uint32_t read_gas;
  uint32_t verify_gas;
  uint32_t bad_input_max_gas;
  uint32_t refusal_max_gas;
  uint32_t worst_exec_gas;
  uint32_t worst_tx_gas;
} T2Bounds;

typedef struct {
  T1Manifest manifest;
  S5Policy policy;
  S4Digest instance;
  S4Digest initial_checkpoint;
  S4Digest initial_state_root;
  T2Bounds bounds;
  uint8_t *creation_code;
  uint32_t creation_len;
  uint32_t creation_code_end;
  uint8_t *runtime_code;
  uint32_t runtime_len;
  uint32_t runtime_code_end;
  uint8_t creation_keccak[32];
  uint8_t runtime_keccak[32];
  S4Digest code_identity;
  EvmAudit creation_audit;
  EvmAudit runtime_audit;
} T2Artifact;

/* Clearly marked S7 fixture proof tag pending S8/S9 STARK verifier:
   H_CHANNEL(verifier_id(32B) || statement_digest(32B)). */
int t2_fixture_proof(const S4Digest *verifier, const S4Digest *stmt, S4Digest *out);

/* Compute proved worst-case T2 bounds for MANIF under Cancun. */
void t2_compute_bounds(const T1Manifest *manif, T2Bounds *out);

/* Lookup a checked Policy definition in the kernel context (extracts PUBLIC
   policy fields only; never exports or touches any KeyWitness). */
int kernel_find_policy(const Machine *m, const char *name, S5Policy *out);

/* Validate and prepare a targetT2 manifest, public policy, and resource bounds.
   Refuses uncovered entries, targetT1 manifests, offlineSite manifests,
   missing/mismatched policies, or unproven/insufficient caps before emission. */
int t2_prepare_manifest(const Machine *m, const IrProgram *prog,
                        const char *manifest_name,
                        const char *policy_path, const char *policy_def,
                        T1Manifest *manif_out, S5Policy *pol_out,
                        T2Bounds *bounds_out, FILE *err);

/* Compile, resolve, and statically audit creation & runtime EVM bytecode. */
int t2_compile_contract(const T1Manifest *manif, const S5Policy *pol,
                        const T2Bounds *bounds, T2Artifact *out, FILE *err);
void t2_artifact_free(T2Artifact *art);

/* Pack a 208-byte T2 proposal from a checked S5Proposal and verifier ID. */
unsigned t2_pack_proposal(const S5Proposal *plan, const S4Digest *verifier,
                          uint8_t out[T2_PROPOSAL_BYTES]);

/* Compute the exact 4-byte selectors for the 7 T2 ABI entries. */
void t2_entry_selectors(uint8_t sel[7][4]);
void t2_completed_topic0(uint8_t out[32]);

/* Print JSON manifest summary, ABI selector table, or emit deterministic T2 bundle. */
int t2_write_manifest_json(const T1Manifest *manif, const T2Bounds *bounds,
                           size_t entry_count, FILE *out, FILE *err);
int t2_write_abi_lines(FILE *out, FILE *err);
int t2_write_bundle_json(const T2Artifact *art, FILE *out, FILE *err);

/* CLI entry points wired from src/target.h & src/main.c. */
int target_manifest_t2(const void *m, const IrProgram *prog,
                       const char *manifest_name,
                       const char *policy_path, const char *policy_def,
                       FILE *out, FILE *err);
int target_abi_t2(const void *m, const IrProgram *prog,
                  const char *manifest_name, FILE *out, FILE *err);
int target_build_t2(const void *m, const IrProgram *prog,
                    const char *manifest_name,
                    const char *policy_path, const char *policy_def,
                    int runtime_only, const char *out_path, FILE *err);

#endif
