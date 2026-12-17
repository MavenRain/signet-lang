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

/* Proposal wire size on T2-v1 (208 bytes) and T2-v2 header (176 bytes, followed by PROPOSE STARK). */
#define T2_PROPOSAL_BYTES    208u
#define T2_S9_PROP_HDR_BYTES 176u
#define T2_S9_CALLDATA_CAP   220000u

/* Peak static EVM linear memory: S7 = 0x5000 (20480 B), S9 = 0x10080 (65664 B << 131072 B). */
#define T2_PEAK_MEMORY    20480u
#define T2_S9_PEAK_MEMORY 65664u

/* Pinned local EVM fork, tool identity, and S9-v2 hybrid STARK/FRI profile name. */
#define T2_FORK_NAME       "Cancun"
#define T2_EVM_PIN         "1.14.12-stable"
#define T2_S9_PROFILE_NAME "s9-v2-hybrid-p2-keccak"

/* Checked worst-case resource and gas bounds for one T2 instance under Cancun.
   Includes cold storage access, worst-case writes, log data, refusal paths at
   maximum envelope, and zero reliance on EVM gas refunds. */
typedef struct {
  uint32_t min_input_cap;
  uint32_t min_output_cap;
  uint32_t calldata_cap;
  uint32_t peak_memory;
  uint32_t worst_perms;
  uint32_t keccak_cap;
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
  int is_s9;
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

/* Compute proved worst-case T2 bounds for MANIF under Cancun (is_s9=0 S7, is_s9=1 S9-v2). */
void t2_compute_bounds(const T1Manifest *manif, T2Bounds *out);
void t2_compute_bounds_ex(const T1Manifest *manif, T2Bounds *out, int is_s9);

/* Lookup a checked Policy definition in the kernel context (extracts PUBLIC
   policy fields only; never exports or touches any KeyWitness). */
int kernel_find_policy(const Machine *m, const char *name, S5Policy *out);

/* Validate and prepare a targetT2 manifest, public policy, and resource bounds.
   Refuses uncovered entries, targetT1 manifests, offlineSite manifests,
   missing/mismatched policies, wrong verifier ID (when is_s9), or unproven caps. */
int t2_prepare_manifest(const Machine *m, const IrProgram *prog,
                        const char *manifest_name,
                        const char *policy_path, const char *policy_def,
                        T1Manifest *manif_out, S5Policy *pol_out,
                        T2Bounds *bounds_out, FILE *err);
int t2_prepare_manifest_ex(const Machine *m, const IrProgram *prog,
                           const char *manifest_name,
                           const char *policy_path, const char *policy_def,
                           int is_s9,
                           T1Manifest *manif_out, S5Policy *pol_out,
                           T2Bounds *bounds_out, FILE *err);

/* Compile, resolve, and statically audit creation & runtime EVM bytecode. */
int t2_compile_contract(const T1Manifest *manif, const S5Policy *pol,
                        const T2Bounds *bounds, T2Artifact *out, FILE *err);
int t2_compile_contract_ex(const T1Manifest *manif, const S5Policy *pol,
                           const T2Bounds *bounds, int is_s9,
                           T2Artifact *out, FILE *err);
void t2_artifact_free(T2Artifact *art);

/* Pack a 208-byte S7 T2 proposal or a 176-byte S9 T2-v2 proposal header (followed by PROPOSE STARK). */
unsigned t2_pack_proposal(const S5Proposal *plan, const S4Digest *verifier,
                          uint8_t out[T2_PROPOSAL_BYTES]);
unsigned t2_pack_s9_proposal_hdr(const S5Proposal *plan, uint8_t out[T2_S9_PROP_HDR_BYTES]);

/* Compute the exact 4-byte selectors for the 7 T2 ABI entries. */
void t2_entry_selectors(uint8_t sel[7][4]);
void t2_completed_topic0(uint8_t out[32]);

/* Print JSON manifest summary, ABI selector table, or emit deterministic T2 bundle. */
int t2_write_manifest_json(const T1Manifest *manif, const T2Bounds *bounds,
                           size_t entry_count, FILE *out, FILE *err);
int t2_write_manifest_json_ex(const T1Manifest *manif, const T2Bounds *bounds,
                              size_t entry_count, int is_s9, FILE *out, FILE *err);
int t2_write_abi_lines(FILE *out, FILE *err);
int t2_write_bundle_json(const T2Artifact *art, FILE *out, FILE *err);

/* CLI entry points wired from src/target.h & src/main.c. */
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
