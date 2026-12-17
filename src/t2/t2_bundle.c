#include "t2/t2.h"
#include "t2/evm_base.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_hex(FILE *out, const uint8_t *b, size_t n) {
  static const char hex[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < n; ++i) {
    fputc(hex[b[i] >> 4], out);
    fputc(hex[b[i] & 15u], out);
  }
}

static void write_hex0x(FILE *out, const uint8_t *b, size_t n) {
  fputs("0x", out);
  write_hex(out, b, n);
}

static void write_audit_obj(FILE *out, const EvmAudit *au) {
  fprintf(out,
          "{\"total_bytes\":%u,\"code_bytes\":%u,\"data_bytes\":%u,"
          "\"jumpdests\":%u,\"jumps\":%u,\"jumpis\":%u,"
          "\"sloads\":%u,\"sstores\":%u,\"logs\":%u,"
          "\"max_stack\":%u,\"states_visited\":%u,"
          "\"reverts\":%u,\"invalids\":%u,\"selfdestructs\":%u,"
          "\"ext_calls\":%u,\"dynamic_jumps\":%u}",
          au->total_bytes, au->code_bytes, au->data_bytes,
          au->jumpdests, au->jumps, au->jumpis,
          au->sloads, au->sstores, au->logs,
          au->max_stack, au->states_visited,
          au->reverts, au->invalids, au->selfdestructs,
          au->ext_calls, au->dynamic_jumps);
}

int t2_write_bundle_json(const T2Artifact *art, FILE *out, FILE *err) {
  uint8_t sels[7][4];
  uint8_t topic0[32];
  unsigned i;
  if (!art || !out) return 0;
  t2_entry_selectors(sels);
  t2_completed_topic0(topic0);

  fputs("{\n", out);
  fprintf(out, "  \"schema\": \"%s\",\n", art->is_s9 ? "signet-t2-v2" : "signet-t2-v1");
  fputs("  \"target\": \"targetT2\",\n", out);
  fprintf(out, "  \"fork\": \"%s\",\n", T2_FORK_NAME);
  fprintf(out, "  \"evm_pin\": \"%s\",\n", T2_EVM_PIN);
  fprintf(out, "  \"verifier_mode\": \"%s\",\n",
          art->is_s9 ? "s9_v2_stark_fri_hybrid" : "s7_fixture_pending_s8_s9");
  if (art->is_s9) {
    fputs("  \"s9_profile\": \"" T2_S9_PROFILE_NAME "\",\n", out);
  }
  fputs("  \"actor_address_prefix\": \"0x516e0000000000000000000000000000\",\n", out);
  fputs("  \"code_identity\": \"", out);
  write_hex(out, art->code_identity.b, 32);
  fputs("\",\n", out);
  fputs("  \"creation_keccak256\": \"", out);
  write_hex0x(out, art->creation_keccak, 32);
  fputs("\",\n", out);
  fputs("  \"runtime_keccak256\": \"", out);
  write_hex0x(out, art->runtime_keccak, 32);
  fputs("\",\n", out);
  fprintf(out, "  \"creation_bytes\": %u,\n", art->creation_len);
  fprintf(out, "  \"creation_code_bytes\": %u,\n", art->creation_code_end);
  fprintf(out, "  \"runtime_bytes\": %u,\n", art->runtime_len);
  fprintf(out, "  \"runtime_code_bytes\": %u,\n", art->runtime_code_end);
  fprintf(out, "  \"runtime_data_bytes\": %u,\n", art->runtime_len - art->runtime_code_end);
  fputs("  \"instance_digest\": \"", out);
  write_hex(out, art->instance.b, 32);
  fputs("\",\n", out);
  fputs("  \"initial_checkpoint\": \"", out);
  write_hex(out, art->initial_checkpoint.b, 32);
  fputs("\",\n", out);
  fputs("  \"initial_state_root\": \"", out);
  write_hex(out, art->initial_state_root.b, 32);
  fputs("\",\n", out);

  /* Manifest (public) */
  fputs("  \"manifest\": {\n", out);
  fputs("    \"digest\": \"", out);
  write_hex(out, art->manifest.digest.b, 32);
  fputs("\",\n", out);
  fprintf(out, "    \"target\": %u,\n", art->manifest.target);
  fputs("    \"program\": \"", out);
  write_hex(out, art->manifest.site.program.b, 32);
  fputs("\",\n", out);
  fprintf(out, "    \"mode\": %u,\n", art->manifest.site.mode);
  fprintf(out, "    \"chain\": %u,\n", art->manifest.site.chain);
  fprintf(out, "    \"contract\": %u,\n", art->manifest.site.contract);
  fprintf(out, "    \"retained\": %u,\n", art->manifest.site.retained);
  fprintf(out, "    \"leaves\": %u,\n", art->manifest.site.leaves);
  fputs("    \"policy\": \"", out);
  write_hex(out, art->manifest.policy.b, 32);
  fputs("\",\n", out);
  fputs("    \"root\": \"", out);
  write_hex(out, art->manifest.root.b, 32);
  fputs("\",\n", out);
  fprintf(out, "    \"n\": %u,\n", art->manifest.n);
  fprintf(out, "    \"t\": %u,\n", art->manifest.t);
  fputs("    \"verifier\": \"", out);
  write_hex(out, art->manifest.verifier.b, 32);
  fputs("\",\n", out);
  fprintf(out, "    \"input_cap\": %u,\n", art->manifest.input_cap);
  fprintf(out, "    \"output_cap\": %u,\n", art->manifest.output_cap);
  fprintf(out, "    \"memory_cap\": %u,\n", art->manifest.memory_cap);
  fprintf(out, "    \"step_cap\": %u,\n", art->manifest.step_cap);
  fprintf(out, "    \"perm_cap\": %u\n", art->manifest.perm_cap);
  fputs("  },\n", out);

  /* Policy (public keys and rules only; zero witnesses or secrets) */
  fputs("  \"policy\": {\n", out);
  fputs("    \"id\": \"", out);
  write_hex(out, art->policy.id.b, 32);
  fputs("\",\n", out);
  fputs("    \"root\": \"", out);
  write_hex(out, art->policy.root.b, 32);
  fputs("\",\n", out);
  fprintf(out, "    \"registrar\": %u,\n", art->policy.rules.registrar);
  fprintf(out, "    \"issuer\": %u,\n", art->policy.rules.issuer);
  fprintf(out, "    \"other\": %u,\n", art->policy.rules.other);
  fprintf(out, "    \"n\": %u,\n", art->policy.n);
  fprintf(out, "    \"t\": %u,\n", art->policy.rules.t);
  fputs("    \"keys\": [\n", out);
  for (i = 0; i < art->policy.n; ++i) {
    fputs("      \"", out);
    write_hex(out, art->policy.keys[i].b, 32);
    fprintf(out, "\"%s\n", i + 1u < art->policy.n ? "," : "");
  }
  fputs("    ]\n", out);
  fputs("  },\n", out);

  /* Static bytecode audit evidence */
  fputs("  \"audit\": {\n", out);
  fputs("    \"creation\": ", out);
  write_audit_obj(out, &art->creation_audit);
  fputs(",\n", out);
  fputs("    \"runtime\": ", out);
  write_audit_obj(out, &art->runtime_audit);
  fputs("\n  },\n", out);

  /* Worst-case gas & resource bounds */
  fputs("  \"gas_bounds\": {\n", out);
  fprintf(out, "    \"fork\": \"%s\",\n", T2_FORK_NAME);
  fprintf(out, "    \"evm_pin\": \"%s\",\n", T2_EVM_PIN);
  fputs("    \"zero_refund_assumption\": true,\n", out);
  fputs("    \"zero_value_host_precondition\": true,\n", out);
  fprintf(out, "    \"min_input_cap\": %u,\n", art->bounds.min_input_cap);
  fprintf(out, "    \"min_output_cap\": %u,\n", art->bounds.min_output_cap);
  if (art->is_s9) {
    fprintf(out, "    \"calldata_cap\": %u,\n", art->bounds.calldata_cap);
    fprintf(out, "    \"keccak_cap\": %u,\n", art->bounds.keccak_cap);
  }
  fprintf(out, "    \"peak_memory\": %u,\n", art->bounds.peak_memory);
  fprintf(out, "    \"worst_perms\": %u,\n", art->bounds.worst_perms);
  fprintf(out, "    \"creation_gas\": %u,\n", art->bounds.creation_gas);
  fprintf(out, "    \"issue_gas\": %u,\n", art->bounds.issue_gas);
  fprintf(out, "    \"share_gas\": %u,\n", art->bounds.share_gas);
  fprintf(out, "    \"combine_gas\": %u,\n", art->bounds.combine_gas);
  fprintf(out, "    \"abort_gas\": %u,\n", art->bounds.abort_gas);
  fprintf(out, "    \"expire_gas\": %u,\n", art->bounds.expire_gas);
  fprintf(out, "    \"read_gas\": %u,\n", art->bounds.read_gas);
  fprintf(out, "    \"verify_gas\": %u,\n", art->bounds.verify_gas);
  fprintf(out, "    \"bad_input_max_gas\": %u,\n", art->bounds.bad_input_max_gas);
  fprintf(out, "    \"refusal_max_gas\": %u,\n", art->bounds.refusal_max_gas);
  fprintf(out, "    \"worst_exec_gas\": %u,\n", art->bounds.worst_exec_gas);
  fprintf(out, "    \"worst_tx_gas\": %u\n", art->bounds.worst_tx_gas);
  fputs("  },\n", out);

  /* Explicit storage layout */
  fputs("  \"storage_layout\": {\n", out);
  fprintf(out, "    \"header_counts\": \"0x%02x\",\n", ES_HDR_COUNTS);
  fprintf(out, "    \"header_checkpoint\": \"0x%02x\",\n", ES_HDR_CHECKPOINT);
  fprintf(out, "    \"header_state_root\": \"0x%02x\",\n", ES_HDR_STATE_ROOT);
  fprintf(out, "    \"completion_leaves_base\": \"0x%02x\",\n", ES_LEAF_BASE);
  fprintf(out, "    \"slots_base\": \"0x%x\",\n", ES_SLOT_BASE);
  fprintf(out, "    \"slot_stride\": \"0x%x\",\n", ES_SLOT_STRIDE);
  fputs("    \"slot_lookup_key\": \"keccak256(0x01 || instance(32B) || be32(issuer) || be32(id))\",\n", out);
  fputs("    \"slot_offsets\": {\n", out);
  fprintf(out, "      \"meta\": %u,\n", ES_SOFF_META);
  fprintf(out, "      \"commitment\": %u,\n", ES_SOFF_COMM);
  fprintf(out, "      \"binding\": %u,\n", ES_SOFF_BIND);
  fprintf(out, "      \"record\": %u,\n", ES_SOFF_REC);
  fprintf(out, "      \"slot_digest\": %u,\n", ES_SOFF_DIG);
  fprintf(out, "      \"receipts_base\": %u\n", ES_SOFF_RECS);
  fputs("    }\n", out);
  fputs("  },\n", out);

  /* Event schema */
  fputs("  \"events\": [\n", out);
  fputs("    {\n", out);
  fputs("      \"name\": \"Completed\",\n", out);
  fputs("      \"signature\": \"Completed(uint32,uint32,bytes32,bytes32,uint32,uint32,bytes32,bytes32)\",\n", out);
  fputs("      \"topic0\": \"", out);
  write_hex0x(out, topic0, 32);
  fputs("\",\n", out);
  fputs("      \"indexed\": [\"issuer\", \"id\", \"record\"],\n", out);
  fputs("      \"data\": [\"root\", \"t\", \"mask\", \"commitment\", \"eventDigest\"]\n", out);
  fputs("    }\n", out);
  fputs("  ],\n", out);

  /* Selectors */
  fputs("  \"selectors\": {\n", out);
  fputs("    \"issue\": \"", out); write_hex0x(out, sels[0], 4); fputs("\",\n", out);
  fputs("    \"share\": \"", out); write_hex0x(out, sels[1], 4); fputs("\",\n", out);
  fputs("    \"combine\": \"", out); write_hex0x(out, sels[2], 4); fputs("\",\n", out);
  fputs("    \"abort\": \"", out); write_hex0x(out, sels[3], 4); fputs("\",\n", out);
  fputs("    \"expire\": \"", out); write_hex0x(out, sels[4], 4); fputs("\",\n", out);
  fputs("    \"read\": \"", out); write_hex0x(out, sels[5], 4); fputs("\",\n", out);
  fputs("    \"verify\": \"", out); write_hex0x(out, sels[6], 4); fputs("\"\n", out);
  fputs("  },\n", out);

  /* Standard Ethereum JSON ABI */
  fputs("  \"abi\": [\n", out);
  fputs("    {\"type\":\"function\",\"name\":\"issue\",\"stateMutability\":\"nonpayable\","
        "\"inputs\":[{\"name\":\"wire\",\"type\":\"bytes\"},{\"name\":\"proposal\",\"type\":\"bytes\"}],"
        "\"outputs\":[{\"name\":\"answer\",\"type\":\"bytes\"}]},\n", out);
  fputs("    {\"type\":\"function\",\"name\":\"share\",\"stateMutability\":\"nonpayable\","
        "\"inputs\":[{\"name\":\"wire\",\"type\":\"bytes\"},{\"name\":\"proposal\",\"type\":\"bytes\"}],"
        "\"outputs\":[{\"name\":\"answer\",\"type\":\"bytes\"}]},\n", out);
  fputs("    {\"type\":\"function\",\"name\":\"combine\",\"stateMutability\":\"nonpayable\","
        "\"inputs\":[{\"name\":\"wire\",\"type\":\"bytes\"},{\"name\":\"proposal\",\"type\":\"bytes\"}],"
        "\"outputs\":[{\"name\":\"answer\",\"type\":\"bytes\"}]},\n", out);
  fputs("    {\"type\":\"function\",\"name\":\"abort\",\"stateMutability\":\"nonpayable\","
        "\"inputs\":[{\"name\":\"wire\",\"type\":\"bytes\"},{\"name\":\"proposal\",\"type\":\"bytes\"}],"
        "\"outputs\":[{\"name\":\"answer\",\"type\":\"bytes\"}]},\n", out);
  fputs("    {\"type\":\"function\",\"name\":\"expire\",\"stateMutability\":\"nonpayable\","
        "\"inputs\":[{\"name\":\"wire\",\"type\":\"bytes\"},{\"name\":\"proposal\",\"type\":\"bytes\"}],"
        "\"outputs\":[{\"name\":\"answer\",\"type\":\"bytes\"}]},\n", out);
  fputs("    {\"type\":\"function\",\"name\":\"read\",\"stateMutability\":\"view\","
        "\"inputs\":[{\"name\":\"wire\",\"type\":\"bytes\"}],"
        "\"outputs\":[{\"name\":\"answer\",\"type\":\"bytes\"}]},\n", out);
  fputs("    {\"type\":\"function\",\"name\":\"verify\",\"stateMutability\":\"view\","
        "\"inputs\":[{\"name\":\"wire\",\"type\":\"bytes\"},{\"name\":\"expectedMessage\",\"type\":\"bytes32\"},"
        "{\"name\":\"expectedAudience\",\"type\":\"bytes32\"},{\"name\":\"expectedChallenge\",\"type\":\"bytes32\"},"
        "{\"name\":\"proof\",\"type\":\"bytes\"}],"
        "\"outputs\":[{\"name\":\"answer\",\"type\":\"bytes\"}]},\n", out);
  fputs("    {\"type\":\"event\",\"name\":\"Completed\",\"anonymous\":false,\"inputs\":["
        "{\"name\":\"issuer\",\"type\":\"uint32\",\"indexed\":true},"
        "{\"name\":\"id\",\"type\":\"uint32\",\"indexed\":true},"
        "{\"name\":\"record\",\"type\":\"bytes32\",\"indexed\":true},"
        "{\"name\":\"root\",\"type\":\"bytes32\",\"indexed\":false},"
        "{\"name\":\"t\",\"type\":\"uint32\",\"indexed\":false},"
        "{\"name\":\"mask\",\"type\":\"uint32\",\"indexed\":false},"
        "{\"name\":\"commitment\",\"type\":\"bytes32\",\"indexed\":false},"
        "{\"name\":\"eventDigest\",\"type\":\"bytes32\",\"indexed\":false}]}\n", out);
  fputs("  ],\n", out);

  /* Bytecodes (deterministic lowercase 0x hex) */
  fputs("  \"creation_bytecode\": \"", out);
  write_hex0x(out, art->creation_code, art->creation_len);
  fputs("\",\n", out);
  fputs("  \"runtime_bytecode\": \"", out);
  write_hex0x(out, art->runtime_code, art->runtime_len);
  fputs("\"\n", out);
  fputs("}\n", out);

  if (ferror(out)) {
    if (err) fputs("langc: IO: -: failed writing T2 bundle JSON\n", err);
    return 0;
  }
  return 1;
}

int target_build_t2_ex(const void *m, const IrProgram *prog,
                       const char *manifest_name,
                       const char *policy_path, const char *policy_def,
                       int runtime_only, int is_s9, const char *out_path, FILE *err) {
  T1Manifest manif;
  S5Policy pol;
  T2Bounds bounds;
  T2Artifact art;
  FILE *f;
  int ok;

  if (!out_path || !out_path[0]) {
    if (err) fputs("langc: USAGE: -: missing output path for T2 build\n", err);
    return 2;
  }
  /* Prepare and audit completely BEFORE opening or touching out_path! */
  {
    int prep = t2_prepare_manifest_ex((const Machine *)m, prog, manifest_name,
                                      policy_path, policy_def, is_s9, &manif, &pol, &bounds, err);
    if (prep != 1) return prep < 0 ? 2 : 1;
  }
  if (!t2_compile_contract_ex(&manif, &pol, &bounds, is_s9, &art, err)) {
    return 1;
  }

  f = fopen(out_path, "wb");
  if (!f) {
    t2_artifact_free(&art);
    if (err) fprintf(err, "langc: IO: %s: cannot open output file\n", out_path);
    return 2;
  }
  if (runtime_only) {
    write_hex0x(f, art.runtime_code, art.runtime_len);
    fputc('\n', f);
    ok = !ferror(f);
  } else {
    ok = t2_write_bundle_json(&art, f, err);
  }
  if (fclose(f) != 0) ok = 0;
  t2_artifact_free(&art);
  if (!ok) {
    if (err) fprintf(err, "langc: IO: %s: write failed\n", out_path);
    return 2;
  }
  return 0;
}

int target_build_t2(const void *m, const IrProgram *prog,
                    const char *manifest_name,
                    const char *policy_path, const char *policy_def,
                    int runtime_only, const char *out_path, FILE *err) {
  return target_build_t2_ex(m, prog, manifest_name, policy_path, policy_def,
                            runtime_only, 0, out_path, err);
}
