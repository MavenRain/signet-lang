#include "t2/t2.h"
#include "protocol/ledger.h"

#include <string.h>

static const char *const T2_SIGS[7] = {
  "issue(bytes,bytes)",
  "share(bytes,bytes)",
  "combine(bytes,bytes)",
  "abort(bytes,bytes)",
  "expire(bytes,bytes)",
  "read(bytes)",
  "verify(bytes,bytes32,bytes32,bytes32,bytes)"
};

static const char T2_COMPLETED_EVENT_SIG[] =
  "Completed(uint32,uint32,bytes32,bytes32,uint32,uint32,bytes32,bytes32)";

void t2_entry_selectors(uint8_t sel[7][4]) {
  unsigned i;
  for (i = 0; i < 7; ++i) t2_selector(T2_SIGS[i], sel[i]);
}

void t2_completed_topic0(uint8_t out[32]) {
  t2_keccak256((const uint8_t *)T2_COMPLETED_EVENT_SIG,
               sizeof T2_COMPLETED_EVENT_SIG - 1u, out);
}

int t2_fixture_proof(const S4Digest *verifier, const S4Digest *stmt, S4Digest *out) {
  uint8_t buf[64];
  if (!verifier || !stmt || !out) return 0;
  if (!s4_canonical(DIGEST(*verifier)) || !s4_canonical(DIGEST(*stmt))) return 0;
  memcpy(buf, verifier->b, 32);
  memcpy(buf + 32, stmt->b, 32);
  return s4_hash(H_CHANNEL, 1, &(Slice){buf, 64}, out) == REPLY_OK;
}

unsigned t2_pack_proposal(const S5Proposal *plan, const S4Digest *verifier,
                          uint8_t out[T2_PROPOSAL_BYTES]) {
  S4Digest ev_dig = {{0}}, tag;
  const S5Reply *rep;
  if (!plan || !verifier || !out) return 0;
  rep = &plan->effect;
  if (rep->events) {
    uint8_t bits[2];
    unsigned mlen = s5_pack_mask(rep->after.n, rep->event.mask, bits);
    if (!mlen || !s5_hash(H_EVENT, 7, (Slice[]){
          NUMBER(rep->event.issuer), NUMBER(rep->event.id), DIGEST(rep->event.root),
          NUMBER(rep->event.t), {bits, mlen}, DIGEST(rep->event.commitment),
          DIGEST(rep->event.record)}, &ev_dig)) return 0;
  }
  if (!t2_fixture_proof(verifier, &plan->statement, &tag)) return 0;
  memcpy(out + 0,   plan->before.b, 32);
  memcpy(out + 32,  rep->after.digest.b, 32);
  memcpy(out + 64,  plan->call.b, 32);
  memcpy(out + 96,  plan->statement.b, 32);
  memcpy(out + 128, ev_dig.b, 32);
  s4_u32(out + 160, (uint32_t)rep->code);
  s4_u32(out + 164, rep->selected);
  s4_u32(out + 168, rep->writes);
  s4_u32(out + 172, rep->events);
  memcpy(out + 176, tag.b, 32);
  return T2_PROPOSAL_BYTES;
}

static uint32_t pad32(uint32_t x) {
  return (x + 31u) & ~31u;
}

static uint32_t key_tree_width(uint32_t n) {
  uint32_t w = 1u;
  while (w < n && w < 16u) w <<= 1;
  return w;
}

void t2_compute_bounds(const T1Manifest *manif, T2Bounds *out) {
  uint32_t n, ret, lvs, w, d, mask_len;
  uint32_t share_wire, cert_wire, combine_wire, combine_cd;
  uint32_t read_ans, read_out;
  uint32_t p_issue, p_share, p_combine, p_abort, p_expire, p_verify;
  uint32_t per_perm = 46000u;
  uint32_t base_ovh = 65000u;
  uint32_t max_cd, tx_intr;

  memset(out, 0, sizeof *out);
  n = manif->n;
  ret = manif->site.retained;
  lvs = manif->site.leaves;
  w = key_tree_width(n);
  d = 0;
  while ((1u << d) < n && d < 4u) ++d;
  mask_len = (n + 7u) / 8u;

  share_wire = 164u + 32u + 32u * d;
  cert_wire = 12u + mask_len + 32u * (6u + n);
  combine_wire = 4u + (4u + 204u) + (4u + cert_wire) + (4u + 4u + n * (4u + share_wire));
  combine_cd = 4u + 64u + 32u + pad32(combine_wire) + 32u + pad32(T2_PROPOSAL_BYTES);

  read_ans = 9u + 4u + 200u + ret * (120u + mask_len + 32u * n);
  read_out = 64u + pad32(read_ans);

  out->min_input_cap = combine_cd;
  out->min_output_cap = read_out;
  out->peak_memory = T2_PEAK_MEMORY;

  p_issue = 7u + 3u + 3u + 7u + (10u + 3u) + 6u + 2u;
  p_share = 7u + 3u + (1u + 2u * d) + 11u + 7u + (3u + n) + 7u + (20u + 3u) + 6u + 2u;
  {
    uint32_t parts = (combine_wire + 511u) / 512u;
    uint32_t call_p = parts * 10u + 1u + (4u + 4u + 32u * parts + 20u) / 56u;
    uint32_t ck_p = lvs <= 1u ? 1u : (lvs <= 2u ? 4u : 10u);
    uint32_t ev_p = 1u + (4u + 32u + 4u + 4u + 32u * n + 16u) / 56u;
    uint32_t tree_p = 3u * w - 2u;
    p_combine = 7u + 3u + tree_p + n * (11u + 7u) + ev_p + 5u + 4u
              + (3u + n) + ck_p + 7u + call_p + 4u + 6u + 2u;
  }
  p_abort  = 7u + (3u + n) + 7u + (10u + 3u) + 6u + 2u;
  p_expire = 7u + (3u + n) + 7u + (10u + 3u) + 6u + 2u;
  p_verify = 5u + 2u;

  out->worst_perms = p_combine;

  out->creation_gas    = 120000u
                       + 16u * (128u + T2_EIP170_RUNTIME_CAP)
                       + 2u * ((128u + T2_EIP170_RUNTIME_CAP + 31u) / 32u)
                       + 8000u + 200u * T2_EIP170_RUNTIME_CAP;
  out->issue_gas       = base_ovh + p_issue  * per_perm + 10u * 22100u;
  out->share_gas       = base_ovh + p_share  * per_perm + 6u * 22100u + 20u * 2100u;
  out->combine_gas     = base_ovh + 200000u + p_combine * per_perm + 8u * 22100u + (24u + n) * 2100u + 4000u;
  out->abort_gas       = base_ovh + p_abort  * per_perm + 6u * 22100u + 20u * 2100u;
  out->expire_gas      = base_ovh + p_expire * per_perm + 6u * 22100u + 20u * 2100u;
  out->read_gas        = base_ovh + (8u + ret * (6u + n)) * 2100u + ret * (20000u + n * 1500u);
  out->verify_gas      = base_ovh + p_verify * per_perm + 4u * 2100u;
  out->bad_input_max_gas = base_ovh + 120000u + S4_LEAVES * 16000u;

  out->worst_exec_gas = out->combine_gas;
  if (out->share_gas > out->worst_exec_gas) out->worst_exec_gas = out->share_gas;
  if (out->issue_gas > out->worst_exec_gas) out->worst_exec_gas = out->issue_gas;
  if (out->read_gas > out->worst_exec_gas) out->worst_exec_gas = out->read_gas;
  out->refusal_max_gas = out->worst_exec_gas;

  max_cd = manif->input_cap > combine_cd ? manif->input_cap : combine_cd;
  tx_intr = 21000u + 16u * max_cd;
  out->worst_tx_gas = out->worst_exec_gas + tx_intr;
}

static void put_hex_core(FILE *out, const uint8_t *b, size_t n) {
  static const char h[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < n; ++i) {
    fputc(h[b[i] >> 4], out);
    fputc(h[b[i] & 15u], out);
  }
}

int t2_write_abi_lines(FILE *out, FILE *err) {
  uint8_t sel[7][4];
  unsigned i;
  t2_entry_selectors(sel);
  for (i = 0; i < 7; ++i) {
    fputs(T2_SIGS[i], out);
    fputs(" 0x", out);
    put_hex_core(out, sel[i], 4);
    fputc('\n', out);
  }
  if (ferror(out) || fflush(out) != 0) {
    if (err) fputs("langc: IO: -: cannot write T2 ABI\n", err);
    return 2;
  }
  return 0;
}

int t2_write_manifest_json(const T1Manifest *manif, const T2Bounds *bounds,
                           size_t entry_count, FILE *out, FILE *err) {
  S4Digest inst;
  if (!s5_instance(&manif->site, &inst)) return 1;
  fputs("{\"version\":1,\"suite\":3,\"target\":\"T2\",\"fork\":\"" T2_FORK_NAME
        "\",\"evm\":\"" T2_EVM_PIN "\",\"proof_status\":\"s7_fixture_pending_s8_s9\"", out);
  fputs(",\"program\":\"", out); put_hex_core(out, manif->site.program.b, 32);
  fputs("\",\"manifest_digest\":\"", out); put_hex_core(out, manif->digest.b, 32);
  fputs("\",\"instance_digest\":\"", out); put_hex_core(out, inst.b, 32);
  fprintf(out, "\",\"mode\":%u,\"chain\":%u,\"contract\":%u,\"retained_cap\":%u,\"leaf_cap\":%u,\"policy\":\"",
          manif->site.mode, manif->site.chain, manif->site.contract,
          manif->site.retained, manif->site.leaves);
  put_hex_core(out, manif->policy.b, 32);
  fputs("\",\"root\":\"", out); put_hex_core(out, manif->root.b, 32);
  fprintf(out, "\",\"n\":%u,\"t\":%u,\"verifier\":\"", manif->n, manif->t);
  put_hex_core(out, manif->verifier.b, 32);
  fprintf(out, "\",\"caps\":{\"input\":%u,\"output\":%u,\"memory\":%u,\"gas\":%u,\"perms\":%u}",
          manif->input_cap, manif->output_cap, manif->memory_cap,
          manif->step_cap, manif->perm_cap);
  fprintf(out, ",\"bounds\":{\"min_input\":%u,\"min_output\":%u,\"peak_memory\":%u,\"worst_perms\":%u,\"worst_exec_gas\":%u,\"worst_tx_gas\":%u,\"block_gas_cap\":%u}",
          bounds->min_input_cap, bounds->min_output_cap, bounds->peak_memory,
          bounds->worst_perms, bounds->worst_exec_gas, bounds->worst_tx_gas, T2_BLOCK_GAS_CAP);
  fprintf(out, ",\"entries\":%zu}\n", entry_count);
  if (ferror(out) || fflush(out) != 0) {
    if (err) fputs("langc: IO: -: cannot write T2 manifest\n", err);
    return 2;
  }
  return 0;
}
