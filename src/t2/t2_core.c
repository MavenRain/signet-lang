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

unsigned t2_pack_s9_proposal_hdr(const S5Proposal *plan, uint8_t out[T2_S9_PROP_HDR_BYTES]) {
  S4Digest ev_dig = {{0}};
  const S5Reply *rep;
  if (!plan || !out) return 0;
  rep = &plan->effect;
  if (rep->events) {
    uint8_t bits[2];
    unsigned mlen = s5_pack_mask(rep->after.n, rep->event.mask, bits);
    if (!mlen || !s5_hash(H_EVENT, 7, (Slice[]){
          NUMBER(rep->event.issuer), NUMBER(rep->event.id), DIGEST(rep->event.root),
          NUMBER(rep->event.t), {bits, mlen}, DIGEST(rep->event.commitment),
          DIGEST(rep->event.record)}, &ev_dig)) return 0;
  }
  memcpy(out + 0,   plan->before.b, 32);
  memcpy(out + 32,  rep->after.digest.b, 32);
  memcpy(out + 64,  plan->call.b, 32);
  memcpy(out + 96,  plan->statement.b, 32);
  memcpy(out + 128, ev_dig.b, 32);
  s4_u32(out + 160, (uint32_t)rep->code);
  s4_u32(out + 164, rep->selected);
  s4_u32(out + 168, rep->writes);
  s4_u32(out + 172, rep->events);
  return T2_S9_PROP_HDR_BYTES;
}

unsigned t2_pack_proposal(const S5Proposal *plan, const S4Digest *verifier,
                          uint8_t out[T2_PROPOSAL_BYTES]) {
  S4Digest tag;
  if (!plan || !verifier || !out) return 0;
  if (t2_pack_s9_proposal_hdr(plan, out) != T2_S9_PROP_HDR_BYTES) return 0;
  if (!t2_fixture_proof(verifier, &plan->statement, &tag)) return 0;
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

void t2_compute_bounds_ex(const T1Manifest *manif, T2Bounds *out, int is_s9) {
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

  out->min_input_cap = is_s9 ? combine_wire : combine_cd;
  out->min_output_cap = read_out;
  out->calldata_cap = is_s9 ? T2_S9_CALLDATA_CAP : combine_cd;
  out->peak_memory = is_s9 ? T2_S9_PEAK_MEMORY : T2_PEAK_MEMORY;

  if (!is_s9) {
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
  } else {
    uint32_t p_req = 6u, p_iss = 4u, p_prop = 6u;
    uint32_t p_chal_full = 1u + (400u + 32u * d) / 56u;
    uint32_t p_rec       = 1u + (244u + 32u * d) / 56u;
    uint32_t p_slot      = 1u + (184u + mask_len + 32u * n) / 56u;
    uint32_t p_state     = 1u + (208u + 32u * ret) / 56u;
    uint32_t p_evid      = 1u + (68u + 32u * n) / 56u;
    uint32_t ck_p        = lvs <= 1u ? 1u : (lvs <= 2u ? 4u : 10u);
    uint32_t parts       = (combine_wire + 511u) / 512u;
    uint32_t last_chunk  = combine_wire - (parts - 1u) * 512u;
    uint32_t call_c      = (parts - 1u) * 10u + (1u + (32u + last_chunk) / 56u)
                         + (1u + (40u + 32u * parts) / 56u);
    uint32_t call_i      = 5u + 2u;
    uint32_t call_s      = (1u + (32u + 216u + share_wire) / 56u) + 2u;
    p_issue   = p_req + p_iss + (1u + (184u + mask_len) / 56u) + p_state + call_i + p_prop;
    p_share   = p_req + p_iss + (1u + 2u * d) + p_chal_full + p_rec + p_slot + p_state + call_s + p_prop;
    p_combine = p_req + p_iss + n * p_rec
              + p_evid + 4u + 4u + 3u + ck_p + p_slot + p_state + call_c + p_prop;
    p_abort   = p_req + p_slot + p_state + call_i + p_prop;
    p_expire  = p_req + p_slot + p_state + call_i + p_prop;
    p_verify  = 5u;
  }

  out->worst_perms = p_combine;
  out->keccak_cap = is_s9 ? 2800u : 0u;

  out->creation_gas    = 120000u
                       + 16u * (128u + T2_EIP170_RUNTIME_CAP)
                       + 2u * ((128u + T2_EIP170_RUNTIME_CAP + 31u) / 32u)
                       + 8000u + 200u * T2_EIP170_RUNTIME_CAP;
  if (!is_s9) {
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
  } else {
    /* S9-v2 Cancun verifier gas bounds (measured: ISSUE 8.26M, SHARE 9.50M, PROPOSE 7.98M, PRESENT 14.95M) */
    uint32_t pf_iss = 8600000u, pf_sh = 9900000u, pf_prop = 8300000u, pf_pres = 15400000u;
    uint32_t tx_i, tx_s, tx_c, tx_v;
    out->issue_gas       = base_ovh + p_issue  * per_perm + 10u * 22100u + pf_iss + pf_prop;
    out->share_gas       = base_ovh + p_share  * per_perm + 6u * 22100u + 20u * 2100u + pf_sh + pf_prop;
    out->combine_gas     = base_ovh + 200000u + p_combine * per_perm + 8u * 22100u + (24u + n) * 2100u + 4000u + pf_prop;
    out->abort_gas       = base_ovh + p_abort  * per_perm + 6u * 22100u + 20u * 2100u + pf_prop;
    out->expire_gas      = base_ovh + p_expire * per_perm + 6u * 22100u + 20u * 2100u + pf_prop;
    out->read_gas        = base_ovh + (8u + ret * (6u + n)) * 2100u + ret * (20000u + n * 1500u);
    out->verify_gas      = base_ovh + p_verify * per_perm + 4u * 2100u + pf_pres;
    out->bad_input_max_gas = base_ovh + 120000u + S4_LEAVES * 16000u;

    out->worst_exec_gas = out->combine_gas;
    if (out->share_gas > out->worst_exec_gas) out->worst_exec_gas = out->share_gas;
    if (out->issue_gas > out->worst_exec_gas) out->worst_exec_gas = out->issue_gas;
    if (out->verify_gas > out->worst_exec_gas) out->worst_exec_gas = out->verify_gas;
    out->refusal_max_gas = out->worst_exec_gas;

    tx_i = out->issue_gas   + 21000u + 16u * (4u + 128u + 256u + 198600u);
    tx_s = out->share_gas   + 21000u + 16u * (4u + 128u + 416u + 214000u);
    tx_c = out->combine_gas + 21000u + 16u * (4u + 128u + pad32(combine_wire) + 102400u);
    tx_v = out->verify_gas  + 21000u + 16u * (4u + 224u + 288u + 142400u);
    out->worst_tx_gas = tx_c;
    if (tx_s > out->worst_tx_gas) out->worst_tx_gas = tx_s;
    if (tx_i > out->worst_tx_gas) out->worst_tx_gas = tx_i;
    if (tx_v > out->worst_tx_gas) out->worst_tx_gas = tx_v;
  }
}

void t2_compute_bounds(const T1Manifest *manif, T2Bounds *out) {
  t2_compute_bounds_ex(manif, out, 0);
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

int t2_write_manifest_json_ex(const T1Manifest *manif, const T2Bounds *bounds,
                              size_t entry_count, int is_s9, FILE *out, FILE *err) {
  S4Digest inst;
  if (!s5_instance(&manif->site, &inst)) return 1;
  fprintf(out, "{\"version\":%u,\"suite\":3,\"target\":\"T2\",\"fork\":\"" T2_FORK_NAME
          "\",\"evm\":\"" T2_EVM_PIN "\",\"proof_status\":\"%s\"",
          is_s9 ? 2u : 1u,
          is_s9 ? "s9_v2_stark_fri_hybrid" : "s7_fixture_pending_s8_s9");
  if (is_s9) fputs(",\"s9_profile\":\"" T2_S9_PROFILE_NAME "\"", out);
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
  fprintf(out, ",\"bounds\":{\"min_input\":%u,\"min_output\":%u",
          bounds->min_input_cap, bounds->min_output_cap);
  if (is_s9) fprintf(out, ",\"calldata_cap\":%u,\"keccak_cap\":%u", bounds->calldata_cap, bounds->keccak_cap);
  fprintf(out, ",\"peak_memory\":%u,\"worst_perms\":%u,\"worst_exec_gas\":%u,\"worst_tx_gas\":%u,\"block_gas_cap\":%u}",
          bounds->peak_memory, bounds->worst_perms, bounds->worst_exec_gas,
          bounds->worst_tx_gas, T2_BLOCK_GAS_CAP);
  fprintf(out, ",\"entries\":%zu}\n", entry_count);
  if (ferror(out) || fflush(out) != 0) {
    if (err) fputs("langc: IO: -: cannot write T2 manifest\n", err);
    return 2;
  }
  return 0;
}

int t2_write_manifest_json(const T1Manifest *manif, const T2Bounds *bounds,
                           size_t entry_count, FILE *out, FILE *err) {
  return t2_write_manifest_json_ex(manif, bounds, entry_count, 0, out, err);
}
