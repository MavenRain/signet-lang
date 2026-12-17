#ifdef NDEBUG
#error "assertions must stay enabled"
#endif

#include "t1/proto_wire.h"
#include "protocol/ledger.h"
#include "protocol/partial.h"
#include "base/field.h"
#include "proof/proof.h"
#include "proof/s9.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Independent off-chain T1 execution verifier (outside the guest Wasm module).
   Usage:
     t1-verify MANIFEST_HEX OP CALLER HEIGHT INPUT_HEX REPLY_HEX [WITNESS_HEX]
   Reads public manifest, op, caller, height, exact public input bytes, and
   the 220-byte + payload reply bytes produced by Node/Deno/WASI.
   Independently verifies manifest validity, caps, input_digest, output_digest,
   H_RUN, H_ACTUAL, and re-executes the C99 S5 reference to verify code, state,
   writes, events, and exact public payload bytes.
   Exits 0 ONLY when every check passes; exits 1 with a diagnostic on refusal. */

static int hex_nib(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  return -1;
}

static int parse_hex(const char *s, uint8_t *out, size_t cap, size_t *out_len) {
  size_t n = strlen(s), i;
  if ((n & 1) || n / 2 > cap) return 0;
  for (i = 0; i < n / 2; ++i) {
    int hi = hex_nib(s[2 * i]), lo = hex_nib(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return 0;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  *out_len = n / 2;
  return 1;
}

static int parse_u32(const char *s, uint32_t *out) {
  char *end = NULL;
  unsigned long v;
  if (!s || !s[0] || s[0] == '-') return 0;
  v = strtoul(s, &end, 10);
  if (!end || *end != 0 || v > 4294967295UL) return 0;
  *out = (uint32_t)v;
  return 1;
}

static int fail(const char *msg) {
  fprintf(stderr, "t1-verify: REFUSE: %s\n", msg);
  return 1;
}

static int parse_witness_env(const uint8_t *w, size_t wlen,
                             S5Opening *open_out, uint8_t key_out[32],
                             uint8_t keys_buf[16][32], S5Witnesses *keys_out,
                             S5Private *loc_out, S5Witness *wit_out) {
  memset(wit_out, 0, sizeof *wit_out);
  if (!wlen) return 1;
  if (w[0] == 1) {
    if (wlen != 65) return 0;
    memcpy(open_out->message.b, w + 1, 32);
    memcpy(open_out->coins, w + 33, 32);
    wit_out->opening = open_out;
    return 1;
  }
  if (w[0] == 2) {
    if (wlen != 33) return 0;
    memcpy(key_out, w + 1, 32);
    wit_out->key = (Slice){key_out, 32};
    return 1;
  }
  if (w[0] == 3) {
    unsigned k, i;
    if (wlen < 2) return 0;
    k = w[1];
    if (k > S4_LEAVES || wlen != 2 + 32 * k) return 0;
    memset(keys_out, 0, sizeof *keys_out);
    for (i = 0; i < k; ++i) {
      memcpy(keys_buf[i], w + 2 + 32 * i, 32);
      keys_out->at[i] = (Slice){keys_buf[i], 32};
    }
    wit_out->keys = keys_out;
    return 1;
  }
  if (w[0] == 4) {
    size_t off = 1;
    uint32_t clen, bcnt, i, k, plen;
    memset(loc_out, 0, sizeof *loc_out);
    if (wlen < 1 + S5_REQUEST_BYTES + 64 + 4) return 0;
    if (!s5_parse_request((Slice){w + off, S5_REQUEST_BYTES}, &loc_out->request)) return 0;
    off += S5_REQUEST_BYTES;
    memcpy(loc_out->opening.message.b, w + off, 32); off += 32;
    memcpy(loc_out->opening.coins, w + off, 32); off += 32;
    clen = s4_read32(w + off); off += 4;
    if (clen > wlen - off || !s5_parse_certificate((Slice){w + off, clen}, &loc_out->cert)) return 0;
    off += clen;
    if (wlen - off < 4) return 0;
    bcnt = s4_read32(w + off); off += 4;
    if (bcnt > S4_LEAVES) return 0;
    loc_out->batch.count = bcnt;
    for (i = 0; i < bcnt; ++i) {
      uint32_t sl;
      if (wlen - off < 4) return 0;
      sl = s4_read32(w + off); off += 4;
      if (sl > wlen - off || !s5_read_share((Slice){w + off, sl}, &loc_out->batch.parts[i])) return 0;
      off += sl;
    }
    if (wlen - off < 1) return 0;
    k = w[off++];
    if (k > S4_LEAVES || wlen - off < 32 * k + 4) return 0;
    for (i = 0; i < k; ++i) {
      memcpy(keys_buf[i], w + off, 32);
      loc_out->witnesses.at[i] = (Slice){keys_buf[i], 32};
      off += 32;
    }
    plen = s4_read32(w + off); off += 4;
    if (plen > S4_PATH_CAP || off + plen != wlen) return 0;
    loc_out->len = plen;
    if (plen) memcpy(loc_out->path, w + off, plen);
    wit_out->local = loc_out;
    return 1;
  }
  return 0;
}

static int compute_ref_actual(const S5Ledger *before, const S5Ledger *after,
                              Slice wire, uint32_t caller, uint32_t height,
                              const S5Reply *rep, uint32_t prop_ok,
                              Slice ans, S4Digest *out) {
  T1ActualEvidence act;
  S4Digest inst, cdig, rdig, evdig = {{0}};
  memset(&act, 0, sizeof act);
  if (!s5_instance(&before->site, &inst)) return 0;
  if (!t1_call_digest(wire, &cdig)) return 0;
  if (!t1_call_digest(ans, &rdig)) return 0;
  if (rep->events) {
    uint8_t bits[2];
    unsigned mlen = s5_pack_mask(after->n, rep->event.mask, bits);
    if (!mlen || !s5_hash(H_EVENT, 7, (Slice[]){
          NUMBER(rep->event.issuer), NUMBER(rep->event.id), DIGEST(rep->event.root),
          NUMBER(rep->event.t), {bits, mlen}, DIGEST(rep->event.commitment),
          DIGEST(rep->event.record)}, &evdig)) return 0;
  }
  act.instance = inst;
  act.policy = before->policy;
  act.calldata_digest = cdig;
  act.caller = caller;
  act.height = height;
  act.before_root = before->digest;
  act.after_root = after->digest;
  act.code = (uint32_t)rep->code;
  act.writes = rep->writes;
  act.events = rep->events;
  act.gas_limit = 0;
  act.proposal_ok = prop_ok;
  act.event_digest = evdig;
  act.reply_digest = rdig;
  return t1_actual_digest(&act, out);
}

static int verify_t2_actual(int argc, char **argv) {
  static uint8_t mb[T1_MANIFEST_BYTES], cd[T1_INPUT_CAP + 1], ans[T1_OUTPUT_CAP + 1];
  static const uint8_t zero32[32] = {0};
  size_t mlen = 0, cd_len = 0, ans_len = 0, tmp_len = 0;
  T1Manifest manif;
  T1ActualEvidence act;
  S4Digest want_act, got_act;

  if (argc != 16)
    return fail("usage: t1-verify --t2-actual MANIF CALLDATA CALLER HEIGHT BEFORE AFTER CODE WRITES EVENTS GAS PROP_OK EVDIG REPLY ACTUAL");
  memset(&act, 0, sizeof act);
  if (!parse_hex(argv[2], mb, sizeof mb, &mlen) || mlen != T1_MANIFEST_BYTES)
    return fail("bad T2 manifest hex");
  if (!t1_manifest_read((Slice){mb, mlen}, &manif) || manif.target != T1_TARGET_EVM
      || manif.site.mode != 1u)
    return fail("invalid T2 chain manifest");
  if (!s5_instance(&manif.site, &act.instance))
    return fail("invalid T2 instance");
  act.policy = manif.policy;
  if (!parse_hex(argv[3], cd, sizeof cd, &cd_len) || cd_len > manif.input_cap)
    return fail("bad or oversize T2 calldata");
  if (!parse_u32(argv[4], &act.caller) || !parse_u32(argv[5], &act.height))
    return fail("bad T2 caller or height");
  if (!parse_hex(argv[6], act.before_root.b, 32, &tmp_len) || tmp_len != 32
      || !s4_canonical(DIGEST(act.before_root)))
    return fail("bad T2 before_root");
  if (!parse_hex(argv[7], act.after_root.b, 32, &tmp_len) || tmp_len != 32
      || !s4_canonical(DIGEST(act.after_root)))
    return fail("bad T2 after_root");
  if (!parse_u32(argv[8], &act.code) || !parse_u32(argv[9], &act.writes)
      || !parse_u32(argv[10], &act.events) || !parse_u32(argv[11], &act.gas_limit)
      || !parse_u32(argv[12], &act.proposal_ok))
    return fail("bad T2 u32 evidence field");
  if (!parse_hex(argv[13], act.event_digest.b, 32, &tmp_len) || tmp_len != 32)
    return fail("bad T2 event_digest hex");
  if (!parse_hex(argv[14], ans, sizeof ans, &ans_len) || !ans_len || ans_len > manif.output_cap)
    return fail("bad or oversize T2 reply");
  if (!parse_hex(argv[15], got_act.b, 32, &tmp_len) || tmp_len != 32
      || !s4_canonical(DIGEST(got_act)))
    return fail("bad T2 actual_digest hex");

  if (act.code > S5_STALE_STATE || act.code == S5_BAD_OPENING)
    return fail("invalid T2 reply code");
  if (act.gas_limit > manif.step_cap)
    return fail("T2 gas_limit exceeds manifest step_cap");
  if (act.events > 1u || act.proposal_ok > 1u)
    return fail("T2 events or proposal_ok out of range");
  if (!act.events && memcmp(act.event_digest.b, zero32, 32) != 0)
    return fail("T2 nonzero event_digest with zero events");
  if (act.events && !s4_canonical(DIGEST(act.event_digest)))
    return fail("T2 noncanonical event_digest");
  if (act.code != S5_OK) {
    if (act.writes || act.events || act.proposal_ok
        || memcmp(act.before_root.b, act.after_root.b, 32) != 0
        || ans_len != 1 || ans[0] != (uint8_t)act.code)
      return fail("T2 refusal invariant violated");
  } else {
    unsigned tag, slot, leaf, base;
    if (ans_len < 10 || ans[0] != 0 || ans[1] != S4_VERSION || ans[2] != S4_SUITE
        || ans[4] != 1u || s4_read32(ans + 5) != (uint32_t)(ans_len - 9u))
      return fail("T2 ok reply framing invalid");
    tag = ans[3];
    if (tag < S5_ISSUE + 8u || tag > S5_VERIFY + 8u || tag == S5_PRESENT + 8u)
      return fail("T2 ok reply tag invalid");
    if (!act.writes) {
      if (act.events || act.proposal_ok
          || memcmp(act.before_root.b, act.after_root.b, 32) != 0)
        return fail("T2 read-only ok invariant violated");
    } else {
      slot = act.writes & ((1u << S5_SLOTS) - 1u);
      if (!act.proposal_ok || !slot || (slot & (slot - 1u))
          || slot >= (1u << manif.site.retained))
        return fail("T2 write mask or proposal_ok invalid");
      base = S5_HEADER_WRITE | slot;
      if (!act.events) {
        if (act.writes != base) return fail("T2 write mask has unexpected leaf bits");
      } else {
        leaf = act.writes & (((1u << S5_LEAVES) - 1u) << S5_SLOTS);
        if ((act.writes & ~leaf) != base || !leaf || (leaf & (leaf - 1u))
            || (leaf >> S5_SLOTS) >= (1u << manif.site.leaves))
          return fail("T2 combine write mask invalid");
      }
    }
  }
  if (!t1_call_digest((Slice){cd, cd_len}, &act.calldata_digest))
    return fail("cannot hash T2 calldata");
  if (!t1_call_digest((Slice){ans, ans_len}, &act.reply_digest))
    return fail("cannot hash T2 reply");
  if (!t1_actual_digest(&act, &want_act))
    return fail("cannot compute T2 H_ACTUAL");
  if (memcmp(want_act.b, got_act.b, 32) != 0)
    return fail("T2 H_ACTUAL mismatch");
  return 0;
}

static Slice public_file(const char *name,uint8_t *b,size_t cap) {
  FILE *f=fopen(name,"rb");
  size_t n;
  int ok;
  if(!f) return (Slice){NULL,0};
  n=fread(b,1,cap,f);
  ok=fgetc(f)==EOF && !ferror(f);
  if(fclose(f) || !ok || !n) return (Slice){NULL,0};
  return (Slice){b,n};
}

static int verify_authorization(int argc,char **argv,int issue) {
  static uint8_t proof[S8_CAP];
  uint8_t policy[84+32*S4_LEAVES],request[S5_REQUEST_BYTES],data[S5_SHARE_MAX];
  S5Policy p;
  S5Request r;
  S8Claim c;
  Slice input;
  ReplyCode result;
  if(argc!=(issue?7:6) ||
     !t1_read_policy(public_file(argv[2],policy,sizeof policy),&p) ||
     !s5_read_request(public_file(argv[3],request,sizeof request),&r))
    return fail("BadInput");
  input=public_file(argv[argc-2],data,sizeof data);
  if(issue) {
    uint32_t caller;
    S4Digest claim;
    if(!parse_u32(argv[4],&caller) || s4_digest(input,&claim)!=REPLY_OK ||
       !s8_issue(&c,&p,&r.site,&r,caller,&claim)) return fail("BadInput");
  } else {
    S5Share s;
    if(!s5_read_share(input,&s) || !s8_share(&c,&p,&r.site,&r,&s)) return fail("BadInput");
  }
  result=s8_verify(&c,public_file(argv[argc-1],proof,sizeof proof));
  return result==REPLY_OK?0:fail(result==BAD_INPUT?"BadInput":"BadProof");
}

static int verify_s9_auth(int argc, char **argv, int kind) {
  static uint8_t proof[S9_CAP];
  uint8_t mb[T1_MANIFEST_BYTES], pb[84 + 32 * S4_LEAVES], rb[S5_REQUEST_BYTES], db[S5_SHARE_MAX];
  T1Manifest m;
  S5Policy p;
  S9Claim c;
  Slice pf;
  ReplyCode res;

  if (kind == 0 && argc != 8) return fail("usage: --s9-issue MANIF POL REQ CALLER CLAIM PROOF");
  if (kind == 1 && argc != 7) return fail("usage: --s9-share MANIF POL REQ SHARE PROOF");
  if (kind == 2 && argc != 6) return fail("usage: --s9-present MANIF POL VIEW PROOF");
  if (!t1_manifest_read(public_file(argv[2], mb, sizeof mb), &m) ||
      !t1_read_policy(public_file(argv[3], pb, sizeof pb), &p))
    return fail("BadInput");
  if (kind == 2) {
    S5View v;
    if (!s5_read_view(public_file(argv[4], db, S5_VIEW_MAX), &v) ||
        !s9_present_claim(&c, &m, &p, &v))
      return fail("BadInput");
  } else {
    S5Request r;
    if (!s5_read_request(public_file(argv[4], rb, sizeof rb), &r))
      return fail("BadInput");
    if (kind == 0) {
      uint32_t caller;
      S4Digest claim;
      if (!parse_u32(argv[5], &caller) ||
          s4_digest(public_file(argv[6], db, 32), &claim) != REPLY_OK ||
          !s9_issue_claim(&c, &m, &p, &r, caller, &claim))
        return fail("BadInput");
    } else {
      S5Share s;
      if (!s5_read_share(public_file(argv[5], db, sizeof db), &s) ||
          !s9_share_claim(&c, &m, &p, &r, &s))
        return fail("BadInput");
    }
  }
  pf = public_file(argv[argc - 1], proof, sizeof proof);
  res = s9_verify(&c, pf);
  return res == REPLY_OK ? 0 : fail(res == BAD_INPUT ? "BadInput" : "BadProof");
}

static int verify_s9_actual(int argc, char **argv) {
  static uint8_t cd[256u * 1024u], proof[S9_CAP], ans[T1_OUTPUT_CAP + 1];
  static const uint8_t zero32[32] = {0};
  uint8_t mb[T1_MANIFEST_BYTES], pb[84 + 32 * S4_LEAVES], sb[144];
  size_t tmp_len = 0;
  T1Manifest manif;
  S5Policy pol;
  T1ActualEvidence act;
  S8Step step;
  S9Claim cl;
  S4Digest ver, want_act, got_act;
  Slice cds, anss, sts, pfs;
  ReplyCode res;
  unsigned i;

  if (argc != 21)
    return fail("usage: --s9-actual MANIF POL INST POL_ID CD CALLER HEIGHT BEFORE AFTER CODE WRITES EVENTS GAS PROP_OK EVDIG ANS ACTUAL STEP PROOF");
  memset(&act, 0, sizeof act);
  memset(&step, 0, sizeof step);
  if (!t1_manifest_read(public_file(argv[2], mb, sizeof mb), &manif) ||
      manif.target != T1_TARGET_EVM || manif.site.mode != 1u ||
      !s9_v2_verifier_id(&ver) || memcmp(manif.verifier.b, ver.b, 32) != 0)
    return fail("invalid S9 T2 manifest");
  if (!t1_read_policy(public_file(argv[3], pb, sizeof pb), &pol) ||
      !t1_manifest_matches(&manif, T1_TARGET_EVM, &manif.site, &pol.id, &pol.root, pol.n, pol.rules.t, &ver))
    return fail("S9 policy/manifest mismatch");
  if (!parse_hex(argv[4], act.instance.b, 32, &tmp_len) || tmp_len != 32 ||
      !parse_hex(argv[5], act.policy.b, 32, &tmp_len) || tmp_len != 32)
    return fail("bad S9 instance/policy hex");
  cds = public_file(argv[6], cd, sizeof cd);
  if (!cds.data) return fail("bad S9 calldata file");
  if (!parse_u32(argv[7], &act.caller) || !parse_u32(argv[8], &act.height))
    return fail("bad S9 caller/height");
  if (!parse_hex(argv[9], act.before_root.b, 32, &tmp_len) || tmp_len != 32 || !s4_canonical(DIGEST(act.before_root)) ||
      !parse_hex(argv[10], act.after_root.b, 32, &tmp_len) || tmp_len != 32 || !s4_canonical(DIGEST(act.after_root)))
    return fail("bad S9 before/after root");
  if (!parse_u32(argv[11], &act.code) || !parse_u32(argv[12], &act.writes) ||
      !parse_u32(argv[13], &act.events) || !parse_u32(argv[14], &act.gas_limit) ||
      !parse_u32(argv[15], &act.proposal_ok))
    return fail("bad S9 u32 field");
  if (!parse_hex(argv[16], act.event_digest.b, 32, &tmp_len) || tmp_len != 32)
    return fail("bad S9 event_digest");
  anss = public_file(argv[17], ans, sizeof ans);
  if (!anss.data || anss.n > manif.output_cap) return fail("bad S9 reply file");
  if (!parse_hex(argv[18], got_act.b, 32, &tmp_len) || tmp_len != 32 || !s4_canonical(DIGEST(got_act)))
    return fail("bad S9 actual hex");
  sts = public_file(argv[19], sb, sizeof sb);
  if (!sts.data || sts.n != 144u) return fail("bad S9 step file");
  pfs = public_file(argv[20], proof, sizeof proof);
  if (!pfs.data) return fail("bad S9 proof file");

  if (act.code > S5_STALE_STATE || act.code == S5_BAD_OPENING ||
      act.gas_limit > manif.step_cap || act.events > 1u || act.proposal_ok > 1u)
    return fail("S9 evidence range error");
  if (!act.events && memcmp(act.event_digest.b, zero32, 32) != 0)
    return fail("S9 nonzero event_digest with 0 events");
  if (act.code != S5_OK) {
    if (act.writes || act.events || act.proposal_ok ||
        memcmp(act.before_root.b, act.after_root.b, 32) != 0 ||
        anss.n != 1u || anss.data[0] != (uint8_t)act.code)
      return fail("S9 refusal invariant violated");
  }
  if (!s9_calldata_digest(cds, &act.calldata_digest) ||
      !t1_call_digest(anss, &act.reply_digest) ||
      !t1_actual_digest(&act, &want_act) ||
      memcmp(want_act.b, got_act.b, 32) != 0)
    return fail("S9 H_ACTUAL digest mismatch");

  {
    const uint8_t *q = sb;
    S8State *st[2] = {&step.before, &step.after};
    unsigned s;
    for (s = 0; s < 2u; ++s) {
      st[s]->used = s4_read32(q); st[s]->reserved = s4_read32(q + 4); st[s]->count = s4_read32(q + 8); q += 12;
      for (i = 0; i < S5_SLOTS; ++i) {
        st[s]->phase[i] = s4_read32(q); st[s]->mask[i] = s4_read32(q + 4); st[s]->position[i] = s4_read32(q + 8); q += 12;
      }
    }
    step.op = s4_read32(q); step.code = s4_read32(q + 4); step.selected = s4_read32(q + 8);
    step.writes = s4_read32(q + 12); step.events = s4_read32(q + 16); step.index = s4_read32(q + 20);
  }
  if (!s9_actual_claim(&cl, &manif, &pol, &act, &step))
    return fail("S9 actual claim rejected");
  res = s9_verify(&cl, pfs);
  return res == REPLY_OK ? 0 : fail(res == BAD_INPUT ? "BadInput" : "BadProof");
}

static int check_envelope_refusal(const uint8_t *rep, uint32_t code, uint32_t sel,
                                  uint32_t wr, uint32_t ev, uint32_t plen) {
  static const uint8_t zero32[32] = {0};
  return code == S5_BAD_INPUT && sel == 0 && wr == 0 && ev == 0 && plen == 0
      && memcmp(rep + 24, zero32, 32) == 0
      && memcmp(rep + 56, zero32, 32) == 0
      && memcmp(rep + 184, zero32, 32) == 0;
}

static int verify_stateless_op(uint32_t op, uint32_t caller, uint32_t height,
                               const uint8_t *in, size_t in_len,
                               const uint8_t *wit, size_t wit_len,
                               const uint8_t *rep, uint32_t code, uint32_t sel,
                               uint32_t plen) {
  static const uint8_t zero32[32] = {0};
  static uint8_t want_pay[T1_OUTPUT_CAP];
  const uint8_t *got_pay = rep + T1_REPLY_HDR;
  uint32_t want_code = S5_BAD_INPUT, want_sel = 0, want_plen = 0;
  S4Digest want_bef = {{0}}, want_aft = {{0}};

  if (op == T1_OP_REGISTER) {
    if (in_len >= 20) {
      S5Rules rules = {s4_read32(in), s4_read32(in + 4), s4_read32(in + 8), s4_read32(in + 12)};
      uint32_t n = s4_read32(in + 16);
      if (n <= S4_LEAVES && in_len == 20u + 36u * n) {
        if (wit_len != 32u * n) {
          want_code = S5_BAD_PROOF;
        } else {
          S5Member mems[S4_LEAVES];
          S5Policy pol;
          uint32_t i;
          S5Registration rr;
          for (i = 0; i < n; ++i) {
            mems[i].index = s4_read32(in + 20u + 36u * i);
            memcpy(mems[i].key.b, in + 24u + 36u * i, 32);
            mems[i].witness = (Slice){wit + 32u * i, 32};
          }
          rr = s5_register(rules, caller, mems, n, &pol);
          want_code = (uint32_t)t1_reg_to_code(rr);
          if (want_code == S5_OK) {
            want_plen = t1_pack_policy(&pol, want_pay, sizeof want_pay);
            if (!want_plen) want_code = S5_BAD_INPUT;
          }
        }
      }
    }
  } else if (op == T1_OP_POSSESSION) {
    if (in_len >= 4u + 84u + 68u) {
      uint32_t pl = s4_read32(in);
      S5Policy pol;
      if (pl <= in_len - 4u && in_len - 4u - pl == 68u
          && t1_read_policy((Slice){in + 4u, pl}, &pol)) {
        if (wit_len != 32u) {
          want_code = S5_BAD_PROOF;
        } else {
          uint32_t idx = s4_read32(in + 4u + pl);
          S5Possession claim;
          memcpy(claim.statement.b, in + 8u + pl, 32);
          memcpy(claim.binding.b, in + 40u + pl, 32);
          if (s5_possession(&pol, caller, idx, (Slice){wit, 32}, &claim)) {
            want_code = S5_OK;
            want_pay[0] = 1;
            want_plen = 1;
          } else {
            want_code = S5_BAD_PROOF;
          }
        }
      }
    }
  } else if (op == T1_OP_COMMIT) {
    if (in_len >= 1u) {
      if (wit_len != 64u) {
        want_code = S5_BAD_OPENING;
      } else {
        S5Opening opv;
        memcpy(opv.message.b, wit, 32);
        memcpy(opv.coins, wit + 32, 32);
        if (in[0] == 0 && in_len == 1u) {
          S4Digest cm;
          if (s5_commit(&opv, &cm)) {
            want_code = S5_OK;
            memcpy(want_pay, cm.b, 32);
            want_plen = 32;
          } else {
            want_code = S5_BAD_OPENING;
          }
        } else if (in[0] == 1 && in_len == 1u + S5_REQUEST_BYTES) {
          S5Request req;
          if (s5_parse_request((Slice){in + 1, S5_REQUEST_BYTES}, &req) && s5_opens(&req, &opv)) {
            want_code = S5_OK;
            want_pay[0] = 1;
            want_plen = 1;
          } else {
            want_code = S5_BAD_OPENING;
          }
        }
      }
    }
  } else if (op == T1_OP_REQUEST) {
    if (wit_len == 0 && in_len >= 4u + 84u + S5_SITE_BYTES + 48u) {
      uint32_t pl = s4_read32(in);
      S5Policy pol;
      S5Site site;
      if (pl <= in_len - 4u && in_len - 4u - pl == S5_SITE_BYTES + 48u
          && t1_read_policy((Slice){in + 4u, pl}, &pol)
          && s5_read_site((Slice){in + 4u + pl, S5_SITE_BYTES}, &site)) {
        const uint8_t *tp = in + 4u + pl + S5_SITE_BYTES;
        S5Terms terms;
        S5Request req;
        S4Digest iss, ab;
        terms.issuer = s4_read32(tp);
        terms.id = s4_read32(tp + 4);
        terms.expiry = s4_read32(tp + 8);
        terms.aborter = s4_read32(tp + 12);
        memcpy(terms.commitment.b, tp + 16, 32);
        if (s5_request(&pol, &site, &terms, &req)
            && s5_issue_digest(&req, &iss) && s5_abort_digest(&req, &ab)) {
          want_code = S5_OK;
          s5_pack_request(&req, want_pay);
          memcpy(want_pay + 204, iss.b, 32);
          memcpy(want_pay + 236, ab.b, 32);
          want_plen = 268;
        }
      }
    }
  } else if (op == T1_OP_SIGN_SHARE) {
    if (in_len >= 4u + 84u + 212u) {
      uint32_t pl = s4_read32(in);
      S5Policy pol;
      if (pl <= in_len - 4u && t1_read_policy((Slice){in + 4u, pl}, &pol)
          && in_len - 4u - pl >= 212u) {
        size_t off = 4u + pl;
        uint32_t idx = s4_read32(in + off + 204u);
        uint32_t path_len = s4_read32(in + off + 208u);
        if (path_len == in_len - off - 212u) {
          if (wit_len != 32u) {
            want_code = S5_BAD_PROOF;
          } else {
            S5Request req;
            S5Share sh;
            S4Digest rec;
            if (s5_parse_request((Slice){in + off, S5_REQUEST_BYTES}, &req)
                && s5_share_relation(&pol, &req, idx, (Slice){in + off + 212u, path_len},
                                     (Slice){wit, 32}, &sh)) {
              unsigned sl = s5_pack_share(&sh, want_pay + 4, sizeof want_pay - 36);
              if (sl && s5_receipt(&sh, &rec)) {
                want_code = S5_OK;
                s4_u32(want_pay, sl);
                memcpy(want_pay + 4 + sl, rec.b, 32);
                want_plen = 36u + sl;
              } else {
                want_code = S5_BAD_PROOF;
              }
            } else {
              want_code = S5_BAD_PROOF;
            }
          }
        }
      }
    }
  } else if (op == T1_OP_CHECK_SHARE) {
    if (in_len >= 4u + 84u + 260u) {
      uint32_t pl = s4_read32(in);
      S5Policy pol;
      if (pl <= in_len - 4u && t1_read_policy((Slice){in + 4u, pl}, &pol)
          && in_len - 4u - pl >= 260u) {
        size_t off = 4u + pl;
        uint32_t slen = s4_read32(in + off + 256u);
        if (slen == in_len - off - 260u) {
          if (wit_len != 32u) {
            want_code = S5_BAD_PROOF;
          } else {
            S5Site site;
            S5Request req;
            S5Share sh;
            S4Digest rec;
            if (!s5_read_share((Slice){in + off + 260u, slen}, &sh)) {
              want_code = S5_BAD_INPUT;
            } else if (s5_read_site((Slice){in + off, S5_SITE_BYTES}, &site)
                       && s5_parse_request((Slice){in + off + 52u, S5_REQUEST_BYTES}, &req)
                       && s5_check_share(&pol, &site, &req, &sh, (Slice){wit, 32}, &rec)) {
              want_code = S5_OK;
              memcpy(want_pay, rec.b, 32);
              want_plen = 32;
            } else {
              want_code = S5_BAD_PROOF;
            }
          }
        }
      }
    }
  } else if (op == T1_OP_COMBINE) {
    if (in_len >= 4u + 84u + 264u) {
      uint32_t pl = s4_read32(in);
      S5Policy pol;
      if (pl <= in_len - 4u && t1_read_policy((Slice){in + 4u, pl}, &pol)
          && in_len - 4u - pl >= 264u) {
        size_t off = 4u + pl;
        uint32_t mask = s4_read32(in + off + 256u);
        uint32_t cnt = s4_read32(in + off + 260u);
        size_t pos = off + 264u;
        S5Batch batch;
        uint32_t i;
        int ok_b = (cnt <= S4_LEAVES);
        memset(&batch, 0, sizeof batch);
        batch.count = cnt;
        for (i = 0; ok_b && i < cnt; ++i) {
          uint32_t sl;
          if (in_len - pos < 4u) { ok_b = 0; break; }
          sl = s4_read32(in + pos); pos += 4u;
          if (sl > in_len - pos || !s5_read_share((Slice){in + pos, sl}, &batch.parts[i])) {
            ok_b = 0; break;
          }
          pos += sl;
        }
        if (ok_b && pos == in_len) {
          if (wit_len != 32u * cnt) {
            want_code = S5_BAD_PROOF;
          } else {
            S5Site site;
            S5Request req;
            S5Witnesses ws;
            S5Certificate cert;
            memset(&ws, 0, sizeof ws);
            for (i = 0; i < cnt; ++i) ws.at[i] = (Slice){wit + 32u * i, 32};
            if (s5_read_site((Slice){in + off, S5_SITE_BYTES}, &site)
                && s5_parse_request((Slice){in + off + 52u, S5_REQUEST_BYTES}, &req)
                && s5_combine(&pol, &site, &req, mask, &batch, &ws, &cert)) {
              want_plen = s5_pack_certificate(&cert, want_pay, sizeof want_pay);
              want_code = want_plen ? S5_OK : S5_BAD_PROOF;
            } else {
              want_code = S5_BAD_PROOF;
            }
          }
        }
      }
    }
  } else if (op == T1_OP_START_LEDGER) {
    if (wit_len == 0 && in_len >= 4u + 84u + S5_SITE_BYTES) {
      uint32_t pl = s4_read32(in);
      S5Policy pol;
      S5Site site;
      S5Ledger led;
      if (pl == in_len - 4u - S5_SITE_BYTES
          && t1_read_policy((Slice){in + 4u, pl}, &pol)
          && s5_read_site((Slice){in + 4u + pl, S5_SITE_BYTES}, &site)
          && s5_start(&pol, &site, &led)) {
        want_plen = s5_pack_ledger(&led, want_pay, sizeof want_pay);
        if (want_plen) {
          want_code = S5_OK;
          want_aft = led.digest;
        }
      }
    }
  } else if (op == T1_OP_PROPOSE) {
    size_t off = 0;
    S5Policy pol;
    S5Ledger bef;
    if (in_len - off >= 4u) {
      uint32_t pl = s4_read32(in + off); off += 4u;
      if (pl <= in_len - off && t1_read_policy((Slice){in + off, pl}, &pol)) {
        off += pl;
        if (in_len - off >= 4u) {
          uint32_t ll = s4_read32(in + off); off += 4u;
          if (ll <= in_len - off && s5_read_ledger((Slice){in + off, ll}, &bef)) {
            off += ll;
            if (in_len - off >= 4u) {
              uint32_t wl = s4_read32(in + off); off += 4u;
              if (wl == in_len - off) {
                S5Opening w_open;
                uint8_t w_key[32], w_keys_buf[16][32];
                S5Witnesses w_keys;
                S5Private w_loc;
                S5Witness w_env;
                S5Host host = {caller, height, NULL};
                S5Reply wr;
                S5Proposal prop;
                (void)parse_witness_env(wit, wit_len, &w_open, w_key, w_keys_buf, &w_keys, &w_loc, &w_env);
                want_bef = bef.digest;
                want_aft = bef.digest;
                s5_wire(&pol, &bef, &host, (Slice){in + off, wl}, wit_len ? &w_env : NULL, &wr);
                if (wr.code != S5_OK) {
                  want_code = (uint32_t)wr.code;
                } else if (s5_proposal(&bef.digest, &host, (Slice){in + off, wl}, &wr, &prop)) {
                  want_plen = t1_pack_proposal(&prop, want_pay, sizeof want_pay);
                  want_code = want_plen ? S5_OK : S5_BAD_INPUT;
                }
                t1_wipe_bytes((uint8_t *)&w_open, sizeof w_open);
                t1_wipe_bytes(w_key, sizeof w_key);
                t1_wipe_bytes((uint8_t *)w_keys_buf, sizeof w_keys_buf);
                t1_wipe_bytes((uint8_t *)&w_loc, sizeof w_loc);
              }
            }
          }
        }
      }
    }
  } else if (op == T1_OP_VERIFIED_READ) {
    if (wit_len == 0 && in_len >= 4u + 84u + 32u + 8u) {
      size_t off = 4u;
      uint32_t pl = s4_read32(in);
      S5Policy pol;
      if (pl <= in_len - off && t1_read_policy((Slice){in + off, pl}, &pol)) {
        off += pl;
        if (in_len - off >= 36u) {
          S4Digest anchor;
          uint32_t wl;
          memcpy(anchor.b, in + off, 32); off += 32u;
          wl = s4_read32(in + off); off += 4u;
          if (wl <= in_len - off) {
            Slice wire = {in + off, wl};
            off += wl;
            if (in_len - off >= 4u) {
              uint32_t al = s4_read32(in + off); off += 4u;
              if (al == in_len - off) {
                S5Reply rr;
                if (s5_read_answer(&pol, &anchor, wire, (Slice){in + off, al}, &rr)) {
                  want_code = S5_OK;
                  want_sel = rr.selected;
                  want_bef = rr.after.digest;
                  want_aft = rr.after.digest;
                  s4_u32(want_pay, rr.selected);
                  memcpy(want_pay + 4, rr.after.digest.b, 32);
                  want_plen = 36;
                } else {
                  want_code = S5_BAD_PROOF;
                }
              }
            }
          }
        }
      }
    }
  } else if (op == T1_OP_LIVE_ISSUE) {
    if (wit_len == 0 && in_len >= 4u + 84u + 32u + 4u + 236u) {
      size_t off = 4u;
      uint32_t pl = s4_read32(in);
      S5Policy pol;
      if (pl <= in_len - off && t1_read_policy((Slice){in + off, pl}, &pol)) {
        off += pl;
        if (in_len - off >= 36u) {
          S4Digest anchor;
          uint32_t al;
          memcpy(anchor.b, in + off, 32); off += 32u;
          al = s4_read32(in + off); off += 4u;
          if (in_len - off >= 236u && al == in_len - off - 236u) {
            Slice ans = {in + off, al};
            const uint8_t *rp = in + off + al;
            S5Request req;
            S4Digest claim;
            S5Command rcmd;
            uint8_t rwire[128];
            unsigned rwlen;
            S5Reply rrep;
            memcpy(claim.b, rp + 204u, 32);
            memset(&rcmd, 0, sizeof rcmd);
            rcmd.op = S5_READ;
            if (s5_parse_request((Slice){rp, S5_REQUEST_BYTES}, &req)) {
              rcmd.request = req;
              rwlen = s5_pack_command(&rcmd, rwire, sizeof rwire);
              if (rwlen && s5_read_answer(&pol, &anchor, (Slice){rwire, rwlen}, ans, &rrep)
                  && s5_live_issue(&pol, &anchor, &rrep, height, &req, &claim)) {
                want_code = S5_OK;
                want_pay[0] = 1;
                want_plen = 1;
              } else {
                want_code = S5_BAD_PROOF;
              }
            } else {
              want_code = S5_BAD_PROOF;
            }
          }
        }
      }
    }
  } else if (op == T1_OP_HOLDER_RECOVER) {
    if (wit_len == 0 && in_len >= 1u + 4u + 84u + 32u + 4u + 200u + 204u) {
      uint8_t sub = in[0];
      size_t off = 5u;
      uint32_t pl = s4_read32(in + 1u);
      S5Policy pol;
      if (sub <= 2u && pl <= in_len - off && t1_read_policy((Slice){in + off, pl}, &pol)) {
        off += pl;
        if (in_len - off >= 36u) {
          S4Digest anchor;
          uint32_t ll;
          memcpy(anchor.b, in + off, 32); off += 32u;
          ll = s4_read32(in + off); off += 4u;
          if (ll <= in_len - off) {
            S5Ledger led;
            if (s5_read_ledger((Slice){in + off, ll}, &led)) {
              off += ll;
              if (in_len - off >= S5_REQUEST_BYTES) {
                S5Request req;
                int req_ok = s5_parse_request((Slice){in + off, S5_REQUEST_BYTES}, &req);
                off += S5_REQUEST_BYTES;
                if (sub == 2u) {
                  if (off == in_len) {
                    S4Path path;
                    if (req_ok && s5_inclusion(&pol, &anchor, &led, &req, &path)) {
                      want_plen = s4_path_bytes(&path, want_pay, sizeof want_pay);
                      want_code = want_plen ? S5_OK : S5_BAD_PROOF;
                    } else {
                      want_code = S5_BAD_PROOF;
                    }
                  }
                } else if (in_len - off >= 4u) {
                  uint32_t cnt = s4_read32(in + off);
                  S5Batch deliv, sorted;
                  uint32_t i;
                  int ok_b = (cnt <= S4_LEAVES);
                  off += 4u;
                  memset(&deliv, 0, sizeof deliv);
                  deliv.count = cnt;
                  for (i = 0; ok_b && i < cnt; ++i) {
                    uint32_t sl;
                    if (in_len - off < 4u) { ok_b = 0; break; }
                    sl = s4_read32(in + off); off += 4u;
                    if (sl > in_len - off || !s5_read_share((Slice){in + off, sl}, &deliv.parts[i])) {
                      ok_b = 0; break;
                    }
                    off += sl;
                  }
                  if (ok_b && off == in_len) {
                    if (!req_ok) {
                      want_code = S5_BAD_PROOF;
                    } else if (sub == 0u) {
                      if (s5_holder_evidence(&pol, &anchor, &led, &req, &deliv, &sorted)) {
                        want_plen = t1_pack_batch(&sorted, want_pay, sizeof want_pay);
                        want_code = want_plen ? S5_OK : S5_BAD_PROOF;
                      } else {
                        want_code = S5_BAD_PROOF;
                      }
                    } else {
                      S5Certificate cert;
                      if (s5_recover(&pol, &anchor, &led, &req, &deliv, &sorted, &cert)) {
                        unsigned cl = s5_pack_certificate(&cert, want_pay + 4, sizeof want_pay - 4);
                        unsigned bl = cl ? t1_pack_batch(&sorted, want_pay + 4 + cl, sizeof want_pay - 4 - cl) : 0;
                        if (cl && bl) {
                          s4_u32(want_pay, cl);
                          want_plen = 4u + cl + bl;
                          want_code = S5_OK;
                        } else {
                          want_code = S5_BAD_PROOF;
                        }
                      } else {
                        want_code = S5_BAD_PROOF;
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  } else {
    /* Ops 1..4 (scalar/base) and Op 19 (stateful RAM draw pool):
       H_RUN, caps, zero actual/writes/events/selected/state-roots already verified by caller. */
    if (memcmp(rep + 24, zero32, 32) != 0 || memcmp(rep + 56, zero32, 32) != 0)
      return fail("non-zero state digest on stateless/base op");
    if (op == T1_OP_DRAW_TRIAL) {
      if (code == S5_OK && plen != 4u) return fail("bad Op 19 ok payload length");
      if (code != S5_OK && plen != 0u) return fail("bad Op 19 refusal payload length");
    }
    return 0;
  }

  if (code != want_code || sel != want_sel || plen != want_plen)
    return fail("stateless op code/selected/payload-length mismatch");
  if (memcmp(rep + 24, want_bef.b, 32) != 0 || memcmp(rep + 56, want_aft.b, 32) != 0)
    return fail("stateless op before/after state mismatch");
  if (want_plen && memcmp(got_pay, want_pay, want_plen) != 0)
    return fail("stateless op payload mismatch");
  return 0;
}

int main(int argc, char **argv) {
  static uint8_t mb[T1_MANIFEST_BYTES], in[T1_INPUT_CAP + 1], rep[T1_OUTPUT_CAP + 1], wit[8193];
  static const uint8_t zero32[32] = {0};
  size_t mlen = 0, in_len = 0, rep_len = 0, wit_len = 0;
  uint32_t op = 0, caller = 0, height = 0;
  uint32_t code, sel, wr, ev, perms, steps, plen;
  T1Manifest manif;
  T1RunEvidence run_ev;
  S4Digest want_in, want_out, want_run;
  S5Opening w_open;
  uint8_t w_key[32], w_keys_buf[16][32];
  S5Witnesses w_keys;
  S5Private w_loc;
  S5Witness w_env;
  int rc = 1;

  memset(&w_open, 0, sizeof w_open);
  memset(w_key, 0, sizeof w_key);
  memset(w_keys_buf, 0, sizeof w_keys_buf);
  memset(&w_loc, 0, sizeof w_loc);

  if (argc >= 2 && !strcmp(argv[1],"--s8-issue")) return verify_authorization(argc,argv,1);
  if (argc >= 2 && !strcmp(argv[1],"--s8-share")) return verify_authorization(argc,argv,0);
  if (argc >= 2 && !strcmp(argv[1],"--s9-issue")) return verify_s9_auth(argc,argv,0);
  if (argc >= 2 && !strcmp(argv[1],"--s9-share")) return verify_s9_auth(argc,argv,1);
  if (argc >= 2 && !strcmp(argv[1],"--s9-present")) return verify_s9_auth(argc,argv,2);
  if (argc >= 2 && !strcmp(argv[1],"--s9-actual")) return verify_s9_actual(argc,argv);
  if (argc >= 2 && strcmp(argv[1], "--t2-actual") == 0) return verify_t2_actual(argc, argv);
  if (argc != 7 && argc != 8) { rc = fail("usage: t1-verify MANIFEST OP CALLER HEIGHT IN REPLY [WIT]"); goto done; }
  if (!parse_hex(argv[1], mb, sizeof mb, &mlen) || mlen != T1_MANIFEST_BYTES) { rc = fail("bad manifest hex"); goto done; }
  if (!t1_manifest_read((Slice){mb, mlen}, &manif) || manif.target != T1_TARGET_WASM) { rc = fail("invalid T1 manifest"); goto done; }
  if (!parse_u32(argv[2], &op) || !parse_u32(argv[3], &caller) || !parse_u32(argv[4], &height)) { rc = fail("bad u32 header"); goto done; }
  if (op < T1_OP_SCALAR || op > T1_OP_DRAW_TRIAL) { rc = fail("unknown T1 op"); goto done; }
  if (!parse_hex(argv[5], in, sizeof in, &in_len) || in_len > manif.input_cap) { rc = fail("bad or oversize input"); goto done; }
  if (!parse_hex(argv[6], rep, sizeof rep, &rep_len) || rep_len < T1_REPLY_HDR || rep_len > manif.output_cap) {
    rc = fail("bad or oversize reply"); goto done;
  }
  if (argc == 8 && (!parse_hex(argv[7], wit, sizeof wit, &wit_len) || wit_len > 8192)) { rc = fail("bad witness"); goto done; }

  code  = s4_read32(rep + 0);
  sel   = s4_read32(rep + 4);
  wr    = s4_read32(rep + 8);
  ev    = s4_read32(rep + 12);
  perms = s4_read32(rep + 16);
  steps = s4_read32(rep + 20);
  plen  = s4_read32(rep + 216);
  if (T1_REPLY_HDR + plen != rep_len) { rc = fail("reply payload length mismatch"); goto done; }
  if (perms > manif.perm_cap || steps > manif.step_cap) { rc = fail("work exceeds manifest caps"); goto done; }

  /* 1. Verify H_RUN over exact manifest, input, output, state, replies, and costs. */
  if (!t1_call_digest((Slice){in, in_len}, &want_in)) { rc = fail("cannot hash input"); goto done; }
  if (!t1_call_digest((Slice){rep + T1_REPLY_HDR, plen}, &want_out)) { rc = fail("cannot hash output"); goto done; }
  if (memcmp(rep + 88, want_in.b, 32) != 0) { rc = fail("input_digest mismatch"); goto done; }
  if (memcmp(rep + 120, want_out.b, 32) != 0) { rc = fail("output_digest mismatch"); goto done; }
  memset(&run_ev, 0, sizeof run_ev);
  run_ev.manifest = manif.digest;
  run_ev.entry = op;
  run_ev.input_digest = want_in;
  run_ev.caller = caller;
  run_ev.height = height;
  memcpy(run_ev.before_state.b, rep + 24, 32);
  memcpy(run_ev.after_state.b, rep + 56, 32);
  run_ev.code = code;
  run_ev.writes = wr;
  run_ev.events = ev;
  run_ev.output_digest = want_out;
  run_ev.perms = perms;
  run_ev.steps = steps;
  if (!t1_run_digest(&run_ev, &want_run)) { rc = fail("invalid H_RUN bounds"); goto done; }
  if (memcmp(rep + 152, want_run.b, 32) != 0) { rc = fail("H_RUN digest mismatch"); goto done; }

  /* Header metadata invariants outside Ops 13 & 15. */
  if (op != T1_OP_WIRE_STEP && op != T1_OP_APPLY_PROPOSAL) {
    if (memcmp(rep + 184, zero32, 32) != 0) { rc = fail("non-zero actual_digest on non-transition op"); goto done; }
    if (wr != 0 || ev != 0) { rc = fail("non-zero writes/events on non-transition op"); goto done; }
    if (op != T1_OP_VERIFIED_READ && sel != 0) { rc = fail("non-zero selected on op without selection"); goto done; }
    rc = verify_stateless_op(op, caller, height, in, in_len, wit, wit_len, rep, code, sel, plen);
    goto done;
  }

  /* 2. Independent C99 reference re-execution for state transitions & proposals (Ops 13, 15). */
  {
    size_t off = 0;
    uint32_t pol_len, led_len, exp_len, wire_len, plan_len = 0;
    S5Policy pol;
    S5Ledger bef;
    S5View exp_v;
    int has_exp = 0, has_plan = 0, env_ok = 1;
    Slice wire = {NULL, 0};
    S5Proposal plan;
    S5Host host;
    S5Reply want_rep;
    S5Command cmd;
    uint8_t want_ans[S5_ANSWER_MAX], want_pay[T1_OUTPUT_CAP];
    unsigned ans_len = 0, led_out_len = 0;
    S4Digest want_act;

    if (in_len - off < 4) { env_ok = 0; }
    else {
      pol_len = s4_read32(in + off); off += 4;
      if (pol_len > in_len - off || !t1_read_policy((Slice){in + off, pol_len}, &pol)) env_ok = 0;
      else off += pol_len;
    }
    if (env_ok) {
      if (in_len - off < 4) env_ok = 0;
      else {
        led_len = s4_read32(in + off); off += 4;
        if (led_len > in_len - off || !s5_read_ledger((Slice){in + off, led_len}, &bef)) env_ok = 0;
        else off += led_len;
      }
    }
    if (env_ok) {
      if (in_len - off < 4) env_ok = 0;
      else {
        exp_len = s4_read32(in + off); off += 4;
        if (exp_len > in_len - off) env_ok = 0;
        else if (exp_len) {
          has_exp = s5_read_view((Slice){in + off, exp_len}, &exp_v);
          if (!has_exp) env_ok = 0;
          else off += exp_len;
        }
      }
    }
    if (env_ok) {
      if (in_len - off < 4) env_ok = 0;
      else {
        wire_len = s4_read32(in + off); off += 4;
        if (wire_len > in_len - off) env_ok = 0;
        else { wire = (Slice){in + off, wire_len}; off += wire_len; }
      }
    }
    if (env_ok) {
      if (op == T1_OP_APPLY_PROPOSAL) {
        if (in_len - off < 4) env_ok = 0;
        else {
          plan_len = s4_read32(in + off); off += 4;
          if (plan_len != in_len - off) env_ok = 0;
          else if (plan_len) {
            has_plan = t1_read_proposal((Slice){in + off, plan_len}, &plan);
            if (!has_plan) env_ok = 0;
          }
        }
      } else if (off != in_len) {
        env_ok = 0;
      }
    }
    if (!env_ok) {
      rc = check_envelope_refusal(rep, code, sel, wr, ev, plen)
           ? 0 : fail("bad envelope without matching typed S5_BAD_INPUT refusal");
      goto done;
    }

    (void)parse_witness_env(wit, wit_len, &w_open, w_key, w_keys_buf, &w_keys, &w_loc, &w_env);
    host.caller = caller;
    host.height = height;
    host.expected = has_exp ? &exp_v : NULL;
    if (op == T1_OP_WIRE_STEP) {
      s5_wire(&pol, &bef, &host, wire, wit_len ? &w_env : NULL, &want_rep);
    } else {
      s5_apply(&pol, &bef, &host, wire, wit_len ? &w_env : NULL, has_plan ? &plan : NULL, &want_rep);
    }

    if (code != (uint32_t)want_rep.code || sel != want_rep.selected
        || wr != want_rep.writes || ev != want_rep.events) {
      rc = fail("transition code/selected/writes/events mismatch"); goto done;
    }
    if (memcmp(rep + 24, bef.digest.b, 32) != 0) { rc = fail("before_state mismatch"); goto done; }
    if (memcmp(rep + 56, want_rep.after.digest.b, 32) != 0) { rc = fail("after_state mismatch"); goto done; }

    if (s5_read_command(wire, &cmd)) {
      ans_len = s5_pack_answer(cmd.op, &want_rep, want_ans, sizeof want_ans);
    } else {
      ans_len = s5_pack_answer(0, &want_rep, want_ans, sizeof want_ans);
    }
    s4_u32(want_pay, ans_len);
    if (ans_len) memcpy(want_pay + 4, want_ans, ans_len);
    led_out_len = s5_pack_ledger(&want_rep.after, want_pay + 4 + ans_len, sizeof want_pay - 4 - ans_len);
    if (!led_out_len || 4 + ans_len + led_out_len != plen
        || memcmp(rep + T1_REPLY_HDR, want_pay, plen) != 0) {
      rc = fail("public reply/ledger payload mismatch"); goto done;
    }

    if (!compute_ref_actual(&bef, &want_rep.after, wire, caller, height, &want_rep,
                            (op == T1_OP_APPLY_PROPOSAL && want_rep.code == S5_OK && want_rep.writes != 0) ? 1u : 0u,
                            (Slice){want_ans, ans_len}, &want_act)) {
      rc = fail("cannot compute H_ACTUAL"); goto done;
    }
    if (memcmp(rep + 184, want_act.b, 32) != 0) { rc = fail("H_ACTUAL mismatch"); goto done; }
    rc = 0;
  }

done:
  t1_wipe_bytes(wit, sizeof wit);
  t1_wipe_bytes((uint8_t *)&w_open, sizeof w_open);
  t1_wipe_bytes(w_key, sizeof w_key);
  t1_wipe_bytes((uint8_t *)w_keys_buf, sizeof w_keys_buf);
  t1_wipe_bytes((uint8_t *)&w_loc, sizeof w_loc);
  return rc;
}
