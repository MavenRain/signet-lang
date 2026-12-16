#include "runner.h"
#include "t1/proto_wire.h"
#include "protocol/ledger.h"
#include "protocol/partial.h"
#include "base/field.h"

/* Boundary 3 differential test:
   Full bounded S5 relations, total state machine (both modes 0 and 1),
   16-of-16 capacity, proposals, reads, live issue, public holder recovery,
   volatile fresh draw pool + rollback counterexample, independent off-chain
   verifier (build/t1-verify) + 12 single-bit tamper controls, WASI parity,
   and portable-output secret non-leakage scan. */

static char tmp_root[128];
static unsigned checked_ops, checked_wasi, checked_verify, checked_tampers, checked_leaks;
static uint32_t peak_perms, peak_steps;

/* Synthetic public-test secrets tracked solely for non-leakage scanning. */
static uint8_t secret_bufs[40][32];
static char secret_hex[40][65];
static unsigned secret_count;

static void track_secret(const uint8_t s[32]) {
  assert(secret_count < 40);
  memcpy(secret_bufs[secret_count], s, 32);
  hex_encode(s, 32, secret_hex[secret_count]);
  ++secret_count;
}

static void assert_no_secret_in_mem(const uint8_t *buf, size_t len) {
  unsigned i;
  for (i = 0; i < secret_count; ++i) {
    size_t j;
    if (len >= 32) {
      for (j = 0; j + 32 <= len; ++j)
        if (memcmp(buf + j, secret_bufs[i], 32) == 0) assert(0 && "raw secret leaked!");
    }
    if (len >= 64) {
      for (j = 0; j + 64 <= len; ++j)
        if (memcmp(buf + j, secret_hex[i], 64) == 0) assert(0 && "hex secret leaked!");
    }
    ++checked_leaks;
  }
}

static void assert_no_secret_in_file(const char *path) {
  size_t n = 0;
  uint8_t *b = read_whole_file(path, &n);
  assert_no_secret_in_mem(b, n);
  free(b);
}

static void make_digest(uint8_t tag, uint8_t seed, S4Digest *out) {
  uint8_t d[4] = {'S', '6', tag, seed};
  assert(s4_hash(H_MESSAGE, 1, &(Slice){d, 4}, out) == REPLY_OK);
}

static void make_secret(uint8_t tag, uint8_t idx, uint8_t out[32]) {
  unsigned i;
  for (i = 0; i < 32; ++i) out[i] = (uint8_t)(0xA0u ^ (tag * 17u) ^ (idx * 13u) ^ (i * 7u));
}

typedef struct {
  uint32_t code, sel, wr, ev, perms, steps;
  S4Digest before, after, in_dig, out_dig, run, actual;
  uint8_t payload[T1_OUTPUT_CAP];
  size_t plen;
  uint8_t raw_reply[T1_OUTPUT_CAP];
  size_t raw_len;
} CallOut;

static void parse_json_call(const char *line, CallOut *out) {
  char h[T1_OUTPUT_CAP * 2 + 16];
  size_t n = 0;
  memset(out, 0, sizeof *out);
  assert(json_u32(line, "code", &out->code));
  assert(json_u32(line, "selected", &out->sel));
  assert(json_u32(line, "writes", &out->wr));
  assert(json_u32(line, "events", &out->ev));
  assert(json_u32(line, "perms", &out->perms));
  assert(json_u32(line, "steps", &out->steps));
  assert(json_str(line, "before", h, sizeof h) && hex_decode(h, out->before.b, 32, &n) && n == 32);
  assert(json_str(line, "after", h, sizeof h) && hex_decode(h, out->after.b, 32, &n) && n == 32);
  assert(json_str(line, "input_digest", h, sizeof h) && hex_decode(h, out->in_dig.b, 32, &n) && n == 32);
  assert(json_str(line, "output_digest", h, sizeof h) && hex_decode(h, out->out_dig.b, 32, &n) && n == 32);
  assert(json_str(line, "run", h, sizeof h) && hex_decode(h, out->run.b, 32, &n) && n == 32);
  assert(json_str(line, "actual", h, sizeof h) && hex_decode(h, out->actual.b, 32, &n) && n == 32);
  assert(json_str(line, "payload", h, sizeof h) && hex_decode(h, out->payload, sizeof out->payload, &out->plen));
  /* Reconstruct canonical 220 + plen binary reply for t1-verify and WASI comparison */
  s4_u32(out->raw_reply + 0,   out->code);
  s4_u32(out->raw_reply + 4,   out->sel);
  s4_u32(out->raw_reply + 8,   out->wr);
  s4_u32(out->raw_reply + 12,  out->ev);
  s4_u32(out->raw_reply + 16,  out->perms);
  s4_u32(out->raw_reply + 20,  out->steps);
  memcpy(out->raw_reply + 24,  out->before.b, 32);
  memcpy(out->raw_reply + 56,  out->after.b, 32);
  memcpy(out->raw_reply + 88,  out->in_dig.b, 32);
  memcpy(out->raw_reply + 120, out->out_dig.b, 32);
  memcpy(out->raw_reply + 152, out->run.b, 32);
  memcpy(out->raw_reply + 184, out->actual.b, 32);
  s4_u32(out->raw_reply + 216, (uint32_t)out->plen);
  if (out->plen) memcpy(out->raw_reply + T1_REPLY_HDR, out->payload, out->plen);
  out->raw_len = T1_REPLY_HDR + out->plen;
}

static const char *t1_verify_bin(void) {
  const char *e = getenv("SIGNET_T1_VERIFY");
  return (e && e[0]) ? e : "build/t1-verify";
}

static void run_verify_cli(const T1Manifest *manif, uint32_t op, uint32_t caller, uint32_t height,
                           const uint8_t *in, size_t in_len,
                           const uint8_t *reply, size_t reply_len,
                           const uint8_t *wit, size_t wit_len, int expect_exit) {
  static char mhex[T1_MANIFEST_BYTES * 2 + 2];
  static char ihex[T1_INPUT_CAP * 2 + 2];
  static char rhex[T1_OUTPUT_CAP * 2 + 2];
  static char whex[8192 * 2 + 2];
  char op_s[16], c_s[16], h_s[16];
  uint8_t mb[T1_MANIFEST_BYTES];
  ProcRes r;

  assert(t1_manifest_pack(manif, mb, sizeof mb) == sizeof mb);
  hex_encode(mb, sizeof mb, mhex);
  hex_encode(in, in_len, ihex);
  hex_encode(reply, reply_len, rhex);
  snprintf(op_s, sizeof op_s, "%u", op);
  snprintf(c_s, sizeof c_s, "%u", caller);
  snprintf(h_s, sizeof h_s, "%u", height);
  if (wit_len) {
    hex_encode(wit, wit_len, whex);
    run_proc(NULL, NULL, 0, (char *const[]){(char *)t1_verify_bin(), mhex, op_s, c_s, h_s, ihex, rhex, whex, NULL}, &r);
  } else {
    run_proc(NULL, NULL, 0, (char *const[]){(char *)t1_verify_bin(), mhex, op_s, c_s, h_s, ihex, rhex, NULL}, &r);
  }
  assert(r.exited && r.exit_code == expect_exit);
  proc_free(&r);
  if (expect_exit == 0) ++checked_verify; else ++checked_tampers;
}

/* Execute one protocol call via Node, Deno (and optionally WASI + build/t1-verify),
   asserting byte-for-byte parity across all runtimes and zero secret leakage! */
static void exec_proto(const char *fresh_dir, const char *mjs_name, const char *wasi_name,
                       const T1Manifest *manif, uint32_t op, uint32_t caller, uint32_t height,
                       const uint8_t *in, size_t in_len, const uint8_t *wit, size_t wit_len,
                       int do_wasi, int do_verify, CallOut *out) {
  static char ihex[T1_INPUT_CAP * 2 + 2];
  static char whex[8192 * 2 + 2];
  char op_s[16], c_s[16], h_s[16];
  char *nav[16], *dav[20];
  unsigned na = 0, da = 0;
  ProcRes rn, rd;

  assert_no_secret_in_mem(in, in_len);
  hex_encode(in, in_len, ihex);
  snprintf(op_s, sizeof op_s, "%u", op);
  snprintf(c_s, sizeof c_s, "%u", caller);
  snprintf(h_s, sizeof h_s, "%u", height);

  nav[na++] = "node"; nav[na++] = (char *)mjs_name; nav[na++] = "call"; nav[na++] = op_s; nav[na++] = ihex;
  nav[na++] = "--caller"; nav[na++] = c_s; nav[na++] = "--height"; nav[na++] = h_s;
  dav[da++] = "deno"; dav[da++] = "run"; dav[da++] = "--cached-only"; dav[da++] = "--no-config";
  dav[da++] = "--no-prompt"; dav[da++] = (char *)mjs_name; dav[da++] = "call"; dav[da++] = op_s; dav[da++] = ihex;
  dav[da++] = "--caller"; dav[da++] = c_s; dav[da++] = "--height"; dav[da++] = h_s;
  if (wit_len) {
    hex_encode(wit, wit_len, whex);
    nav[na++] = "--witness"; nav[na++] = whex;
    dav[da++] = "--witness"; dav[da++] = whex;
  }
  nav[na] = NULL;
  dav[da] = NULL;

  run_proc(fresh_dir, NULL, 0, nav, &rn);
  run_proc(fresh_dir, NULL, 0, dav, &rd);
  assert(rn.exited && rd.exited && rn.exit_code == rd.exit_code);
  assert((rn.exit_code == 0 || rn.exit_code == 1) && rn.err_len == 0 && rd.err_len == 0);
  assert(rn.out_len == rd.out_len && memcmp(rn.out, rd.out, rn.out_len) == 0);
  assert_no_secret_in_mem(rn.out, rn.out_len);
  parse_json_call((const char *)rn.out, out);
  assert((out->code == 0) == (rn.exit_code == 0));
  if (out->perms > peak_perms) peak_perms = out->perms;
  if (out->steps > peak_steps) peak_steps = out->steps;
  if (!(out->perms <= manif->perm_cap && out->steps <= manif->step_cap)) {
    fprintf(stderr, "op=%u perms=%u/%u steps=%u/%u\n", op, out->perms, manif->perm_cap, out->steps, manif->step_cap);
  }
  assert(out->perms <= manif->perm_cap && out->steps <= manif->step_cap);
  proc_free(&rn); proc_free(&rd);

  if (do_wasi && wasi_name) {
    static uint8_t req[20 + T1_INPUT_CAP + 8192];
    size_t rlen = wasi_pack_req(op, caller, height, in, in_len, wit, wit_len, req, sizeof req);
    ProcRes rw;
    run_proc(fresh_dir, req, rlen, (char *const[]){"wasmtime", "run", (char *)wasi_name, NULL}, &rw);
    assert(rw.exited && rw.exit_code == (out->code == 0 ? 0 : 1) && rw.err_len == 0);
    assert(rw.out_len == out->raw_len && memcmp(rw.out, out->raw_reply, out->raw_len) == 0);
    assert_no_secret_in_mem(rw.out, rw.out_len);
    proc_free(&rw);
    ++checked_wasi;
  }

  if (do_verify) {
    run_verify_cli(manif, op, caller, height, in, in_len, out->raw_reply, out->raw_len, wit, wit_len, 0);
  }
  ++checked_ops;
}

static size_t pack_wire_in(const S5Policy *pol, const S5Ledger *bef, const S5View *exp,
                           Slice wire, const S5Proposal *plan, int with_plan, uint8_t *out, size_t cap) {
  size_t off = 0;
  unsigned pl, ll, el = 0, prl = 0;
  pl = t1_pack_policy(pol, out + off + 4, cap - off - 4); assert(pl);
  s4_u32(out + off, pl); off += 4 + pl;
  ll = s5_pack_ledger(bef, out + off + 4, cap - off - 4); assert(ll);
  s4_u32(out + off, ll); off += 4 + ll;
  if (exp) { el = s5_pack_view(exp, out + off + 4, cap - off - 4); assert(el); }
  s4_u32(out + off, el); off += 4 + el;
  assert(off + 4 + wire.n <= cap);
  s4_u32(out + off, (uint32_t)wire.n); off += 4;
  if (wire.n) { memcpy(out + off, wire.data, wire.n); off += wire.n; }
  if (with_plan) {
    if (plan) { prl = t1_pack_proposal(plan, out + off + 4, cap - off - 4); assert(prl); }
    s4_u32(out + off, prl); off += 4 + prl;
  }
  return off;
}

static size_t pack_propose_in(const S5Policy *pol, const S5Ledger *bef, Slice wire,
                              uint8_t *out, size_t cap) {
  size_t off = 0;
  unsigned pl, ll;
  pl = t1_pack_policy(pol, out + off + 4, cap - off - 4); assert(pl);
  s4_u32(out + off, pl); off += 4 + pl;
  ll = s5_pack_ledger(bef, out + off + 4, cap - off - 4); assert(ll);
  s4_u32(out + off, ll); off += 4 + ll;
  assert(off + 4 + wire.n <= cap);
  s4_u32(out + off, (uint32_t)wire.n); off += 4;
  if (wire.n) { memcpy(out + off, wire.data, wire.n); off += wire.n; }
  return off;
}

static void build_proto_target(const char *prog, const char *mname, const char *tag,
                               char fresh_dir[128], const char *mjs_name, const char *wasi_name,
                               T1Manifest *manif_out) {
  char ma[256], mb[256], wa[256], wb[256], dst_m[256], dst_w[256], emb[256];
  ProcRes r1, r2, rv;
  WasmAudit aud;
  static uint8_t wb_buf[512 * 1024];
  char mhex[T1_MANIFEST_BYTES * 2 + 8];
  uint8_t mb_raw[T1_MANIFEST_BYTES];
  size_t mlen = 0, wlen = 0;

  make_fresh_dir(fresh_dir, tag);
  snprintf(ma, sizeof ma, "%s/%s1.mjs", tmp_root, tag);
  snprintf(mb, sizeof mb, "%s/%s2.mjs", tmp_root, tag);
  snprintf(wa, sizeof wa, "%s/%s1.wasm", tmp_root, tag);
  snprintf(wb, sizeof wb, "%s/%s2.wasm", tmp_root, tag);

  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--protocol", "--manifest", (char *)mname, "-o", ma, NULL}, &r1);
  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--protocol", "--manifest", (char *)mname, "-o", mb, NULL}, &r2);
  assert(r1.exited && r1.exit_code == 0 && r2.exited && r2.exit_code == 0);
  assert(files_equal(ma, mb));
  proc_free(&r1); proc_free(&r2);

  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--protocol", "--wasi", "--manifest", (char *)mname, "-o", wa, NULL}, &r1);
  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--protocol", "--wasi", "--manifest", (char *)mname, "-o", wb, NULL}, &r2);
  assert(r1.exited && r1.exit_code == 0 && r2.exited && r2.exit_code == 0);
  assert(files_equal(wa, wb));
  proc_free(&r1); proc_free(&r2);

  /* Validate WASI binary + audit */
  run_proc(NULL, NULL, 0, (char *const[]){"wasm-validate", wa, NULL}, &rv);
  assert(rv.exited && rv.exit_code == 0); proc_free(&rv);
  {
    uint8_t *raw = read_whole_file(wa, &wlen);
    assert(t1_wasm_audit(raw, wlen, 1, &aud));
    assert(aud.unreachables == 0 && aud.mem_grows == 0 && aud.indirect_calls == 0);
    assert(aud.acyclic == 1 && aud.min_pages == 2 && aud.max_pages == 2);
    free(raw);
  }

  snprintf(dst_m, sizeof dst_m, "%s/%s", fresh_dir, mjs_name);
  snprintf(dst_w, sizeof dst_w, "%s/%s", fresh_dir, wasi_name);
  copy_file(ma, dst_m);
  copy_file(wa, dst_w);

  run_proc(fresh_dir, NULL, 0, (char *const[]){"node", (char *)mjs_name, "manifest", NULL}, &r1);
  run_proc(fresh_dir, NULL, 0, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", (char *)mjs_name, "manifest", NULL}, &r2);
  assert(r1.exited && r1.exit_code == 0 && r2.exited && r2.exit_code == 0);
  assert(r1.out_len == r2.out_len && memcmp(r1.out, r2.out, r1.out_len) == 0);
  assert(json_str((const char *)r1.out, "manifest_hex", mhex, sizeof mhex));
  assert(hex_decode(mhex, mb_raw, sizeof mb_raw, &mlen) && mlen == T1_MANIFEST_BYTES);
  assert(t1_manifest_read((Slice){mb_raw, mlen}, manif_out));
  proc_free(&r1); proc_free(&r2);

  /* Validate embedded Wasm extracted from NAME.mjs */
  run_proc(fresh_dir, NULL, 0, (char *const[]){"node", (char *)mjs_name, "wasm-b64", NULL}, &r1);
  assert(r1.exited && r1.exit_code == 0);
  wlen = b64_decode((const char *)r1.out, r1.out_len, wb_buf, sizeof wb_buf);
  assert(t1_wasm_audit(wb_buf, wlen, 1, &aud));
  assert(aud.unreachables == 0 && aud.mem_grows == 0 && aud.indirect_calls == 0);
  assert(aud.acyclic == 1 && aud.min_pages == 2 && aud.max_pages == 2);
  snprintf(emb, sizeof emb, "%s/%s-emb.wasm", tmp_root, tag);
  write_whole_file(emb, wb_buf, wlen);
  run_proc(NULL, NULL, 0, (char *const[]){"wasm-validate", emb, NULL}, &rv);
  assert(rv.exited && rv.exit_code == 0);
  (void)unlink(emb);
  proc_free(&r1); proc_free(&rv);

  assert_no_secret_in_file(dst_m);
  assert_no_secret_in_file(dst_w);
}

static void check_12_tampers(const T1Manifest *manif, uint32_t op, uint32_t caller, uint32_t height,
                             const uint8_t *in, size_t in_len, const CallOut *co,
                             const uint8_t *wit, size_t wit_len) {
  uint8_t bad_in[T1_INPUT_CAP], bad_rep[T1_OUTPUT_CAP];
  T1Manifest bad_m = *manif;
  /* 1. Tampered manifest digest */
  bad_m.digest.b[0] ^= 1;
  {
    uint8_t mb[T1_MANIFEST_BYTES];
    char mhex[T1_MANIFEST_BYTES * 2 + 2], ihex[T1_INPUT_CAP * 2 + 2], rhex[T1_OUTPUT_CAP * 2 + 2], whex[8192 * 2 + 2];
    char op_s[16], c_s[16], h_s[16];
    ProcRes r;
    assert(t1_manifest_pack(manif, mb, sizeof mb) == sizeof mb);
    mb[180] ^= 1; /* corrupt manifest digest */
    hex_encode(mb, sizeof mb, mhex); hex_encode(in, in_len, ihex); hex_encode(co->raw_reply, co->raw_len, rhex);
    snprintf(op_s, sizeof op_s, "%u", op); snprintf(c_s, sizeof c_s, "%u", caller); snprintf(h_s, sizeof h_s, "%u", height);
    if (wit_len) { hex_encode(wit, wit_len, whex); run_proc(NULL, NULL, 0, (char *const[]){(char *)t1_verify_bin(), mhex, op_s, c_s, h_s, ihex, rhex, whex, NULL}, &r); }
    else run_proc(NULL, NULL, 0, (char *const[]){(char *)t1_verify_bin(), mhex, op_s, c_s, h_s, ihex, rhex, NULL}, &r);
    assert(r.exited && r.exit_code == 1); proc_free(&r); ++checked_tampers;
  }
  /* 2. Tampered input byte */
  memcpy(bad_in, in, in_len); bad_in[in_len - 1] ^= 1;
  run_verify_cli(manif, op, caller, height, bad_in, in_len, co->raw_reply, co->raw_len, wit, wit_len, 1);
  /* 3..12. Tamper each header field + payload in reply */
  {
    static const size_t offs[] = {
      3,   /* code */
      7,   /* selected */
      11,  /* writes */
      15,  /* events */
      19,  /* perms */
      23,  /* steps */
      24,  /* before_state */
      56,  /* after_state */
      152, /* H_RUN */
      184, /* H_ACTUAL */
      220  /* payload[0] */
    };
    size_t i;
    for (i = 0; i < sizeof offs / sizeof *offs; ++i) {
      memcpy(bad_rep, co->raw_reply, co->raw_len);
      bad_rep[offs[i]] ^= 1;
      run_verify_cli(manif, op, caller, height, in, in_len, bad_rep, co->raw_len, wit, wit_len, 1);
    }
  }
}

int main(void) {
  char fresh_ch[128], fresh_off[128], fresh_16[128];
  T1Manifest man_ch, man_off, man_16;
  static uint8_t in[T1_INPUT_CAP], wit[8192], wire[S5_CALL_MAX];
  uint8_t kw3[3][32], kw16[16][32];
  S4Digest pk3[3], pk16[16];
  S5Member mem3[3], mem16[16];
  S5Policy pol3, pol16;
  S4Paths kpaths3, kpaths16;
  S4Digest kroot3, kroot16;
  CallOut co;
  unsigned i;

  make_fresh_dir(tmp_root, "proto-root");

  /* Generate synthetic test keys & track every secret for non-leakage scan */
  for (i = 0; i < 3; ++i) {
    make_secret(1, (uint8_t)i, kw3[i]);
    track_secret(kw3[i]);
    assert(s4_hash(H_KEY, 1, &(Slice){kw3[i], 32}, &pk3[i]) == REPLY_OK);
    mem3[i] = (S5Member){i, pk3[i], {kw3[i], 32}};
  }
  assert(s5_register((S5Rules){5, 7, 9, 2}, 5, mem3, 3, &pol3) == REG_OK);
  assert(s4_all_paths(s5_key_tree(3), pk3, 3, &kroot3, &kpaths3) == REPLY_OK);

  for (i = 0; i < 16; ++i) {
    make_secret(2, (uint8_t)i, kw16[i]);
    track_secret(kw16[i]);
    assert(s4_hash(H_KEY, 1, &(Slice){kw16[i], 32}, &pk16[i]) == REPLY_OK);
    mem16[i] = (S5Member){i, pk16[i], {kw16[i], 32}};
  }
  assert(s5_register((S5Rules){5, 7, 0, 16}, 5, mem16, 16, &pol16) == REG_OK);
  assert(s4_all_paths(s5_key_tree(16), pk16, 16, &kroot16, &kpaths16) == REPLY_OK);

  /* Refusal: under-provisioned 16-member manifest refused BEFORE --protocol emission */
  {
    char small16[256], outp[256];
    ProcRes r;
    const char *src =
      "def tag : Digest := hashBytes 20 (bytes 1 (octets 1))\n"
      "def s : Site := chainSite tag 11 12 4 4\n"
      "def under : Manifest := publicManifest targetT1 s tag tag 16 16 tag 8192 8192 131072 16000000 1024\n";
    snprintf(small16, sizeof small16, "%s/under16.lang", tmp_root);
    snprintf(outp, sizeof outp, "%s/under16.mjs", tmp_root);
    write_whole_file(small16, (const uint8_t *)src, strlen(src));
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", small16, "--protocol", "--manifest", "under", "-o", outp, NULL}, &r);
    assert(r.exited && r.exit_code == 1 && strstr((const char *)r.err, "MANIFEST_BOUND") && !file_exists(outp));
    proc_free(&r);
    (void)unlink(small16);
  }

  /* Build & audit all 3 protocol executables (.mjs + WASI .wasm) */
  build_proto_target("test/s6/t1_chain.lang",   "t1Chain",   "ch",  fresh_ch,  "chain.mjs",   "chain.wasm",   &man_ch);
  build_proto_target("test/s6/t1_offline.lang", "t1Offline", "off", fresh_off, "offline.mjs", "offline.wasm", &man_off);
  build_proto_target("test/s6/t1_full16.lang",  "t1Full16",  "f16", fresh_16,  "full16.mjs",  "full16.wasm",  &man_16);

  /* === 1. Op 5 REGISTER: all 7 S5Registration outcomes === */
  {
    uint8_t want_pol[596];
    unsigned wpl = t1_pack_policy(&pol3, want_pol, sizeof want_pol);
    size_t in_len = 20 + 36 * 3;
    s4_u32(in + 0, 5); s4_u32(in + 4, 7); s4_u32(in + 8, 9); s4_u32(in + 12, 2); s4_u32(in + 16, 3);
    for (i = 0; i < 3; ++i) {
      s4_u32(in + 20 + 36 * i, i);
      memcpy(in + 24 + 36 * i, pk3[i].b, 32);
      memcpy(wit + 32 * i, kw3[i], 32);
    }
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_REGISTER, 5, 0, in, in_len, wit, 96, 1, 1, &co);
    assert(co.code == S5_OK && co.plen == wpl && memcmp(co.payload, want_pol, wpl) == 0);
    /* REG_DENIED (wrong registrar) */
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_REGISTER, 6, 0, in, in_len, wit, 96, 1, 1, &co);
    assert(co.code == t1_reg_to_code(REG_DENIED));
    /* REG_ISSUERS (other <= issuer) */
    s4_u32(in + 8, 7);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_REGISTER, 5, 0, in, in_len, wit, 96, 0, 1, &co);
    assert(co.code == t1_reg_to_code(REG_ISSUERS));
    s4_u32(in + 8, 9);
    /* REG_LIMIT (t > n) */
    s4_u32(in + 12, 4);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_REGISTER, 5, 0, in, in_len, wit, 96, 0, 1, &co);
    assert(co.code == t1_reg_to_code(REG_LIMIT));
    s4_u32(in + 12, 2);
    /* REG_INDEX (wrong index) */
    s4_u32(in + 20 + 36, 9);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_REGISTER, 5, 0, in, in_len, wit, 96, 0, 1, &co);
    assert(co.code == t1_reg_to_code(REG_INDEX));
    s4_u32(in + 20 + 36, 1);
    /* REG_DUPLICATE */
    memcpy(in + 24 + 36, pk3[0].b, 32);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_REGISTER, 5, 0, in, in_len, wit, 96, 0, 1, &co);
    assert(co.code == t1_reg_to_code(REG_DUPLICATE));
    memcpy(in + 24 + 36, pk3[1].b, 32);
    /* REG_POSSESSION (wrong witness) */
    wit[0] ^= 1;
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_REGISTER, 5, 0, in, in_len, wit, 96, 1, 1, &co);
    assert(co.code == t1_reg_to_code(REG_POSSESSION));
    wit[0] ^= 1;
  }

  /* === 2. Op 6 POSSESSION === */
  {
    S4Digest stmt, bind;
    unsigned pl = t1_pack_policy(&pol3, in + 4, sizeof in - 4);
    s4_u32(in, pl);
    assert(s5_hash(H_REGISTER, 5, (Slice[]){DIGEST(pol3.id), NUMBER(5), NUMBER(1), DIGEST(pol3.keys[1]), DIGEST(pol3.root)}, &stmt));
    assert(s5_hash(H_POSSESSION, 2, (Slice[]){{kw3[1], 32}, DIGEST(stmt)}, &bind));
    s4_u32(in + 4 + pl, 1);
    memcpy(in + 8 + pl, stmt.b, 32);
    memcpy(in + 40 + pl, bind.b, 32);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_POSSESSION, 5, 0, in, 72 + pl, kw3[1], 32, 1, 1, &co);
    assert(co.code == S5_OK && co.plen == 1 && co.payload[0] == 1);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_POSSESSION, 6, 0, in, 72 + pl, kw3[1], 32, 0, 1, &co);
    assert(co.code == S5_BAD_PROOF);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_POSSESSION, 5, 0, in, 72 + pl, kw3[0], 32, 0, 1, &co);
    assert(co.code == S5_BAD_PROOF);
  }

  /* === 3. Ops 7..11: COMMIT, REQUEST, SIGN_SHARE, CHECK_SHARE, COMBINE === */
  S5Opening open1;
  S4Digest comm1, issue_dig1, abort_dig1;
  S5Request req1;
  S5Share sh[3];
  S4Digest rcpt[3];
  S5Certificate cert1;
  {
    make_digest('M', 1, &open1.message);
    make_secret(3, 1, open1.coins);
    /* Secret opening coins are NEVER public; message is hidden during blind ISSUE/SHARE/COMBINE
       and intentionally revealed in S5View only at PRESENT/VERIFY. */
    track_secret(open1.coins);
    assert(s5_commit(&open1, &comm1));
    /* Op 7 sub 0: blind commit (opening strictly in M_WIT) */
    in[0] = 0;
    memcpy(wit, open1.message.b, 32); memcpy(wit + 32, open1.coins, 32);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_COMMIT, 0, 0, in, 1, wit, 64, 1, 1, &co);
    assert(co.code == S5_OK && co.plen == 32 && memcmp(co.payload, comm1.b, 32) == 0);

    /* Op 8 REQUEST */
    {
      S5Terms terms = {7, 1, 100, 9, comm1};
      unsigned pl = t1_pack_policy(&pol3, in + 4, sizeof in - 4);
      assert(s5_request(&pol3, &man_ch.site, &terms, &req1));
      assert(s5_issue_digest(&req1, &issue_dig1));
      assert(s5_abort_digest(&req1, &abort_dig1));
      s4_u32(in, pl);
      s5_pack_site(&man_ch.site, in + 4 + pl);
      s4_u32(in + 56 + pl, terms.issuer); s4_u32(in + 60 + pl, terms.id);
      s4_u32(in + 64 + pl, terms.expiry); s4_u32(in + 68 + pl, terms.aborter);
      memcpy(in + 72 + pl, comm1.b, 32);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_REQUEST, 0, 0, in, 104 + pl, NULL, 0, 1, 1, &co);
      assert(co.code == S5_OK && co.plen == 268);
      {
        uint8_t rbuf[S5_REQUEST_BYTES];
        s5_pack_request(&req1, rbuf);
        assert(memcmp(co.payload, rbuf, 204) == 0);
        assert(memcmp(co.payload + 204, issue_dig1.b, 32) == 0);
        assert(memcmp(co.payload + 236, abort_dig1.b, 32) == 0);
      }
    }

    /* Op 7 sub 1: check opening against req1 (ok + bad coins) */
    in[0] = 1; s5_pack_request(&req1, in + 1);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_COMMIT, 0, 0, in, 205, wit, 64, 0, 1, &co);
    assert(co.code == S5_OK && co.plen == 1 && co.payload[0] == 1);
    wit[63] ^= 1;
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_COMMIT, 0, 0, in, 205, wit, 64, 0, 1, &co);
    assert(co.code == S5_BAD_OPENING);
    wit[63] ^= 1;

    /* Ops 9 & 10: SIGN_SHARE and CHECK_SHARE for members 0, 1, 2 */
    for (i = 0; i < 3; ++i) {
      uint8_t pb[S4_PATH_CAP];
      unsigned pbl = s4_path_bytes(&kpaths3.at[i], pb, sizeof pb);
      unsigned pl = t1_pack_policy(&pol3, in + 4, sizeof in - 4);
      S5Share want_s; S4Digest want_r; uint8_t want_sb[S5_SHARE_MAX]; unsigned want_sl;
      assert(s5_share_relation(&pol3, &req1, i, (Slice){pb, pbl}, (Slice){kw3[i], 32}, &want_s));
      assert(s5_check_share(&pol3, &man_ch.site, &req1, &want_s, (Slice){kw3[i], 32}, &want_r));
      want_sl = s5_pack_share(&want_s, want_sb, sizeof want_sb);
      s4_u32(in, pl);
      s5_pack_request(&req1, in + 4 + pl);
      s4_u32(in + 208 + pl, i); s4_u32(in + 212 + pl, pbl);
      memcpy(in + 216 + pl, pb, pbl);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_SIGN_SHARE, 0, 0, in, 216 + pl + pbl, kw3[i], 32, i == 0, 1, &co);
      assert(co.code == S5_OK && co.plen == 36 + want_sl);
      assert(s4_read32(co.payload) == want_sl && memcmp(co.payload + 4, want_sb, want_sl) == 0);
      assert(memcmp(co.payload + 4 + want_sl, want_r.b, 32) == 0);
      sh[i] = want_s; rcpt[i] = want_r;

      /* Op 10 CHECK_SHARE */
      s4_u32(in, pl);
      s5_pack_site(&man_ch.site, in + 4 + pl);
      s5_pack_request(&req1, in + 56 + pl);
      s4_u32(in + 260 + pl, want_sl);
      memcpy(in + 264 + pl, want_sb, want_sl);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_CHECK_SHARE, 0, 0, in, 264 + pl + want_sl, kw3[i], 32, i == 0, 1, &co);
      assert(co.code == S5_OK && co.plen == 32 && memcmp(co.payload, want_r.b, 32) == 0);
    }

    /* Op 11 COMBINE (mask = 0b101 -> members 0 and 2) */
    {
      S5Batch b02 = {2, {sh[0], sh[2]}};
      S5Witnesses w02 = {{{kw3[0], 32}, {kw3[2], 32}}};
      uint8_t want_cb[S5_CERT_MAX]; unsigned want_cl;
      unsigned pl = t1_pack_policy(&pol3, in + 4, sizeof in - 4);
      size_t off;
      assert(s5_combine(&pol3, &man_ch.site, &req1, 5, &b02, &w02, &cert1));
      want_cl = s5_pack_certificate(&cert1, want_cb, sizeof want_cb);
      s4_u32(in, pl); off = 4 + pl;
      s5_pack_site(&man_ch.site, in + off); off += 52;
      s5_pack_request(&req1, in + off); off += 204;
      s4_u32(in + off, 5); off += 4;
      off += t1_pack_batch(&b02, in + off, sizeof in - off);
      memcpy(wit, kw3[0], 32); memcpy(wit + 32, kw3[2], 32);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_COMBINE, 0, 0, in, off, wit, 64, 1, 1, &co);
      assert(co.code == S5_OK && co.plen == want_cl && memcmp(co.payload, want_cb, want_cl) == 0);
      /* Refusal: wrong order / wrong witness */
      wit[0] ^= 1;
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_COMBINE, 0, 0, in, off, wit, 64, 0, 1, &co);
      assert(co.code == S5_BAD_PROOF);
    }
  }

  /* === 4. Ops 12..18: Full Chain-Mode State Machine, Proposals, Refusals, Reads, Live Issue, Holder Recovery, 12 Tampers === */
  {
    S5Ledger L0, L1, L2, L3, L4;
    S5Proposal P1, P4;
    S5Command cmd;
    S5Reply ref_r;
    unsigned pl, wl, wtl, il;
    uint8_t read_ans[S5_ANSWER_MAX]; unsigned read_ans_len;
    uint8_t read_wire[128]; unsigned read_wire_len;

    /* Op 12 START_LEDGER */
    assert(s5_start(&pol3, &man_ch.site, &L0));
    pl = t1_pack_policy(&pol3, in + 4, sizeof in - 4);
    s4_u32(in, pl); s5_pack_site(&man_ch.site, in + 4 + pl);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_START_LEDGER, 0, 0, in, 56 + pl, NULL, 0, 1, 1, &co);
    assert(co.code == S5_OK && co.plen == 200 && memcmp(co.after.b, L0.digest.b, 32) == 0);

    /* Op 14 PROPOSE ISSUE -> Op 15 APPLY_PROPOSAL -> check 12 single-bit tampers on build/t1-verify! */
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = req1; cmd.claim = issue_dig1;
    wl = s5_pack_command(&cmd, wire, sizeof wire);
    wtl = t1_pack_wit_opening(&open1, wit, sizeof wit);
    il = (unsigned)pack_propose_in(&pol3, &L0, (Slice){wire, wl}, in, sizeof in);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_PROPOSE, 7, 10, in, il, wit, wtl, 1, 1, &co);
    assert(co.code == S5_OK && t1_read_proposal((Slice){co.payload, co.plen}, &P1));

    /* Refusal: APPLY_PROPOSAL with NO proposal -> BadProof, state preserved */
    il = (unsigned)pack_wire_in(&pol3, &L0, NULL, (Slice){wire, wl}, NULL, 1, in, sizeof in);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_APPLY_PROPOSAL, 7, 10, in, il, wit, wtl, 1, 1, &co);
    assert(co.code == S5_BAD_PROOF && co.wr == 0 && co.ev == 0 && memcmp(co.before.b, co.after.b, 32) == 0);

    /* Valid APPLY_PROPOSAL -> Ok, writes = 257, proposal_ok = 1 in H_ACTUAL */
    il = (unsigned)pack_wire_in(&pol3, &L0, NULL, (Slice){wire, wl}, &P1, 1, in, sizeof in);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_APPLY_PROPOSAL, 7, 10, in, il, wit, wtl, 1, 1, &co);
    assert(co.code == S5_OK && co.sel == 1 && co.wr == (S5_HEADER_WRITE | 1u) && co.ev == 0);
    /* Run all 12 single-bit tamper controls against standalone build/t1-verify! */
    check_12_tampers(&man_ch, T1_OP_APPLY_PROPOSAL, 7, 10, in, il, &co, wit, wtl);
    {
      uint32_t al = s4_read32(co.payload);
      assert(s5_read_ledger((Slice){co.payload + 4 + al, co.plen - 4 - al}, &L1));
    }

    /* Idempotent ISSUE retry on L1 -> Ok with 0 writes, 0 events! */
    il = (unsigned)pack_wire_in(&pol3, &L1, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 7, 11, in, il, wit, wtl, 1, 1, &co);
    assert(co.code == S5_OK && co.sel == 1 && co.wr == 0 && co.ev == 0 && memcmp(co.after.b, L1.digest.b, 32) == 0);

    /* READ on L1 -> Op 16 VERIFIED_READ + Op 17 LIVE_ISSUE! */
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_READ; cmd.request = req1;
    read_wire_len = s5_pack_command(&cmd, read_wire, sizeof read_wire);
    il = (unsigned)pack_wire_in(&pol3, &L1, NULL, (Slice){read_wire, read_wire_len}, NULL, 0, in, sizeof in);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 11, in, il, NULL, 0, 1, 1, &co);
    assert(co.code == S5_OK && co.sel == 1 && co.wr == 0 && co.ev == 0);
    read_ans_len = s4_read32(co.payload);
    memcpy(read_ans, co.payload + 4, read_ans_len);
    /* Op 16 VERIFIED_READ (ok + tampered anchor refused) */
    {
      size_t off = 0;
      pl = t1_pack_policy(&pol3, in + 4, sizeof in - 4); s4_u32(in, pl); off = 4 + pl;
      memcpy(in + off, L1.digest.b, 32); off += 32;
      s4_u32(in + off, read_wire_len); off += 4; memcpy(in + off, read_wire, read_wire_len); off += read_wire_len;
      s4_u32(in + off, read_ans_len); off += 4; memcpy(in + off, read_ans, read_ans_len); off += read_ans_len;
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_VERIFIED_READ, 0, 0, in, off, NULL, 0, 1, 1, &co);
      assert(co.code == S5_OK && co.plen == 36 && s4_read32(co.payload) == 1 && memcmp(co.payload + 4, L1.digest.b, 32) == 0);
      in[4 + pl] ^= 1; /* bad anchor */
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_VERIFIED_READ, 0, 0, in, off, NULL, 0, 0, 1, &co);
      assert(co.code == S5_BAD_PROOF);
    }
    /* Op 17 LIVE_ISSUE (height 99 ok, height 100 refused) */
    {
      size_t off = 0;
      pl = t1_pack_policy(&pol3, in + 4, sizeof in - 4); s4_u32(in, pl); off = 4 + pl;
      memcpy(in + off, L1.digest.b, 32); off += 32;
      s4_u32(in + off, read_ans_len); off += 4; memcpy(in + off, read_ans, read_ans_len); off += read_ans_len;
      s5_pack_request(&req1, in + off); off += 204;
      memcpy(in + off, issue_dig1.b, 32); off += 32;
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_LIVE_ISSUE, 0, 99, in, off, NULL, 0, 1, 1, &co);
      assert(co.code == S5_OK && co.plen == 1 && co.payload[0] == 1);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_LIVE_ISSUE, 0, 100, in, off, NULL, 0, 0, 1, &co);
      assert(co.code == S5_BAD_PROOF);
    }

    /* Refusal: SHARE with wire index 4294967295 (UINT32_MAX, no narrowing!) -> NotMember */
    {
      S5Share bad_sh = sh[0];
      bad_sh.index = 4294967295u;
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req1; cmd.share = bad_sh;
      wl = s5_pack_command(&cmd, wire, sizeof wire);
      wtl = t1_pack_wit_key((Slice){kw3[0], 32}, wit, sizeof wit);
      il = (unsigned)pack_wire_in(&pol3, &L1, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 12, in, il, wit, wtl, 1, 1, &co);
      assert(co.code == S5_NOT_MEMBER && co.wr == 0 && memcmp(co.after.b, L1.digest.b, 32) == 0);
    }

    /* SHARE #0 -> L2, duplicate SHARE #0 -> Duplicate, COMBINE too early -> Missing */
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req1; cmd.share = sh[0];
    wl = s5_pack_command(&cmd, wire, sizeof wire);
    wtl = t1_pack_wit_key((Slice){kw3[0], 32}, wit, sizeof wit);
    il = (unsigned)pack_wire_in(&pol3, &L1, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 12, in, il, wit, wtl, 1, 1, &co);
    assert(co.code == S5_OK && co.wr == (S5_HEADER_WRITE | 1u));
    { uint32_t al = s4_read32(co.payload); assert(s5_read_ledger((Slice){co.payload + 4 + al, co.plen - 4 - al}, &L2)); }

    /* Duplicate share #0 */
    il = (unsigned)pack_wire_in(&pol3, &L2, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 13, in, il, wit, wtl, 0, 1, &co);
    assert(co.code == S5_DUPLICATE && co.wr == 0);

    /* Combine with k=1 < t=2 -> Missing */
    {
      S5Batch b02 = {2, {sh[0], sh[2]}};
      S5Witnesses w02 = {{{kw3[0], 32}, {kw3[2], 32}}};
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_COMBINE; cmd.request = req1; cmd.cert = cert1; cmd.batch = b02;
      wl = s5_pack_command(&cmd, wire, sizeof wire);
      wtl = t1_pack_wit_keys(2, &w02, wit, sizeof wit);
      il = (unsigned)pack_wire_in(&pol3, &L2, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 13, in, il, wit, wtl, 0, 1, &co);
      assert(co.code == S5_MISSING && co.wr == 0);
    }

    /* SHARE #2 -> L3, then PROPOSE + APPLY COMBINE -> L4 (events=1, leaf write!) */
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req1; cmd.share = sh[2];
    wl = s5_pack_command(&cmd, wire, sizeof wire);
    wtl = t1_pack_wit_key((Slice){kw3[2], 32}, wit, sizeof wit);
    il = (unsigned)pack_wire_in(&pol3, &L2, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 14, in, il, wit, wtl, 0, 1, &co);
    assert(co.code == S5_OK);
    { uint32_t al = s4_read32(co.payload); assert(s5_read_ledger((Slice){co.payload + 4 + al, co.plen - 4 - al}, &L3)); }

    /* StaleState check: apply P1 (built for L0) on L3 with a valid COMBINE -> StaleState BEFORE BadProof! */
    {
      S5Batch b02 = {2, {sh[0], sh[2]}};
      S5Witnesses w02 = {{{kw3[0], 32}, {kw3[2], 32}}};
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_COMBINE; cmd.request = req1; cmd.cert = cert1; cmd.batch = b02;
      wl = s5_pack_command(&cmd, wire, sizeof wire);
      wtl = t1_pack_wit_keys(2, &w02, wit, sizeof wit);
      il = (unsigned)pack_wire_in(&pol3, &L3, NULL, (Slice){wire, wl}, &P1, 1, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_APPLY_PROPOSAL, 0, 15, in, il, wit, wtl, 1, 1, &co);
      assert(co.code == S5_STALE_STATE && co.wr == 0 && co.ev == 0 && memcmp(co.after.b, L3.digest.b, 32) == 0);

      /* Propose + Apply COMBINE on L3 -> L4 */
      il = (unsigned)pack_propose_in(&pol3, &L3, (Slice){wire, wl}, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_PROPOSE, 0, 15, in, il, wit, wtl, 1, 1, &co);
      assert(co.code == S5_OK && t1_read_proposal((Slice){co.payload, co.plen}, &P4));

      il = (unsigned)pack_wire_in(&pol3, &L3, NULL, (Slice){wire, wl}, &P4, 1, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_APPLY_PROPOSAL, 0, 15, in, il, wit, wtl, 1, 1, &co);
      assert(co.code == S5_OK && co.sel == 1 && co.ev == 1 && co.wr == (S5_HEADER_WRITE | 1u | (1u << S5_SLOTS)));
      { uint32_t al = s4_read32(co.payload); assert(s5_read_ledger((Slice){co.payload + 4 + al, co.plen - 4 - al}, &L4)); }
      /* Blind issuance check: open1.message MUST NOT appear in public L4/COMBINE reply! */
      {
        size_t k;
        for (k = 0; k + 32 <= co.raw_len; ++k) assert(memcmp(co.raw_reply + k, open1.message.b, 32) != 0);
      }

      /* Closed check: re-combine / re-share on Done slot -> Closed */
      il = (unsigned)pack_wire_in(&pol3, &L4, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 16, in, il, wit, wtl, 0, 1, &co);
      assert(co.code == S5_CLOSED && co.wr == 0 && co.ev == 0);
    }

    /* Op 18 HOLDER_RECOVER (out-of-order [sh[2], sh[0]], ZERO witness!): sub 0, 1, 2 */
    S4Path ck_path; uint8_t ck_pb[S4_PATH_CAP]; unsigned ck_pbl;
    {
      S5Batch deliv = {2, {sh[2], sh[0]}};
      S5Batch want_sorted; S5Certificate want_cert;
      size_t off;
      assert(s5_recover(&pol3, &L4.digest, &L4, &req1, &deliv, &want_sorted, &want_cert));
      assert(s5_inclusion(&pol3, &L4.digest, &L4, &req1, &ck_path));
      ck_pbl = s4_path_bytes(&ck_path, ck_pb, sizeof ck_pb);

      /* sub 1: recover cert + sorted batch */
      in[0] = 1; pl = t1_pack_policy(&pol3, in + 5, sizeof in - 5); s4_u32(in + 1, pl); off = 5 + pl;
      memcpy(in + off, L4.digest.b, 32); off += 32;
      { unsigned ll = s5_pack_ledger(&L4, in + off + 4, sizeof in - off - 4); s4_u32(in + off, ll); off += 4 + ll; }
      s5_pack_request(&req1, in + off); off += 204;
      off += t1_pack_batch(&deliv, in + off, sizeof in - off);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_HOLDER_RECOVER, 0, 0, in, off, NULL, 0, 1, 1, &co);
      assert(co.code == S5_OK);
      {
        uint8_t wc[S5_CERT_MAX], wb[2048];
        unsigned wcl = s5_pack_certificate(&want_cert, wc, sizeof wc);
        unsigned wbl = t1_pack_batch(&want_sorted, wb, sizeof wb);
        assert(co.plen == 4 + wcl + wbl && s4_read32(co.payload) == wcl);
        assert(memcmp(co.payload + 4, wc, wcl) == 0 && memcmp(co.payload + 4 + wcl, wb, wbl) == 0);
      }

      /* sub 2: inclusion path */
      in[0] = 2; pl = t1_pack_policy(&pol3, in + 5, sizeof in - 5); s4_u32(in + 1, pl); off = 5 + pl;
      memcpy(in + off, L4.digest.b, 32); off += 32;
      { unsigned ll = s5_pack_ledger(&L4, in + off + 4, sizeof in - off - 4); s4_u32(in + off, ll); off += 4 + ll; }
      s5_pack_request(&req1, in + off); off += 204;
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_HOLDER_RECOVER, 0, 0, in, off, NULL, 0, 1, 1, &co);
      assert(co.code == S5_OK && co.plen == ck_pbl && memcmp(co.payload, ck_pb, ck_pbl) == 0);
    }

    /* PRESENT & VERIFY in chain mode (ok, BadOpening local-only vs Verify->BadProof, WrongRequest on audience/challenge/checkpoint) */
    {
      S5View view; S4Digest stmt; S5Private loc;
      memset(&view, 0, sizeof view);
      view.site = man_ch.site; view.policy = pol3.id; view.message = open1.message;
      make_digest('A', 1, &view.audience); make_digest('C', 1, &view.challenge);
      view.count = L4.count; view.root = L4.checkpoint;
      assert(s5_statement(&view, &stmt));
      memset(&loc, 0, sizeof loc);
      loc.request = req1; loc.opening = open1; loc.cert = cert1;
      loc.batch = (S5Batch){2, {sh[0], sh[2]}};
      loc.witnesses = (S5Witnesses){{{kw3[0], 32}, {kw3[2], 32}}};
      loc.len = ck_pbl; memcpy(loc.path, ck_pb, ck_pbl);

      /* PRESENT ok (ans_len == 0: NO public encoding!) */
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_PRESENT; cmd.request = req1; cmd.view = view; cmd.claim = stmt;
      wl = s5_pack_command(&cmd, wire, sizeof wire);
      wtl = t1_pack_wit_local(&loc, wit, sizeof wit);
      il = (unsigned)pack_wire_in(&pol3, &L4, &view, (Slice){wire, wl}, NULL, 0, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 16, in, il, wit, wtl, 1, 1, &co);
      assert(co.code == S5_OK && s4_read32(co.payload) == 0);

      /* PRESENT with wrong opening -> S5_BAD_OPENING locally, ans_len == 0 */
      loc.opening.coins[0] ^= 1;
      wtl = t1_pack_wit_local(&loc, wit, sizeof wit);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 16, in, il, wit, wtl, 0, 1, &co);
      assert(co.code == S5_BAD_OPENING && s4_read32(co.payload) == 0);

      /* VERIFY with wrong opening -> maps private BadOpening to public S5_BAD_PROOF! */
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_VERIFY; cmd.view = view; cmd.claim = stmt;
      wl = s5_pack_command(&cmd, wire, sizeof wire);
      il = (unsigned)pack_wire_in(&pol3, &L4, &view, (Slice){wire, wl}, NULL, 0, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 16, in, il, wit, wtl, 1, 1, &co);
      assert(co.code == S5_BAD_PROOF && s4_read32(co.payload) == 1 && co.payload[4] == S5_BAD_PROOF);

      /* VERIFY ok -> public answer 00 01 03 37 01 00000001 01 */
      loc.opening.coins[0] ^= 1;
      wtl = t1_pack_wit_local(&loc, wit, sizeof wit);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 16, in, il, wit, wtl, 1, 1, &co);
      assert(co.code == S5_OK && s4_read32(co.payload) == 10 && co.payload[13] == 1);

      /* VERIFY with wrong expected challenge -> WrongRequest */
      {
        S5View exp2 = view; exp2.challenge.b[31] ^= 1;
        il = (unsigned)pack_wire_in(&pol3, &L4, &exp2, (Slice){wire, wl}, NULL, 0, in, sizeof in);
        exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 16, in, il, wit, wtl, 0, 1, &co);
        assert(co.code == S5_WRONG_REQUEST);
      }
    }

    /* Deadlines, Abort, Expire, and Independent Caps (retained vs leaves) */
    {
      S5Site cap_site = man_ch.site;
      S5Ledger C0, C1, C2;
      S5Request rq2; S4Digest is2;
      cap_site.retained = 2; cap_site.leaves = 1; /* leaf_cap=1 < retained_cap=2! */
      assert(s5_start(&pol3, &cap_site, &C0));
      {
        S5Terms t2 = {7, 2, 50, 9, comm1};
        assert(s5_request(&pol3, &cap_site, &t2, &rq2));
        assert(s5_issue_digest(&rq2, &is2));
      }
      /* Denied issuer */
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = rq2; cmd.claim = is2;
      wl = s5_pack_command(&cmd, wire, sizeof wire);
      wtl = t1_pack_wit_opening(&open1, wit, sizeof wit);
      il = (unsigned)pack_wire_in(&pol3, &C0, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 9, 10, in, il, wit, wtl, 0, 1, &co);
      assert(co.code == S5_DENIED);
      /* Late issue at expiry=50 */
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 7, 50, in, il, wit, wtl, 0, 1, &co);
      assert(co.code == S5_LATE);
      /* Open id=2 at height 10 -> reserves the 1 leaf */
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 7, 10, in, il, wit, wtl, 0, 1, &co);
      assert(co.code == S5_OK);
      { uint32_t al = s4_read32(co.payload); assert(s5_read_ledger((Slice){co.payload + 4 + al, co.plen - 4 - al}, &C1)); }
      /* Open id=3 while leaf reserved -> Full (leaf cap!) even though retained=1 < 2! */
      {
        S5Request rq3; S4Digest is3; S5Terms t3 = {7, 3, 50, 9, comm1};
        assert(s5_request(&pol3, &cap_site, &t3, &rq3) && s5_issue_digest(&rq3, &is3));
        cmd.op = S5_ISSUE; cmd.request = rq3; cmd.claim = is3;
        wl = s5_pack_command(&cmd, wire, sizeof wire);
        il = (unsigned)pack_wire_in(&pol3, &C1, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
        exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 7, 10, in, il, wit, wtl, 0, 1, &co);
        assert(co.code == S5_FULL);
      }
      /* Early expire at height 49 -> Early; Denied abort by caller 7 -> Denied; Abort by 9 -> Aborted frees leaf! */
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_EXPIRE; cmd.request = rq2;
      wl = s5_pack_command(&cmd, wire, sizeof wire);
      il = (unsigned)pack_wire_in(&pol3, &C1, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 1, 49, in, il, NULL, 0, 0, 1, &co);
      assert(co.code == S5_EARLY);
      cmd.op = S5_ABORT; wl = s5_pack_command(&cmd, wire, sizeof wire);
      il = (unsigned)pack_wire_in(&pol3, &C1, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 7, 49, in, il, NULL, 0, 0, 1, &co);
      assert(co.code == S5_DENIED);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 9, 49, in, il, NULL, 0, 1, 1, &co);
      assert(co.code == S5_OK);
      { uint32_t al = s4_read32(co.payload); assert(s5_read_ledger((Slice){co.payload + 4 + al, co.plen - 4 - al}, &C2)); }
      /* Now open id=3 succeeds (leaf freed!), then expire id=3 at height 50 -> Expired! */
      {
        S5Request rq3; S4Digest is3; S5Terms t3 = {7, 3, 50, 9, comm1}; S5Ledger C3;
        assert(s5_request(&pol3, &cap_site, &t3, &rq3) && s5_issue_digest(&rq3, &is3));
        cmd.op = S5_ISSUE; cmd.request = rq3; cmd.claim = is3;
        wl = s5_pack_command(&cmd, wire, sizeof wire);
        il = (unsigned)pack_wire_in(&pol3, &C2, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
        exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 7, 10, in, il, wit, wtl, 0, 1, &co);
        assert(co.code == S5_OK);
        { uint32_t al = s4_read32(co.payload); assert(s5_read_ledger((Slice){co.payload + 4 + al, co.plen - 4 - al}, &C3)); }
        cmd.op = S5_EXPIRE; wl = s5_pack_command(&cmd, wire, sizeof wire);
        il = (unsigned)pack_wire_in(&pol3, &C3, NULL, (Slice){wire, wl}, NULL, 0, in, sizeof in);
        exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 1, 50, in, il, NULL, 0, 1, 1, &co);
        assert(co.code == S5_OK);
      }
      /* Bad wire tag (39) -> BadInput */
      wire[0] = S4_VERSION; wire[1] = S4_SUITE; wire[2] = 39; wire[3] = 0;
      il = (unsigned)pack_wire_in(&pol3, &C0, NULL, (Slice){wire, 4}, NULL, 0, in, sizeof in);
      exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_WIRE_STEP, 0, 0, in, il, NULL, 0, 1, 1, &co);
      assert(co.code == S5_BAD_INPUT && co.wr == 0);
    }
    (void)ref_r;
  }

  /* === 5. Offline Mode (mode 0) in t1_offline.mjs (independent of chain inclusion!) === */
  {
    S5Ledger O0;
    S5Request rq_off; S4Digest is_off, stmt_off;
    S5Share osh[2]; S5Certificate ocert; S5View ov; S5Private oloc;
    S5Command cmd; unsigned wl, wtl, il;
    uint8_t pb0[S4_PATH_CAP], pb1[S4_PATH_CAP];
    unsigned pbl0 = s4_path_bytes(&kpaths3.at[0], pb0, sizeof pb0);
    unsigned pbl1 = s4_path_bytes(&kpaths3.at[1], pb1, sizeof pb1);

    assert(s5_start(&pol3, &man_off.site, &O0));
    {
      S5Terms toff = {7, 1, 100, 9, comm1};
      assert(s5_request(&pol3, &man_off.site, &toff, &rq_off) && s5_issue_digest(&rq_off, &is_off));
    }
    assert(s5_share_relation(&pol3, &rq_off, 0, (Slice){pb0, pbl0}, (Slice){kw3[0], 32}, &osh[0]));
    assert(s5_share_relation(&pol3, &rq_off, 1, (Slice){pb1, pbl1}, (Slice){kw3[1], 32}, &osh[1]));
    {
      S5Batch ob = {2, {osh[0], osh[1]}};
      S5Witnesses ow = {{{kw3[0], 32}, {kw3[1], 32}}};
      assert(s5_combine(&pol3, &man_off.site, &rq_off, 3, &ob, &ow, &ocert));
      memset(&ov, 0, sizeof ov);
      ov.site = man_off.site; ov.policy = pol3.id; ov.message = open1.message;
      make_digest('A', 2, &ov.audience); make_digest('C', 2, &ov.challenge);
      assert(s5_statement(&ov, &stmt_off));
      memset(&oloc, 0, sizeof oloc);
      oloc.request = rq_off; oloc.opening = open1; oloc.cert = ocert;
      oloc.batch = ob; oloc.witnesses = ow; oloc.len = 0; /* offline: NO chain checkpoint path! */
    }
    /* Offline VERIFY succeeds against empty O0 (independent of chain inclusion!) */
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_VERIFY; cmd.view = ov; cmd.claim = stmt_off;
    wl = s5_pack_command(&cmd, wire, sizeof wire);
    wtl = t1_pack_wit_local(&oloc, wit, sizeof wit);
    il = (unsigned)pack_wire_in(&pol3, &O0, &ov, (Slice){wire, wl}, NULL, 0, in, sizeof in);
    exec_proto(fresh_off, "offline.mjs", "offline.wasm", &man_off, T1_OP_WIRE_STEP, 0, 10, in, il, wit, wtl, 1, 1, &co);
    assert(co.code == S5_OK && s4_read32(co.payload) == 10 && co.payload[13] == 1);

    /* Offline VERIFY refuses non-empty path! */
    oloc.len = 32; memset(oloc.path, 0, 32);
    wtl = t1_pack_wit_local(&oloc, wit, sizeof wit);
    exec_proto(fresh_off, "offline.mjs", "offline.wasm", &man_off, T1_OP_WIRE_STEP, 0, 10, in, il, wit, wtl, 0, 1, &co);
    assert(co.code == S5_BAD_PROOF);
  }

  /* === 6. Full 16-of-16 Capacity Lifecycle in t1_full16.mjs (> 6190B M_IN!) === */
  {
    S5Ledger F0, Fcur;
    S5Request rq16; S4Digest is16;
    S5Batch b16; S5Witnesses w16; S5Certificate c16; S5Proposal P16;
    S5Command cmd; unsigned wl, wtl, il;

    assert(s5_start(&pol16, &man_16.site, &F0));
    {
      S5Terms t16 = {7, 1, 200, 7, comm1};
      assert(s5_request(&pol16, &man_16.site, &t16, &rq16) && s5_issue_digest(&rq16, &is16));
    }
    /* Issue via C99 & 16 shares */
    memset(&b16, 0, sizeof b16); memset(&w16, 0, sizeof w16); b16.count = 16;
    {
      S5Reply r; S5Host h = {7, 10, NULL}; S5Witness ww = {&open1, {NULL, 0}, NULL, NULL};
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = rq16; cmd.claim = is16;
      assert(s5_transition(&pol16, &F0, &h, &cmd, &ww, &r) == S5_OK);
      Fcur = r.after;
      for (i = 0; i < 16; ++i) {
        uint8_t pb[S4_PATH_CAP]; unsigned pbl = s4_path_bytes(&kpaths16.at[i], pb, sizeof pb);
        assert(s5_share_relation(&pol16, &rq16, i, (Slice){pb, pbl}, (Slice){kw16[i], 32}, &b16.parts[i]));
        w16.at[i] = (Slice){kw16[i], 32};
        memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = rq16; cmd.share = b16.parts[i];
        ww = (S5Witness){NULL, {kw16[i], 32}, NULL, NULL};
        assert(s5_transition(&pol16, &Fcur, &h, &cmd, &ww, &r) == S5_OK);
        Fcur = r.after;
      }
      assert(s5_combine(&pol16, &man_16.site, &rq16, 65535u, &b16, &w16, &c16));
    }
    /* Run full 16-of-16 COMBINE PROPOSE + APPLY_PROPOSAL in REAL Wasm (Node, Deno, WASI, t1-verify)! */
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_COMBINE; cmd.request = rq16; cmd.cert = c16; cmd.batch = b16;
    wl = s5_pack_command(&cmd, wire, sizeof wire);
    wtl = t1_pack_wit_keys(16, &w16, wit, sizeof wit);
    il = (unsigned)pack_propose_in(&pol16, &Fcur, (Slice){wire, wl}, in, sizeof in);
    assert(il > S5_CALL_MAX); /* proves multi-block (> 6190B) M_IN + H_RUN works on 16-of-16! */
    exec_proto(fresh_16, "full16.mjs", "full16.wasm", &man_16, T1_OP_PROPOSE, 0, 20, in, il, wit, wtl, 1, 1, &co);
    assert(co.code == S5_OK && t1_read_proposal((Slice){co.payload, co.plen}, &P16));

    il = (unsigned)pack_wire_in(&pol16, &Fcur, NULL, (Slice){wire, wl}, &P16, 1, in, sizeof in);
    assert(il > 8192); /* exercises full 16384B input cap! */
    exec_proto(fresh_16, "full16.mjs", "full16.wasm", &man_16, T1_OP_APPLY_PROPOSAL, 0, 20, in, il, wit, wtl, 1, 1, &co);
    assert(co.code == S5_OK && co.sel == 1 && co.ev == 1 && co.perms <= man_16.perm_cap);
  }

  /* === 7. Op 19 Volatile Fresh Draw Pool + Isolated Rollback Counterexample === */
  {
    uint8_t *batch = NULL; size_t blen = 0, bcap = 0;
    char line[4096], ihex[512], whex[256];
    uint8_t strm[35][32];
    ProcRes rn, rd;
    const char *ln;
    S5Request rq_other;
    {
      S5Terms to = {7, 99, 100, 9, comm1};
      assert(s5_request(&pol3, &man_ch.site, &to, &rq_other));
    }
    for (i = 0; i < 35; ++i) make_secret(4, (uint8_t)i, strm[i]);
    /* Track first 3 streams for secret non-leakage check */
    track_secret(strm[0]); track_secret(strm[1]); track_secret(strm[2]);

    /* Helper macro to append draw op */
    /* Line 0: reset */
    buf_append(&batch, &blen, &bcap, (const uint8_t *)"call 19 00\n", 11);
    /* Line 1: ISSUE req1 + open1 + strm[0] -> Ok, count=2 (blind + proof) */
    in[0] = 1; in[1] = 1; s5_pack_request(&req1, in + 2);
    s4_u32(wit, 32); memcpy(wit + 4, strm[0], 32); wit[36] = 1;
    memcpy(wit + 37, open1.message.b, 32); memcpy(wit + 69, open1.coins, 32);
    hex_encode(in, 206, ihex); hex_encode(wit, 101, whex);
    snprintf(line, sizeof line, "call 19 %s --witness %s\n", ihex, whex);
    buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
    /* Line 2: Retry SAME req1 + SAME open1 + FRESH strm[1] -> Ok, count=3! */
    memcpy(wit + 4, strm[1], 32); hex_encode(wit, 101, whex);
    snprintf(line, sizeof line, "call 19 %s --witness %s\n", ihex, whex);
    buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
    /* Line 3: Retry SAME req1 + SAME open1 + REUSED strm[0] -> Duplicate! */
    memcpy(wit + 4, strm[0], 32); hex_encode(wit, 101, whex);
    snprintf(line, sizeof line, "call 19 %s --witness %s\n", ihex, whex);
    buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
    /* Line 4: DIFFERENT req (rq_other) + SAME open1 + fresh strm[2] -> Duplicate! */
    s5_pack_request(&rq_other, in + 2); hex_encode(in, 206, ihex);
    memcpy(wit + 4, strm[2], 32); hex_encode(wit, 101, whex);
    snprintf(line, sizeof line, "call 19 %s --witness %s\n", ihex, whex);
    buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
    /* Line 5: blind == proof (stream == open1.coins) -> Duplicate! */
    s5_pack_request(&req1, in + 2); hex_encode(in, 206, ihex);
    memcpy(wit + 4, open1.coins, 32); hex_encode(wit, 101, whex);
    snprintf(line, sizeof line, "call 19 %s --witness %s\n", ihex, whex);
    buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
    /* Line 6: short stream (16B) -> BadInput! */
    in[0] = 1; in[1] = 0; hex_encode(in, 2, ihex);
    s4_u32(wit, 16); memcpy(wit + 4, strm[2], 16); wit[20] = 0; hex_encode(wit, 21, whex);
    snprintf(line, sizeof line, "call 19 %s --witness %s\n", ihex, whex);
    buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
    /* Lines 7..35: 29 more fresh non-opening draws fill pool from 3 -> 32, then 30th -> Full! */
    for (i = 2; i < 32; ++i) {
      s4_u32(wit, 32); memcpy(wit + 4, strm[i], 32); wit[36] = 0; hex_encode(wit, 37, whex);
      snprintf(line, sizeof line, "call 19 %s --witness %s\n", ihex, whex);
      buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
    }

    run_proc(fresh_ch, batch, blen, (char *const[]){"node", "chain.mjs", "batch", NULL}, &rn);
    run_proc(fresh_ch, batch, blen, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", "chain.mjs", "batch", NULL}, &rd);
    assert(rn.exited && rn.exit_code == 0 && rd.exited && rd.exit_code == 0);
    assert(rn.out_len == rd.out_len && memcmp(rn.out, rd.out, rn.out_len) == 0);
    assert_no_secret_in_mem(rn.out, rn.out_len);

    ln = (const char *)rn.out;
    for (i = 0; i < 37; ++i) {
      const char *nl = strchr(ln, '\n');
      char one[2048];
      uint32_t want_code = S5_OK;
      assert(nl && (size_t)(nl - ln) < sizeof one);
      memcpy(one, ln, (size_t)(nl - ln)); one[nl - ln] = 0; ln = nl + 1;
      parse_json_call(one, &co);
      if (i == 3 || i == 4 || i == 5) want_code = S5_DUPLICATE;
      else if (i == 6) want_code = S5_BAD_INPUT;
      else if (i == 36) want_code = S5_FULL;
      assert(co.code == want_code);
      if (i == 0) assert(s4_read32(co.payload) == 0);
      if (i == 1) assert(s4_read32(co.payload) == 2);
      if (i == 2) assert(s4_read32(co.payload) == 3);
      if (i == 35) assert(s4_read32(co.payload) == 32);
      ++checked_ops;
    }
    assert(*ln == 0);
    proc_free(&rn); proc_free(&rd); free(batch);

    /* Isolated rollback counterexample: a fresh process loses volatile RAM draw pool
       and accepts strm[0] again (proving volatile Wasm RAM alone does NOT stop rollback!). */
    in[0] = 1; in[1] = 0;
    s4_u32(wit, 32); memcpy(wit + 4, strm[0], 32); wit[36] = 0;
    exec_proto(fresh_ch, "chain.mjs", "chain.wasm", &man_ch, T1_OP_DRAW_TRIAL, 0, 0, in, 2, wit, 37, 1, 1, &co);
    assert(co.code == S5_OK && s4_read32(co.payload) == 1);
  }

  /* Clean up temporary files/dirs */
  {
    char p[256];
    static const char *rf[] = {"ch1.mjs","ch2.mjs","ch1.wasm","ch2.wasm","off1.mjs","off2.mjs","off1.wasm","off2.wasm","f161.mjs","f162.mjs","f161.wasm","f162.wasm"};
    for (i = 0; i < sizeof rf / sizeof *rf; ++i) { snprintf(p, sizeof p, "%s/%s", tmp_root, rf[i]); (void)unlink(p); }
    snprintf(p, sizeof p, "%s/chain.mjs", fresh_ch); (void)unlink(p);
    snprintf(p, sizeof p, "%s/chain.wasm", fresh_ch); (void)unlink(p);
    snprintf(p, sizeof p, "%s/offline.mjs", fresh_off); (void)unlink(p);
    snprintf(p, sizeof p, "%s/offline.wasm", fresh_off); (void)unlink(p);
    snprintf(p, sizeof p, "%s/full16.mjs", fresh_16); (void)unlink(p);
    snprintf(p, sizeof p, "%s/full16.wasm", fresh_16); (void)unlink(p);
    (void)rmdir(fresh_ch); (void)rmdir(fresh_off); (void)rmdir(fresh_16); (void)rmdir(tmp_root);
  }

  printf("S6 T1 protocol: %u checked ops, %u WASI matches, %u t1-verify passes, %u tamper refusals, %u secret scans, peak %u perms / %u steps, %u subprocesses, 0 failures\n",
         checked_ops, checked_wasi, checked_verify, checked_tampers, checked_leaks, peak_perms, peak_steps, s6_proc_calls);
  return 0;
}
