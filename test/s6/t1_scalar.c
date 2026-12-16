#include "runner.h"
#include "t1/t1.h"
#include "base/field.h"
#include "base/merkle.h"

/* Boundary 2 differential test:
   1. Deterministic T1 .mjs and WASI .wasm emission, wasm-validate + t1_wasm_audit.
   2. Uncovered entry and manifest refusals BEFORE emission (no file written).
   3. Dynamic post-compilation scalar execution in fresh empty dirs (Node, Deno,
      Wasmtime WASI) compared against langc eval and C99 t1_run_digest.
   4. Host boundary refusals (pre-narrowing, framing, oversize, SIGKILL interrupt)
      separated cleanly from completed Wasm executions and typed Wasm refusals.
   5. Full base crypto (289 field pairs, 513 MESSAGE lengths, 109 Merkle shapes /
      694 paths, multi-block H_CALL) via NAME.mjs and WASI against C99. */

static char tmp_root[128];
static unsigned checked_scalar, checked_host_refusals, checked_wasi, checked_base;

static void rm_path(const char *p) { (void)unlink(p); }

static void verify_run_digest_json(const T1Manifest *manif, uint32_t op,
                                   const uint8_t *in_bytes, size_t in_len,
                                   uint32_t caller, uint32_t height,
                                   uint32_t want_code, const char *line,
                                   uint8_t *payload_out, size_t *payload_len) {
  T1RunEvidence ev;
  S4Digest want_in, want_out, want_run;
  char got_run[80], got_man[80], got_pay[16384], hex_run[65], hex_man[65];
  uint32_t code = 999, perms = 0, steps = 0;
  uint8_t pay[8192];
  size_t plen = 0;

  assert(json_u32(line, "code", &code) && code == want_code);
  assert(json_u32(line, "perms", &perms));
  assert(json_u32(line, "steps", &steps));
  assert(json_str(line, "run", got_run, sizeof got_run));
  assert(json_str(line, "manifest", got_man, sizeof got_man));
  hex_encode(manif->digest.b, 32, hex_man);
  assert(strcmp(got_man, hex_man) == 0);

  if (json_str(line, "payload", got_pay, sizeof got_pay)) {
    assert(hex_decode(got_pay, pay, sizeof pay, &plen));
  } else {
    char val_str[32];
    if (json_str(line, "value", val_str, sizeof val_str)) {
      uint64_t v = strtoull(val_str, NULL, 10);
      gold_encode(pay, v);
      plen = 8;
    }
  }
  assert(t1_call_digest((Slice){in_bytes, in_len}, &want_in));
  assert(t1_call_digest((Slice){pay, plen}, &want_out));
  memset(&ev, 0, sizeof ev);
  ev.manifest = manif->digest;
  ev.entry = op;
  ev.input_digest = want_in;
  ev.caller = caller;
  ev.height = height;
  ev.code = code;
  ev.output_digest = want_out;
  ev.perms = perms;
  ev.steps = steps;
  assert(t1_run_digest(&ev, &want_run));
  hex_encode(want_run.b, 32, hex_run);
  assert(strcmp(got_run, hex_run) == 0);
  if (payload_out && payload_len) {
    if (plen) memcpy(payload_out, pay, plen);
    *payload_len = plen;
  }
}

static void check_wasi_matches(const char *wasi_dir, const char *wasi_file,
                               const T1Manifest *manif, uint32_t op,
                               const uint8_t *in_bytes, size_t in_len,
                               const uint8_t *wit_bytes, size_t wit_len,
                               uint32_t caller, uint32_t height,
                               int want_exit, const char *node_line) {
  static uint8_t req[20 + T1_INPUT_CAP + 8192];
  size_t rlen = wasi_pack_req(op, caller, height, in_bytes, in_len, wit_bytes, wit_len, req, sizeof req);
  ProcRes r;
  char hex_run[65], got_run[80], got_pay[16384], wasi_pay[16384];
  uint32_t wcode, wperms, wsteps, wplen, jcode = 999, jperms = 0, jsteps = 0;

  run_proc(wasi_dir, req, rlen, (char *const[]){"wasmtime", "run", (char *)wasi_file, NULL}, &r);
  assert(r.exited && r.exit_code == want_exit);
  assert(r.err_len == 0);
  assert(r.out_len >= T1_REPLY_HDR);
  wcode  = s4_read32(r.out + 0);
  wperms = s4_read32(r.out + 16);
  wsteps = s4_read32(r.out + 20);
  wplen  = s4_read32(r.out + 216);
  assert(T1_REPLY_HDR + wplen == r.out_len);
  assert(json_u32(node_line, "code", &jcode) && jcode == wcode);
  assert(json_u32(node_line, "perms", &jperms) && jperms == wperms);
  assert(json_u32(node_line, "steps", &jsteps) && jsteps == wsteps);
  hex_encode(r.out + 152, 32, hex_run);
  assert(json_str(node_line, "run", got_run, sizeof got_run) && strcmp(got_run, hex_run) == 0);
  if (json_str(node_line, "payload", got_pay, sizeof got_pay)) {
    assert(wplen * 2 < sizeof wasi_pay);
    hex_encode(r.out + T1_REPLY_HDR, wplen, wasi_pay);
    assert(strcmp(got_pay, wasi_pay) == 0);
  } else if (wcode == 0 && wplen == 8) {
    char vstr[32], want_v[32];
    uint64_t wv = 0;
    unsigned k;
    for (k = 0; k < 8; ++k) wv = (wv << 8) | r.out[T1_REPLY_HDR + k];
    snprintf(want_v, sizeof want_v, "%llu", (unsigned long long)wv);
    assert(json_str(node_line, "value", vstr, sizeof vstr) && strcmp(vstr, want_v) == 0);
  }
  (void)manif;
  proc_free(&r);
  ++checked_wasi;
}

static void build_and_audit(const char *prog, const char *manif_name,
                            const char *mjs_a, const char *mjs_b,
                            const char *wasi_a, const char *wasi_b,
                            const char *fresh_dir, const char *mjs_name,
                            const char *wasi_name, T1Manifest *out_manif) {
  ProcRes r1, r2, rv;
  char mjs_dst[256], wasi_dst[256], emb_path[256];
  static uint8_t wasm_buf[512 * 1024];
  size_t wasm_len;
  WasmAudit audit;
  char mhex[T1_MANIFEST_BYTES * 2 + 8];
  uint8_t mb[T1_MANIFEST_BYTES];
  size_t mlen = 0;

  if (manif_name) {
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--manifest", (char *)manif_name, "-o", (char *)mjs_a, NULL}, &r1);
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--manifest", (char *)manif_name, "-o", (char *)mjs_b, NULL}, &r2);
  } else {
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "-o", (char *)mjs_a, NULL}, &r1);
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "-o", (char *)mjs_b, NULL}, &r2);
  }
  assert(r1.exited && r1.exit_code == 0 && r2.exited && r2.exit_code == 0);
  assert(files_equal(mjs_a, mjs_b));
  proc_free(&r1); proc_free(&r2);

  if (manif_name) {
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--wasi", "--manifest", (char *)manif_name, "-o", (char *)wasi_a, NULL}, &r1);
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--wasi", "--manifest", (char *)manif_name, "-o", (char *)wasi_b, NULL}, &r2);
  } else {
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--wasi", "-o", (char *)wasi_a, NULL}, &r1);
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", (char *)prog, "--wasi", "-o", (char *)wasi_b, NULL}, &r2);
  }
  assert(r1.exited && r1.exit_code == 0 && r2.exited && r2.exit_code == 0);
  assert(files_equal(wasi_a, wasi_b));
  proc_free(&r1); proc_free(&r2);

  /* Validate WASI binary with wasm-validate and independent t1_wasm_audit. */
  run_proc(NULL, NULL, 0, (char *const[]){"wasm-validate", (char *)wasi_a, NULL}, &rv);
  assert(rv.exited && rv.exit_code == 0);
  proc_free(&rv);
  {
    size_t wl = 0;
    uint8_t *wb = read_whole_file(wasi_a, &wl);
    assert(t1_wasm_audit(wb, wl, 1, &audit));
    assert(audit.unreachables == 0 && audit.mem_grows == 0 && audit.indirect_calls == 0);
    assert(audit.acyclic == 1 && audit.min_pages == 2 && audit.max_pages == 2);
    free(wb);
  }

  /* Move ONLY mjs_name and wasi_name into fresh_dir (no siblings, no repo). */
  snprintf(mjs_dst, sizeof mjs_dst, "%s/%s", fresh_dir, mjs_name);
  snprintf(wasi_dst, sizeof wasi_dst, "%s/%s", fresh_dir, wasi_name);
  copy_file(mjs_a, mjs_dst);
  copy_file(wasi_a, wasi_dst);

  /* Check Node == Deno on manifest and wasm-b64, then validate embedded Wasm. */
  run_proc(fresh_dir, NULL, 0, (char *const[]){"node", (char *)mjs_name, "manifest", NULL}, &r1);
  run_proc(fresh_dir, NULL, 0, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", (char *)mjs_name, "manifest", NULL}, &r2);
  assert(r1.exited && r1.exit_code == 0 && r1.err_len == 0);
  assert(r2.exited && r2.exit_code == 0 && r2.err_len == 0);
  assert(r1.out_len == r2.out_len && memcmp(r1.out, r2.out, r1.out_len) == 0);
  assert(json_str((const char *)r1.out, "manifest_hex", mhex, sizeof mhex));
  assert(hex_decode(mhex, mb, sizeof mb, &mlen) && mlen == T1_MANIFEST_BYTES);
  assert(t1_manifest_read((Slice){mb, mlen}, out_manif));
  proc_free(&r1); proc_free(&r2);

  /* Also verify langc manifest agrees on manifest_digest. */
  if (manif_name)
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "manifest", (char *)prog, "--manifest", (char *)manif_name, NULL}, &r1);
  else
    run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "manifest", (char *)prog, NULL}, &r1);
  assert(r1.exited && r1.exit_code == 0);
  {
    char d1[80], d2[65];
    assert(json_str((const char *)r1.out, "manifest_digest", d1, sizeof d1));
    hex_encode(out_manif->digest.b, 32, d2);
    assert(strcmp(d1, d2) == 0);
  }
  proc_free(&r1);

  run_proc(fresh_dir, NULL, 0, (char *const[]){"node", (char *)mjs_name, "wasm-b64", NULL}, &r1);
  run_proc(fresh_dir, NULL, 0, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", (char *)mjs_name, "wasm-b64", NULL}, &r2);
  assert(r1.exited && r1.exit_code == 0 && r2.exited && r2.exit_code == 0);
  assert(r1.out_len == r2.out_len && memcmp(r1.out, r2.out, r1.out_len) == 0);
  wasm_len = b64_decode((const char *)r1.out, r1.out_len, wasm_buf, sizeof wasm_buf);
  assert(t1_wasm_audit(wasm_buf, wasm_len, 1, &audit));
  assert(audit.unreachables == 0 && audit.mem_grows == 0 && audit.indirect_calls == 0);
  assert(audit.acyclic == 1 && audit.min_pages == 2 && audit.max_pages == 2);
  snprintf(emb_path, sizeof emb_path, "%s/embedded.wasm", tmp_root);
  write_whole_file(emb_path, wasm_buf, wasm_len);
  run_proc(NULL, NULL, 0, (char *const[]){"wasm-validate", emb_path, NULL}, &rv);
  assert(rv.exited && rv.exit_code == 0);
  rm_path(emb_path);
  proc_free(&r1); proc_free(&r2); proc_free(&rv);
}

static void check_uncovered_refusals(void) {
  char out_p[256], tiny_lang[256];
  ProcRes r;
  snprintf(out_p, sizeof out_p, "%s/refused.mjs", tmp_root);
  rm_path(out_p);

  /* targetT2 manifest refused before T1 emission */
  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", "test/s6/manifest.lang", "--manifest", "t2Chain", "-o", out_p, NULL}, &r);
  assert(r.exited && r.exit_code == 1 && strstr((const char *)r.err, "MANIFEST_TARGET") && !file_exists(out_p));
  proc_free(&r);

  /* missing manifest name */
  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", "test/s6/manifest.lang", "--manifest", "noSuch", "-o", out_p, NULL}, &r);
  assert(r.exited && r.exit_code == 1 && strstr((const char *)r.err, "MANIFEST_MISSING") && !file_exists(out_p));
  proc_free(&r);

  /* wrong definition kind */
  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", "test/s6/manifest.lang", "--manifest", "halfSum", "-o", out_p, NULL}, &r);
  assert(r.exited && r.exit_code == 1 && strstr((const char *)r.err, "MANIFEST_FORM") && !file_exists(out_p));
  proc_free(&r);

  /* zero entries and no manifest */
  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", "test/s2/finite.lang", "-o", out_p, NULL}, &r);
  assert(r.exited && r.exit_code == 1 && strstr((const char *)r.err, "SAFETY_CODE") && !file_exists(out_p));
  proc_free(&r);

  /* unbounded entry refused by safety gate before emission */
  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", "examples/entries.lang", "-o", out_p, NULL}, &r);
  assert(r.exited && r.exit_code == 1 && strstr((const char *)r.err, "SAFETY_RANGE") && !file_exists(out_p));
  proc_free(&r);

  /* undersized manifest caps refused BEFORE emission */
  snprintf(tiny_lang, sizeof tiny_lang, "%s/tiny.lang", tmp_root);
  {
    const char *src =
      "def tag : Digest := hashBytes 20 (bytes 1 (octets 1))\n"
      "def s : Site := chainSite tag 11 12 4 2\n"
      "def smallIn : Manifest := publicManifest targetT1 s tag tag 3 2 tag 100 8192 131072 16000000 1024\n"
      "def smallMem : Manifest := publicManifest targetT1 s tag tag 3 2 tag 8192 8192 65536 16000000 1024\n"
      "def smallPerm : Manifest := publicManifest targetT1 s tag tag 3 2 tag 8192 8192 131072 16000000 16\n"
      "def smallOut : Manifest := publicManifest targetT1 s tag tag 3 2 tag 8192 200 131072 16000000 1024\n"
      "def id : Nat -> Nat := fun x => x\n";
    write_whole_file(tiny_lang, (const uint8_t *)src, strlen(src));
  }
  {
    static const char *bad_names[] = {"smallIn", "smallMem", "smallPerm", "smallOut"};
    size_t i;
    for (i = 0; i < 4; ++i) {
      run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", tiny_lang, "--manifest", (char *)bad_names[i], "-o", out_p, NULL}, &r);
      assert(r.exited && r.exit_code == 1 && strstr((const char *)r.err, "MANIFEST_BOUND") && !file_exists(out_p));
      proc_free(&r);
    }
  }
  rm_path(tiny_lang);

  /* contradictory CLI flags -> USAGE exit 2, no file written */
  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", "test/s6/manifest.lang", "--t1", "--wasi", "-o", out_p, NULL}, &r);
  assert(r.exited && r.exit_code == 2 && strstr((const char *)r.err, "USAGE") && !file_exists(out_p));
  proc_free(&r);
  run_proc(NULL, NULL, 0, (char *const[]){"build/langc", "build", "test/s6/manifest.lang", "--runtime", "--t1", "-o", out_p, NULL}, &r);
  assert(r.exited && r.exit_code == 2 && strstr((const char *)r.err, "USAGE") && !file_exists(out_p));
  proc_free(&r);
}

static void check_scalar_eval_all(const char *prog, const char *fresh_dir,
                                  const char *mjs_name, const char *wasi_name,
                                  const T1Manifest *manif, uint32_t entry_id,
                                  const char *entry, unsigned argc,
                                  const char *const *args, int expect_ok,
                                  uint32_t want_code, int check_eval_cli) {
  char *node_av[32], *deno_av[32], *eval_av[32];
  unsigned i;
  ProcRes rn, rd, re;
  uint8_t in_buf[6 + 8 * 17];
  size_t in_len = 6 + 8 * argc;

  s4_u32(in_buf, entry_id);
  in_buf[4] = 0;
  in_buf[5] = (uint8_t)argc;
  for (i = 0; i < argc; ++i) {
    uint64_t v = strtoull(args[i], NULL, 10);
    gold_encode(in_buf + 6 + 8 * i, v);
  }

  node_av[0] = "node"; node_av[1] = (char *)mjs_name; node_av[2] = "eval"; node_av[3] = (char *)entry;
  for (i = 0; i < argc; ++i) node_av[4 + i] = (char *)args[i];
  node_av[4 + argc] = NULL;

  deno_av[0] = "deno"; deno_av[1] = "run"; deno_av[2] = "--cached-only";
  deno_av[3] = "--no-config"; deno_av[4] = "--no-prompt";
  deno_av[5] = (char *)mjs_name; deno_av[6] = "eval"; deno_av[7] = (char *)entry;
  for (i = 0; i < argc; ++i) deno_av[8 + i] = (char *)args[i];
  deno_av[8 + argc] = NULL;

  run_proc(fresh_dir, NULL, 0, node_av, &rn);
  run_proc(fresh_dir, NULL, 0, deno_av, &rd);
  assert(rn.exited && rn.exit_code == (expect_ok ? 0 : 1) && rn.err_len == 0);
  assert(rd.exited && rd.exit_code == (expect_ok ? 0 : 1) && rd.err_len == 0);
  assert(rn.out_len == rd.out_len && memcmp(rn.out, rd.out, rn.out_len) == 0);
  verify_run_digest_json(manif, T1_OP_SCALAR, in_buf, in_len, 0, 0, want_code, (const char *)rn.out, NULL, NULL);

  if (check_eval_cli && expect_ok) {
    char vstr[32], estr[64];
    eval_av[0] = "build/langc"; eval_av[1] = "eval"; eval_av[2] = (char *)prog; eval_av[3] = (char *)entry;
    for (i = 0; i < argc; ++i) eval_av[4 + i] = (char *)args[i];
    eval_av[4 + argc] = NULL;
    run_proc(NULL, NULL, 0, eval_av, &re);
    assert(re.exited && re.exit_code == 0);
    assert(re.out_len > 1 && re.out_len < sizeof estr);
    memcpy(estr, re.out, re.out_len);
    estr[re.out_len] = 0;
    while (re.out_len && (estr[re.out_len - 1] == '\n' || estr[re.out_len - 1] == '\r'))
      estr[--re.out_len] = 0;
    assert(json_str((const char *)rn.out, "value", vstr, sizeof vstr));
    assert(strcmp(vstr, estr) == 0);
    proc_free(&re);
  }

  if (wasi_name) {
    check_wasi_matches(fresh_dir, wasi_name, manif, T1_OP_SCALAR, in_buf, in_len, NULL, 0, 0, 0,
                       expect_ok ? 0 : 1, (const char *)rn.out);
  }

  proc_free(&rn);
  proc_free(&rd);
  ++checked_scalar;
}

static void check_host_refusal(const char *fresh_dir, const char *mjs_name, char *const extra[], unsigned n) {
  char *nav[24], *dav[24];
  unsigned i;
  ProcRes rn, rd;
  nav[0] = "node"; nav[1] = (char *)mjs_name;
  for (i = 0; i < n; ++i) nav[2 + i] = extra[i];
  nav[2 + n] = NULL;

  dav[0] = "deno"; dav[1] = "run"; dav[2] = "--cached-only"; dav[3] = "--no-config";
  dav[4] = "--no-prompt"; dav[5] = (char *)mjs_name;
  for (i = 0; i < n; ++i) dav[6 + i] = extra[i];
  dav[6 + n] = NULL;

  run_proc(fresh_dir, NULL, 0, nav, &rn);
  run_proc(fresh_dir, NULL, 0, dav, &rd);
  assert(rn.exited && rn.exit_code == 2 && rn.out_len == 0 && strstr((const char *)rn.err, "HOST_ERROR"));
  assert(rd.exited && rd.exit_code == 2 && rd.out_len == 0 && strstr((const char *)rd.err, "HOST_ERROR"));
  proc_free(&rn); proc_free(&rd);
  ++checked_host_refusals;
}

static void check_interruption(const char *fresh_dir, const char *mjs_name) {
  int in_p[2], out_p[2], st = 0;
  pid_t pid, ended;
  uint8_t buf[64];
  ssize_t n;
  assert(pipe(in_p) == 0 && pipe(out_p) == 0);
  pid = fork();
  assert(pid >= 0);
  if (!pid) {
    close(in_p[1]); close(out_p[0]);
    if (chdir(fresh_dir) != 0) _exit(125);
    if (dup2(in_p[0], 0) < 0 || dup2(out_p[1], 1) < 0) _exit(126);
    close(in_p[0]); close(out_p[1]);
    execlp("node", "node", mjs_name, "batch", (char *)NULL);
    _exit(127);
  }
  close(in_p[0]); close(out_p[1]);
  /* Hold stdin open, interrupt child with SIGKILL before any input completes. */
  assert(kill(pid, SIGKILL) == 0);
  do { ended = waitpid(pid, &st, 0); } while (ended < 0 && errno == EINTR);
  assert(ended == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
  n = read(out_p[0], buf, sizeof buf);
  assert(n == 0); /* ZERO output and NO completed RUN certificate on host interruption! */
  close(in_p[1]); close(out_p[0]);
  ++checked_host_refusals;
}

static void check_wasi_framing_refusals(const char *fresh_dir, const char *wasi_name,
                                        const T1Manifest *manif) {
  ProcRes r;
  uint8_t buf[32];
  /* Empty stdin -> exit 2, 0 stdout bytes */
  run_proc(fresh_dir, NULL, 0, (char *const[]){"wasmtime", "run", (char *)wasi_name, NULL}, &r);
  assert(r.exited && r.exit_code == 2 && r.out_len == 0);
  proc_free(&r);
  /* Truncated 19-byte header -> exit 2 */
  memset(buf, 0, sizeof buf);
  run_proc(fresh_dir, buf, 19, (char *const[]){"wasmtime", "run", (char *)wasi_name, NULL}, &r);
  assert(r.exited && r.exit_code == 2 && r.out_len == 0);
  proc_free(&r);
  /* Truncated payload (in_len=4, 3 bytes supplied) -> exit 2 */
  wasi_pack_req(1, 0, 0, (const uint8_t *)"abc", 3, NULL, 0, buf, sizeof buf);
  s4_u32(buf + 12, 4);
  run_proc(fresh_dir, buf, 23, (char *const[]){"wasmtime", "run", (char *)wasi_name, NULL}, &r);
  assert(r.exited && r.exit_code == 2 && r.out_len == 0);
  proc_free(&r);
  /* Trailing byte after payload -> exit 2 */
  wasi_pack_req(1, 0, 0, (const uint8_t *)"abc", 3, NULL, 0, buf, sizeof buf);
  buf[23] = 0x99;
  run_proc(fresh_dir, buf, 24, (char *const[]){"wasmtime", "run", (char *)wasi_name, NULL}, &r);
  assert(r.exited && r.exit_code == 2 && r.out_len == 0);
  proc_free(&r);
  /* Oversize in_len > manifest->input_cap -> exit 2 */
  wasi_pack_req(1, 0, 0, NULL, 0, NULL, 0, buf, sizeof buf);
  s4_u32(buf + 12, manif->input_cap + 1u);
  run_proc(fresh_dir, buf, 20, (char *const[]){"wasmtime", "run", (char *)wasi_name, NULL}, &r);
  assert(r.exited && r.exit_code == 2 && r.out_len == 0);
  proc_free(&r);
  /* Oversize wit_len > 8192 -> exit 2 */
  wasi_pack_req(1, 0, 0, NULL, 0, NULL, 0, buf, sizeof buf);
  s4_u32(buf + 16, 8193u);
  run_proc(fresh_dir, buf, 20, (char *const[]){"wasmtime", "run", (char *)wasi_name, NULL}, &r);
  assert(r.exited && r.exit_code == 2 && r.out_len == 0);
  proc_free(&r);
  checked_host_refusals += 6;
}

static void check_base_crypto_batch(const char *fresh_dir, const char *mjs_name,
                                    const char *wasi_name, const T1Manifest *manif) {
  static const uint64_t edges[17] = {
    0ULL, 1ULL, 2ULL, 7ULL, 0xffffffffULL, 0x100000000ULL,
    0x7fffffff00000000ULL, 0x7fffffff80000000ULL,
    0xfffffffeffffffffULL, 0xffffffff00000000ULL,
    GOLD_P - 3ULL, GOLD_P - 2ULL, GOLD_P - 1ULL,
    GOLD_P, GOLD_P + 1ULL, 0xfffffffffffffffeULL, 0xffffffffffffffffULL
  };
  static const unsigned purps[4] = {H_KEY, H_CHECKPOINT, H_STATE, H_FRI};
  uint8_t *batch = NULL;
  size_t blen = 0, bcap = 0;
  ProcRes rn, rd;
  const char *ln, *ld;
  size_t i, j, len, p_idx;
  uint8_t in[1024], wit[32];
  char line[4096], hhex[2048], whex[80];

  /* 1. All 289 field pairs (add, sub, mul) + 17 inv + 17 decode */
  for (i = 0; i < 17; ++i) {
    for (j = 0; j < 17; ++j) {
      unsigned sub;
      for (sub = 0; sub < 3; ++sub) {
        in[0] = (uint8_t)sub;
        gold_encode(in + 1, edges[i]);
        gold_encode(in + 9, edges[j]);
        hex_encode(in, 17, hhex);
        snprintf(line, sizeof line, "call 2 %s\n", hhex);
        buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
      }
    }
    in[0] = 3; gold_encode(in + 1, edges[i]); hex_encode(in, 9, hhex);
    snprintf(line, sizeof line, "call 2 %s\n", hhex);
    buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
    in[0] = 4; gold_encode(in + 1, edges[i]); hex_encode(in, 9, hhex);
    snprintf(line, sizeof line, "call 2 %s\n", hhex);
    buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
  }
  /* 2. All 513 MESSAGE lengths (0..512) + H_CHANNEL + H_KEY (via --witness) + bad hash */
  for (len = 0; len <= 512; ++len) {
    in[0] = H_MESSAGE;
    for (i = 0; i < len; ++i) in[1 + i] = (uint8_t)((len * 13 + i * 7 + 5) & 255u);
    hex_encode(in, 1 + len, hhex);
    snprintf(line, sizeof line, "call 3 %s\n", hhex);
    buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
  }
  in[0] = H_CHANNEL; memcpy(in + 1, "signet-s6-t1", 12); hex_encode(in, 13, hhex);
  snprintf(line, sizeof line, "call 3 %s\n", hhex);
  buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));

  in[0] = H_KEY;
  for (i = 0; i < 32; ++i) wit[i] = (uint8_t)(0x40 + i);
  hex_encode(in, 1, hhex); hex_encode(wit, 32, whex);
  snprintf(line, sizeof line, "call 3 %s --witness %s\n", hhex, whex);
  buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));

  /* Oversize 513-byte MESSAGE -> BadInput */
  in[0] = H_MESSAGE; memset(in + 1, 0xaa, 513); hex_encode(in, 514, hhex);
  snprintf(line, sizeof line, "call 3 %s\n", hhex);
  buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));

  /* 3. All 109 Merkle shapes and 694 paths across H_KEY/H_CHECKPOINT/H_STATE/H_FRI */
  for (p_idx = 0; p_idx < 4; ++p_idx) {
    unsigned depth, k;
    for (depth = 0; depth <= 4; ++depth) {
      unsigned maxk = 1u << depth;
      for (k = 1; k <= maxk; ++k) {
        unsigned idx;
        S4Digest items[16];
        if (!s4_context((S4Tree){purps[p_idx], k, depth})) continue;
        for (idx = 0; idx < k; ++idx) {
          uint8_t seed[4] = {(uint8_t)p_idx, (uint8_t)depth, (uint8_t)k, (uint8_t)idx};
          assert(s4_hash(H_MESSAGE, 1, &(Slice){seed, 4}, &items[idx]) == REPLY_OK);
        }
        for (idx = 0; idx < k; ++idx) {
          in[0] = 0; in[1] = (uint8_t)purps[p_idx];
          s4_u32(in + 2, k); s4_u32(in + 6, depth); s4_u32(in + 10, idx);
          for (i = 0; i < k; ++i) memcpy(in + 14 + 32 * i, items[i].b, 32);
          hex_encode(in, 14 + 32 * k, hhex);
          snprintf(line, sizeof line, "call 4 %s\n", hhex);
          buf_append(&batch, &blen, &bcap, (const uint8_t *)line, strlen(line));
        }
      }
    }
  }

  /* Execute the entire base-crypto batch in Node AND Deno from fresh_dir! */
  run_proc(fresh_dir, batch, blen, (char *const[]){"node", (char *)mjs_name, "batch", NULL}, &rn);
  run_proc(fresh_dir, batch, blen, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", (char *)mjs_name, "batch", NULL}, &rd);
  assert(rn.exited && rn.exit_code == 0 && rn.err_len == 0);
  assert(rd.exited && rd.exit_code == 0 && rd.err_len == 0);
  assert(rn.out_len == rd.out_len && memcmp(rn.out, rd.out, rn.out_len) == 0);
  /* Verify secret witness bytes NEVER appear in batch stdout! */
  assert(strstr((const char *)rn.out, whex) == NULL);

  /* Verify EVERY SINGLE LINE against independent C99 reference! */
  ln = (const char *)rn.out;
  ld = (const char *)rd.out;
  (void)ld;

  for (i = 0; i < 17; ++i) {
    for (j = 0; j < 17; ++j) {
      unsigned sub;
      for (sub = 0; sub < 3; ++sub) {
        const char *nl = strchr(ln, '\n');
        char one[1024];
        uint8_t pay[64];
        size_t plen = 0;
        uint32_t want_code = (edges[i] < GOLD_P && edges[j] < GOLD_P) ? REPLY_OK : BAD_INPUT;
        assert(nl && (size_t)(nl - ln) < sizeof one);
        memcpy(one, ln, (size_t)(nl - ln)); one[nl - ln] = 0; ln = nl + 1;
        in[0] = (uint8_t)sub; gold_encode(in + 1, edges[i]); gold_encode(in + 9, edges[j]);
        verify_run_digest_json(manif, T1_OP_FIELD, in, 17, 0, 0, want_code, one, pay, &plen);
        if (want_code == REPLY_OK) {
          uint64_t want = sub == 0 ? gold_add(edges[i], edges[j])
                        : sub == 1 ? gold_sub(edges[i], edges[j])
                        : gold_mul(edges[i], edges[j]);
          uint8_t wb[8];
          gold_encode(wb, want);
          assert(plen == 8 && memcmp(pay, wb, 8) == 0);
        }
        if ((i == 0 || i == 12 || i == 13) && (j == 0 || j == 12) && sub == 2)
          check_wasi_matches(fresh_dir, wasi_name, manif, T1_OP_FIELD, in, 17, NULL, 0, 0, 0,
                             want_code == REPLY_OK ? 0 : 1, one);
        ++checked_base;
      }
    }
    /* inv */
    {
      const char *nl = strchr(ln, '\n');
      char one[1024];
      uint8_t pay[64];
      size_t plen = 0;
      GoldReply gr = edges[i] < GOLD_P ? gold_inv(edges[i]) : (GoldReply){BAD_INPUT, 0};
      assert(nl && (size_t)(nl - ln) < sizeof one);
      memcpy(one, ln, (size_t)(nl - ln)); one[nl - ln] = 0; ln = nl + 1;
      in[0] = 3; gold_encode(in + 1, edges[i]);
      verify_run_digest_json(manif, T1_OP_FIELD, in, 9, 0, 0, gr.code, one, pay, &plen);
      if (gr.code == REPLY_OK) {
        uint8_t wb[8]; gold_encode(wb, gr.value);
        assert(plen == 8 && memcmp(pay, wb, 8) == 0);
      }
      if (i == 0 || i == 3 || i == 12 || i == 13)
        check_wasi_matches(fresh_dir, wasi_name, manif, T1_OP_FIELD, in, 9, NULL, 0, 0, 0,
                           gr.code == REPLY_OK ? 0 : 1, one);
      ++checked_base;
    }
    /* decode */
    {
      const char *nl = strchr(ln, '\n');
      char one[1024];
      uint8_t pay[64];
      size_t plen = 0;
      uint32_t want_code = edges[i] < GOLD_P ? REPLY_OK : BAD_INPUT;
      assert(nl && (size_t)(nl - ln) < sizeof one);
      memcpy(one, ln, (size_t)(nl - ln)); one[nl - ln] = 0; ln = nl + 1;
      in[0] = 4; gold_encode(in + 1, edges[i]);
      verify_run_digest_json(manif, T1_OP_FIELD, in, 9, 0, 0, want_code, one, pay, &plen);
      if (want_code == REPLY_OK) {
        uint8_t wb[8]; gold_encode(wb, edges[i]);
        assert(plen == 8 && memcmp(pay, wb, 8) == 0);
      }
      ++checked_base;
    }
  }

  /* 513 MESSAGE lengths */
  for (len = 0; len <= 512; ++len) {
    const char *nl = strchr(ln, '\n');
    char one[1024];
    uint8_t pay[64];
    size_t plen = 0;
    S4Digest want;
    assert(nl && (size_t)(nl - ln) < sizeof one);
    memcpy(one, ln, (size_t)(nl - ln)); one[nl - ln] = 0; ln = nl + 1;
    in[0] = H_MESSAGE;
    for (i = 0; i < len; ++i) in[1 + i] = (uint8_t)((len * 13 + i * 7 + 5) & 255u);
    assert(s4_hash(H_MESSAGE, 1, &(Slice){in + 1, len}, &want) == REPLY_OK);
    verify_run_digest_json(manif, T1_OP_HASH_FRAME, in, 1 + len, 0, 0, REPLY_OK, one, pay, &plen);
    assert(plen == 32 && memcmp(pay, want.b, 32) == 0);
    if (len == 0 || len == 55 || len == 56 || len == 512)
      check_wasi_matches(fresh_dir, wasi_name, manif, T1_OP_HASH_FRAME, in, 1 + len, NULL, 0, 0, 0, 0, one);
    ++checked_base;
  }
  /* H_CHANNEL */
  {
    const char *nl = strchr(ln, '\n');
    char one[1024];
    uint8_t pay[64]; size_t plen = 0; S4Digest want;
    assert(nl && (size_t)(nl - ln) < sizeof one);
    memcpy(one, ln, (size_t)(nl - ln)); one[nl - ln] = 0; ln = nl + 1;
    in[0] = H_CHANNEL; memcpy(in + 1, "signet-s6-t1", 12);
    assert(s4_hash(H_CHANNEL, 1, &(Slice){in + 1, 12}, &want) == REPLY_OK);
    verify_run_digest_json(manif, T1_OP_HASH_FRAME, in, 13, 0, 0, REPLY_OK, one, pay, &plen);
    assert(plen == 32 && memcmp(pay, want.b, 32) == 0);
    ++checked_base;
  }
  /* H_KEY via --witness */
  {
    const char *nl = strchr(ln, '\n');
    char one[1024];
    uint8_t pay[64]; size_t plen = 0; S4Digest want;
    assert(nl && (size_t)(nl - ln) < sizeof one);
    memcpy(one, ln, (size_t)(nl - ln)); one[nl - ln] = 0; ln = nl + 1;
    in[0] = H_KEY;
    assert(s4_hash(H_KEY, 1, &(Slice){wit, 32}, &want) == REPLY_OK);
    verify_run_digest_json(manif, T1_OP_HASH_FRAME, in, 1, 0, 0, REPLY_OK, one, pay, &plen);
    assert(plen == 32 && memcmp(pay, want.b, 32) == 0);
    check_wasi_matches(fresh_dir, wasi_name, manif, T1_OP_HASH_FRAME, in, 1, wit, 32, 0, 0, 0, one);
    ++checked_base;
  }
  /* Oversize 513-byte MESSAGE -> BadInput */
  {
    const char *nl = strchr(ln, '\n');
    char one[1024];
    assert(nl && (size_t)(nl - ln) < sizeof one);
    memcpy(one, ln, (size_t)(nl - ln)); one[nl - ln] = 0; ln = nl + 1;
    in[0] = H_MESSAGE; memset(in + 1, 0xaa, 513);
    verify_run_digest_json(manif, T1_OP_HASH_FRAME, in, 514, 0, 0, BAD_INPUT, one, NULL, NULL);
    check_wasi_matches(fresh_dir, wasi_name, manif, T1_OP_HASH_FRAME, in, 514, NULL, 0, 0, 0, 1, one);
    ++checked_base;
  }
  /* All 109 Merkle shapes / 694 paths */
  for (p_idx = 0; p_idx < 4; ++p_idx) {
    unsigned depth, k;
    for (depth = 0; depth <= 4; ++depth) {
      unsigned maxk = 1u << depth;
      for (k = 1; k <= maxk; ++k) {
        unsigned idx;
        S4Digest items[16], root;
        S4Paths paths;
        S4Tree tr = {purps[p_idx], k, depth};
        if (!s4_context(tr)) continue;
        for (idx = 0; idx < k; ++idx) {
          uint8_t seed[4] = {(uint8_t)p_idx, (uint8_t)depth, (uint8_t)k, (uint8_t)idx};
          assert(s4_hash(H_MESSAGE, 1, &(Slice){seed, 4}, &items[idx]) == REPLY_OK);
        }
        assert(s4_all_paths(tr, items, k, &root, &paths) == REPLY_OK);
        for (idx = 0; idx < k; ++idx) {
          const char *nl = strchr(ln, '\n');
          char one[2048];
          uint8_t pay[512], pbytes[S4_PATH_CAP];
          size_t plen = 0;
          uint32_t wp_len, want_plen;
          assert(nl && (size_t)(nl - ln) < sizeof one);
          memcpy(one, ln, (size_t)(nl - ln)); one[nl - ln] = 0; ln = nl + 1;
          in[0] = 0; in[1] = (uint8_t)purps[p_idx];
          s4_u32(in + 2, k); s4_u32(in + 6, depth); s4_u32(in + 10, idx);
          for (i = 0; i < k; ++i) memcpy(in + 14 + 32 * i, items[i].b, 32);
          verify_run_digest_json(manif, T1_OP_MERKLE, in, 14 + 32 * k, 0, 0, REPLY_OK, one, pay, &plen);
          want_plen = s4_path_bytes(&paths.at[idx], pbytes, sizeof pbytes);
          wp_len = s4_read32(pay + 32);
          assert(plen == 37 + wp_len && wp_len == want_plen);
          assert(memcmp(pay, root.b, 32) == 0);
          assert(memcmp(pay + 36, pbytes, wp_len) == 0);
          assert(pay[36 + wp_len] == S4_YES);
          if (p_idx == 0 && depth == 4 && k == 16 && (idx == 0 || idx == 15))
            check_wasi_matches(fresh_dir, wasi_name, manif, T1_OP_MERKLE, in, 14 + 32 * k, NULL, 0, 0, 0, 0, one);
          ++checked_base;
        }
      }
    }
  }
  assert(*ln == 0);
  proc_free(&rn); proc_free(&rd);
  free(batch);

  /* 4. Merkle verify negative controls (malformed, wrong-context, ineligible, excluded) */
  {
    S4Digest items[3], root;
    S4Paths paths;
    S4Tree tr = {H_KEY, 3, 2};
    uint8_t vin[512], pbytes[S4_PATH_CAP];
    char vhex[1024];
    unsigned tc, pblen;
    for (i = 0; i < 3; ++i) {
      uint8_t s = (uint8_t)(0x80 + i);
      assert(s4_hash(H_MESSAGE, 1, &(Slice){&s, 1}, &items[i]) == REPLY_OK);
    }
    assert(s4_all_paths(tr, items, 3, &root, &paths) == REPLY_OK);
    pblen = s4_path_bytes(&paths.at[1], pbytes, sizeof pbytes);
    for (tc = 0; tc < 5; ++tc) {
      uint8_t pb[S4_PATH_CAP];
      S4Digest item = items[1];
      S4Tree qtr = tr;
      S4Check want;
      uint8_t pay[16]; size_t plen = 0;
      memcpy(pb, pbytes, pblen);
      if (tc == 1) item.b[31] ^= 1;           /* excluded */
      else if (tc == 2) qtr.purpose = H_STATE; /* wrong context */
      else if (tc == 3) s4_u32(pb + 24, 3);   /* ineligible index >= k */
      else if (tc == 4) pb[0] = 99;           /* malformed header */
      want = s4_verify_bytes(qtr, &root, &item, (Slice){pb, pblen});
      vin[0] = 1; vin[1] = (uint8_t)qtr.purpose;
      s4_u32(vin + 2, qtr.k); s4_u32(vin + 6, qtr.depth);
      memcpy(vin + 10, root.b, 32); memcpy(vin + 42, item.b, 32);
      memcpy(vin + 74, pb, pblen);
      hex_encode(vin, 74 + pblen, vhex);
      run_proc(fresh_dir, NULL, 0, (char *const[]){"node", (char *)mjs_name, "call", "4", vhex, NULL}, &rn);
      run_proc(fresh_dir, NULL, 0, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", (char *)mjs_name, "call", "4", vhex, NULL}, &rd);
      assert(rn.exited && rn.exit_code == 0 && rd.exited && rd.exit_code == 0);
      assert(rn.out_len == rd.out_len && memcmp(rn.out, rd.out, rn.out_len) == 0);
      verify_run_digest_json(manif, T1_OP_MERKLE, vin, 74 + pblen, 0, 0, REPLY_OK, (const char *)rn.out, pay, &plen);
      assert(plen == 1 && pay[0] == (uint8_t)want);
      check_wasi_matches(fresh_dir, wasi_name, manif, T1_OP_MERKLE, vin, 74 + pblen, NULL, 0, 0, 0, 0, (const char *)rn.out);
      proc_free(&rn); proc_free(&rd);
      ++checked_base;
    }
  }
}

static void test_wasm_audit_negatives(void) {
  WasmAudit a;
  /* 1. Out-of-order Section 2 after Section 3 (would overflow adj) */
  static const uint8_t sec2_after_sec3[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x02,0x07,0x01,0x01,'a',0x01,'b',0x00,0x00,
    0x05,0x04,0x01,0x01,0x02,0x02,
    0x0A,0x06,0x01,0x04,0x00,0x10,0x00,0x0B
  };
  /* 2. Missing Section 10 with func_count = 1 */
  static const uint8_t missing_code[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x05,0x04,0x01,0x01,0x02,0x02
  };
  /* 3. Disallowed Table Section 4 */
  static const uint8_t has_table[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x04,0x04,0x01,0x70,0x00,0x01,
    0x05,0x04,0x01,0x01,0x02,0x02,
    0x0A,0x04,0x01,0x02,0x00,0x0B
  };
  /* 4. Trapping float-to-int conversion (i64.const -1; f64.reinterpret_i64; i32.trunc_f64_u; drop) */
  static const uint8_t trap_trunc[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x05,0x04,0x01,0x01,0x02,0x02,
    0x0A,0x09,0x01,0x07,0x00,0x42,0x7F,0xBF,0xAB,0x1A,0x0B
  };
  /* 5. Multi-byte s33 blocktype desync hiding unreachable */
  static const uint8_t block_desync[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x05,0x04,0x01,0x01,0x02,0x02,
    0x0A,0x09,0x01,0x07,0x00,0x02,0x80,0x0C,0x00,0x0B,0x0B
  };
  /* 6. Signed i64.div_s must be refused even when allow_i64_div = 1 */
  static const uint8_t signed_i64_div[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x05,0x04,0x01,0x01,0x02,0x02,
    0x0A,0x0A,0x01,0x08,0x00,0x42,0x01,0x42,0x01,0x7F,0x1A,0x0B
  };
  /* 7. Unsigned i64.div_u outside scoped scalar range [1, 2) must be refused */
  static const uint8_t unscoped_i64_div[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x05,0x04,0x01,0x01,0x02,0x02,
    0x0A,0x0A,0x01,0x08,0x00,0x42,0x01,0x42,0x01,0x80,0x1A,0x0B
  };
  /* 8. Direct self-recursion cycle */
  static const uint8_t self_cycle[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x05,0x04,0x01,0x01,0x02,0x02,
    0x0A,0x06,0x01,0x04,0x00,0x10,0x00,0x0B
  };
  /* 9. Non-WASI import rejected */
  static const uint8_t bad_import[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x02,0x09,0x01,0x03,'e','n','v',0x01,'f',0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x05,0x04,0x01,0x01,0x02,0x02,
    0x0A,0x04,0x01,0x02,0x00,0x0B
  };
  /* 10. Non-canonical 5-byte u32 memory limit (0x100000002) */
  static const uint8_t bad_mem_leb[] = {
    0x00,0x61,0x73,0x6D,0x01,0x00,0x00,0x00,
    0x03,0x02,0x01,0x00,
    0x05,0x08,0x01,0x01,0x82,0x80,0x80,0x80,0x10,0x02,
    0x0A,0x04,0x01,0x02,0x00,0x0B
  };
  /* 11. Call chain depth 33 (> 32 limit) */
  {
    WMod m;
    uint8_t buf[4096];
    size_t n = 0;
    uint32_t t0, fns[33], i;
    wmod_init(&m, 2, 2);
    t0 = wmod_type(&m, 0, NULL, 0, NULL);
    for (i = 0; i < 33; ++i) fns[i] = wmod_decl(&m, t0, 0, 0);
    for (i = 0; i < 32; ++i) w_call(wmod_func(&m, fns[i]), fns[i + 1]);
    assert(wmod_emit(&m, buf, sizeof buf, &n));
    assert(!t1_wasm_audit(buf, n, 0, &a) && a.acyclic == 1 && a.max_depth == 33u);
    wmod_free(&m);
  }
  assert(!t1_wasm_audit(sec2_after_sec3, sizeof sec2_after_sec3, 0, &a));
  assert(!t1_wasm_audit(missing_code, sizeof missing_code, 0, &a));
  assert(!t1_wasm_audit(has_table, sizeof has_table, 0, &a));
  assert(!t1_wasm_audit(trap_trunc, sizeof trap_trunc, 0, &a));
  assert(!t1_wasm_audit(block_desync, sizeof block_desync, 0, &a));
  assert(!t1_wasm_audit(signed_i64_div, sizeof signed_i64_div, 1, &a));
  assert(!t1_wasm_audit_scoped(unscoped_i64_div, sizeof unscoped_i64_div, 0, 1u, 2u, &a));
  assert(t1_wasm_audit_scoped(unscoped_i64_div, sizeof unscoped_i64_div, 0, 0u, 1u, &a));
  assert(!t1_wasm_audit(self_cycle, sizeof self_cycle, 0, &a));
  assert(!t1_wasm_audit(bad_import, sizeof bad_import, 0, &a));
  assert(!t1_wasm_audit(bad_mem_leb, sizeof bad_mem_leb, 0, &a));
}

int main(void) {
  char fresh_m[128], fresh_w[128], fresh_d[128], fresh_l[128];
  char mjs_a[256], mjs_b[256], wasi_a[256], wasi_b[256];
  T1Manifest manif_m, manif_w, manif_d, manif_l;

  make_fresh_dir(tmp_root, "root");
  make_fresh_dir(fresh_m, "manif");
  make_fresh_dir(fresh_w, "word");
  make_fresh_dir(fresh_d, "div");
  make_fresh_dir(fresh_l, "lim");

  check_uncovered_refusals();

  snprintf(mjs_a, sizeof mjs_a, "%s/m1.mjs", tmp_root);
  snprintf(mjs_b, sizeof mjs_b, "%s/m2.mjs", tmp_root);
  snprintf(wasi_a, sizeof wasi_a, "%s/m1.wasm", tmp_root);
  snprintf(wasi_b, sizeof wasi_b, "%s/m2.wasm", tmp_root);
  build_and_audit("test/s6/manifest.lang", "t1Chain", mjs_a, mjs_b, wasi_a, wasi_b,
                  fresh_m, "manifest.mjs", "manifest.wasm", &manif_m);

  /* Dynamic post-compilation scalar cases on manifest.lang */
  {
    static const char *pairs[][2] = {
      {"0", "0"}, {"1", "1"}, {"38", "46"}, {"100", "200"},
      {"4294967295", "4294967295"}, {"4294967296", "4294967296"},
      {"9223372036854775807", "9223372036854775807"},
      {"9223372036854775808", "9223372036854775808"},
      {"18446744069414584320", "18446744069414584321"},
      {"18446744073709551615", "18446744073709551615"}
    };
    size_t i;
    for (i = 0; i < sizeof pairs / sizeof *pairs; ++i)
      check_scalar_eval_all("test/s6/manifest.lang", fresh_m, "manifest.mjs", "manifest.wasm",
                            &manif_m, 0, "halfSum", 2, pairs[i], 1, REPLY_OK, 1);
  }
  {
    static const char *f0[3] = {"0", "77", "99"};
    static const char *f1[3] = {"1", "77", "99"};
    static const char *f2[3] = {"2", "77", "99"};
    static const char *fm[3] = {"18446744073709551615", "77", "99"};
    check_scalar_eval_all("test/s6/manifest.lang", fresh_m, "manifest.mjs", "manifest.wasm", &manif_m, 1, "pickWord", 3, f0, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s6/manifest.lang", fresh_m, "manifest.mjs", "manifest.wasm", &manif_m, 1, "pickWord", 3, f1, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s6/manifest.lang", fresh_m, "manifest.mjs", "manifest.wasm", &manif_m, 1, "pickWord", 3, f2, 0, BAD_INPUT, 0);
    check_scalar_eval_all("test/s6/manifest.lang", fresh_m, "manifest.mjs", "manifest.wasm", &manif_m, 1, "pickWord", 3, fm, 0, BAD_INPUT, 0);
  }

  /* Check mode (Ok + BadProof) across Node, Deno, and WASI */
  {
    ProcRes rn, rd;
    uint8_t in[6 + 24];
    s4_u32(in, 0); in[4] = 1; in[5] = 2;
    gold_encode(in + 6, 100); gold_encode(in + 14, 200); gold_encode(in + 22, 150);
    run_proc(fresh_m, NULL, 0, (char *const[]){"node", "manifest.mjs", "check", "halfSum", "100", "200", "150", NULL}, &rn);
    run_proc(fresh_m, NULL, 0, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", "manifest.mjs", "check", "halfSum", "100", "200", "150", NULL}, &rd);
    assert(rn.exited && rn.exit_code == 0 && rd.exited && rd.exit_code == 0 && rn.out_len == rd.out_len && memcmp(rn.out, rd.out, rn.out_len) == 0);
    verify_run_digest_json(&manif_m, T1_OP_SCALAR, in, 30, 0, 0, REPLY_OK, (const char *)rn.out, NULL, NULL);
    check_wasi_matches(fresh_m, "manifest.wasm", &manif_m, T1_OP_SCALAR, in, 30, NULL, 0, 0, 0, 0, (const char *)rn.out);
    proc_free(&rn); proc_free(&rd);

    gold_encode(in + 22, 151);
    run_proc(fresh_m, NULL, 0, (char *const[]){"node", "manifest.mjs", "check", "halfSum", "100", "200", "151", NULL}, &rn);
    run_proc(fresh_m, NULL, 0, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", "manifest.mjs", "check", "halfSum", "100", "200", "151", NULL}, &rd);
    assert(rn.exited && rn.exit_code == 1 && rd.exited && rd.exit_code == 1 && rn.out_len == rd.out_len && memcmp(rn.out, rd.out, rn.out_len) == 0);
    verify_run_digest_json(&manif_m, T1_OP_SCALAR, in, 30, 0, 0, BAD_PROOF, (const char *)rn.out, NULL, NULL);
    check_wasi_matches(fresh_m, "manifest.wasm", &manif_m, T1_OP_SCALAR, in, 30, NULL, 0, 0, 0, 1, (const char *)rn.out);
    proc_free(&rn); proc_free(&rd);
    checked_scalar += 2;
  }

  /* Host pre-narrowing & CLI refusals (exit 2, HOST_ERROR, NO RUN) */
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"eval", "halfSum", "-1", "2"}, 4);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"eval", "halfSum", "18446744073709551616", "2"}, 4);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"eval", "halfSum", "00", "2"}, 4);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"eval", "halfSum", "01", "2"}, 4);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"eval", "halfSum", "1a", "2"}, 4);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"eval", "halfSum", "", "2"}, 4);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"eval", "halfSum", "1"}, 3);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"eval", "halfSum", "1", "2", "3"}, 5);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"eval", "missing", "1"}, 3);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"bogus"}, 1);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"call", "-1", ""}, 3);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"call", "4294967296", ""}, 3);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"call", "2", "abc"}, 3);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"call", "2", "AA"}, 3);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"call", "2", "zz"}, 3);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"call", "2", "", "--caller", "4294967296"}, 5);
  check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"call", "2", "", "--bogus", "1"}, 5);
  {
    /* Oversize input hex > manifest input_cap (8192 bytes -> 8193 bytes = 16386 hex chars) */
    char *big = malloc(8193 * 2 + 1);
    assert(big != NULL);
    memset(big, 'a', 8193 * 2); big[8193 * 2] = 0;
    check_host_refusal(fresh_m, "manifest.mjs", (char *const[]){"call", "1", big}, 3);
    free(big);
  }
  check_wasi_framing_refusals(fresh_m, "manifest.wasm", &manif_m);
  check_interruption(fresh_m, "manifest.mjs");

  /* Inside-Wasm malformed binary refusals + multi-block (>6190B) H_RUN check */
  {
    static const struct { uint32_t op; const char *hex; } bad_bin[] = {
      {0, ""}, {99, "00"}, {1, "0000000000"}, {1, "0000000000020000000000000000"},
      {1, "00000000020200000000000000000000000000000000"},
      {1, "000003e70000"}, {2, "09"}, {3, "63"}, {4, "0901000000010000000000000000"}
    };
    size_t i;
    for (i = 0; i < sizeof bad_bin / sizeof *bad_bin; ++i) {
      char op_s[16];
      uint8_t raw[64]; size_t rlen = 0;
      ProcRes rn, rd;
      snprintf(op_s, sizeof op_s, "%u", bad_bin[i].op);
      assert(hex_decode(bad_bin[i].hex, raw, sizeof raw, &rlen));
      run_proc(fresh_m, NULL, 0, (char *const[]){"node", "manifest.mjs", "call", op_s, (char *)bad_bin[i].hex, NULL}, &rn);
      run_proc(fresh_m, NULL, 0, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", "manifest.mjs", "call", op_s, (char *)bad_bin[i].hex, NULL}, &rd);
      assert(rn.exited && rn.exit_code == 1 && rd.exited && rd.exit_code == 1);
      assert(rn.out_len == rd.out_len && memcmp(rn.out, rd.out, rn.out_len) == 0);
      verify_run_digest_json(&manif_m, bad_bin[i].op, raw, rlen, 0, 0, BAD_INPUT, (const char *)rn.out, NULL, NULL);
      check_wasi_matches(fresh_m, "manifest.wasm", &manif_m, bad_bin[i].op, raw, rlen, NULL, 0, 0, 0, 1, (const char *)rn.out);
      proc_free(&rn); proc_free(&rd);
    }
    /* 7000-byte (> S5_CALL_MAX) public input -> multi-block t1_call_digest verified across Node/Deno/WASI/C99 */
    {
      uint8_t *raw = malloc(7000);
      char *hex = malloc(14001);
      ProcRes rn, rd;
      assert(raw && hex);
      for (i = 0; i < 7000; ++i) raw[i] = (uint8_t)((i * 31 + 7) & 255u);
      hex_encode(raw, 7000, hex);
      run_proc(fresh_m, NULL, 0, (char *const[]){"node", "manifest.mjs", "call", "1", hex, NULL}, &rn);
      run_proc(fresh_m, NULL, 0, (char *const[]){"deno", "run", "--cached-only", "--no-config", "--no-prompt", "manifest.mjs", "call", "1", hex, NULL}, &rd);
      assert(rn.exited && rn.exit_code == 1 && rd.exited && rd.exit_code == 1);
      assert(rn.out_len == rd.out_len && memcmp(rn.out, rd.out, rn.out_len) == 0);
      verify_run_digest_json(&manif_m, 1, raw, 7000, 0, 0, BAD_INPUT, (const char *)rn.out, NULL, NULL);
      check_wasi_matches(fresh_m, "manifest.wasm", &manif_m, 1, raw, 7000, NULL, 0, 0, 0, 1, (const char *)rn.out);
      proc_free(&rn); proc_free(&rd);
      free(raw); free(hex);
    }
  }

  /* Full base crypto batch via manifest.mjs (Node, Deno, WASI vs C99) */
  check_base_crypto_batch(fresh_m, "manifest.mjs", "manifest.wasm", &manif_m);

  /* Additional certified scalar programs: word.lang, divisor.lang, limits.lang (16 params) */
  snprintf(mjs_a, sizeof mjs_a, "%s/w1.mjs", tmp_root);
  snprintf(mjs_b, sizeof mjs_b, "%s/w2.mjs", tmp_root);
  snprintf(wasi_a, sizeof wasi_a, "%s/w1.wasm", tmp_root);
  snprintf(wasi_b, sizeof wasi_b, "%s/w2.wasm", tmp_root);
  build_and_audit("test/s2/word.lang", NULL, mjs_a, mjs_b, wasi_a, wasi_b, fresh_w, "word.mjs", "word.wasm", &manif_w);
  {
    static const char *a0[1] = {"18446744073709551615"};
    static const char *a1[1] = {"41"};
    static const char *a2[2] = {"123456789012345", "987654321098765"};
    static const char *a3[2] = {"123456789012345", "123456789012345"};
    check_scalar_eval_all("test/s2/word.lang", fresh_w, "word.mjs", "word.wasm", &manif_w, 0, "answer", 0, NULL, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s2/word.lang", fresh_w, "word.mjs", "word.wasm", &manif_w, 1, "full", 0, NULL, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s2/word.lang", fresh_w, "word.mjs", "word.wasm", &manif_w, 2, "keep", 1, a0, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s2/word.lang", fresh_w, "word.mjs", "word.wasm", &manif_w, 5, "smaller", 1, a1, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s2/word.lang", fresh_w, "word.mjs", "word.wasm", &manif_w, 6, "same", 2, a2, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s2/word.lang", fresh_w, "word.mjs", "word.wasm", &manif_w, 6, "same", 2, a3, 1, REPLY_OK, 1);
  }

  snprintf(mjs_a, sizeof mjs_a, "%s/d1.mjs", tmp_root);
  snprintf(mjs_b, sizeof mjs_b, "%s/d2.mjs", tmp_root);
  snprintf(wasi_a, sizeof wasi_a, "%s/d1.wasm", tmp_root);
  snprintf(wasi_b, sizeof wasi_b, "%s/d2.wasm", tmp_root);
  build_and_audit("test/s2/divisor.lang", NULL, mjs_a, mjs_b, wasi_a, wasi_b, fresh_d, "divisor.mjs", "divisor.wasm", &manif_d);
  {
    static const char *d0[2] = {"0", "128"};
    static const char *d1[2] = {"1", "18446744073709551615"};
    static const char *d2[1] = {"18446744073709551615"};
    check_scalar_eval_all("test/s2/divisor.lang", fresh_d, "divisor.mjs", "divisor.wasm", &manif_d, 1, "quotient", 2, d0, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s2/divisor.lang", fresh_d, "divisor.mjs", "divisor.wasm", &manif_d, 1, "quotient", 2, d1, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s2/divisor.lang", fresh_d, "divisor.mjs", "divisor.wasm", &manif_d, 3, "full", 1, d2, 1, REPLY_OK, 1);
  }

  snprintf(mjs_a, sizeof mjs_a, "%s/l1.mjs", tmp_root);
  snprintf(mjs_b, sizeof mjs_b, "%s/l2.mjs", tmp_root);
  snprintf(wasi_a, sizeof wasi_a, "%s/l1.wasm", tmp_root);
  snprintf(wasi_b, sizeof wasi_b, "%s/l2.wasm", tmp_root);
  build_and_audit("test/s2/limits.lang", NULL, mjs_a, mjs_b, wasi_a, wasi_b, fresh_l, "limits.mjs", "limits.wasm", &manif_l);
  {
    static const char *w16_a[16] = {
      "1","999","2","3","4","5","6","7","8","9","10","11","12","13","777","1"
    };
    static const char *w16_b[16] = {
      "0","999","2","3","4","5","6","7","8","9","10","11","12","13","777","0"
    };
    static const char *w16_bad[16] = {
      "1","999","2","3","4","5","6","7","8","9","10","11","12","13","777","2"
    };
    check_scalar_eval_all("test/s2/limits.lang", fresh_l, "limits.mjs", "limits.wasm", &manif_l, 0, "widest", 16, w16_a, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s2/limits.lang", fresh_l, "limits.mjs", "limits.wasm", &manif_l, 0, "widest", 16, w16_b, 1, REPLY_OK, 1);
    check_scalar_eval_all("test/s2/limits.lang", fresh_l, "limits.mjs", "limits.wasm", &manif_l, 0, "widest", 16, w16_bad, 0, BAD_INPUT, 0);
  }

  /* Clean up temporary directories */
  {
    char p[256];
    static const char *names_root[] = {"m1.mjs","m2.mjs","m1.wasm","m2.wasm","w1.mjs","w2.mjs","w1.wasm","w2.wasm","d1.mjs","d2.mjs","d1.wasm","d2.wasm","l1.mjs","l2.mjs","l1.wasm","l2.wasm"};
    size_t i;
    for (i = 0; i < sizeof names_root / sizeof *names_root; ++i) {
      snprintf(p, sizeof p, "%s/%s", tmp_root, names_root[i]); rm_path(p);
    }
    snprintf(p, sizeof p, "%s/manifest.mjs", fresh_m); rm_path(p);
    snprintf(p, sizeof p, "%s/manifest.wasm", fresh_m); rm_path(p);
    snprintf(p, sizeof p, "%s/word.mjs", fresh_w); rm_path(p);
    snprintf(p, sizeof p, "%s/word.wasm", fresh_w); rm_path(p);
    snprintf(p, sizeof p, "%s/divisor.mjs", fresh_d); rm_path(p);
    snprintf(p, sizeof p, "%s/divisor.wasm", fresh_d); rm_path(p);
    snprintf(p, sizeof p, "%s/limits.mjs", fresh_l); rm_path(p);
    snprintf(p, sizeof p, "%s/limits.wasm", fresh_l); rm_path(p);
    (void)rmdir(fresh_m); (void)rmdir(fresh_w); (void)rmdir(fresh_d); (void)rmdir(fresh_l);
    (void)rmdir(tmp_root);
  }

  test_wasm_audit_negatives();
  printf("S6 T1 scalar & base crypto: %u scalar cases, %u base crypto checks, %u host refusals, %u WASI comparisons, %u subprocesses, 0 failures\n",
         checked_scalar, checked_base, checked_host_refusals, checked_wasi, s6_proc_calls);
  return 0;
}
