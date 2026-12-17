#include "../s10/cases.h"
#include "mcp/json.h"
#include "samples.h"

typedef struct {
  char *fixture;
  const char *result;
  unsigned attempts, polls;
} Case;

static const Case dry[] = {
  {NULL, "READY", 0, 0}, {"shortfall", "SHORTFALL", 0, 0},
  {"wrong-chain", "CHAIN", 0, 0}, {"wrong-account", "ACCOUNT", 0, 0},
  {"stale-nonce", "NONCE", 0, 0}, {"nonzero", "VALUE", 0, 0},
  {"low-gas", "GAS", 0, 0}, {"high-gas", "GAS", 0, 0},
  {"zero-rate", "RATE", 0, 0}, {"overflow", "OVERFLOW", 0, 0},
  {"over-limit", "LIMIT", 0, 0}, {"no-quote", "NO_QUOTE", 0, 0},
  {"min-gas", "READY", 0, 0}, {"block-cap", "LIMIT", 0, 0},
  {"zero-balance", "SHORTFALL", 0, 0}
};

static const Case simulation[] = {
  {"shortfall", "SHORTFALL", 0, 0}, {"nonzero", "VALUE", 0, 0},
  {"no-final", "NO_FINAL", 0, 0}, {"final-chain", "CHAIN", 0, 0},
  {"final-account", "ACCOUNT", 0, 0}, {"final-nonce", "NONCE", 0, 0},
  {"final-value", "VALUE", 0, 0}, {"final-gas", "COST_CHANGED", 0, 0},
  {"final-rate", "COST_CHANGED", 0, 0}, {"final-balance", "SHORTFALL", 0, 0},
  {"success", "MATCH", 1, 1}, {"late", "MATCH", 1, 3},
  {"pending", "UNKNOWN", 1, 3}, {"missing", "UNKNOWN", 1, 3},
  {"unknown", "UNKNOWN", 1, 1}, {"revert", "REVERT", 1, 1},
  {"out-of-gas", "OUT_OF_GAS", 1, 1}, {"wrong-hash", "HASH", 1, 1},
  {"no-hash", "HASH", 1, 1}, {"receipt-chain", "RECEIPT_CHAIN", 1, 1},
  {"unmarked", "ORIGIN", 1, 1}, {"wrong-address", "ADDRESS", 1, 1},
  {"empty-runtime", "EMPTY_RUNTIME", 1, 1}, {"wrong-runtime", "RUNTIME", 1, 1},
  {"wrong-checkpoint", "STATE", 1, 1}, {"wrong-root", "STATE", 1, 1},
  {"extra-storage", "STATE", 1, 1},
  {"late-revert", "REVERT", 1, 3}, {"revert-then-success", "REVERT", 1, 1},
  {"final-limit", "LIMIT", 0, 0}
};

static FILE *transcript;
static unsigned reports;
static char *prefix;

static void raw(const Json *j, const char *field, const char *want) {
  const Json *v = json_member(j, field);
  assert(v && v->size == strlen(want) && !memcmp(v->raw, want, v->size));
}

static void number(const Json *j, const char *key, unsigned want) {
  char n[24];
  snprintf(n, sizeof n, "%u", want);
  raw(j, key, n);
}

static void hex(const Json *j, const char *key, size_t n) {
  const Json *v = json_member(j, key);
  assert(v && v->kind == JSON_STRING && v->len == n && !memcmp(v->text, "0x", 2));
  for (size_t i = 2; i < n; ++i)
    assert(v->text[i] && strchr("0123456789abcdef", v->text[i]));
}

static void check(const Sample *s, char *op, Case c) {
  JsonReader reader;
  const char *which = c.fixture ? c.fixture : "ready";
  unsigned gas = !strcmp(which, "min-gas") ? 5440008 : 5500000;
  int empty = !strcmp(which, "zero-balance");
  int ok = !strcmp(c.result, "READY") || !strcmp(c.result, "MATCH");
  Response r = run(!ok, op, s->name, c.fixture);
  const Json *j = json_parse(&reader, r.out.data, r.out.len);
  assert(j && !r.err.len && r.out.len && r.out.data[r.out.len - 1] == '\n');
  assert(!memchr(r.out.data, '\n', r.out.len - 1));
  assert(json_is(json_member(j, "schema"), "signet-plan-v1"));
  assert(json_is(json_member(j, "operation"), op));
  assert(json_is(json_member(j, "target"), s->name));
  assert(json_is(json_member(j, "scenario"), which));
  assert(json_is(json_member(j, "result"), c.result));
  raw(j, "ok", ok ? "true" : "false");
  raw(j, "synthetic", "true");
  raw(j, "signed", "false");
  raw(j, "broadcast", "false");
  raw(j, "retry", "false");
  number(j, "simulated_submissions", c.attempts);
  number(j, "polls", c.polls);
  raw(j, "final_check_passed", c.attempts ? "true" : "false");
  if (c.attempts) {
    hex(j, "synthetic_tx_hash", 66);
    assert(json_is(json_member(j, "synthetic_tx_hash"), s->reference));
  } else raw(j, "synthetic_tx_hash", "null");
  if (!c.attempts || !strcmp(which, "missing") || !strcmp(c.result, "HASH") ||
      !strcmp(c.result, "ORIGIN") || !strcmp(c.result, "RECEIPT_CHAIN")) {
    raw(j, "receipt_status", "null");
  } else {
    const char *status = !strcmp(c.result, "REVERT") ? "revert" :
                         !strcmp(c.result, "OUT_OF_GAS") ? "out-of-gas" :
                         !strcmp(c.result, "UNKNOWN") ? which : "success";
    assert(json_is(json_member(j, "receipt_status"), status));
  }
  if (!strcmp(c.result, "OVERFLOW") || !strcmp(c.result, "NO_QUOTE")) {
    assert(!json_member(j, "maximum_cost") && !json_member(j, "shortfall"));
  }
  if (ok || !strcmp(c.result, "SHORTFALL")) {
    assert(json_is(json_member(j, "profile"), "s9-v2-hybrid-p2-keccak"));
    assert(json_is(json_member(j, "account"), s->account));
    number(j, "chain_id", s->chain);
    number(j, "nonce", s->nonce);
    number(j, "value", 0);
    number(j, "creation_bound", 5440008);
    number(j, "gas", gas);
    number(j, "fee_per_gas", s->rate);
    number(j, "fee_limit", s->limit);
    number(j, "maximum_cost", gas * s->rate);
    number(j, "balance", ok ? s->balance : empty ? 0 : gas * s->rate - 1);
    number(j, "shortfall", ok ? 0 : empty ? gas * s->rate : 1);
    number(j, "initial_counts", 0);
    hex(j, "expected_address", 42);
    assert(json_is(json_member(j, "expected_address"), s->address));
    hex(j, "code_identity", 66);
    hex(j, "initial_checkpoint", 66);
    hex(j, "initial_state_root", 66);
    hex(j, "manifest_digest", 66);
    hex(j, "bundle_keccak256", 66);
    hex(j, "runtime_keccak256", 66);
  }
  assert(fwrite(r.out.data, 1, r.out.len, transcript) == r.out.len);
  ++reports;
  release(r);
}

static void usage(Response r) {
  assert(!r.out.len && r.err.len && strstr(r.err.data, "dry-run"));
  release(r);
}

/* Change generated test files only. A success after restoration must use
   the complete original bytes. The other target remains well formed. */
/* A receipt is optional for a plan. Local execution evidence is required
   even if a matching synthetic receipt is already available. */
static void preflight(const Sample *s, const Sample *other) {
  static const char *const fields[] = {
    "\"code\": \"0x", "0000000000000001\": \"", "0000000000000002\": \""
  };
  char path[100], peer[100];
  Bytes10 image, alt;
  unsigned i;
  snprintf(path, sizeof path, "%s-%s.preflight", prefix, s->name);
  image = load_file(path);
  assert(!remove(path));
  check(s, "dry-run", (Case){NULL, "NO_OBSERVATION", 0, 0});
  check(s, "simulate", (Case){"success", "NO_OBSERVATION", 0, 0});
  snprintf(peer, sizeof peer, "%s-%s.empty", prefix, s->name);
  alt = load_file(peer);
  write_file(path, alt.data, alt.len);
  free(alt.data);
  check(s, "dry-run", (Case){NULL, "EMPTY_RUNTIME", 0, 0});
  check(s, "simulate", (Case){"success", "EMPTY_RUNTIME", 0, 0});
  snprintf(peer, sizeof peer, "%s-%s.evm", prefix, other->name);
  alt = load_file(peer);
  write_file(path, alt.data, alt.len);
  free(alt.data);
  check(s, "dry-run", (Case){NULL, "ADDRESS", 0, 0});
  write_file(path, image.data, image.len / 2);
  check(s, "dry-run", (Case){NULL, "NO_OBSERVATION", 0, 0});
  for (i = 0; i < sizeof fields / sizeof *fields; ++i) {
    char *p = strstr(image.data, fields[i]);
    char orig;
    assert(p);
    p += strlen(fields[i]);
    orig = *p;
    *p = orig == '0' ? '1' : '0';
    write_file(path, image.data, image.len);
    check(s, "dry-run", (Case){NULL, i ? "STATE" : "RUNTIME", 0, 0});
    *p = orig;
  }
  {
    const char *end = strstr(image.data, "\"storage\": {");
    const char slot[] = "\"0x0000000000000000000000000000000000000000000000000000000000000000\": \"01\",";
    FILE *out = fopen(path, "wb");
    size_t n;
    assert(out && end);
    n = (size_t)(strchr(end, '{') + 1 - image.data);
    assert(fwrite(image.data, 1, n, out) == n && fputs(slot, out) >= 0);
    assert(fwrite(image.data + n, 1, image.len - n, out) == image.len - n);
    assert(!fclose(out));
    check(s, "dry-run", (Case){NULL, "STATE", 0, 0});
  }
  write_file(path, image.data, image.len);
  free(image.data);
  check(s, "dry-run", dry[0]);
}

static void evidence(const Sample *s, const Sample *other) {
  static const char *fields[] = {
    "signet-t2-v2", "s9-v2-hybrid-p2-keccak", "s9_v2_stark_fri_hybrid",
    "\"verifier\": \"", "\"code_identity\": \"", "\"initial_checkpoint\": \"",
    "\"initial_state_root\": \"", "\"creation_bytecode\": \"0x",
    "\"runtime_bytecode\": \"0x", "\"creation_gas\": ", "\"sstores\":",
    "\"zero_value_host_precondition\": "
  };
  char path[100], peer[100];
  Bytes10 image, alt;
  unsigned i;
  Case bad = {NULL, "BUNDLE", 0, 0};
  Case missing = {"success", "NO_OBSERVATION", 1, 1};
  preflight(s, other);
  snprintf(path, sizeof path, "%s-%s.json", prefix, s->name);
  snprintf(peer, sizeof peer, "%s-%s.json", prefix, other->name);
  image = load_file(path);
  alt = load_file(peer);
  assert(!remove(path));
  check(s, "dry-run", bad);
  write_file(path, alt.data, alt.len);
  check(s, "simulate", (Case){"success", "BUNDLE", 0, 0});
  write_file(path, image.data, image.len - 1);
  check(s, "dry-run", bad);
  write_file(path, image.data, image.len + 1);
  check(s, "dry-run", bad);
  for (i = 0; i < 2; ++i) {
    Bytes10 control;
    snprintf(peer, sizeof peer, "%s-%s.json", prefix, i ? "s7" : "source");
    control = load_file(peer);
    write_file(path, control.data, control.len);
    check(s, "dry-run", bad);
    free(control.data);
  }
  for (i = 0; i < sizeof fields / sizeof *fields; ++i) {
    char *p = strstr(image.data, fields[i]);
    char orig;
    assert(p);
    p += strlen(fields[i]) - (i < 3);
    orig = *p;
    *p = i == 0 ? '1' : (orig == '0' ? '1' : '0');
    write_file(path, image.data, image.len);
    check(s, "dry-run", bad);
    *p = orig;
  }
  write_file(path, image.data, image.len);
  free(alt.data);
  free(image.data);
  snprintf(path, sizeof path, "%s-%s.evm", prefix, s->name);
  snprintf(peer, sizeof peer, "%s-%s.evm", prefix, other->name);
  image = load_file(path);
  alt = load_file(peer);
  assert(!remove(path));
  check(s, "simulate", missing);
  check(s, "dry-run", dry[0]);
  write_file(path, image.data, image.len / 2);
  check(s, "simulate", missing);
  write_file(path, image.data, image.len + 1);
  check(s, "simulate", missing);
  write_file(path, alt.data, alt.len);
  check(s, "simulate", (Case){"success", "ADDRESS", 1, 1});
  {
    char *root = strstr(image.data, "\"root\": \"");
    assert(root);
    root += strlen("\"root\": \"");
    *root ^= 1;
    write_file(path, image.data, image.len);
    check(s, "simulate", (Case){"success", "OBSERVATION", 1, 1});
    *root ^= 1;
  }
  snprintf(peer, sizeof peer, "%s-%s.empty", prefix, s->name);
  {
    Bytes10 empty = load_file(peer);
    write_file(path, empty.data, empty.len);
    check(s, "simulate", (Case){"success", "EMPTY_RUNTIME", 1, 1});
    free(empty.data);
  }
  write_file(path, image.data, image.len);
  free(alt.data);
  free(image.data);
  check(s, "simulate", (Case){"success", "MATCH", 1, 1});
}

static void replay(const Sample *s) {
  unsigned i;
  for (i = 0; i < sizeof dry / sizeof *dry; ++i) check(s, "dry-run", dry[i]);
  for (i = 0; i < sizeof simulation / sizeof *simulation; ++i)
    check(s, "simulate", simulation[i]);
}

static void prerequisites(const Sample *test, const char *suffix) {
  char path[100];
  Bytes10 original;
  size_t i;
  snprintf(path, sizeof path, "%s-%s.%s", prefix, test->name, suffix);
  original = load_file(path);
  write_file(path, "", 0);
  for (i = 0; i < sizeof later / sizeof *later; ++i) {
    check(later + i, "dry-run", (Case){NULL, "TESTNETS", 0, 0});
    check(later + i, "simulate", (Case){"success", "TESTNETS", 0, 0});
  }
  write_file(path, original.data, original.len);
  free(original.data);
}

int main(int argc, char **argv) {
  unsigned i;
  assert(argc == 4);
  compiler = argv[1];
  prefix = argv[3];
  assert(!strcmp(prefix, "build/s13") || !strcmp(prefix, "build/s13-san"));
  transcript = fopen(argv[2], "wb");
  assert(transcript);
  usage(run(2, NULL));
  usage(run(2, "dry-run"));
  usage(run(2, "simulate", "adiri"));
  usage(run(2, "dry-run", "unknown"));
  usage(run(2, "dry-run", "../adiri"));
  usage(run(2, "dry-run", "adiri", "success"));
  usage(run(2, "simulate", "sepolia", "unknown-case"));
  usage(run(2, "sign", "adiri"));
  usage(run(2, "broadcast", "adiri"));
  usage(run(2, "dry-run", "adiri", "--rpc"));
  usage(run(2, "simulate", "sepolia", "success", "--retry"));
  for (i = 0; i < sizeof later / sizeof *later; ++i) check(later + i, "dry-run", dry[0]);
  for (i = 0; i < sizeof tests / sizeof *tests; ++i) {
    prerequisites(tests + i, "json");
    prerequisites(tests + i, "evm");
  }
  for (i = 0; i < sizeof tests / sizeof *tests; ++i) replay(tests + i);
  evidence(tests, tests + 1);
  evidence(tests + 1, tests);
  for (i = 0; i < sizeof later / sizeof *later; ++i) replay(later + i);
  evidence(later, later + 1);
  evidence(later + 1, later);
  for (i = 0; i < sizeof tests / sizeof *tests; ++i) prerequisites(tests + i, "preflight");
  assert(reports == 354);
  assert(!fclose(transcript));
  printf("S13 synthetic offline plans: %u reports, 11 usage refusals\n", reports);
  return 0;
}
