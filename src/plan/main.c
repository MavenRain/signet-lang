/* Offline only. No RPC client, wallet, transaction bytes or subprocess. */
#include "plan/plan.h"
#include "t2/t2.h"
#include <inttypes.h>
#include <string.h>

typedef struct {
  Build build;
  char address[43], hash[65];
  Quote observed;
  const char *status;
  uint64_t cost, shortfall;
  int audited, quoted, priced, rechecked;
  unsigned attempts, polls;
} Report;

/* CREATE for the bounded public fixtures. RLP encodes nonce zero as
   the empty string, and a positive nonce below 128 as itself. */
static int create_address(const Target *t, char out[43]) {
  uint8_t rlp[23] = {0xd6, 0x94}, digest[32];
  if (t->nonce >= 128 || strlen(t->account) != 42 || memcmp(t->account, "0x", 2) ||
      !plan_bytes(t->account + 2, 20, rlp + 2)) return 0;
  rlp[22] = (uint8_t)(t->nonce ? t->nonce : 0x80);
  t2_keccak256(rlp, sizeof rlp, digest);
  memcpy(out, "0x", 2);
  plan_hex(digest + 12, 20, out + 2);
  return 1;
}

static const char *price(const Target *t, const Quote *q, const Quote *prior, Report *r) {
  r->observed = *q;
  r->quoted = 1;
  r->priced = 0;
  if (q->chain != t->chain) return "CHAIN";
  if (strcmp(q->account, t->account)) return "ACCOUNT";
  if (q->nonce != t->nonce) return "NONCE";
  if (q->value) return "VALUE";
  if (q->gas < r->build.creation_gas || q->gas > T2_BLOCK_GAS_CAP) return "GAS";
  if (!q->rate) return "RATE";
  if (q->rate > UINT64_MAX / q->gas) return "OVERFLOW";
  r->cost = q->gas * q->rate;
  r->shortfall = r->cost > q->balance ? r->cost - q->balance : 0;
  r->priced = 1;
  if (r->cost > t->fee_limit) return "LIMIT";
  if (r->shortfall) return "SHORTFALL";
  if (prior && (prior->gas != q->gas || prior->rate != q->rate)) return "COST_CHANGED";
  return NULL;
}

/* A domain-separated fixture index. This is deliberately unrelated to
   the transaction encoding or signing rules of any network. */
static int reference(const Target *t, const Quote *q, char out[65]) {
  char data[384];
  uint8_t digest[32];
  int n = snprintf(data, sizeof data,
                   "signet-offline/1|%s|%u|%s|%u|%u|%" PRIu64 "|%" PRIu64 "|%" PRIu64 "|%s",
                   t->name, q->chain, q->account, q->nonce, q->gas, q->rate,
                   t->fee_limit, q->value, t->bundle_hash);
  if (n <= 0 || (size_t)n >= sizeof data) return 0;
  t2_keccak256((const uint8_t *)data, (size_t)n, digest);
  plan_hex(digest, 32, out);
  return 1;
}

static const char *confirm(const Target *t, const Report *r, Dump dump, Scenario s) {
  Observation o;
  char word[65];
  if (!plan_observe(t, dump, &o)) return "NO_OBSERVATION";
  if (dump == RECEIPT_DUMP) plan_fault(&o, s);
  if (strcmp(o.address, r->address)) return "ADDRESS";
  if (!o.runtime_len) return "EMPTY_RUNTIME";
  if (dump == EMPTY_DUMP || !o.code_hash_ok || r->build.runtime_len != o.runtime_len ||
      memcmp(o.runtime, r->build.runtime, o.runtime_len)) return "RUNTIME";
  plan_hex(o.checkpoint, 32, word);
  if (!o.initial_storage || strcmp(word, r->build.checkpoint)) return "STATE";
  plan_hex(o.root, 32, word);
  if (strcmp(word, r->build.root)) return "STATE";
  return o.pinned ? "MATCH" : "OBSERVATION";
}

static const char *reconcile(const Fixture *f, Report *r, Scenario s) {
  const Receipt *a = &f->receipt;
  while (r->polls < MAX_POLLS) {
    Outcome status = plan_poll(a, s, ++r->polls);
    if (status == ABSENT) continue;
    if (!a->synthetic) return "ORIGIN";
    if (a->chain != f->expected.chain) return "RECEIPT_CHAIN";
    if (!a->hash || strcmp(a->hash, r->hash)) return "HASH";
    switch (status) {
    case ABSENT: break;
    case WAITING: r->status = "pending"; break;
    case UNRESOLVED: r->status = "unknown"; return "UNKNOWN";
    case REVERTED: r->status = "revert"; return "REVERT";
    case EXHAUSTED: r->status = "out-of-gas"; return "OUT_OF_GAS";
    case INCLUDED:
      r->status = "success";
      return confirm(&f->expected, r, s == EMPTY ? EMPTY_DUMP : RECEIPT_DUMP, s);
    }
  }
  return "UNKNOWN";
}

static const char *evaluate(const Fixture *input, Scenario s, int simulate, Report *r) {
  Fixture f = *input;
  const Target *t = &f.expected;
  const char *failure;
  memset(r, 0, sizeof *r);
  plan_inputs(&f, s);
  if (!plan_bundle(t, &r->build)) return "BUNDLE";
  if (!create_address(t, r->address)) return "CONFIG";
  r->audited = 1;
  if (s == NO_QUOTE) return "NO_QUOTE";
  failure = price(t, &f.before, NULL, r);
  if (failure) return failure;
  failure = confirm(t, r, PREFLIGHT_DUMP, READY);
  if (strcmp(failure, "MATCH")) return failure;
  if (!simulate) return "READY";
  if (s == NO_FINAL) return "NO_FINAL";
  failure = price(t, &f.final, &f.before, r);
  if (failure) return failure;
  r->rechecked = 1;
  if (!reference(t, &f.final, r->hash)) return "REFERENCE";
  ++r->attempts;
  return reconcile(&f, r, s);
}

/* Re-read both test configurations and their existing local observations
   before evaluating a later target, even for a direct dry-run invocation.
   This check does not enter the simulated submission path. */
static int validated(const Fixture *test) {
  Report r;
  return test && !strcmp(evaluate(test, READY, 0, &r), "READY") &&
         !price(&test->expected, &test->final, &test->before, &r) &&
         reference(&test->expected, &test->final, r.hash) &&
         !strcmp(reconcile(test, &r, SUCCESS), "MATCH");
}

static int print_report(const Report *r, const Target *t, const char *op,
                        const char *scenario, const char *result) {
  int ok = !strcmp(result, "READY") || !strcmp(result, "MATCH");
  const Quote *q = &r->observed;
  const Build *b = &r->build;
  printf("{\"schema\":\"signet-plan-v1\",\"synthetic\":true,\"signed\":false,"
         "\"broadcast\":false,\"retry\":false,\"operation\":\"%s\",\"target\":\"%s\","
         "\"scenario\":\"%s\",\"result\":\"%s\",\"ok\":%s,\"simulated_submissions\":%u,"
         "\"polls\":%u,\"final_check_passed\":%s,\"synthetic_tx_hash\":",
         op, t->name, scenario, result, ok ? "true" : "false", r->attempts,
         r->polls, r->rechecked ? "true" : "false");
  if (r->attempts) printf("\"0x%s\"", r->hash);
  else fputs("null", stdout);
  if (r->status) printf(",\"receipt_status\":\"%s\"", r->status);
  else fputs(",\"receipt_status\":null", stdout);
  if (r->audited) {
    printf(",\"profile\":\"%s\",\"bundle_keccak256\":\"0x%s\",\"manifest_digest\":\"0x%s\","
           "\"code_identity\":\"0x%s\",\"runtime_keccak256\":\"0x%s\","
           "\"initial_checkpoint\":\"0x%s\",\"initial_state_root\":\"0x%s\","
           "\"initial_counts\":0,\"expected_address\":\"%s\",\"creation_bound\":%u,"
           "\"fee_limit\":%" PRIu64, T2_S9_PROFILE_NAME, t->bundle_hash, b->manifest,
           b->identity, b->runtime_hash, b->checkpoint, b->root, r->address,
           b->creation_gas, t->fee_limit);
  }
  if (r->quoted) {
    printf(",\"chain_id\":%u,\"account\":\"%s\",\"nonce\":%u,\"value\":%" PRIu64
           ",\"gas\":%u,\"fee_per_gas\":%" PRIu64 ",\"balance\":%" PRIu64,
           q->chain, q->account, q->nonce, q->value, q->gas, q->rate, q->balance);
  }
  if (r->priced)
    printf(",\"maximum_cost\":%" PRIu64 ",\"shortfall\":%" PRIu64, r->cost, r->shortfall);
  puts("}");
  return fflush(stdout) || ferror(stdout) ? 2 : !ok;
}

int main(int argc, char **argv) {
  const Fixture *fixture;
  Report report;
  Scenario s;
  int simulate = argc > 1 && !strcmp(argv[1], "simulate");
  const char *name = argc == 4 ? argv[3] : "ready";
  const char *result;
  if (argc < 3 || argc > 4 || (simulate ? argc != 4 : strcmp(argv[1], "dry-run")) ||
      !(fixture = plan_fixture(argv[2])) || !plan_scenario(name, simulate, &s)) {
    fputs("usage: signet-plan dry-run TARGET [CASE]\n"
          "       signet-plan simulate TARGET CASE\n"
          "synthetic targets: adiri sepolia telcoin ethereum\n", stderr);
    return 2;
  }
  if (fixture != plan_fixture("adiri") && fixture != plan_fixture("sepolia") &&
      (!validated(plan_fixture("adiri")) || !validated(plan_fixture("sepolia")))) {
    memset(&report, 0, sizeof report);
    result = "TESTNETS";
  } else {
    result = evaluate(fixture, s, simulate, &report);
  }
  return print_report(&report, &fixture->expected, argv[1], name, result);
}
