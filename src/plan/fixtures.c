#include "plan/plan.h"
#include <string.h>

/* Reviewed synthetic expectations. The two quote snapshots and receipt
   references below are independent inputs, never derived from a report. */
static const Fixture testnets[] = {
  {
    {"adiri", 13001, 13101, "0x1313131313131313131313131313131313131301", 0, 17000000,
     "8f7775f64f11bbee1477ed7be16a1e42be24428c95302cd977fb05616693849b",
     "d82f5f5137655c83570905cc27cff656d819c1378aa28436d95223ba52755fa3"},
    {13001, "0x1313131313131313131313131313131313131301", 0, 5500000, 3, 20000000, 0},
    {13001, "0x1313131313131313131313131313131313131301", 0, 5500000, 3, 20000000, 0},
    {13001, "498d7f3d53498ed2dbf863580cef0b78534f12598f0a738f36b0894de15bf67a", 1, INCLUDED}
  },
  {
    {"sepolia", 13002, 13102, "0x1313131313131313131313131313131313131302", 7, 27500000,
     "3ef645d130ec37c7e07a732c78fba96d4a2072abba24067661041e6fc8d95dd1",
     "e040d41af1e7f22419fe464fd2ae6b0f9ddc487bf36585327f5201e02d55c4aa"},
    {13002, "0x1313131313131313131313131313131313131302", 7, 5500000, 5, 27500000, 0},
    {13002, "0x1313131313131313131313131313131313131302", 7, 5500000, 5, 27500000, 0},
    {13002, "c4a953786c6faa79ea6e73d2bc2545a634a2208312b3d905f74e29f24ed7dd1c", 1, INCLUDED}
  }
};

static const Fixture later[] = {
  {
    {"telcoin", 13003, 13103, "0x1313131313131313131313131313131313131303", 1, 39000000,
     "a6920288017e8a07a257fb96a8b21e2d50aec24bcc29b15d4ce923d55a8c7623",
     "86a9ba98108cf5cb4ca65cdba13c35f47b8bfbe4647da485178281de5f4bb3c2"},
    {13003, "0x1313131313131313131313131313131313131303", 1, 5500000, 7, 40000000, 0},
    {13003, "0x1313131313131313131313131313131313131303", 1, 5500000, 7, 40000000, 0},
    {13003, "80a113e5db6989f9a35abd62f85e69b198f9bd2108f28826f53eaf4375cf4886", 1, INCLUDED}
  },
  {
    {"ethereum", 13004, 13104, "0x1313131313131313131313131313131313131304", 127, 60500000,
     "889c5997f0b8d4e68202903bae4ed5883d60bc2b4a9388ff19e2af27254fe8a4",
     "26f471a9330413a3ca4c2597e0fe878a80f2b6d08697e31a4f1f72b204670a04"},
    {13004, "0x1313131313131313131313131313131313131304", 127, 5500000, 11, 60500000, 0},
    {13004, "0x1313131313131313131313131313131313131304", 127, 5500000, 11, 60500000, 0},
    {13004, "82e8c3460e330b0c50e0ea1a2996bf300bc9cf1a0ff7ad9e15311d3757409c45", 1, INCLUDED}
  }
};

const Fixture *plan_fixture(const char *target) {
  size_t i;
  for (i = 0; i < sizeof testnets / sizeof *testnets; ++i)
    if (!strcmp(testnets[i].expected.name, target)) return &testnets[i];
  for (i = 0; i < sizeof later / sizeof *later; ++i)
    if (!strcmp(later[i].expected.name, target)) return &later[i];
  return NULL;
}

/* Faults change the input to a check, never its verdict. */
int plan_scenario(const char *name, int simulate, Scenario *out) {
  static const struct { const char *name; Scenario value; int mode; } cases[] = {
    {"ready", READY, 1}, {"shortfall", SHORT, 3}, {"nonzero", NONZERO, 3},
    {"wrong-chain", CHAIN, 1}, {"wrong-account", ACCOUNT, 1},
    {"stale-nonce", NONCE, 1}, {"low-gas", LOW_GAS, 1}, {"high-gas", HIGH_GAS, 1},
    {"zero-rate", ZERO_RATE, 1}, {"overflow", OVERFLOW, 1},
    {"min-gas", MIN_GAS, 1}, {"block-cap", BLOCK_CAP, 1},
    {"zero-balance", ZERO_BALANCE, 1}, {"final-limit", FINAL_LIMIT, 2},
    {"over-limit", OVER_LIMIT, 1}, {"no-quote", NO_QUOTE, 1},
    {"no-final", NO_FINAL, 2}, {"final-chain", FINAL_CHAIN, 2},
    {"final-account", FINAL_ACCOUNT, 2}, {"final-nonce", FINAL_NONCE, 2},
    {"final-value", FINAL_VALUE, 2}, {"final-gas", FINAL_GAS, 2},
    {"final-rate", FINAL_RATE, 2}, {"final-balance", FINAL_BALANCE, 2},
    {"success", SUCCESS, 2}, {"late", LATE, 2}, {"pending", PENDING, 2},
    {"missing", MISSING, 2}, {"unknown", UNKNOWN, 2}, {"revert", REVERT, 2},
    {"late-revert", LATE_REVERT, 2}, {"revert-then-success", REVERT_THEN_SUCCESS, 2},
    {"out-of-gas", OUT_OF_GAS, 2}, {"wrong-hash", WRONG_HASH, 2},
    {"no-hash", NO_HASH, 2}, {"receipt-chain", RECEIPT_CHAIN, 2},
    {"unmarked", UNMARKED, 2}, {"wrong-address", BAD_ADDRESS, 2},
    {"empty-runtime", EMPTY, 2}, {"wrong-runtime", BAD_RUNTIME, 2},
    {"wrong-checkpoint", BAD_CHECKPOINT, 2}, {"wrong-root", BAD_ROOT, 2},
    {"extra-storage", EXTRA_STORAGE, 2}
  };
  size_t i;
  for (i = 0; i < sizeof cases / sizeof *cases; ++i) {
    if ((cases[i].mode & (simulate ? 2 : 1)) && !strcmp(cases[i].name, name)) {
      *out = cases[i].value;
      return 1;
    }
  }
  return 0;
}

void plan_inputs(Fixture *f, Scenario s) {
  Quote *q = &f->before, *last = &f->final;
  if (s == SHORT) q->balance = q->rate * q->gas - 1;
  if (s == NONZERO) q->value = 1;
  if (s == CHAIN) q->chain++;
  if (s == ACCOUNT) q->account = "0x0000000000000000000000000000000000000000";
  if (s == NONCE) q->nonce++;
  if (s == LOW_GAS) q->gas = 5440007;
  if (s == HIGH_GAS) q->gas = T2_BLOCK_GAS_CAP + 1;
  if (s == MIN_GAS) q->gas = 5440008;
  if (s == BLOCK_CAP) q->gas = T2_BLOCK_GAS_CAP;
  if (s == ZERO_BALANCE) q->balance = 0;
  if (s == ZERO_RATE) q->rate = 0;
  if (s == OVERFLOW) q->rate = UINT64_MAX;
  if (s == OVER_LIMIT) q->rate++;
  if (s == FINAL_CHAIN) last->chain++;
  if (s == FINAL_ACCOUNT) last->account = "0x0000000000000000000000000000000000000000";
  if (s == FINAL_NONCE) last->nonce++;
  if (s == FINAL_VALUE) last->value = 1;
  if (s == FINAL_GAS) last->gas--;
  if (s == FINAL_RATE) last->rate--;
  if (s == FINAL_LIMIT) last->rate++;
  if (s == FINAL_BALANCE) last->balance = last->rate * last->gas - 1;
  if (s == WRONG_HASH) f->receipt.hash = "0000000000000000000000000000000000000000000000000000000000000001";
  if (s == NO_HASH) f->receipt.hash = NULL;
  if (s == RECEIPT_CHAIN) f->receipt.chain++;
  if (s == UNMARKED) f->receipt.synthetic = 0;
}

void plan_fault(Observation *o, Scenario s) {
  if (s == BAD_ADDRESS) o->address[2] = o->address[2] == '0' ? '1' : '0';
  if (s == BAD_RUNTIME && o->runtime_len) o->runtime[o->runtime_len-1] ^= 1;
  if (s == BAD_CHECKPOINT) o->checkpoint[0] ^= 1;
  if (s == BAD_ROOT) o->root[31] ^= 1;
  if (s == EXTRA_STORAGE) o->initial_storage = 0;
}

Outcome plan_poll(const Receipt *receipt, Scenario s, unsigned poll) {
  if (s == MISSING) return ABSENT;
  if (s == PENDING || ((s == LATE || s == LATE_REVERT) && poll < MAX_POLLS)) return WAITING;
  if (s == UNKNOWN) return UNRESOLVED;
  if (s == REVERT || s == LATE_REVERT || (s == REVERT_THEN_SUCCESS && poll == 1))
    return REVERTED;
  if (s == OUT_OF_GAS) return EXHAUSTED;
  return receipt->outcome;
}
