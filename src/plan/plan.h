#ifndef SIGNET_PLAN_H
#define SIGNET_PLAN_H

#include "t2/evm_asm.h"

/* This host accepts only named synthetic fixtures. No transaction encoding. */
typedef struct {
  const char *name;
  uint32_t chain, contract;
  const char *account;
  uint32_t nonce;
  uint64_t fee_limit;
  const char *bundle_hash, *observation_hash;
} Target;

typedef struct {
  uint32_t chain;
  const char *account;
  uint32_t nonce, gas;
  uint64_t rate, balance, value;
} Quote;

typedef enum { UNRESOLVED, ABSENT, WAITING, REVERTED, EXHAUSTED, INCLUDED } Outcome;

typedef struct {
  uint32_t chain;
  const char *hash;
  int synthetic;
  Outcome outcome;
} Receipt;

typedef struct {
  Target expected;
  Quote before, final;
  Receipt receipt;
} Fixture;

typedef struct {
  char manifest[65], identity[65], checkpoint[65], root[65], runtime_hash[65];
  uint32_t creation_gas, runtime_len;
  uint8_t runtime[T2_EIP170_RUNTIME_CAP];
} Build;

typedef struct {
  char address[43];
  uint8_t runtime[T2_EIP170_RUNTIME_CAP];
  size_t runtime_len;
  uint8_t checkpoint[32], root[32];
  int code_hash_ok, initial_storage, pinned;
} Observation;

enum { MAX_POLLS = 3 };

typedef enum {
  READY, SHORT, NONZERO, CHAIN, ACCOUNT, NONCE, LOW_GAS, HIGH_GAS, ZERO_RATE,
  OVERFLOW, OVER_LIMIT, NO_QUOTE, NO_FINAL, FINAL_CHAIN, FINAL_ACCOUNT,
  FINAL_NONCE, FINAL_VALUE, FINAL_GAS, FINAL_RATE, FINAL_BALANCE, SUCCESS,
  LATE, PENDING, MISSING, UNKNOWN, REVERT, OUT_OF_GAS, WRONG_HASH, NO_HASH,
  RECEIPT_CHAIN, UNMARKED, BAD_ADDRESS, EMPTY, BAD_RUNTIME, BAD_CHECKPOINT,
  BAD_ROOT, EXTRA_STORAGE, MIN_GAS, BLOCK_CAP, ZERO_BALANCE, FINAL_LIMIT,
  LATE_REVERT, REVERT_THEN_SUCCESS
} Scenario;

Outcome plan_poll(const Receipt *receipt, Scenario s, unsigned poll);

const Fixture *plan_fixture(const char *target);
int plan_scenario(const char *name, int simulate, Scenario *out);
void plan_inputs(Fixture *f, Scenario s);
void plan_fault(Observation *o, Scenario s);

void plan_hex(const uint8_t *bytes, size_t n, char *text);
int plan_bytes(const char *s, size_t n, uint8_t *out);
int plan_bundle(const Target *target, Build *out);
typedef enum { PREFLIGHT_DUMP, RECEIPT_DUMP, EMPTY_DUMP } Dump;
int plan_observe(const Target *target, Dump dump, Observation *out);

#endif
