/* Read only bounded, local, previously built fixtures. A source check or
   a JSON field claiming an audit can never stand in for the expected build. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "plan/plan.h"
#include "mcp/json.h"
#include "t2/t2.h"

#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PLAN_PREFIX
#define PLAN_PREFIX "build/s13"
#endif

static size_t read_fixture(const Target *t, const char *ext, char *buf, size_t cap) {
  char path[100], extra;
  struct stat info;
  size_t n = 0;
  int fd, len = snprintf(path, sizeof path, PLAN_PREFIX "-%s.%s", t->name, ext);
  if (len <= 0 || (size_t)len >= sizeof path) return 0;
  fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
  if (fd < 0) return 0;
  if (!fstat(fd, &info) && S_ISREG(info.st_mode) &&
      info.st_size > 0 && (uint64_t)info.st_size < cap) {
    size_t want = (size_t)info.st_size;
    while (n < want) {
      ssize_t got = read(fd, buf + n, want - n);
      if (got <= 0) break;
      n += (size_t)got;
    }
    if (n != want || read(fd, &extra, 1) != 0 || memchr(buf, 0, n)) n = 0;
  }
  buf[n] = 0;
  return close(fd) ? 0 : n;
}

static const char alphabet[] = "0123456789abcdef";

void plan_hex(const uint8_t *bytes, size_t n, char *text) {
  size_t i;
  for (i = 0; i < n; ++i) {
    text[2*i] = alphabet[bytes[i] >> 4];
    text[2*i+1] = alphabet[bytes[i] & 15];
  }
  text[2*n] = 0;
}

int plan_bytes(const char *s, size_t n, uint8_t *out) {
  size_t i;
  for (i = 0; i < n; ++i) {
    const char *hi = memchr(alphabet, s[2*i], 16);
    const char *lo = memchr(alphabet, s[2*i+1], 16);
    if (!hi || !lo) return 0;
    out[i] = (uint8_t)(16 * (hi - alphabet) + (lo - alphabet));
  }
  return 1;
}

static int integer(const Json *v, uint32_t *out) {
  uint32_t n = 0;
  size_t i;
  if (!v || v->kind != JSON_INTEGER || !v->size) return 0;
  for (i = 0; i < v->size; ++i) {
    unsigned d = (unsigned)(v->raw[i] - '0');
    if (d > 9 || n > (UINT32_MAX - d) / 10) return 0;
    n = n * 10 + d;
  }
  *out = n;
  return 1;
}

static int equals(const Json *obj, const char *name, uint32_t n) {
  uint32_t got;
  return integer(json_member(obj, name), &got) && got == n;
}

static int digest(const Json *obj, const char *name, char out[65]) {
  const Json *v = json_member(obj, name);
  if (!v || v->kind != JSON_STRING || v->len != 64) return 0;
  memcpy(out, v->text, 64);
  out[64] = 0;
  return strspn(out, alphabet) == 64;
}

static int code_hash(const Json *obj, const char *field, const uint8_t *src,
                     uint32_t len, uint8_t out[32]) {
  char text[67] = "0x";
  t2_keccak256(src, len, out);
  plan_hex(out, 32, text + 2);
  return json_is(json_member(obj, field), text);
}

/* The pin covers the full canonical output, including both code strings,
   all manifest and policy fields, auditor records and gas assumptions.
   Only after matching it, split off the two final strings so that the
   metadata fits the existing bounded JSON reader. */
int plan_bundle(const Target *t, Build *b) {
  static const char creation[] = ",\n  \"creation_bytecode\": \"0x";
  static const char runtime[] = "\",\n  \"runtime_bytecode\": \"0x";
  char buf[128 * 1024], pin[65], reason[128];
  uint8_t preimage[104 + T2_EIP3860_INIT_CAP + T2_EIP170_RUNTIME_CAP];
  uint8_t *init = preimage + 104, hash[32];
  uint32_t nc, nr, ic, ir;
  S4Digest identity;
  JsonReader reader;
  const Json *j, *man, *gas, *zero;
  const char *a, *r;
  EvmAudit audit;
  size_t n = read_fixture(t, "json", buf, sizeof buf);
  if (!n) return 0;
  t2_keccak256((const uint8_t *)buf, n, hash);
  plan_hex(hash, 32, pin);
  if (strcmp(pin, t->bundle_hash)) return 0;
  a = strstr(buf, creation);
  if (!a) return 0;
  buf[a - buf] = '}';
  j = json_parse(&reader, buf, (size_t)(a - buf) + 1);
  man = json_member(j, "manifest");
  gas = json_member(j, "gas_bounds");
  zero = json_member(gas, "zero_value_host_precondition");
  if (!json_is(json_member(j, "schema"), "signet-t2-v2") ||
      !json_is(json_member(j, "target"), "targetT2") ||
      !json_is(json_member(j, "fork"), T2_FORK_NAME) ||
      !json_is(json_member(j, "evm_pin"), T2_EVM_PIN) ||
      !json_is(json_member(j, "verifier_mode"), "s9_v2_stark_fri_hybrid") ||
      !json_is(json_member(j, "s9_profile"), T2_S9_PROFILE_NAME) ||
      !json_is(json_member(man, "verifier"),
               "7d5a111da68d4da2332c3563cfa16d9f1f03c2d515bb4d99e50760c48889278e") ||
      !equals(man, "chain", t->chain) || !equals(man, "contract", t->contract) ||
      !digest(man, "digest", b->manifest) || !digest(j, "code_identity", b->identity) ||
      !digest(j, "initial_checkpoint", b->checkpoint) ||
      !digest(j, "initial_state_root", b->root) ||
      !zero || zero->size != 4 || memcmp(zero->raw, "true", 4) ||
      !integer(json_member(gas, "creation_gas"), &b->creation_gas) || !b->creation_gas ||
      !integer(json_member(j, "creation_bytes"), &nc) || nc > T2_EIP3860_INIT_CAP ||
      !integer(json_member(j, "runtime_bytes"), &nr) || !nr || nr > T2_EIP170_RUNTIME_CAP ||
      !integer(json_member(j, "creation_code_bytes"), &ic) || ic > nc || nc - ic != nr ||
      !integer(json_member(j, "runtime_code_bytes"), &ir) || ir > nr) return 0;
  a += sizeof creation - 1;
  if (strspn(a, alphabet) != 2 * nc || strncmp(a + 2 * nc, runtime, sizeof runtime - 1))
    return 0;
  r = a + 2 * nc + sizeof runtime - 1;
  if (strspn(r, alphabet) != 2 * nr || strcmp(r + 2 * nr, "\"\n}\n") ||
      !plan_bytes(a, nc, init) || !plan_bytes(r, nr, b->runtime) ||
      memcmp(init + ic, b->runtime, nr) ||
      !t2_evm_audit(init, nc, ic, 1, &audit, reason, sizeof reason) ||
      audit.sstores != 2 ||
      !t2_evm_audit(b->runtime, nr, ir, 0, &audit, reason, sizeof reason)) return 0;
  /* Recompute the same H_PROGRAM input as the T2 emitter. */
  if (!plan_bytes(b->manifest, 32, preimage) ||
      !code_hash(j, "creation_keccak256", init, nc, preimage + 36) ||
      !code_hash(j, "runtime_keccak256", b->runtime, nr, preimage + 72)) return 0;
  s4_u32(preimage + 32, nc);
  s4_u32(preimage + 68, nr);
  memcpy(init + nc, b->runtime, nr);
  if (!s4_program_hash(S6_FORMAT, S6_CHECKER, S6_PROFILE, T1_PROG_T2_CODE,
                       preimage, 104 + nc + nr, &identity)) return 0;
  plan_hex(identity.b, 32, pin);
  plan_hex(preimage + 72, 32, b->runtime_hash);
  b->runtime_len = nr;
  return !strcmp(pin, b->identity);
}

static int address_pair(const Json *key, const Json *value) {
  size_t i;
  if (!value || value->kind != JSON_STRING || value->len != 42 || key->len != 42 ||
      memcmp(value->text, "0x", 2)) return 0;
  for (i = 0; i < 42; ++i) {
    char c = key->text[i];
    if (c >= 'A' && c <= 'F') c += 'a' - 'A';
    if (c != value->text[i] || (i >= 2 && !memchr(alphabet, c, 16))) return 0;
  }
  return 1;
}

/* evm run --dump reports a storage word without leading zero bytes. */
static int storage_word(const Json *slots, unsigned index, uint8_t out[32]) {
  char field[67];
  const Json *v;
  snprintf(field, sizeof field, "0x%064x", index);
  v = json_member(slots, field);
  return v && v->kind == JSON_STRING && v->len && v->len <= 64 && !(v->len % 2) &&
         plan_bytes(v->text, v->len / 2, out + 32 - v->len / 2);
}

int plan_observe(const Target *t, Dump dump, Observation *out) {
  char buf[MCP_LINE + 1];
  JsonReader reader;
  const Json *accounts, *key, *created = NULL, *sender = NULL, *code, *slots;
  const char *ext = dump == PREFLIGHT_DUMP ? "preflight" :
                    dump == EMPTY_DUMP ? "empty" : "evm";
  size_t n = read_fixture(t, ext, buf, sizeof buf);
  unsigned count = 0;
  uint8_t hash[32];
  char pin[65];
  if (!n) return 0;
  memset(out, 0, sizeof *out);
  t2_keccak256((const uint8_t *)buf, n, hash);
  plan_hex(hash, 32, pin);
  out->pinned = !strcmp(pin, t->observation_hash);
  accounts = json_member(json_parse(&reader, buf, n), "accounts");
  if (!accounts || accounts->kind != JSON_OBJECT) return 0;
  for (key = accounts + 1; key != accounts->next; key = key[1].next) {
    const Json *a = key + 1;
    const Json *address = json_member(a, "address");
    if (!address_pair(key, address)) return 0;
    if (json_member(a, "code") || json_is(json_member(a, "balance"), "1")) {
      if (created) return 0;
      created = a;
      memcpy(out->address, address->text, 42);
    } else {
      if (sender) return 0;
      sender = a;
    }
  }
  if (!created || !sender) return 0;
  code = json_member(created, "code");
  if (!code) return 1;
  if (code->kind != JSON_STRING || code->len < 2 || code->len % 2 ||
      memcmp(code->text, "0x", 2)) return 0;
  out->runtime_len = code->len / 2 - 1;
  if (out->runtime_len > sizeof out->runtime ||
      !plan_bytes(code->text + 2, out->runtime_len, out->runtime)) return 0;
  out->code_hash_ok = code_hash(created, "codeHash", out->runtime, (uint32_t)out->runtime_len, hash);
  slots = json_member(created, "storage");
  if (!slots || slots->kind != JSON_OBJECT) return 1;
  for (key = slots + 1; key != slots->next; key = key[1].next) ++count;
  out->initial_storage = count == 2 && storage_word(slots, 1, out->checkpoint) &&
    storage_word(slots, 2, out->root) && json_is(json_member(created, "balance"), "0") &&
    equals(created, "nonce", 1) && json_is(json_member(sender, "address"), t->account) &&
    equals(sender, "nonce", t->nonce + 1);
  return 1;
}
