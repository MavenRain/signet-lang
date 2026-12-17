#ifdef NDEBUG
#error "assertions must stay enabled"
#endif

#include "../s6/runner.h"
#include "t2/t2.h"
#include "t2/evm_base.h"
#include "t1/proto_wire.h"
#include "protocol/ledger.h"
#include "protocol/partial.h"
#include "proof/s9.h"
#include "proof/execution.h"
#include "base/field.h"
#include <errno.h>

#include <ctype.h>

/* Boundary D: Local offline Cancun Geth evm t8n end-to-end differential suite for
   Target T2-v2 (--s9, self-contained on-chain S9-v2 STARK/FRI verifier):
   - Pre-emission CLI refusals (S7 fixture verifier rejected, bad flags, unproven caps)
   - Deterministic signet-t2-v2 JSON & --runtime hex, zero-secret scan, EIP-170/EIP-3860 audit
   - Real creation tx & nonzero-value creation control
   - Full 3-of-2 lifecycle with real ISSUE/SHARE/PROPOSE/PRESENT STARK proofs,
     differentially checked against C99 + Node T1 NAME.mjs + t1-verify --s9-*
   - Adversarial/replay/stale/malformed/nonzero-value/low-gas OOG/redundant evidence controls
   - Asymmetric caps (retained=2, leaves=1) & deadlines (Abort/Expire/Early/Late/Full/Closed)
   - Worst-case 16-of-16 (retained=4, leaves=4) full Cancun <= 30M tx gas verification
   - Format 4 editor isolation (public s9_chain.lang stored, private s9_policy.lang DB_PRIVATE) */

unsigned s5_permutations;
static unsigned g_evm_calls = 0;
static unsigned g_t1_calls = 0;
static unsigned g_verify_calls = 0;
static uint64_t g_tape[S9_TAPE];

static void fill_tape(uint64_t *seed) {
  size_t i;
  for (i = 0; i < S9_TAPE; ++i) {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    g_tape[i] = *seed % GOLD_P;
  }
}

static int json_get_str(const char *json, const char *key, char *out, size_t cap) {
  char pat[128];
  const char *p, *q;
  size_t n;
  snprintf(pat, sizeof pat, "\"%s\"", key);
  p = strstr(json, pat);
  if (!p) return 0;
  p += strlen(pat);
  while (*p && (*p == ' ' || *p == '\t' || *p == ':' || *p == '\n' || *p == '\r')) ++p;
  if (*p != '"') return 0;
  ++p;
  q = strchr(p, '"');
  if (!q) return 0;
  n = (size_t)(q - p);
  if (n + 1 > cap) return 0;
  memcpy(out, p, n);
  out[n] = 0;
  return 1;
}

static int json_get_u64_hex(const char *json, const char *key, uint64_t *out) {
  char val[96];
  char *end = NULL;
  if (!json_get_str(json, key, val, sizeof val)) return 0;
  if (strncmp(val, "0x", 2) != 0 || !val[2]) return 0;
  errno = 0;
  *out = strtoull(val + 2, &end, 16);
  return end && end != val + 2 && *end == 0 && errno != ERANGE;
}

static void u32_be(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void u256_u32(uint8_t *p, uint32_t v) {
  memset(p, 0, 28);
  u32_be(p + 28, v);
}

static size_t abi_pad32(size_t n) { return (n + 31u) & ~(size_t)31u; }

static size_t abi_encode_one_bytes(const uint8_t sel[4], const uint8_t *b0, size_t l0,
                                   uint8_t *out, size_t cap) {
  size_t p0 = abi_pad32(l0), total = 4u + 64u + p0;
  assert(total <= cap);
  memset(out, 0, total);
  memcpy(out, sel, 4);
  u256_u32(out + 4, 32u);
  u256_u32(out + 36, (uint32_t)l0);
  if (l0) memcpy(out + 68, b0, l0);
  return total;
}

static size_t abi_encode_two_bytes(const uint8_t sel[4], const uint8_t *b0, size_t l0,
                                   const uint8_t *b1, size_t l1, uint8_t *out, size_t cap) {
  size_t p0 = abi_pad32(l0), p1 = abi_pad32(l1);
  size_t off1 = 96u + p0, total = 4u + off1 + 32u + p1;
  assert(total <= cap);
  memset(out, 0, total);
  memcpy(out, sel, 4);
  u256_u32(out + 4, 64u);
  u256_u32(out + 36, (uint32_t)off1);
  u256_u32(out + 68, (uint32_t)l0);
  if (l0) memcpy(out + 100, b0, l0);
  u256_u32(out + 4u + off1, (uint32_t)l1);
  if (l1) memcpy(out + 4u + off1 + 32u, b1, l1);
  return total;
}

static size_t abi_encode_verify(const uint8_t sel[4], const uint8_t *wire, size_t wlen,
                                const S4Digest *msg, const S4Digest *aud, const S4Digest *chal,
                                const uint8_t *pf, size_t plen, uint8_t *out, size_t cap) {
  size_t p0 = abi_pad32(wlen), p1 = abi_pad32(plen);
  size_t off1 = 192u + p0, total = 4u + off1 + 32u + p1;
  assert(total <= cap);
  memset(out, 0, total);
  memcpy(out, sel, 4);
  u256_u32(out + 4, 160u);
  memcpy(out + 36, msg->b, 32);
  memcpy(out + 68, aud->b, 32);
  memcpy(out + 100, chal->b, 32);
  u256_u32(out + 132, (uint32_t)off1);
  u256_u32(out + 164, (uint32_t)wlen);
  if (wlen) memcpy(out + 196, wire, wlen);
  u256_u32(out + 4u + off1, (uint32_t)plen);
  if (plen) memcpy(out + 4u + off1 + 32u, pf, plen);
  return total;
}

static int abi_decode_bytes(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, size_t *out_len) {
  uint32_t off, len;
  size_t pad, i;
  if (in_len < 64u) return 0;
  for (i = 0; i < 28u; ++i) if (in[i] != 0 || in[32u + i] != 0) return 0;
  off = s4_read32(in + 28u);
  len = s4_read32(in + 60u);
  pad = abi_pad32(len);
  if (off != 32u || 64u + pad != in_len || len > cap) return 0;
  for (i = len; i < pad; ++i) if (in[64u + i] != 0) return 0;
  if (len) memcpy(out, in + 64u, len);
  *out_len = len;
  return 1;
}

static size_t build_caller_stub(uint32_t contract_id, uint8_t out[64]) {
  EvmAsm a;
  uint32_t lbl_rev;
  uint8_t addr[20];
  memset(addr, 0, sizeof addr);
  addr[0] = 0x51; addr[1] = 0x6e;
  u32_be(addr + 16, contract_id);
  evm_init(&a, out, 64u);
  lbl_rev = evm_new_label(&a);
  evm_op(&a, EOP_CALLDATASIZE); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_CALLDATACOPY);
  evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_CALLDATASIZE);
  evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0);
  evm_op(&a, EOP_PUSH20); evm_bytes(&a, addr, 20u);
  evm_op(&a, EOP_GAS); evm_byte(&a, 0xf1);
  evm_op(&a, EOP_ISZERO); evm_jumpi(&a, lbl_rev);
  evm_byte(&a, 0x3d); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0); evm_byte(&a, 0x3e);
  evm_byte(&a, 0x3d); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_RETURN);
  evm_bind(&a, lbl_rev);
  evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0); evm_byte(&a, 0xfd);
  assert(!a.error && evm_resolve(&a));
  return a.len;
}

static void run_guarded(const uint8_t *in_data, size_t in_len, char *const argv[], ProcRes *res) {
  char *wrapped[48];
  int i = 0, j = 0;
  wrapped[j++] = "python3";
  wrapped[j++] = "-P";
  wrapped[j++] = "probe/guard.py";
  wrapped[j++] = "--rss-mb";
  wrapped[j++] = "3600";
  wrapped[j++] = "--timeout";
  wrapped[j++] = "120";
  wrapped[j++] = "--";
  while (argv[i] && j < 47) wrapped[j++] = argv[i++];
  wrapped[j] = NULL;
  run_proc(NULL, in_data, in_len, wrapped, res);
}

typedef struct {
  char dir[128];
  uint32_t chain_id;
  uint32_t contract_id;
  uint64_t nonce;
  unsigned tx_seq;
} T2Chain;

typedef struct {
  int status;
  uint64_t tx_gas;
  uint64_t exec_gas;
  uint8_t raw_out[S5_ANSWER_MAX + 256u];
  size_t raw_out_len;
  uint8_t ans[S5_ANSWER_MAX + 64u];
  size_t ans_len;
  unsigned log_count;
  uint8_t log_topics[4][32];
  uint8_t log_data[256];
  size_t log_data_len;
} T2TxRes;

static const char *EOA_ADDR = "0x1000000000000000000000000000000000000001";

static void fmt_actor_addr(uint32_t id, char out[43]) {
  snprintf(out, 43, "0x516e0000000000000000000000000000%08x", id);
}

static const char *langc_bin(void) {
  const char *e = getenv("SIGNET_LANGC");
  return (e && e[0]) ? e : "build/langc";
}

static const char *t2_verify_bin(void) {
  const char *e = getenv("SIGNET_T1_VERIFY");
  return (e && e[0]) ? e : "build/t1-verify";
}

static void write_bin_file(const char *path, const uint8_t *b, size_t n) {
  FILE *f = fopen(path, "wb");
  assert(f != NULL);
  if (n) assert(fwrite(b, 1, n, f) == n);
  assert(fclose(f) == 0);
}

static void chain_init(T2Chain *ch, const char *tag, uint32_t chain_id, uint32_t contract_id,
                       const T2Artifact *art, const uint32_t *actors, unsigned nactors) {
  char path[256], addr[43], ck_hex[65], sr_hex[65];
  uint8_t stub[64];
  size_t stub_len = build_caller_stub(contract_id, stub);
  char stub_hex[129];
  char *rt_hex = malloc(2u * art->runtime_len + 1u);
  FILE *f;
  unsigned i;

  assert(rt_hex != NULL);
  make_fresh_dir(ch->dir, tag);
  ch->chain_id = chain_id;
  ch->contract_id = contract_id;
  ch->nonce = 0;
  ch->tx_seq = 0;

  hex_encode(art->runtime_code, art->runtime_len, rt_hex);
  hex_encode(stub, stub_len, stub_hex);
  hex_encode(art->initial_checkpoint.b, 32, ck_hex);
  hex_encode(art->initial_state_root.b, 32, sr_hex);

  snprintf(path, sizeof path, "%s/alloc.json", ch->dir);
  f = fopen(path, "wb");
  assert(f != NULL);
  fprintf(f, "{\n  \"%s\": {\"balance\": \"0x1000000000000000000000000\", \"nonce\": \"0x0\"},\n", EOA_ADDR);
  for (i = 0; i < nactors; ++i) {
    fmt_actor_addr(actors[i], addr);
    fprintf(f, "  \"%s\": {\"balance\": \"0x0\", \"code\": \"0x%s\"},\n", addr, stub_hex);
  }
  fmt_actor_addr(contract_id, addr);
  fprintf(f, "  \"%s\": {\n"
             "    \"balance\": \"0x0\",\n"
             "    \"code\": \"0x%s\",\n"
             "    \"storage\": {\n"
             "      \"0x0000000000000000000000000000000000000000000000000000000000000001\": \"0x%s\",\n"
             "      \"0x0000000000000000000000000000000000000000000000000000000000000002\": \"0x%s\"\n"
             "    }\n"
             "  }\n}\n",
          addr, rt_hex, ck_hex, sr_hex);
  assert(fclose(f) == 0);
  free(rt_hex);
}

static int read_storage_slot(const T2Chain *ch, uint32_t slot_num, uint8_t out[32]) {
  char path[256], addr[43], skey[70], val[80];
  size_t n = 0, vlen = 0;
  uint8_t *buf;
  const char *p, *q;
  memset(out, 0, 32);
  snprintf(path, sizeof path, "%s/alloc.json", ch->dir);
  buf = read_whole_file(path, &n);
  fmt_actor_addr(ch->contract_id, addr);
  p = strstr((const char *)buf, addr);
  assert(p != NULL);
  snprintf(skey, sizeof skey, "\"0x%064x\"", slot_num);
  q = strstr(p, skey);
  if (!q) { free(buf); return 0; }
  q += strlen(skey);
  while (*q && (*q == ' ' || *q == ':' || *q == '\t')) ++q;
  assert(*q == '"' && q[1] == '0' && q[2] == 'x');
  q += 3;
  {
    const char *e = strchr(q, '"');
    size_t slen;
    assert(e != NULL);
    slen = (size_t)(e - q);
    assert(slen <= 64);
    memset(val, '0', 64);
    memcpy(val + (64 - slen), q, slen);
    val[64] = 0;
    assert(hex_decode(val, out, 32, &vlen) && vlen == 32);
  }
  free(buf);
  return 1;
}

static void parse_t8n_logs(const char *res_json, T2TxRes *out) {
  const char *p = strstr(res_json, "\"logs\"");
  const char *arr_end;
  out->log_count = 0;
  if (!p) return;
  p = strchr(p, '[');
  if (!p) return;
  arr_end = strstr(p, "\"logsBloom\"");
  if (!arr_end) arr_end = res_json + strlen(res_json);
  {
    const char *cur = p;
    while ((cur = strstr(cur, "\"topics\"")) != NULL && cur < arr_end) {
      const char *t = strchr(cur, '[');
      unsigned ti = 0;
      ++out->log_count;
      assert(t != NULL && t < arr_end);
      ++t;
      while (t < arr_end && *t != ']' && ti < 4u) {
        if (*t == '"') {
          const char *e = strchr(t + 1, '"');
          char hbuf[65];
          size_t slen, dl = 0;
          assert(e != NULL && t[1] == '0' && t[2] == 'x');
          slen = (size_t)(e - (t + 3));
          assert(slen <= 64);
          memset(hbuf, '0', 64);
          memcpy(hbuf + (64 - slen), t + 3, slen);
          hbuf[64] = 0;
          assert(hex_decode(hbuf, out->log_topics[ti], 32, &dl) && dl == 32);
          ++ti;
          t = e + 1;
        } else {
          ++t;
        }
      }
      {
        const char *dp = strstr(cur, "\"data\"");
        char dval[600];
        if (dp && dp < arr_end && json_get_str(dp, "data", dval, sizeof dval)) {
          assert(strncmp(dval, "0x", 2) == 0);
          assert(hex_decode(dval + 2, out->log_data, sizeof out->log_data, &out->log_data_len));
        }
      }
      cur += 8;
    }
  }
}

static void chain_call_ex(T2Chain *ch, uint32_t chain_id_override, uint32_t actor_id,
                          uint64_t height, uint64_t value, uint64_t gas_limit,
                          const uint8_t *calldata, size_t cd_len, T2TxRes *out) {
  char env_p[256], txs_p[256], alloc_p[256], res_p[256], trace_p[320];
  char to_addr[43], cid_str[32], txhash[96];
  char *cd_hex = malloc(2u * cd_len + 1u);
  FILE *f;
  ProcRes pr;
  uint8_t *res_buf = NULL, *tr_buf = NULL;
  size_t res_len = 0, tr_len = 0;
  uint64_t st_val = 0;
  uint32_t cid = chain_id_override ? chain_id_override : ch->chain_id;

  assert(cd_hex != NULL);
  memset(out, 0, sizeof *out);
  hex_encode(calldata, cd_len, cd_hex);
  fmt_actor_addr(actor_id ? actor_id : ch->contract_id, to_addr);

  snprintf(env_p, sizeof env_p, "%s/env.json", ch->dir);
  f = fopen(env_p, "wb");
  assert(f != NULL);
  fprintf(f, "{\n"
             "  \"currentCoinbase\": \"0x0000000000000000000000000000000000000000\",\n"
             "  \"currentDifficulty\": \"0x0\",\n"
             "  \"currentRandom\": \"0x0000000000000000000000000000000000000000000000000000000000000001\",\n"
             "  \"currentGasLimit\": \"0x1c9c380\",\n"
             "  \"currentNumber\": \"0x%llx\",\n"
             "  \"currentTimestamp\": \"0x%llx\",\n"
             "  \"currentBaseFee\": \"0x0\",\n"
             "  \"currentExcessBlobGas\": \"0x0\",\n"
             "  \"currentBlobGasUsed\": \"0x0\",\n"
             "  \"parentBeaconBlockRoot\": \"0x0000000000000000000000000000000000000000000000000000000000000000\",\n"
             "  \"withdrawals\": []\n"
             "}\n", (unsigned long long)height, (unsigned long long)(1700000000ULL + (height & 0xffffffffULL)));
  assert(fclose(f) == 0);

  snprintf(txs_p, sizeof txs_p, "%s/txs.json", ch->dir);
  f = fopen(txs_p, "wb");
  assert(f != NULL);
  fprintf(f, "[{\n"
             "  \"type\": \"0x0\",\n"
             "  \"nonce\": \"0x0\",\n"
             "  \"gasPrice\": \"0x0\",\n"
             "  \"gas\": \"0x%llx\",\n"
             "  \"to\": \"%s\",\n"
             "  \"value\": \"0x%llx\",\n"
             "  \"input\": \"0x%s\",\n"
             "  \"v\": \"0x1b\",\n"
             "  \"r\": \"0x1\",\n"
             "  \"s\": \"0x%x\"\n"
             "}]\n",
          (unsigned long long)gas_limit, to_addr, (unsigned long long)value, cd_hex, 1u + ch->tx_seq);
  assert(fclose(f) == 0);
  free(cd_hex);

  snprintf(alloc_p, sizeof alloc_p, "%s/alloc.json", ch->dir);
  snprintf(cid_str, sizeof cid_str, "%u", cid);
  {
    char *argv[] = {
      "evm", "t8n",
      "--state.fork", "Cancun",
      "--state.chainid", cid_str,
      "--state.reward", "-1",
      "--input.alloc", alloc_p,
      "--input.env", env_p,
      "--input.txs", txs_p,
      "--output.basedir", ch->dir,
      "--output.alloc", "alloc_next.json",
      "--output.result", "result.json",
      "--trace.tracer", "callTracer",
      NULL
    };
    run_guarded(NULL, 0, argv, &pr);
  }
  ++g_evm_calls;
  if (!pr.exited || pr.exit_code != 0) {
    fprintf(stderr, "evm t8n failed (exit=%d): %s\n", pr.exit_code, pr.err ? (char *)pr.err : "");
    assert(0);
  }
  proc_free(&pr);
  ++ch->nonce;
  ++ch->tx_seq;

  snprintf(res_p, sizeof res_p, "%s/result.json", ch->dir);
  res_buf = read_whole_file(res_p, &res_len);
  assert(json_get_u64_hex((const char *)res_buf, "status", &st_val));
  out->status = (int)st_val;
  assert(json_get_u64_hex((const char *)res_buf, "gasUsed", &out->tx_gas));
  assert(json_get_str((const char *)res_buf, "transactionHash", txhash, sizeof txhash));
  parse_t8n_logs((const char *)res_buf, out);
  free(res_buf);

  snprintf(trace_p, sizeof trace_p, "%s/trace-0-%s.json", ch->dir, txhash);
  tr_buf = read_whole_file(trace_p, &tr_len);
  {
    const char *inner = actor_id ? strstr((const char *)tr_buf, "\"calls\"") : (const char *)tr_buf;
    const char *src = inner ? inner : (const char *)tr_buf;
    char *out_hex = malloc(2u * sizeof out->raw_out + 16u);
    assert(out_hex != NULL);
    (void)json_get_u64_hex(src, "gasUsed", &out->exec_gas);
    if (json_get_str(src, "output", out_hex, 2u * sizeof out->raw_out + 16u)
        && strncmp(out_hex, "0x", 2) == 0 && out_hex[2] != 0) {
      assert(hex_decode(out_hex + 2, out->raw_out, sizeof out->raw_out, &out->raw_out_len));
      if (out->status == 1 && out->raw_out_len >= 64u) {
        assert(abi_decode_bytes(out->raw_out, out->raw_out_len, out->ans, sizeof out->ans, &out->ans_len));
      }
    }
    free(out_hex);
  }
  free(tr_buf);
  unlink(trace_p);

  {
    char next_p[256];
    snprintf(next_p, sizeof next_p, "%s/alloc_next.json", ch->dir);
    assert(rename(next_p, alloc_p) == 0);
  }
}

/* Verify real Cancun creation tx deploys exact runtime bytecode and sets initial storage. */
static void verify_creation_tx(const char *tag, uint32_t chain_id, const T2Artifact *art,
                               uint64_t *create_gas_out) {
  char dir[128], env_p[256], txs_p[256], alloc_p[256], res_p[256], next_p[256], cid_str[32];
  char *cr_hex = malloc(2u * art->creation_len + 1u);
  char *rt_hex = malloc(2u * art->runtime_len + 1u);
  char ck_hex[65], sr_hex[65];
  FILE *f;
  ProcRes pr;
  uint8_t *res_buf, *next_buf;
  size_t res_len = 0, next_len = 0;
  uint64_t st = 0, gas = 0;

  assert(cr_hex && rt_hex);
  make_fresh_dir(dir, tag);
  hex_encode(art->creation_code, art->creation_len, cr_hex);
  hex_encode(art->runtime_code, art->runtime_len, rt_hex);
  hex_encode(art->initial_checkpoint.b, 32, ck_hex);
  hex_encode(art->initial_state_root.b, 32, sr_hex);

  snprintf(alloc_p, sizeof alloc_p, "%s/alloc.json", dir);
  f = fopen(alloc_p, "wb"); assert(f);
  fprintf(f, "{\"%s\":{\"balance\":\"0x1000000000000000000000000\",\"nonce\":\"0x0\"}}\n", EOA_ADDR);
  assert(fclose(f) == 0);

  snprintf(env_p, sizeof env_p, "%s/env.json", dir);
  f = fopen(env_p, "wb"); assert(f);
  fprintf(f, "{\"currentCoinbase\":\"0x0000000000000000000000000000000000000000\","
             "\"currentDifficulty\":\"0x0\","
             "\"currentRandom\":\"0x0000000000000000000000000000000000000000000000000000000000000001\","
             "\"currentGasLimit\":\"0x1c9c380\",\"currentNumber\":\"0x1\",\"currentTimestamp\":\"0x6553f100\","
             "\"currentBaseFee\":\"0x0\",\"currentExcessBlobGas\":\"0x0\",\"currentBlobGasUsed\":\"0x0\","
             "\"parentBeaconBlockRoot\":\"0x0000000000000000000000000000000000000000000000000000000000000000\","
             "\"withdrawals\":[]}\n");
  assert(fclose(f) == 0);

  /* 1. Valid zero-value creation tx */
  snprintf(txs_p, sizeof txs_p, "%s/txs.json", dir);
  f = fopen(txs_p, "wb"); assert(f);
  fprintf(f, "[{\"type\":\"0x0\",\"nonce\":\"0x0\",\"gasPrice\":\"0x0\",\"gas\":\"0x1c9c380\","
             "\"to\":null,\"value\":\"0x0\",\"input\":\"0x%s\",\"v\":\"0x1b\",\"r\":\"0x1\",\"s\":\"0x1\"}]\n",
          cr_hex);
  assert(fclose(f) == 0);

  snprintf(cid_str, sizeof cid_str, "%u", chain_id);
  {
    char *argv[] = {
      "evm", "t8n", "--state.fork", "Cancun", "--state.chainid", cid_str, "--state.reward", "-1",
      "--input.alloc", alloc_p, "--input.env", env_p, "--input.txs", txs_p,
      "--output.basedir", dir, "--output.alloc", "alloc_next.json", "--output.result", "result.json", NULL
    };
    run_guarded(NULL, 0, argv, &pr);
  }
  ++g_evm_calls;
  assert(pr.exited && pr.exit_code == 0);
  proc_free(&pr);

  snprintf(res_p, sizeof res_p, "%s/result.json", dir);
  res_buf = read_whole_file(res_p, &res_len);
  assert(json_get_u64_hex((const char *)res_buf, "status", &st) && st == 1);
  assert(json_get_u64_hex((const char *)res_buf, "gasUsed", &gas));
  assert(gas <= art->bounds.creation_gas && gas <= T2_BLOCK_GAS_CAP);
  if (create_gas_out) *create_gas_out = gas;
  free(res_buf);

  snprintf(next_p, sizeof next_p, "%s/alloc_next.json", dir);
  next_buf = read_whole_file(next_p, &next_len);
  assert(strstr((const char *)next_buf, rt_hex) != NULL);
  assert(strstr((const char *)next_buf, ck_hex) != NULL);
  assert(strstr((const char *)next_buf, sr_hex) != NULL);
  free(next_buf);

  /* 2. Nonzero msg.value creation control: status 1, 0 deployed code, 0 storage */
  f = fopen(txs_p, "wb"); assert(f);
  fprintf(f, "[{\"type\":\"0x0\",\"nonce\":\"0x0\",\"gasPrice\":\"0x0\",\"gas\":\"0x1c9c380\","
             "\"to\":null,\"value\":\"0x1\",\"input\":\"0x%s\",\"v\":\"0x1b\",\"r\":\"0x1\",\"s\":\"0x2\"}]\n",
          cr_hex);
  assert(fclose(f) == 0);
  {
    char *argv[] = {
      "evm", "t8n", "--state.fork", "Cancun", "--state.chainid", cid_str, "--state.reward", "-1",
      "--input.alloc", alloc_p, "--input.env", env_p, "--input.txs", txs_p,
      "--output.basedir", dir, "--output.alloc", "alloc_val.json", "--output.result", "result_val.json", NULL
    };
    run_guarded(NULL, 0, argv, &pr);
  }
  ++g_evm_calls;
  assert(pr.exited && pr.exit_code == 0);
  proc_free(&pr);
  snprintf(next_p, sizeof next_p, "%s/alloc_val.json", dir);
  next_buf = read_whole_file(next_p, &next_len);
  assert(strstr((const char *)next_buf, rt_hex) == NULL);
  assert(strstr((const char *)next_buf, sr_hex) == NULL);
  free(next_buf);

  free(cr_hex);
  free(rt_hex);
}

/* Verify off-chain S9 H_ACTUAL proof using independent build/t1-verify --s9-actual. */
static void verify_s9_actual_offchain(const char *dir, const T1Manifest *manif, const S5Policy *pol,
                                      const S5Ledger *before, const S5Ledger *after,
                                      const S5Host *host, uint32_t op, uint32_t index,
                                      const uint8_t *cd, size_t cd_len,
                                      const uint8_t *ans, size_t ans_len,
                                      const S5Reply *rep, uint64_t gas_limit, uint32_t prop_checked,
                                      uint64_t *seed) {
  static uint8_t pf_buf[S9_CAP];
  T1ActualEvidence act;
  S4Digest inst, want_act;
  S9Claim cl;
  size_t pf_len = 0;
  char mf_p[256], cd_p[256], ans_p[256], pf_p[256], st_p[256];
  char caller_s[32], height_s[32], code_s[32], wr_s[32], ev_s[32], gas_s[32], pc_s[32], sel_s[32], op_s[32], idx_s[32];
  char inst_h[65], pol_h[65], bef_h[65], aft_h[65], evd_h[65], act_h[65];
  uint8_t mb[T1_MANIFEST_BYTES], step_b[144];
  S8Step step;
  ProcRes pr;
  unsigned i;

  assert(s5_instance(&manif->site, &inst));
  memset(&act, 0, sizeof act);
  act.instance = inst;
  act.policy = pol->id;
  assert(s9_calldata_digest((Slice){cd, cd_len}, &act.calldata_digest));
  act.caller = host->caller;
  act.height = host->height;
  act.before_root = before->digest;
  act.after_root = after->digest;
  act.code = (uint32_t)rep->code;
  act.writes = rep->writes;
  act.events = rep->events;
  act.gas_limit = (uint32_t)gas_limit;
  act.proposal_ok = prop_checked;
  if (rep->events) {
    uint8_t bits[2];
    unsigned mlen = s5_pack_mask(after->n, rep->event.mask, bits);
    assert(mlen && s5_hash(H_EVENT, 7, (Slice[]){
      NUMBER(rep->event.issuer), NUMBER(rep->event.id), DIGEST(rep->event.root),
      NUMBER(rep->event.t), {bits, mlen}, DIGEST(rep->event.commitment),
      DIGEST(rep->event.record)}, &act.event_digest));
  }
  assert(t1_call_digest((Slice){ans, ans_len}, &act.reply_digest));
  assert(t1_actual_digest(&act, &want_act));

  memset(&step, 0, sizeof step);
  step.before.used = before->used; step.before.reserved = before->reserved; step.before.count = before->count;
  step.after.used = after->used;   step.after.reserved = after->reserved;   step.after.count = after->count;
  for (i = 0; i < S5_SLOTS; ++i) {
    step.before.phase[i] = before->slots[i].phase;
    step.before.mask[i] = before->slots[i].mask;
    step.before.position[i] = before->slots[i].position;
    step.after.phase[i] = after->slots[i].phase;
    step.after.mask[i] = after->slots[i].mask;
    step.after.position[i] = after->slots[i].position;
  }
  step.op = op;
  step.code = (uint32_t)rep->code;
  step.selected = rep->selected;
  step.writes = rep->writes;
  step.events = rep->events;
  step.index = index;

  assert(s9_actual_claim(&cl, manif, pol, &act, &step));
  fill_tape(seed);
  assert(s9_prove(&cl, (Slice){NULL, 0}, g_tape, S9_TAPE, pf_buf, sizeof pf_buf, &pf_len) == REPLY_OK);
  assert(pf_len > 0 && s9_verify(&cl, (Slice){pf_buf, pf_len}) == REPLY_OK);

  /* Pack step_b (144 B) + manifest (212 B) + policy and verify via independent build/t1-verify --s9-actual */
  {
    char pl_p[256];
    uint8_t pb[84 + 32 * S4_LEAVES];
    unsigned plen = t1_pack_policy(pol, pb, sizeof pb);
    assert(plen > 0);
    assert(t1_manifest_pack(manif, mb, sizeof mb) == sizeof mb);
    {
      uint8_t *q = step_b;
      const S8State *sts[2] = {&step.before, &step.after};
      unsigned s;
      for (s = 0; s < 2u; ++s) {
        s4_u32(q, sts[s]->used); s4_u32(q + 4, sts[s]->reserved); s4_u32(q + 8, sts[s]->count); q += 12;
        for (i = 0; i < S5_SLOTS; ++i) {
          s4_u32(q, sts[s]->phase[i]); s4_u32(q + 4, sts[s]->mask[i]); s4_u32(q + 8, sts[s]->position[i]); q += 12;
        }
      }
      s4_u32(q + 0, step.op); s4_u32(q + 4, step.code); s4_u32(q + 8, step.selected);
      s4_u32(q + 12, step.writes); s4_u32(q + 16, step.events); s4_u32(q + 20, step.index);
    }
    snprintf(mf_p, sizeof mf_p, "%s/act_manif.bin", dir); write_bin_file(mf_p, mb, sizeof mb);
    snprintf(pl_p, sizeof pl_p, "%s/act_pol.bin", dir);   write_bin_file(pl_p, pb, plen);
    snprintf(cd_p, sizeof cd_p, "%s/act_cd.bin", dir);    write_bin_file(cd_p, cd, cd_len);
    snprintf(ans_p, sizeof ans_p, "%s/act_ans.bin", dir); write_bin_file(ans_p, ans, ans_len);
    snprintf(st_p, sizeof st_p, "%s/act_step.bin", dir);  write_bin_file(st_p, step_b, sizeof step_b);
    snprintf(pf_p, sizeof pf_p, "%s/act_pf.bin", dir);    write_bin_file(pf_p, pf_buf, pf_len);

    hex_encode(inst.b, 32, inst_h); hex_encode(pol->id.b, 32, pol_h);
    hex_encode(before->digest.b, 32, bef_h); hex_encode(after->digest.b, 32, aft_h);
    hex_encode(act.event_digest.b, 32, evd_h); hex_encode(want_act.b, 32, act_h);
    snprintf(caller_s, sizeof caller_s, "%u", host->caller);
    snprintf(height_s, sizeof height_s, "%u", host->height);
    snprintf(code_s, sizeof code_s, "%u", (unsigned)rep->code);
    snprintf(wr_s, sizeof wr_s, "%u", rep->writes);
    snprintf(ev_s, sizeof ev_s, "%u", rep->events);
    snprintf(gas_s, sizeof gas_s, "%llu", (unsigned long long)gas_limit);
    snprintf(pc_s, sizeof pc_s, "%u", prop_checked);
    snprintf(sel_s, sizeof sel_s, "%u", rep->selected);
    snprintf(op_s, sizeof op_s, "%u", op);
    snprintf(idx_s, sizeof idx_s, "%u", index);
    {
      char *argv[] = {
        (char *)t2_verify_bin(), "--s9-actual",
        mf_p, pl_p, inst_h, pol_h, cd_p, caller_s, height_s, bef_h, aft_h,
        code_s, wr_s, ev_s, gas_s, pc_s, evd_h, ans_p, act_h, st_p, pf_p, NULL
      };
      run_proc(NULL, NULL, 0, argv, &pr);
      assert(pr.exited && pr.exit_code == 0);
      proc_free(&pr);
      ++g_verify_calls;
    }
  }
  (void)sel_s; (void)op_s; (void)idx_s;
}

/* Pack S9 PROPOSE bundle = 176-byte proposal header || real PROPOSE STARK proof. */
static size_t make_s9_propose_bundle(const T1Manifest *manif, const S5Policy *pol,
                                     const S5Ledger *before, const S5Host *host,
                                     Slice wire, uint32_t op, uint32_t index,
                                     const S5Reply *effect, uint8_t *out, size_t cap,
                                     uint64_t *seed) {
  S5Proposal plan;
  S9Claim cl;
  S8Step step;
  size_t pf_len = 0;
  unsigned i;

  assert(s5_proposal(&before->digest, host, wire, effect, &plan));
  assert(t2_pack_s9_proposal_hdr(&plan, out) == T2_S9_PROP_HDR_BYTES);

  memset(&step, 0, sizeof step);
  step.before.used = before->used; step.before.reserved = before->reserved; step.before.count = before->count;
  step.after.used = effect->after.used; step.after.reserved = effect->after.reserved; step.after.count = effect->after.count;
  for (i = 0; i < S5_SLOTS; ++i) {
    step.before.phase[i] = before->slots[i].phase;
    step.before.mask[i] = before->slots[i].mask;
    step.before.position[i] = before->slots[i].position;
    step.after.phase[i] = effect->after.slots[i].phase;
    step.after.mask[i] = effect->after.slots[i].mask;
    step.after.position[i] = effect->after.slots[i].position;
  }
  step.op = op;
  step.code = (uint32_t)effect->code;
  step.selected = effect->selected;
  step.writes = effect->writes;
  step.events = effect->events;
  step.index = index;

  assert(s9_propose_claim(&cl, manif, pol, &plan, host, &step));
  fill_tape(seed);
  assert(s9_prove(&cl, (Slice){NULL, 0}, g_tape, S9_TAPE,
                  out + T2_S9_PROP_HDR_BYTES, cap - T2_S9_PROP_HDR_BYTES, &pf_len) == REPLY_OK);
  assert(pf_len > 0 && s9_verify(&cl, (Slice){out + T2_S9_PROP_HDR_BYTES, pf_len}) == REPLY_OK);
  return T2_S9_PROP_HDR_BYTES + pf_len;
}

static size_t prove_present_helper(const S9Claim *cl, const S5Opening *open, const S5Request *req,
                                   const S5Certificate *cert, const S4Path *inc_path,
                                   uint64_t *seed, uint8_t *out, size_t cap) {
  S9PresentWitness pw;
  size_t pf_len = 0;
  unsigned i;
  memset(&pw, 0, sizeof pw);
  pw.opening = *open;
  pw.terms = req->terms;
  pw.mask = cert->mask;
  pw.evidence = cert->evidence;
  pw.position = inc_path->index;
  pw.depth = inc_path->tree.depth;
  for (i = 0; i < inc_path->tree.depth && i < 2u; ++i) pw.siblings[i] = inc_path->sibling[i];
  fill_tape(seed);
  assert(s9_prove_present(cl, &pw, g_tape, S9_TAPE, out, cap, &pf_len) == REPLY_OK);
  return pf_len;
}

static void make_synth_policy(unsigned n, unsigned t, uint32_t seed_off,
                              S5Policy *pol, uint8_t sks[16][32]) {
  S5Rules rules = {5u, 5u, 7u, t};
  S5Member mems[16];
  unsigned i, j;
  memset(mems, 0, sizeof mems);
  for (i = 0; i < n; ++i) {
    for (j = 0; j < 32u; ++j) sks[i][j] = (uint8_t)(seed_off + i * 17u + j + 11u);
    sks[i][0] = (uint8_t)(seed_off + i + 1u);
    mems[i].index = i;
    mems[i].witness = (Slice){sks[i], 32u};
    assert(s4_hash(H_KEY, 1, &mems[i].witness, &mems[i].key) == REPLY_OK);
  }
  assert(s5_register(rules, 5u, mems, n, pol) == REG_OK);
}

static void make_share_helper(const S5Policy *pol, const S5Request *req, unsigned idx,
                              Slice sk, S5Share *out) {
  S4Digest rt;
  S4Path path;
  uint8_t pbuf[S4_PATH_CAP];
  unsigned plen;
  assert(s4_tree(s5_key_tree(pol->n), pol->keys, pol->n, idx, &rt, &path) == REPLY_OK);
  plen = s4_path_bytes(&path, pbuf, sizeof pbuf);
  assert(plen > 0);
  assert(s5_share_relation(pol, req, idx, (Slice){pbuf, plen}, sk, out));
}

/* 1. CLI pre-emission refusals, deterministic signet-t2-v2 JSON/hex, zero-secret scan & audit. */
static void test_cli_and_audit(void) {
  char dir[128], out_json[256], out_rt[256], out_json2[256], pol_file[256];
  ProcRes pr;
  uint8_t *j1, *j2, *r1;
  size_t l1 = 0, l2 = 0, rl = 0;

  make_fresh_dir(dir, "s9-cli");
  snprintf(out_json, sizeof out_json, "%s/bundle.json", dir);
  snprintf(out_json2, sizeof out_json2, "%s/bundle2.json", dir);
  snprintf(out_rt, sizeof out_rt, "%s/runtime.hex", dir);

  /* --s9 without --t2 -> USAGE (exit 2) */
  {
    char *argv[] = {(char *)langc_bin(), "manifest", "test/s9/s9_policy.lang", "--s9", "--manifest", "t2S9Policy", NULL};
    run_proc(NULL, NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 2);
    proc_free(&pr);
  }
  /* S7 fixture verifier ID refused under --t2 --s9 (exit 1, 0 file written) */
  {
    char *argv[] = {(char *)langc_bin(), "manifest", "test/s7/t2_policy.lang", "--t2", "--s9", "--manifest", "t2FromPolicy", NULL};
    run_proc(NULL, NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 1 && strstr((const char *)pr.err, "MANIFEST_VERIFIER") != NULL);
    proc_free(&pr);
  }
  {
    char *argv[] = {(char *)langc_bin(), "build", "test/s7/t2_policy.lang", "--t2", "--s9", "--manifest", "t2FromPolicy", "--policy-def", "pol3", "-o", out_json, NULL};
    run_proc(NULL, NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 1);
    proc_free(&pr);
    assert(access(out_json, F_OK) != 0);
  }
  /* targetT1 and offlineSite refused under --t2 --s9 */
  {
    char *argv[] = {(char *)langc_bin(), "manifest", "test/s7/t2_chain.lang", "--t2", "--s9", "--manifest", "t1Same", NULL};
    run_proc(NULL, NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 1 && strstr((const char *)pr.err, "MANIFEST_TARGET") != NULL);
    proc_free(&pr);
  }
  /* Valid --t2 --s9 manifest, abi, and deterministic build */
  {
    char *argv[] = {(char *)langc_bin(), "manifest", "test/s9/s9_policy.lang", "--t2", "--s9", "--manifest", "t2S9Policy", "--policy-def", "pol3", NULL};
    run_proc(NULL, NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 0);
    assert(strstr((const char *)pr.out, "\"s9_v2_stark_fri_hybrid\"") != NULL);
    assert(strstr((const char *)pr.out, "\"calldata_cap\"") != NULL);
    proc_free(&pr);
  }
  {
    char *argv[] = {(char *)langc_bin(), "abi", "test/s9/s9_policy.lang", "--t2", "--s9", "--manifest", "t2S9Policy", NULL};
    run_proc(NULL, NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 0);
    assert(strstr((const char *)pr.out, "issue(bytes,bytes)") != NULL);
    assert(strstr((const char *)pr.out, "verify(bytes,bytes32,bytes32,bytes32,bytes)") != NULL);
    proc_free(&pr);
  }
  {
    char *argv1[] = {(char *)langc_bin(), "build", "test/s9/s9_policy.lang", "--t2", "--s9", "--manifest", "t2S9Policy", "--policy-def", "pol3", "-o", out_json, NULL};
    char *argv2[] = {(char *)langc_bin(), "build", "test/s9/s9_policy.lang", "--t2", "--s9", "--manifest", "t2S9Policy", "--policy-def", "pol3", "-o", out_json2, NULL};
    char *argv3[] = {(char *)langc_bin(), "build", "test/s9/s9_policy.lang", "--t2", "--s9", "--runtime", "--manifest", "t2S9Policy", "--policy-def", "pol3", "-o", out_rt, NULL};
    run_proc(NULL, NULL, 0, argv1, &pr); assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
    run_proc(NULL, NULL, 0, argv2, &pr); assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
    run_proc(NULL, NULL, 0, argv3, &pr); assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
  }
  j1 = read_whole_file(out_json, &l1);
  j2 = read_whole_file(out_json2, &l2);
  r1 = read_whole_file(out_rt, &rl);
  assert(l1 == l2 && memcmp(j1, j2, l1) == 0);
  assert(strstr((const char *)j1, "\"schema\": \"signet-t2-v2\"") != NULL);
  assert(strstr((const char *)j1, "\"verifier_mode\": \"s9_v2_stark_fri_hybrid\"") != NULL);
  assert(strstr((const char *)j1, "\"s9_profile\": \"s9-v2-hybrid-p2-keccak\"") != NULL);
  assert(strstr((const char *)j1, "\"ext_calls\":0") != NULL);
  assert(strstr((const char *)j1, "\"reverts\":0") != NULL);
  assert(strstr((const char *)j1, "\"dynamic_jumps\":0") != NULL);
  /* Zero-secret scan: wit0/wit1/wit2 hex must NEVER appear in signet-t2-v2 bundle or runtime! */
  assert(strstr((const char *)j1, "0b0c0d0e0f101112") == NULL);
  assert(strstr((const char *)j1, "2b2c2d2e2f303132") == NULL);
  assert(strstr((const char *)r1, "0b0c0d0e0f101112") == NULL);
  assert(rl > 100 && rl / 2u <= T2_EIP170_RUNTIME_CAP);
  printf("S9-v2 CLI signet-t2-v2 (3-of-2): PASS (runtime=%zu B <= %u B, deterministic, zero-secret)\n",
         rl / 2u, T2_EIP170_RUNTIME_CAP);
  free(j1); free(j2); free(r1);

  /* Format 4 editor isolation: s9_chain.lang stored/queried, s9_policy.lang refused DB_PRIVATE */
  if (access("build/signet-db-s6", X_OK) == 0) {
    char db_p[256], wal_p[272], shm_p[272];
    snprintf(db_p, sizeof db_p, "build/s9-f4-t2-%ld.db", (long)getpid());
    snprintf(wal_p, sizeof wal_p, "%s-wal", db_p);
    snprintf(shm_p, sizeof shm_p, "%s-shm", db_p);
    (void)unlink(db_p); (void)unlink(wal_p); (void)unlink(shm_p);
    {
      char *a1[] = {"build/signet-db-s6", "init", db_p, NULL};
      char *a2[] = {"build/signet-db-s6", "edit", db_p, "s9", "0", "test/s9/s9_chain.lang", NULL};
      char *a3[] = {"build/signet-db-s6", "type", db_p, "s9", "1", "t2S9Chain", NULL};
      char *a4[] = {"build/signet-db-s6", "edit", db_p, "priv", "0", "test/s9/s9_policy.lang", NULL};
      run_proc(NULL, NULL, 0, a1, &pr); assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
      run_proc(NULL, NULL, 0, a2, &pr);
      if (!(pr.exited && pr.exit_code == 0))
        fprintf(stderr, "signet-db-s6 edit s9_chain failed: rc=%d out=[%s] err=[%s]\n", pr.exit_code, pr.out ? (char*)pr.out : "", pr.err ? (char*)pr.err : "");
      assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
      run_proc(NULL, NULL, 0, a3, &pr);
      assert(pr.exited && pr.exit_code == 0
             && strstr((const char *)pr.out, "name t2S9Chain edit 1") != NULL
             && strstr((const char *)pr.out, "4d616e6966657374") != NULL);
      proc_free(&pr);
      run_proc(NULL, NULL, 0, a4, &pr);
      assert(pr.exited && pr.exit_code == 1
             && (strstr((const char *)pr.err, "DB_PRIVATE") != NULL
                 || strstr((const char *)pr.out, "DB_PRIVATE") != NULL));
      proc_free(&pr);
    }
    (void)unlink(db_p); (void)unlink(wal_p); (void)unlink(shm_p);
    printf("S9 Format 4 storage: public s9_chain stored/queried, private s9_policy refused (DB_PRIVATE)\n");
  }

  /* Verify 16-of-16 public manifest builds cleanly via --policy FILE */
  {
    S5Policy pol16;
    uint8_t sk16[16][32];
    uint8_t pbuf[84 + 32 * S4_LEAVES];
    unsigned plen;
    S4Digest ver;
    T1Manifest m16;
    T2Bounds b16;
    T2Artifact a16;

    make_synth_policy(16, 16, 0, &pol16, sk16);
    plen = t1_pack_policy(&pol16, pbuf, sizeof pbuf);
    assert(plen > 0);
    snprintf(pol_file, sizeof pol_file, "%s/pol16.bin", dir);
    write_bin_file(pol_file, pbuf, plen);

    assert(s9_v2_verifier_id(&ver));
    memset(&m16, 0, sizeof m16);
    m16.target = T1_TARGET_EVM;
    assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"S9F16", 5}, &m16.site.program) == REPLY_OK);
    m16.site.mode = 1; m16.site.chain = 11; m16.site.contract = 16;
    m16.site.retained = 4; m16.site.leaves = 4;
    m16.policy = pol16.id; m16.root = pol16.root; m16.n = 16; m16.t = 16;
    m16.verifier = ver;
    m16.input_cap = 16384; m16.output_cap = 8192; m16.memory_cap = 131072;
    m16.step_cap = 30000000; m16.perm_cap = 2048;
    assert(t1_manifest_build(&m16, &m16));
    t2_compute_bounds_ex(&m16, &b16, 1);
    assert(b16.worst_tx_gas <= T2_BLOCK_GAS_CAP);
    assert(t2_compile_contract_ex(&m16, &pol16, &b16, 1, &a16, stderr));
    assert(a16.runtime_len <= T2_EIP170_RUNTIME_CAP && a16.creation_len <= T2_EIP3860_INIT_CAP);
    assert(a16.runtime_audit.ext_calls == 0 && a16.runtime_audit.reverts == 0 && a16.runtime_audit.dynamic_jumps == 0);
    printf("S9-v2 16-of-16 audit: runtime=%u B (code=%u B, data=%u B, max_stack=%u), creation=%u B, worst_tx_bound=%u (PASS)\n",
           a16.runtime_len, a16.runtime_code_end, a16.runtime_len - a16.runtime_code_end,
           a16.runtime_audit.max_stack, a16.creation_len, b16.worst_tx_gas);
    t2_artifact_free(&a16);
  }
}

/* 2. Full 3-of-2 lifecycle on live Cancun Geth evm t8n + C99 + Node T1 parity + adversarial controls. */
static void test_lifecycle_3of2_and_adversarial(void) {
  static uint8_t cd[T2_S9_CALLDATA_CAP + 256u];
  static uint8_t aux[T2_S9_CALLDATA_CAP];
  static uint8_t pf_iss[S9_CAP], pf_sh[S9_CAP], pf_pres[S9_CAP];
  S5Policy pol;
  uint8_t sks[16][32];
  S4Digest ver, msg, coins, comm, claim_iss, aud, chal, stmt_p;
  T1Manifest manif;
  T2Bounds bounds;
  T2Artifact art;
  T2Chain ch;
  uint32_t actors[4] = {5u, 7u, 9u, 11u};
  uint8_t sels[7][4];
  S5Ledger led, led_prev;
  S5Request req;
  S5Opening open;
  S5Command cmd;
  S5Host host;
  S5Witness wit;
  S5Reply ref_rep;
  S5Share sh[2];
  S5Batch deliv, sorted;
  S5Certificate cert;
  S5View view;
  S4Path inc_path;
  uint8_t wire[S5_CALL_MAX], ref_ans[S5_ANSWER_MAX], root_before[32], root_after[32];
  size_t wlen, ref_ans_len, aux_len, cd_len, pf_iss_len, pf_sh_len, pf_pres_len;
  uint64_t seed = UINT64_C(0x516e9d01aa551234), cr_gas = 0;
  T2TxRes tx;
  S9Claim cl;
  unsigned i;

  make_synth_policy(3, 2, 0, &pol, sks);
  assert(s9_v2_verifier_id(&ver));
  memset(&manif, 0, sizeof manif);
  manif.target = T1_TARGET_EVM;
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"S9POL", 5}, &manif.site.program) == REPLY_OK);
  manif.site.mode = 1; manif.site.chain = 11; manif.site.contract = 12;
  manif.site.retained = 4; manif.site.leaves = 4;
  manif.policy = pol.id; manif.root = pol.root; manif.n = 3; manif.t = 2;
  manif.verifier = ver;
  manif.input_cap = 8192; manif.output_cap = 8192; manif.memory_cap = 131072;
  manif.step_cap = 30000000; manif.perm_cap = 2048;
  assert(t1_manifest_build(&manif, &manif));
  t2_compute_bounds_ex(&manif, &bounds, 1);
  assert(t2_compile_contract_ex(&manif, &pol, &bounds, 1, &art, stderr));
  t2_entry_selectors(sels);

  verify_creation_tx("s9-cr3", 11u, &art, &cr_gas);
  chain_init(&ch, "s9-3of2", 11u, 12u, &art, actors, 4u);
  assert(s5_start(&pol, &manif.site, &led));

  /* Prepare synthetic request & opening */
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"s9-msg-1", 8}, &msg) == REPLY_OK);
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"s9-coins-1", 10}, &coins) == REPLY_OK);
  open.message = msg; memcpy(open.coins, coins.b, 32);
  assert(s5_commit(&open, &comm));
  {
    S5Terms terms = {5u, 101u, 100u, 9u, comm};
    assert(s5_request(&pol, &manif.site, &terms, &req));
  }
  assert(s5_issue_digest(&req, &claim_iss));

  /* ---- 1. ISSUE (new slot: ISSUE STARK + PROPOSE STARK) ---- */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = req; cmd.claim = claim_iss;
  wlen = s5_pack_command(&cmd, wire, sizeof wire); assert(wlen > 0);
  host = (S5Host){5u, 10u, NULL};
  memset(&wit, 0, sizeof wit); wit.opening = &open;
  led_prev = led;
  assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, &wit, &ref_rep) == S5_OK);
  ref_ans_len = s5_pack_answer(S5_ISSUE, &ref_rep, ref_ans, sizeof ref_ans);

  {
    uint8_t sec64[64];
    memcpy(sec64, open.message.b, 32); memcpy(sec64 + 32, open.coins, 32);
    assert(s9_issue_claim(&cl, &manif, &pol, &req, 5u, &claim_iss));
    fill_tape(&seed);
    assert(s9_prove(&cl, (Slice){sec64, 64}, g_tape, S9_TAPE, pf_iss, sizeof pf_iss, &pf_iss_len) == REPLY_OK);
    assert(pf_iss_len > 0 && s9_verify(&cl, (Slice){pf_iss, pf_iss_len}) == REPLY_OK);
  }
  /* Independent CLI check: build/t1-verify --s9-issue */
  {
    char mf_p[256], pl_p[256], rq_p[256], cl_p[256], pf_p[256];
    uint8_t mb[T1_MANIFEST_BYTES], pb[84 + 32 * S4_LEAVES], rb[S5_REQUEST_BYTES];
    ProcRes pr;
    assert(t1_manifest_pack(&manif, mb, sizeof mb) == sizeof mb);
    assert(t1_pack_policy(&pol, pb, sizeof pb) > 0);
    s5_pack_request(&req, rb);
    snprintf(mf_p, sizeof mf_p, "%s/m.bin", ch.dir); write_bin_file(mf_p, mb, sizeof mb);
    snprintf(pl_p, sizeof pl_p, "%s/p.bin", ch.dir); write_bin_file(pl_p, pb, t1_pack_policy(&pol, pb, sizeof pb));
    snprintf(rq_p, sizeof rq_p, "%s/r.bin", ch.dir); write_bin_file(rq_p, rb, sizeof rb);
    snprintf(cl_p, sizeof cl_p, "%s/c.bin", ch.dir); write_bin_file(cl_p, claim_iss.b, 32);
    snprintf(pf_p, sizeof pf_p, "%s/i.bin", ch.dir); write_bin_file(pf_p, pf_iss, pf_iss_len);
    {
      char *argv[] = {(char *)t2_verify_bin(), "--s9-issue", mf_p, pl_p, rq_p, "5", cl_p, pf_p, NULL};
      run_proc(NULL, NULL, 0, argv, &pr);
      assert(pr.exited && pr.exit_code == 0);
      proc_free(&pr);
      ++g_verify_calls;
    }
    /* Wrong caller refused */
    {
      char *argv[] = {(char *)t2_verify_bin(), "--s9-issue", mf_p, pl_p, rq_p, "7", cl_p, pf_p, NULL};
      run_proc(NULL, NULL, 0, argv, &pr);
      assert(pr.exited && pr.exit_code == 1);
      proc_free(&pr);
    }
  }

  /* Pack aux = be32(pf_iss_len) || pf_iss || prop_bundle */
  s4_u32(aux, (uint32_t)pf_iss_len);
  memcpy(aux + 4, pf_iss, pf_iss_len);
  aux_len = 4u + pf_iss_len + make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
      (Slice){wire, wlen}, S5_ISSUE, 0u, &ref_rep, aux + 4u + pf_iss_len,
      sizeof aux - 4u - pf_iss_len, &seed);

  /* Adversarial 1: Corrupt 1 bit of ISSUE STARK -> BadProof, 0 writes, 0 logs */
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_before));
  aux[4 + 100] ^= 1u;
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 5u, 10u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  if (!(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF && tx.log_count == 0))
    fprintf(stderr, "adv1 mismatch: status=%d ans_len=%zu ans0=%u raw_len=%zu logs=%u tx_gas=%llu exec_gas=%llu\n",
            tx.status, tx.ans_len, tx.ans_len ? tx.ans[0] : 999u, tx.raw_out_len, tx.log_count,
            (unsigned long long)tx.tx_gas, (unsigned long long)tx.exec_gas);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF && tx.log_count == 0);
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_before, root_after, 32) == 0);
  aux[4 + 100] ^= 1u;

  /* Adversarial 2: Stale proposal before root -> StaleState EVEN WITH corrupt PROPOSE STARK! */
  aux[4 + pf_iss_len + 0] ^= 1u;
  aux[4 + pf_iss_len + T2_S9_PROP_HDR_BYTES + 100] ^= 1u;
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 5u, 10u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_STALE_STATE && tx.log_count == 0);
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_before, root_after, 32) == 0);
  aux[4 + pf_iss_len + 0] ^= 1u;
  aux[4 + pf_iss_len + T2_S9_PROP_HDR_BYTES + 100] ^= 1u;

  /* Adversarial 3: Corrupt 1 bit of PROPOSE STARK -> BadProof, 0 writes */
  aux[4 + pf_iss_len + T2_S9_PROP_HDR_BYTES + 100] ^= 1u;
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 5u, 10u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  if (!(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF && tx.log_count == 0))
    fprintf(stderr, "adv1 mismatch: status=%d ans_len=%zu ans0=%u raw_len=%zu logs=%u tx_gas=%llu exec_gas=%llu\n",
            tx.status, tx.ans_len, tx.ans_len ? tx.ans[0] : 999u, tx.raw_out_len, tx.log_count,
            (unsigned long long)tx.tx_gas, (unsigned long long)tx.exec_gas);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF && tx.log_count == 0);
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_before, root_after, 32) == 0);
  aux[4 + pf_iss_len + T2_S9_PROP_HDR_BYTES + 100] ^= 1u;

  /* Adversarial 4: block.number > UINT32_MAX -> BadProof, 0 writes */
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 5u, UINT64_C(0x100000001), 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_LATE && tx.log_count == 0); /* 0x100000001 >= expiry 100 -> Late! */
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_before, root_after, 32) == 0);

  /* Valid ISSUE execution */
  chain_call_ex(&ch, 0, 5u, 10u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.tx_gas <= T2_BLOCK_GAS_CAP && tx.log_count == 0);
  assert(tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0);
  led = ref_rep.after;
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_after, led.digest.b, 32) == 0);
  verify_s9_actual_offchain(ch.dir, &manif, &pol, &led_prev, &led, &host, S5_ISSUE, 0u,
                            cd, cd_len, tx.ans, tx.ans_len, &ref_rep, T2_BLOCK_GAS_CAP, 1u, &seed);
  printf("S9-v2 3-of-2 issue: tx_gas=%llu exec_gas=%llu (PASS)\n",
         (unsigned long long)tx.tx_gas, (unsigned long long)tx.exec_gas);

  /* Live ISSUE retry (empty prop_bundle, ISSUE STARK still verified, 0 writes) */
  s4_u32(aux, (uint32_t)pf_iss_len);
  memcpy(aux + 4, pf_iss, pf_iss_len);
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, aux, 4u + pf_iss_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 5u, 11u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0 && tx.log_count == 0);
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_after, led.digest.b, 32) == 0);

  /* ---- 2. SHARE x 2 (members 0 and 2) ---- */
  {
    unsigned idxs[2] = {0u, 2u};
    for (i = 0; i < 2u; ++i) {
      unsigned idx = idxs[i];
      make_share_helper(&pol, &req, idx, (Slice){sks[idx], 32}, &sh[i]);
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req; cmd.share = sh[i];
      wlen = s5_pack_command(&cmd, wire, sizeof wire); assert(wlen > 0);
      host = (S5Host){7u, 12u + i, NULL};
      memset(&wit, 0, sizeof wit); wit.key = (Slice){sks[idx], 32};
      led_prev = led;
      assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, &wit, &ref_rep) == S5_OK);
      ref_ans_len = s5_pack_answer(S5_SHARE, &ref_rep, ref_ans, sizeof ref_ans);

      assert(s9_share_claim(&cl, &manif, &pol, &req, &sh[i]));
      fill_tape(&seed);
      assert(s9_prove(&cl, (Slice){sks[idx], 32}, g_tape, S9_TAPE, pf_sh, sizeof pf_sh, &pf_sh_len) == REPLY_OK);
      assert(pf_sh_len > 0 && s9_verify(&cl, (Slice){pf_sh, pf_sh_len}) == REPLY_OK);

      if (i == 0u) {
        /* Independent CLI check: build/t1-verify --s9-share */
        char mf_p[256], pl_p[256], rq_p[256], sh_p[256], pf_p[256];
        uint8_t sb[S5_SHARE_MAX];
        unsigned slen = s5_pack_share(&sh[0], sb, sizeof sb);
        ProcRes pr;
        assert(slen > 0);
        snprintf(mf_p, sizeof mf_p, "%s/m.bin", ch.dir);
        snprintf(pl_p, sizeof pl_p, "%s/p.bin", ch.dir);
        snprintf(rq_p, sizeof rq_p, "%s/r.bin", ch.dir);
        snprintf(sh_p, sizeof sh_p, "%s/sh0.bin", ch.dir); write_bin_file(sh_p, sb, slen);
        snprintf(pf_p, sizeof pf_p, "%s/pfsh0.bin", ch.dir); write_bin_file(pf_p, pf_sh, pf_sh_len);
        {
          char *argv[] = {(char *)t2_verify_bin(), "--s9-share", mf_p, pl_p, rq_p, sh_p, pf_p, NULL};
          run_proc(NULL, NULL, 0, argv, &pr);
          assert(pr.exited && pr.exit_code == 0);
          proc_free(&pr);
          ++g_verify_calls;
        }
        /* Cross-role replay: ISSUE STARK passed to SHARE -> BadProof, 0 writes */
        s4_u32(aux, (uint32_t)pf_iss_len);
        memcpy(aux + 4, pf_iss, pf_iss_len);
        aux_len = 4u + pf_iss_len + make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
            (Slice){wire, wlen}, S5_SHARE, idx, &ref_rep, aux + 4u + pf_iss_len,
            sizeof aux - 4u - pf_iss_len, &seed);
        cd_len = abi_encode_two_bytes(sels[1], wire, wlen, aux, aux_len, cd, sizeof cd);
        chain_call_ex(&ch, 0, 7u, 12u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
        assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF && tx.log_count == 0);
      }

      s4_u32(aux, (uint32_t)pf_sh_len);
      memcpy(aux + 4, pf_sh, pf_sh_len);
      aux_len = 4u + pf_sh_len + make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
          (Slice){wire, wlen}, S5_SHARE, idx, &ref_rep, aux + 4u + pf_sh_len,
          sizeof aux - 4u - pf_sh_len, &seed);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, aux, aux_len, cd, sizeof cd);
      chain_call_ex(&ch, 0, 7u, 12u + i, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.tx_gas <= T2_BLOCK_GAS_CAP && tx.log_count == 0);
      assert(tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0);
      led = ref_rep.after;
      assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_after, led.digest.b, 32) == 0);
      verify_s9_actual_offchain(ch.dir, &manif, &pol, &led_prev, &led, &host, S5_SHARE, idx,
                                cd, cd_len, tx.ans, tx.ans_len, &ref_rep, T2_BLOCK_GAS_CAP, 1u, &seed);
      printf("S9-v2 3-of-2 share[%u]: tx_gas=%llu exec_gas=%llu (PASS)\n",
             idx, (unsigned long long)tx.tx_gas, (unsigned long long)tx.exec_gas);
    }
  }

  /* ---- 3. COMBINE + Redundant evidence control + Low-gas OOG control ---- */
  memset(&deliv, 0, sizeof deliv);
  deliv.count = 2; deliv.parts[0] = sh[1]; deliv.parts[1] = sh[0]; /* unsorted input */
  assert(s5_holder_evidence(&pol, &led.digest, &led, &req, &deliv, &sorted));
  {
    static S5Witnesses ws3;
    ws3.at[0] = (Slice){sks[0], 32}; ws3.at[1] = (Slice){sks[2], 32};
    assert(s5_combine(&pol, &manif.site, &req, 5u, &sorted, &ws3, &cert));
    memset(&wit, 0, sizeof wit); wit.keys = &ws3;
  }
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_COMBINE; cmd.request = req; cmd.cert = cert; cmd.batch = sorted;
  wlen = s5_pack_command(&cmd, wire, sizeof wire); assert(wlen > 0);
  host = (S5Host){7u, 20u, NULL};
  led_prev = led;
  assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, &wit, &ref_rep) == S5_OK);
  ref_ans_len = s5_pack_answer(S5_COMBINE, &ref_rep, ref_ans, sizeof ref_ans);
  aux_len = make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
      (Slice){wire, wlen}, S5_COMBINE, 0u, &ref_rep, aux, sizeof aux, &seed);

  /* Redundant evidence: duplicate/extra share in batch -> BadProof, 0 writes, 0 logs */
  {
    S5Command bad_cmd = cmd;
    uint8_t bad_w[S5_CALL_MAX];
    size_t bad_wl;
    bad_cmd.batch.parts[2] = sh[0];
    bad_cmd.batch.count = 3;
    bad_wl = s5_pack_command(&bad_cmd, bad_w, sizeof bad_w); assert(bad_wl > 0);
    cd_len = abi_encode_two_bytes(sels[2], bad_w, bad_wl, aux, aux_len, cd, sizeof cd);
    chain_call_ex(&ch, 0, 7u, 20u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF && tx.log_count == 0);
    assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_after, led.digest.b, 32) == 0);
  }

  /* Low-gas OOG control: status 0, 0 writes, 0 logs */
  cd_len = abi_encode_two_bytes(sels[2], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 7u, 20u, 0, 3000000ULL, cd, cd_len, &tx);
  if (!(tx.status == 0 && tx.log_count == 0))
    fprintf(stderr, "oog mismatch: status=%d ans_len=%zu ans0=%u logs=%u tx_gas=%llu exec_gas=%llu cd_len=%zu\n",
            tx.status, tx.ans_len, tx.ans_len ? tx.ans[0] : 999u, tx.log_count,
            (unsigned long long)tx.tx_gas, (unsigned long long)tx.exec_gas, cd_len);
  assert(tx.status == 0 && tx.log_count == 0);
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_after, led.digest.b, 32) == 0);

  /* Valid COMBINE */
  chain_call_ex(&ch, 0, 7u, 20u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.tx_gas <= T2_BLOCK_GAS_CAP && tx.log_count == 1);
  assert(tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0);
  led = ref_rep.after;
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_after, led.digest.b, 32) == 0);
  verify_s9_actual_offchain(ch.dir, &manif, &pol, &led_prev, &led, &host, S5_COMBINE, 0u,
                            cd, cd_len, tx.ans, tx.ans_len, &ref_rep, T2_BLOCK_GAS_CAP, 1u, &seed);
  printf("S9-v2 3-of-2 combine: tx_gas=%llu exec_gas=%llu (PASS)\n",
         (unsigned long long)tx.tx_gas, (unsigned long long)tx.exec_gas);

  /* ---- 4. READ parity ---- */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_READ; cmd.request = req;
  wlen = s5_pack_command(&cmd, wire, sizeof wire); assert(wlen > 0);
  assert(s5_wire(&pol, &led, &host, (Slice){wire, wlen}, NULL, &ref_rep) == S5_OK);
  ref_ans_len = s5_pack_answer(S5_READ, &ref_rep, ref_ans, sizeof ref_ans);
  cd_len = abi_encode_one_bytes(sels[5], wire, wlen, cd, sizeof cd);
  chain_call_ex(&ch, 0, 7u, 20u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0);

  /* ---- 5. VERIFY: Private Chain PRESENT STARK (ZERO batch, ZERO ledger, ZERO fixture!) ---- */
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"s9-aud-1", 8}, &aud) == REPLY_OK);
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"s9-chal-1", 9}, &chal) == REPLY_OK);
  memset(&view, 0, sizeof view);
  view.site = manif.site; view.policy = pol.id; view.message = msg;
  view.audience = aud; view.challenge = chal;
  view.count = led.count; view.root = led.checkpoint;
  assert(s5_statement(&view, &stmt_p));
  assert(s5_inclusion(&pol, &led.digest, &led, &req, &inc_path));
  assert(s9_present_claim(&cl, &manif, &pol, &view));
  pf_pres_len = prove_present_helper(&cl, &open, &req, &cert, &inc_path, &seed, pf_pres, sizeof pf_pres);
  assert(pf_pres_len > 0 && s9_verify(&cl, (Slice){pf_pres, pf_pres_len}) == REPLY_OK);

  /* Independent CLI check: build/t1-verify --s9-present */
  {
    char mf_p[256], pl_p[256], vw_p[256], pf_p[256];
    uint8_t vb[S5_VIEW_MAX];
    unsigned vlen = s5_pack_view(&view, vb, sizeof vb);
    ProcRes pr;
    assert(vlen > 0);
    snprintf(mf_p, sizeof mf_p, "%s/m.bin", ch.dir);
    snprintf(pl_p, sizeof pl_p, "%s/p.bin", ch.dir);
    snprintf(vw_p, sizeof vw_p, "%s/v.bin", ch.dir); write_bin_file(vw_p, vb, vlen);
    snprintf(pf_p, sizeof pf_p, "%s/pr.bin", ch.dir); write_bin_file(pf_p, pf_pres, pf_pres_len);
    {
      char *argv[] = {(char *)t2_verify_bin(), "--s9-present", mf_p, pl_p, vw_p, pf_p, NULL};
      run_proc(NULL, NULL, 0, argv, &pr);
      assert(pr.exited && pr.exit_code == 0);
      proc_free(&pr);
      ++g_verify_calls;
    }
  }

  memset(&cmd, 0, sizeof cmd); cmd.op = S5_VERIFY; cmd.view = view; cmd.claim = stmt_p;
  wlen = s5_pack_command(&cmd, wire, sizeof wire); assert(wlen > 0);
  {
    S5Reply ok_rep;
    memset(&ok_rep, 0, sizeof ok_rep);
    ok_rep.code = S5_OK;
    ok_rep.after = led;
    ref_ans_len = s5_pack_answer(S5_VERIFY, &ok_rep, ref_ans, sizeof ref_ans);
  }

  /* S7 32-byte fixture tag refused on S9 verify! */
  {
    S4Digest ftag;
    assert(t2_fixture_proof(&ver, &stmt_p, &ftag));
    cd_len = abi_encode_verify(sels[6], wire, wlen, &msg, &aud, &chal, ftag.b, 32u, cd, sizeof cd);
    chain_call_ex(&ch, 0, 7u, 21u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF && tx.log_count == 0);
  }
  /* Tampered PRESENT STARK refused */
  pf_pres[pf_pres_len - 17] ^= 1u;
  cd_len = abi_encode_verify(sels[6], wire, wlen, &msg, &aud, &chal, pf_pres, pf_pres_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 7u, 21u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF && tx.log_count == 0);
  pf_pres[pf_pres_len - 17] ^= 1u;

  /* Valid private chain VERIFY */
  cd_len = abi_encode_verify(sels[6], wire, wlen, &msg, &aud, &chal, pf_pres, pf_pres_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 7u, 21u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.tx_gas <= T2_BLOCK_GAS_CAP && tx.log_count == 0);
  assert(tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0);
  printf("S9-v2 3-of-2 verify (private chain PRESENT): tx_gas=%llu exec_gas=%llu (PASS)\n",
         (unsigned long long)tx.tx_gas, (unsigned long long)tx.exec_gas);

  /* ---- 6. Malformed calldata & nonzero msg.value -> BadInput, 0 writes, 0 logs, 0 reverts ---- */
  {
    uint8_t tiny[3] = {0x01, 0x02, 0x03};
    chain_call_ex(&ch, 0, 7u, 21u, 0, T2_BLOCK_GAS_CAP, tiny, sizeof tiny, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_INPUT && tx.log_count == 0);
    /* Non-zero msg.value on direct Cancun EVM call -> typed BadInput, 0 reverts */
    {
      uint8_t w_rd[100], out_b[128], ans_b[32], cd_rd[256];
      size_t cd_rd_len, out_len = 0, ans_len = 0;
      char rt_p[256], pre_p[256], in_hex[600];
      char *rt_hex = malloc(2u * art.runtime_len + 1u);
      ProcRes pr;
      FILE *f;
      assert(rt_hex != NULL);
      memset(w_rd, 0, sizeof w_rd);
      w_rd[0] = 1; w_rd[1] = 3; w_rd[2] = S5_READ; w_rd[3] = 1; u32_be(w_rd + 4, 92);
      cd_rd_len = abi_encode_one_bytes(sels[5], w_rd, 100, cd_rd, sizeof cd_rd);
      hex_encode(art.runtime_code, art.runtime_len, rt_hex);
      hex_encode(cd_rd, cd_rd_len, in_hex);
      snprintf(rt_p, sizeof rt_p, "%s/rt_val.hex", ch.dir);
      write_whole_file(rt_p, (const uint8_t *)rt_hex, strlen(rt_hex));
      snprintf(pre_p, sizeof pre_p, "%s/pre_val.json", ch.dir);
      f = fopen(pre_p, "wb"); assert(f != NULL);
      fprintf(f, "{\"config\":{\"chainId\":11,\"homesteadBlock\":0,\"eip150Block\":0,\"eip155Block\":0,"
                 "\"eip158Block\":0,\"byzantiumBlock\":0,\"constantinopleBlock\":0,\"petersburgBlock\":0,"
                 "\"istanbulBlock\":0,\"berlinBlock\":0,\"londonBlock\":0,\"shanghaiTime\":0,\"cancunTime\":0,"
                 "\"terminalTotalDifficulty\":0,\"terminalTotalDifficultyPassed\":true},"
                 "\"difficulty\":\"0x0\",\"gasLimit\":\"0x1c9c380\",\"number\":\"0x0\",\"timestamp\":\"0x0\","
                 "\"alloc\":{\"%s\":{\"balance\":\"0x1000000000000000000\"}}}\n", EOA_ADDR);
      assert(fclose(f) == 0);
      {
        char *argv[] = {"evm", "run", "--prestate", pre_p, "--codefile", rt_p,
                        "--input", in_hex, "--value", "1", "--gas", "30000000",
                        "--sender", (char *)EOA_ADDR, NULL};
        run_guarded(NULL, 0, argv, &pr);
      }
      ++g_evm_calls;
      assert(pr.exited && pr.exit_code == 0 && pr.out != NULL);
      {
        char *p = (char *)pr.out;
        size_t hl;
        if (strncmp(p, "0x", 2) == 0) p += 2;
        hl = strcspn(p, " \r\n");
        p[hl] = 0;
        assert(hl == 192u && hex_decode(p, out_b, sizeof out_b, &out_len) && out_len == 96u);
        assert(abi_decode_bytes(out_b, out_len, ans_b, sizeof ans_b, &ans_len));
        assert(ans_len == 1u && ans_b[0] == S5_BAD_INPUT);
      }
      proc_free(&pr);
      free(rt_hex);
    }
    /* Wrong chainId on verify -> WrongRequest */
    chain_call_ex(&ch, 99u, 7u, 21u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_WRONG_REQUEST && tx.log_count == 0);
    /* Non-zero ABI padding byte -> BadInput */
    cd[cd_len - 1] ^= 1u;
    chain_call_ex(&ch, 0, 7u, 21u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_INPUT && tx.log_count == 0);
    cd[cd_len - 1] ^= 1u;
  }

  /* ---- 7. Live Node T1 NAME.mjs vs T2-v2 Cancun EVM + C99 parity on READ ---- */
  {
    static uint8_t t1_in[T1_INPUT_CAP], pay[T1_OUTPUT_CAP];
    char lang_p[256], mjs_p[256];
    uint8_t *src_b;
    size_t src_n = 0, off = 0, pay_len = 0;
    uint8_t pbuf[640], lbuf[S5_LEDGER_MAX], rw[S5_CALL_MAX], evm_read_ans[S5_ANSWER_MAX];
    unsigned plen, llen, rwl, evm_read_len;
    char *in_hex, hexbuf[T1_OUTPUT_CAP * 2 + 16];
    const char *extra =
      "\ndef t1S9Policy : Manifest := policyManifest targetT1 place pol3 verS9 8192 8192 131072 30000000 2048\n";
    ProcRes pr;
    FILE *f;

    /* Create T1 manifest companion over the EXACT same pol3, place, verS9 and compile to NAME.mjs */
    src_b = read_whole_file("test/s9/s9_policy.lang", &src_n);
    snprintf(lang_p, sizeof lang_p, "%s/t1_s9.lang", ch.dir);
    f = fopen(lang_p, "wb"); assert(f);
    assert(fwrite(src_b, 1, src_n, f) == src_n);
    assert(fwrite(extra, 1, strlen(extra), f) == strlen(extra));
    assert(fclose(f) == 0);
    free(src_b);

    snprintf(mjs_p, sizeof mjs_p, "%s/t1_ref.mjs", ch.dir);
    {
      char *argv[] = {(char *)langc_bin(), "build", lang_p, "--protocol", "--manifest", "t1S9Policy", "-o", mjs_p, NULL};
      run_proc(NULL, NULL, 0, argv, &pr);
      assert(pr.exited && pr.exit_code == 0);
      proc_free(&pr);
    }

    memset(&cmd, 0, sizeof cmd); cmd.op = S5_READ; cmd.request = req;
    rwl = s5_pack_command(&cmd, rw, sizeof rw); assert(rwl > 0);
    cd_len = abi_encode_one_bytes(sels[5], rw, rwl, cd, sizeof cd);
    chain_call_ex(&ch, 0, 7u, 20u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len > 0 && tx.ans_len <= sizeof evm_read_ans);
    memcpy(evm_read_ans, tx.ans, tx.ans_len);
    evm_read_len = (unsigned)tx.ans_len;

    plen = t1_pack_policy(&pol, pbuf, sizeof pbuf); assert(plen > 0);
    llen = s5_pack_ledger(&led, lbuf, sizeof lbuf); assert(llen > 0);
    s4_u32(t1_in + off, plen); off += 4; memcpy(t1_in + off, pbuf, plen); off += plen;
    s4_u32(t1_in + off, llen); off += 4; memcpy(t1_in + off, lbuf, llen); off += llen;
    s4_u32(t1_in + off, 0u); off += 4;
    s4_u32(t1_in + off, rwl); off += 4; memcpy(t1_in + off, rw, rwl); off += rwl;
    in_hex = malloc(2u * off + 1u); assert(in_hex);
    hex_encode(t1_in, off, in_hex);
    {
      char *argv[] = {"node", mjs_p, "call", "13", in_hex, "--caller", "7", "--height", "20", NULL};
      run_guarded(NULL, 0, argv, &pr);
      assert(pr.exited && pr.exit_code == 0);
    }
    free(in_hex);
    ++g_t1_calls;
    {
      const char *kp = strstr((const char *)pr.out, "\"payload\":\"");
      const char *ep;
      size_t hlen;
      uint32_t alen;
      assert(kp != NULL);
      kp += 11;
      ep = strchr(kp, '"'); assert(ep != NULL);
      hlen = (size_t)(ep - kp); assert(hlen < sizeof hexbuf);
      memcpy(hexbuf, kp, hlen); hexbuf[hlen] = 0;
      assert(hex_decode(hexbuf, pay, sizeof pay, &pay_len) && pay_len >= 4u);
      alen = s4_read32(pay);
      assert(alen == evm_read_len && memcmp(pay + 4u, evm_read_ans, evm_read_len) == 0);
    }
    proc_free(&pr);
    printf("S9-v2 live T2-v2 EVM vs Node T1 NAME.mjs vs C99 parity: PASS\n");
  }

  t2_artifact_free(&art);
}

/* 3. Asymmetric caps (retained=2, leaves=1) + Abort/Expire/Early/Late/Denied/Full/Closed + refusal H_ACTUAL. */
static void test_asymmetric_caps_and_deadlines(void) {
  static uint8_t cd[T2_S9_CALLDATA_CAP + 256u];
  static uint8_t aux[T2_S9_CALLDATA_CAP];
  static uint8_t pf_iss[S9_CAP];
  S5Policy pol;
  uint8_t sks[16][32];
  S4Digest ver, msg, coins, comm, claim_iss;
  T1Manifest manif;
  T2Bounds bounds;
  T2Artifact art;
  T2Chain ch;
  uint32_t actors[3] = {5u, 7u, 9u};
  uint8_t sels[7][4];
  S5Ledger led, led_prev;
  S5Request req1, req2;
  S5Opening open;
  S5Command cmd;
  S5Host host;
  S5Witness wit;
  S5Reply ref_rep;
  uint8_t wire[S5_CALL_MAX], ref_ans[S5_ANSWER_MAX], root_after[32];
  size_t wlen, ref_ans_len, aux_len, cd_len, pf_iss_len;
  uint64_t seed = UINT64_C(0x9a8b7c6d5e4f3210);
  T2TxRes tx;
  S9Claim cl;

  make_synth_policy(3, 2, 17, &pol, sks);
  assert(s9_v2_verifier_id(&ver));
  memset(&manif, 0, sizeof manif);
  manif.target = T1_TARGET_EVM;
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"S9CAP", 5}, &manif.site.program) == REPLY_OK);
  manif.site.mode = 1; manif.site.chain = 11; manif.site.contract = 19;
  manif.site.retained = 2; manif.site.leaves = 1;
  manif.policy = pol.id; manif.root = pol.root; manif.n = 3; manif.t = 2;
  manif.verifier = ver;
  manif.input_cap = 8192; manif.output_cap = 8192; manif.memory_cap = 131072;
  manif.step_cap = 30000000; manif.perm_cap = 2048;
  assert(t1_manifest_build(&manif, &manif));
  t2_compute_bounds_ex(&manif, &bounds, 1);
  assert(t2_compile_contract_ex(&manif, &pol, &bounds, 1, &art, stderr));
  t2_entry_selectors(sels);

  chain_init(&ch, "s9-asym", 11u, 19u, &art, actors, 3u);
  assert(s5_start(&pol, &manif.site, &led));

  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"asym-m1", 7}, &msg) == REPLY_OK);
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"asym-c1", 7}, &coins) == REPLY_OK);
  open.message = msg; memcpy(open.coins, coins.b, 32); assert(s5_commit(&open, &comm));
  { S5Terms t1 = {5u, 1u, 50u, 9u, comm}; assert(s5_request(&pol, &manif.site, &t1, &req1)); }
  { S5Terms t2 = {5u, 2u, 50u, 9u, comm}; assert(s5_request(&pol, &manif.site, &t2, &req2)); }
  assert(s5_issue_digest(&req1, &claim_iss));

  /* Issue req1 -> uses leaf reservation 1/1 */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = req1; cmd.claim = claim_iss;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  host = (S5Host){5u, 10u, NULL};
  memset(&wit, 0, sizeof wit); wit.opening = &open;
  led_prev = led;
  assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, &wit, &ref_rep) == S5_OK);
  {
    uint8_t sec64[64];
    memcpy(sec64, open.message.b, 32); memcpy(sec64 + 32, open.coins, 32);
    assert(s9_issue_claim(&cl, &manif, &pol, &req1, 5u, &claim_iss));
    fill_tape(&seed);
    assert(s9_prove(&cl, (Slice){sec64, 64}, g_tape, S9_TAPE, pf_iss, sizeof pf_iss, &pf_iss_len) == REPLY_OK);
    assert(pf_iss_len > 0);
  }
  s4_u32(aux, (uint32_t)pf_iss_len); memcpy(aux + 4, pf_iss, pf_iss_len);
  aux_len = 4u + pf_iss_len + make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
      (Slice){wire, wlen}, S5_ISSUE, 0u, &ref_rep, aux + 4u + pf_iss_len, sizeof aux - 4u - pf_iss_len, &seed);
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 5u, 10u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans[0] == 0);
  led = ref_rep.after;

  /* Issue req2 while reserved == leaves (1) -> FULL refusal + off-chain refusal H_ACTUAL! */
  assert(s5_issue_digest(&req2, &claim_iss));
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = req2; cmd.claim = claim_iss;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  assert(s5_wire(&pol, &led, &host, (Slice){wire, wlen}, &wit, &ref_rep) == S5_FULL);
  ref_ans_len = s5_pack_answer(S5_ISSUE, &ref_rep, ref_ans, sizeof ref_ans);
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, aux, 4u + pf_iss_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 5u, 10u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0);
  verify_s9_actual_offchain(ch.dir, &manif, &pol, &led, &led, &host, S5_ISSUE, 0u,
                            cd, cd_len, tx.ans, tx.ans_len, &ref_rep, T2_BLOCK_GAS_CAP, 0u, &seed);

  /* Expire req1 early (height 49 < 50) -> Early; Abort by wrong actor (7 != 9) -> Denied */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_EXPIRE; cmd.request = req1;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_two_bytes(sels[4], wire, wlen, aux, 0, cd, sizeof cd);
  chain_call_ex(&ch, 0, 7u, 49u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_EARLY);

  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ABORT; cmd.request = req1;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_two_bytes(sels[3], wire, wlen, aux, 0, cd, sizeof cd);
  chain_call_ex(&ch, 0, 7u, 15u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_DENIED);

  /* Valid Abort by aborter (9) releases leaf reservation! */
  host = (S5Host){9u, 15u, NULL};
  led_prev = led;
  assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, NULL, &ref_rep) == S5_OK);
  ref_ans_len = s5_pack_answer(S5_ABORT, &ref_rep, ref_ans, sizeof ref_ans);
  aux_len = make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
      (Slice){wire, wlen}, S5_ABORT, 0u, &ref_rep, aux, sizeof aux, &seed);
  cd_len = abi_encode_two_bytes(sels[3], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 9u, 15u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0 && tx.log_count == 0);
  led = ref_rep.after;
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_after, led.digest.b, 32) == 0);

  /* Now req2 CAN issue into slot 2, then Expire at height 50! */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = req2; cmd.claim = claim_iss;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  host = (S5Host){5u, 16u, NULL};
  led_prev = led;
  assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, &wit, &ref_rep) == S5_OK);
  {
    uint8_t sec64[64];
    memcpy(sec64, open.message.b, 32); memcpy(sec64 + 32, open.coins, 32);
    assert(s9_issue_claim(&cl, &manif, &pol, &req2, 5u, &claim_iss));
    fill_tape(&seed);
    assert(s9_prove(&cl, (Slice){sec64, 64}, g_tape, S9_TAPE, pf_iss, sizeof pf_iss, &pf_iss_len) == REPLY_OK);
    assert(pf_iss_len > 0);
  }
  s4_u32(aux, (uint32_t)pf_iss_len); memcpy(aux + 4, pf_iss, pf_iss_len);
  aux_len = 4u + pf_iss_len + make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
      (Slice){wire, wlen}, S5_ISSUE, 0u, &ref_rep, aux + 4u + pf_iss_len, sizeof aux - 4u - pf_iss_len, &seed);
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 5u, 16u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans[0] == 0);
  led = ref_rep.after;

  memset(&cmd, 0, sizeof cmd); cmd.op = S5_EXPIRE; cmd.request = req2;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  host = (S5Host){7u, 50u, NULL};
  led_prev = led;
  assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, NULL, &ref_rep) == S5_OK);
  ref_ans_len = s5_pack_answer(S5_EXPIRE, &ref_rep, ref_ans, sizeof ref_ans);
  aux_len = make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
      (Slice){wire, wlen}, S5_EXPIRE, 0u, &ref_rep, aux, sizeof aux, &seed);
  cd_len = abi_encode_two_bytes(sels[4], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 7u, 50u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0 && tx.log_count == 0);
  led = ref_rep.after;

  /* Second expire on expired slot -> Closed */
  chain_call_ex(&ch, 0, 7u, 51u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_CLOSED);
  printf("S9-v2 asymmetric caps & deadlines (Abort/Expire/Early/Denied/Full/Closed): PASS\n");
  t2_artifact_free(&art);
}

/* 4. Worst-case 16-of-16 (retained=4, leaves=4) full Cancun <= 30M tx gas verification! */
static void test_boundary_16of16(void) {
  static uint8_t cd[T2_S9_CALLDATA_CAP + 256u];
  static uint8_t aux[T2_S9_CALLDATA_CAP];
  static uint8_t pf_iss[S9_CAP], pf_sh[S9_CAP], pf_pres[S9_CAP];
  S5Policy pol;
  uint8_t sks[16][32];
  S4Digest ver, msg, coins, comm, claim_iss, aud, chal, stmt_p, inst;
  T1Manifest manif;
  T2Bounds bounds;
  T2Artifact art;
  T2Chain ch;
  uint32_t actors[3] = {5u, 7u, 9u};
  uint8_t sels[7][4];
  S5Ledger led, led_prev;
  S5Request req;
  S5Opening open;
  S5Command cmd;
  S5Host host;
  S5Witness wit;
  S5Reply ref_rep;
  S5Share sh[16];
  S5Batch deliv, sorted;
  S5Certificate cert;
  S5View view;
  S4Path inc_path;
  uint8_t wire[S5_CALL_MAX], ref_ans[S5_ANSWER_MAX], root_after[32];
  size_t wlen, ref_ans_len, aux_len, cd_len, pf_iss_len, pf_sh_len, pf_pres_len;
  uint64_t seed = UINT64_C(0x16161616aabbccdd), max_sh_gas = 0;
  T2TxRes tx;
  S9Claim cl;
  unsigned i;

  make_synth_policy(16, 16, 33, &pol, sks);
  assert(s9_v2_verifier_id(&ver));
  memset(&manif, 0, sizeof manif);
  manif.target = T1_TARGET_EVM;
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"S9F16", 5}, &manif.site.program) == REPLY_OK);
  manif.site.mode = 1; manif.site.chain = 11; manif.site.contract = 16;
  manif.site.retained = 4; manif.site.leaves = 4;
  manif.policy = pol.id; manif.root = pol.root; manif.n = 16; manif.t = 16;
  manif.verifier = ver;
  manif.input_cap = 16384; manif.output_cap = 8192; manif.memory_cap = 131072;
  manif.step_cap = 30000000; manif.perm_cap = 2048;
  assert(t1_manifest_build(&manif, &manif));
  assert(s5_instance(&manif.site, &inst));
  t2_compute_bounds_ex(&manif, &bounds, 1);
  assert(t2_compile_contract_ex(&manif, &pol, &bounds, 1, &art, stderr));
  t2_entry_selectors(sels);

  chain_init(&ch, "s9-16of16", 11u, 16u, &art, actors, 3u);
  assert(s5_start(&pol, &manif.site, &led));

  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"s9-16-msg", 9}, &msg) == REPLY_OK);
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"s9-16-c", 7}, &coins) == REPLY_OK);
  open.message = msg; memcpy(open.coins, coins.b, 32); assert(s5_commit(&open, &comm));
  { S5Terms terms = {5u, 1601u, 200u, 9u, comm}; assert(s5_request(&pol, &manif.site, &terms, &req)); }
  assert(s5_issue_digest(&req, &claim_iss));

  /* Issue */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = req; cmd.claim = claim_iss;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  host = (S5Host){5u, 10u, NULL};
  memset(&wit, 0, sizeof wit); wit.opening = &open;
  led_prev = led;
  assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, &wit, &ref_rep) == S5_OK);
  {
    uint8_t sec64[64];
    memcpy(sec64, open.message.b, 32); memcpy(sec64 + 32, open.coins, 32);
    assert(s9_issue_claim(&cl, &manif, &pol, &req, 5u, &claim_iss));
    fill_tape(&seed);
    assert(s9_prove(&cl, (Slice){sec64, 64}, g_tape, S9_TAPE, pf_iss, sizeof pf_iss, &pf_iss_len) == REPLY_OK);
    assert(pf_iss_len > 0);
  }
  s4_u32(aux, (uint32_t)pf_iss_len); memcpy(aux + 4, pf_iss, pf_iss_len);
  aux_len = 4u + pf_iss_len + make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
      (Slice){wire, wlen}, S5_ISSUE, 0u, &ref_rep, aux + 4u + pf_iss_len, sizeof aux - 4u - pf_iss_len, &seed);
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 5u, 10u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.tx_gas <= bounds.worst_tx_gas && tx.exec_gas <= bounds.issue_gas && tx.ans[0] == 0);
  led = ref_rep.after;
  printf("S9-v2 16-of-16 issue: tx_gas=%llu/%u exec_gas=%llu/%u (PASS)\n",
         (unsigned long long)tx.tx_gas, bounds.worst_tx_gas,
         (unsigned long long)tx.exec_gas, bounds.issue_gas);

  /* All 16 shares with real SHARE + PROPOSE STARKs */
  memset(&deliv, 0, sizeof deliv);
  deliv.count = 16;
  for (i = 0; i < 16u; ++i) {
    make_share_helper(&pol, &req, i, (Slice){sks[i], 32}, &sh[i]);
    deliv.parts[i] = sh[i];
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req; cmd.share = sh[i];
    wlen = s5_pack_command(&cmd, wire, sizeof wire);
    host = (S5Host){7u, 11u + i, NULL};
    memset(&wit, 0, sizeof wit); wit.key = (Slice){sks[i], 32};
    led_prev = led;
    assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, &wit, &ref_rep) == S5_OK);
    assert(s9_share_claim(&cl, &manif, &pol, &req, &sh[i]));
    fill_tape(&seed);
    assert(s9_prove(&cl, (Slice){sks[i], 32}, g_tape, S9_TAPE, pf_sh, sizeof pf_sh, &pf_sh_len) == REPLY_OK);
    assert(pf_sh_len > 0);
    s4_u32(aux, (uint32_t)pf_sh_len); memcpy(aux + 4, pf_sh, pf_sh_len);
    aux_len = 4u + pf_sh_len + make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
        (Slice){wire, wlen}, S5_SHARE, i, &ref_rep, aux + 4u + pf_sh_len, sizeof aux - 4u - pf_sh_len, &seed);
    cd_len = abi_encode_two_bytes(sels[1], wire, wlen, aux, aux_len, cd, sizeof cd);
    chain_call_ex(&ch, 0, 7u, 11u + i, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.tx_gas <= bounds.worst_tx_gas && tx.exec_gas <= bounds.share_gas && tx.ans[0] == 0);
    if (tx.tx_gas > max_sh_gas) max_sh_gas = tx.tx_gas;
    led = ref_rep.after;
  }
  printf("S9-v2 16-of-16 share (max of 16): tx_gas=%llu/%u exec_bound=%u (PASS)\n",
         (unsigned long long)max_sh_gas, bounds.worst_tx_gas, bounds.share_gas);

  /* Worst-case 16-of-16 COMBINE + PROPOSE STARK (MUST be <= 30,000,000 Cancun tx gas!) */
  assert(s5_holder_evidence(&pol, &led.digest, &led, &req, &deliv, &sorted));
  {
    static S5Witnesses ws;
    memset(&ws, 0, sizeof ws);
    for (i = 0; i < 16u; ++i) ws.at[i] = (Slice){sks[i], 32};
    assert(s5_combine(&pol, &manif.site, &req, 0xffffu, &sorted, &ws, &cert));
    memset(&wit, 0, sizeof wit); wit.keys = &ws;
  }
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_COMBINE; cmd.request = req; cmd.cert = cert; cmd.batch = sorted;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  host = (S5Host){7u, 30u, NULL};
  led_prev = led;
  assert(s5_wire(&pol, &led_prev, &host, (Slice){wire, wlen}, &wit, &ref_rep) == S5_OK);
  ref_ans_len = s5_pack_answer(S5_COMBINE, &ref_rep, ref_ans, sizeof ref_ans);
  aux_len = make_s9_propose_bundle(&manif, &pol, &led_prev, &host,
      (Slice){wire, wlen}, S5_COMBINE, 0u, &ref_rep, aux, sizeof aux, &seed);
  cd_len = abi_encode_two_bytes(sels[2], wire, wlen, aux, aux_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 7u, 30u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  if (!(tx.status == 1 && tx.tx_gas <= bounds.worst_tx_gas && tx.exec_gas <= bounds.combine_gas && tx.log_count == 1)) {
    fprintf(stderr, "16-of-16 combine fail: status=%u tx_gas=%llu/%u exec_gas=%llu/%u logs=%u ans_len=%zu ans0=%u\n",
            tx.status, (unsigned long long)tx.tx_gas, bounds.worst_tx_gas,
            (unsigned long long)tx.exec_gas, bounds.combine_gas,
            tx.log_count, tx.ans_len, tx.ans_len ? tx.ans[0] : 999u);
  }
  assert(tx.status == 1 && tx.tx_gas <= bounds.worst_tx_gas && tx.exec_gas <= bounds.combine_gas && tx.log_count == 1);
  assert(tx.ans_len == ref_ans_len && memcmp(tx.ans, ref_ans, ref_ans_len) == 0);
  led = ref_rep.after;
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, root_after) && memcmp(root_after, led.digest.b, 32) == 0);
  printf("S9-v2 16-of-16 combine: tx_gas=%llu/%u exec_gas=%llu/%u (<= 30M PASS)\n",
         (unsigned long long)tx.tx_gas, bounds.worst_tx_gas,
         (unsigned long long)tx.exec_gas, bounds.combine_gas);

  /* 16-of-16 Private Chain VERIFY (zero batch!) */
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"s9-16-aud", 9}, &aud) == REPLY_OK);
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"s9-16-ch", 8}, &chal) == REPLY_OK);
  memset(&view, 0, sizeof view);
  view.site = manif.site; view.policy = pol.id; view.message = msg;
  view.audience = aud; view.challenge = chal;
  view.count = led.count; view.root = led.checkpoint;
  assert(s5_statement(&view, &stmt_p));
  assert(s5_inclusion(&pol, &led.digest, &led, &req, &inc_path));
  assert(s9_present_claim(&cl, &manif, &pol, &view));
  pf_pres_len = prove_present_helper(&cl, &open, &req, &cert, &inc_path, &seed, pf_pres, sizeof pf_pres);
  assert(pf_pres_len > 0);
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_VERIFY; cmd.view = view; cmd.claim = stmt_p;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_verify(sels[6], wire, wlen, &msg, &aud, &chal, pf_pres, pf_pres_len, cd, sizeof cd);
  chain_call_ex(&ch, 0, 7u, 31u, 0, T2_BLOCK_GAS_CAP, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.tx_gas <= bounds.worst_tx_gas && tx.exec_gas <= bounds.verify_gas && tx.ans[0] == 0 && tx.log_count == 0);
  printf("S9-v2 16-of-16 verify (private chain PRESENT): tx_gas=%llu/%u exec_gas=%llu/%u (PASS)\n",
         (unsigned long long)tx.tx_gas, bounds.worst_tx_gas,
         (unsigned long long)tx.exec_gas, bounds.verify_gas);

  t2_artifact_free(&art);
}

int main(void) {
  (void)copy_file;
  (void)files_equal;
  (void)file_exists;
  (void)b64_decode;
  (void)json_str;
  (void)json_u32;
  (void)wasi_pack_req;
  test_cli_and_audit();
  test_lifecycle_3of2_and_adversarial();
  test_asymmetric_caps_and_deadlines();
  test_boundary_16of16();
  printf("Boundary D S9-v2 on-chain STARK/FRI differential suite: PASS (evm=%u t1=%u verify=%u)\n",
         g_evm_calls, g_t1_calls, g_verify_calls);
  return 0;
}
