#ifdef NDEBUG
#error "assertions must stay enabled"
#endif

#include "../s6/runner.h"
#include "t2/t2.h"
#include "t2/evm_base.h"
#include "t1/proto_wire.h"
#include "protocol/ledger.h"
#include "protocol/partial.h"
#include "base/field.h"

#include <ctype.h>

/* Local offline EVM (Geth evm 1.14.12-stable, Cancun) end-to-end test suite
   for Target T2: CLI refusals, deployment, 3-of-2 lifecycle with T1/C99/H_ACTUAL
   differential parity, asymmetric caps & deadlines, 23 malformed/nonzero-value
   calldata cases, 16-of-16 worst-case gas verification, insufficient gas control,
   zero-secret audit, and Format 4 public storage check. */

static unsigned g_evm_calls = 0;
static unsigned g_t1_calls = 0;
static unsigned g_verify_calls = 0;

/* Extract a hex string value for JSON key "\"KEY\": \"0x...\"" or "\"KEY\": \"...\"". */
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
  if (strncmp(val, "0x", 2) != 0) return 0;
  *out = strtoull(val + 2, &end, 16);
  return end && *end == 0;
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

/* Decode standard Solidity abi.encode(bytes) return data. */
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

/* Build deterministic 1-hop test-only caller stub bytecode that forwards calldata to
   contract address TARGET_ADDR (0x516e...<contract_id>). Never placed inside T2 code! */
static size_t build_caller_stub(uint32_t contract_id, uint8_t out[64]) {
  EvmAsm a;
  uint32_t lbl_rev;
  uint8_t addr[20];
  memset(addr, 0, sizeof addr);
  addr[0] = 0x51; addr[1] = 0x6e;
  u32_be(addr + 16, contract_id);
  evm_init(&a, out, 64u);
  lbl_rev = evm_new_label(&a);
  /* CALLDATACOPY(0, 0, CALLDATASIZE) */
  evm_op(&a, EOP_CALLDATASIZE); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_CALLDATACOPY);
  /* CALL(GAS, target, 0, 0, CALLDATASIZE, 0, 0) */
  evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_CALLDATASIZE);
  evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0);
  evm_op(&a, EOP_PUSH20); evm_bytes(&a, addr, 20u);
  evm_op(&a, EOP_GAS); evm_byte(&a, 0xf1); /* CALL (test harness only!) */
  evm_op(&a, EOP_ISZERO); evm_jumpi(&a, lbl_rev);
  /* RETURNDATACOPY(0, 0, RETURNDATASIZE); RETURN(0, RETURNDATASIZE) */
  evm_byte(&a, 0x3d); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0); evm_byte(&a, 0x3e);
  evm_byte(&a, 0x3d); evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_RETURN);
  evm_bind(&a, lbl_rev);
  evm_op(&a, EOP_PUSH0); evm_op(&a, EOP_PUSH0); evm_byte(&a, 0xfd); /* REVERT on OOG */
  assert(!a.error && evm_resolve(&a));
  return a.len;
}

static void run_guarded(const uint8_t *in_data, size_t in_len, char *const argv[], ProcRes *res) {
  char *wrapped[48];
  int i = 0, j = 0;
  wrapped[j++] = "python3";
  wrapped[j++] = "probe/guard.py";
  wrapped[j++] = "--rss-mb";
  wrapped[j++] = "3600";
  wrapped[j++] = "--timeout";
  wrapped[j++] = "60";
  wrapped[j++] = "--";
  while (argv[i] && j < 47) wrapped[j++] = argv[i++];
  wrapped[j] = NULL;
  run_proc(NULL, in_data, in_len, wrapped, res);
}

/* Stateful local Geth evm t8n runner over a temp directory. */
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
  char error_msg[128];
} T2TxRes;

static const char *EOA_ADDR = "0x1000000000000000000000000000000000000001";

static void fmt_actor_addr(uint32_t id, char out[43]) {
  snprintf(out, 43, "0x516e0000000000000000000000000000%08x", id);
}

/* Write initial alloc.json with EOA + caller stubs for actors[0..nactors-1],
   then deploy creation bytecode at contract_id? Better: run creation via
   evm run --create to verify runtime, AND deploy via t8n genesis alloc + verify
   separate t8n creation tx! Using genesis alloc for target_addr with initial
   storage verified against a real t8n CREATE tx gives exact deterministic address
   0x516e...<contract_id> AND exercises real creation tx in t8n! */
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
  assert(*q == '"');
  ++q;
  assert(q[0] == '0' && q[1] == 'x');
  q += 2;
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

static const char *t2_verify_bin(void) {
  const char *e = getenv("SIGNET_T1_VERIFY");
  return (e && e[0]) ? e : "build/t1-verify";
}

/* Execute one transaction in Geth evm t8n (Cancun) at exact 64-bit block height, value & chain_id.
   If actor_id != 0, routes through the actor's 1-hop stub so T2 sees exact CALLER=0x516e...actor_id
   and inner frame calls[0] gives exact T2 exec_gas and output.
   If actor_id == 0, sends directly from foreign EOA to T2 contract address! */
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

  /* Commit next alloc */
  {
    char next_p[256];
    snprintf(next_p, sizeof next_p, "%s/alloc_next.json", ch->dir);
    assert(rename(next_p, alloc_p) == 0);
  }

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
    const char *src = (const char *)tr_buf;
    const char *inner = actor_id ? strstr(src, "\"calls\"") : NULL;
    const char *frame = inner ? inner : src;
    char out_hex[2u * sizeof out->raw_out + 4u];
    assert(json_get_u64_hex(frame, "gasUsed", &out->exec_gas));
    (void)json_get_str(frame, "error", out->error_msg, sizeof out->error_msg);
    if (json_get_str(frame, "output", out_hex, sizeof out_hex) && strncmp(out_hex, "0x", 2) == 0) {
      assert(hex_decode(out_hex + 2, out->raw_out, sizeof out->raw_out, &out->raw_out_len));
      if (out->status == 1 && out->raw_out_len >= 64u) {
        assert(abi_decode_bytes(out->raw_out, out->raw_out_len,
                                out->ans, sizeof out->ans, &out->ans_len));
      }
    }
  }
  free(tr_buf);
  (void)unlink(trace_p);
}

static void chain_call(T2Chain *ch, uint32_t chain_id_override, uint32_t actor_id,
                       uint32_t height, uint64_t gas_limit,
                       const uint8_t *calldata, size_t cd_len, T2TxRes *out) {
  chain_call_ex(ch, chain_id_override, actor_id, (uint64_t)height, 0, gas_limit,
                calldata, cd_len, out);
}

/* Build deterministic synthetic policy of n members (n in 1..16, threshold t). */
static void make_policy(uint32_t registrar, uint32_t issuer, uint32_t other,
                        uint32_t n, uint32_t t, uint8_t seed,
                        S5Policy *pol, uint8_t secrets[S4_LEAVES][32]) {
  S5Member mem[S4_LEAVES];
  unsigned i, j;
  memset(mem, 0, sizeof mem);
  for (i = 0; i < n; ++i) {
    for (j = 0; j < 32u; ++j) secrets[i][j] = (uint8_t)(seed + i * 17u + j * 3u + 1u);
    mem[i].index = i;
    mem[i].witness = (Slice){secrets[i], 32u};
    assert(s4_hash(H_KEY, 1, &mem[i].witness, &mem[i].key) == REPLY_OK);
  }
  assert(s5_register((S5Rules){registrar, issuer, other, t}, registrar, mem, n, pol) == REG_OK);
}

static void make_digest(uint8_t tag, S4Digest *out) {
  uint8_t b[8] = {'S','7','D','I','G','E','S', tag};
  assert(s4_hash(H_CHANNEL, 1, &(Slice){b, sizeof b}, out) == REPLY_OK);
}

static void verify_t2_actual_cli(const T1Manifest *manif, const uint8_t *cd, size_t cd_len,
                                 uint32_t caller, uint32_t height,
                                 const S4Digest *before_r, const S4Digest *after_r,
                                 uint32_t code, uint32_t writes, uint32_t events,
                                 uint32_t gas_limit, uint32_t prop_ok,
                                 const S4Digest *evdig, const uint8_t *ans, size_t ans_len,
                                 int expect_ok) {
  uint8_t mb[T1_MANIFEST_BYTES];
  char mhex[2u * T1_MANIFEST_BYTES + 1u];
  char *cdhex = malloc(2u * cd_len + 1u);
  char *anshex = malloc(2u * ans_len + 1u);
  char bhex[65], ahex[65], evhex[65], acthex[65];
  char s_caller[16], s_height[16], s_code[16], s_wr[16], s_ev[16], s_gas[16], s_pok[16];
  T1ActualEvidence act;
  S4Digest act_dig;
  ProcRes pr;

  assert(cdhex && anshex);
  assert(t1_manifest_pack(manif, mb, sizeof mb) == T1_MANIFEST_BYTES);
  hex_encode(mb, T1_MANIFEST_BYTES, mhex);
  hex_encode(cd, cd_len, cdhex);
  hex_encode(ans, ans_len, anshex);
  hex_encode(before_r->b, 32, bhex);
  hex_encode(after_r->b, 32, ahex);
  hex_encode(evdig->b, 32, evhex);

  memset(&act, 0, sizeof act);
  assert(s5_instance(&manif->site, &act.instance));
  act.policy = manif->policy;
  assert(t1_call_digest((Slice){cd, cd_len}, &act.calldata_digest));
  act.caller = caller;
  act.height = height;
  act.before_root = *before_r;
  act.after_root = *after_r;
  act.code = code;
  act.writes = writes;
  act.events = events;
  act.gas_limit = gas_limit;
  act.proposal_ok = prop_ok;
  act.event_digest = *evdig;
  assert(t1_call_digest((Slice){ans, ans_len}, &act.reply_digest));
  assert(t1_actual_digest(&act, &act_dig));
  if (!expect_ok) act_dig.b[0] ^= 1u;
  hex_encode(act_dig.b, 32, acthex);

  snprintf(s_caller, sizeof s_caller, "%u", caller);
  snprintf(s_height, sizeof s_height, "%u", height);
  snprintf(s_code, sizeof s_code, "%u", code);
  snprintf(s_wr, sizeof s_wr, "%u", writes);
  snprintf(s_ev, sizeof s_ev, "%u", events);
  snprintf(s_gas, sizeof s_gas, "%u", gas_limit);
  snprintf(s_pok, sizeof s_pok, "%u", prop_ok);

  {
    char *argv[] = {
      (char *)t2_verify_bin(), "--t2-actual",
      mhex, cdhex, s_caller, s_height, bhex, ahex,
      s_code, s_wr, s_ev, s_gas, s_pok, evhex, anshex, acthex, NULL
    };
    run_guarded(NULL, 0, argv, &pr);
  }
  ++g_verify_calls;
  if (expect_ok) {
    if (!pr.exited || pr.exit_code != 0) {
      fprintf(stderr, "t1-verify --t2-actual failed: %s\n", pr.err ? (char *)pr.err : "");
      assert(0);
    }
  } else {
    assert(pr.exited && pr.exit_code == 1);
  }
  proc_free(&pr);
  free(cdhex);
  free(anshex);
}

/* Call T1 NAME.mjs (Node) with T1_OP_APPLY_PROPOSAL or T1_OP_WIRE_STEP and return
   the exact S5 answer bytes + after_state root to check differential parity with T2! */
static void call_t1_mjs(const char *mjs_path, uint32_t op, uint32_t caller, uint32_t height,
                        const S5Policy *pol, const S5Ledger *bef, const S5View *exp_v,
                        const uint8_t *wire, size_t wlen, const S5Proposal *plan,
                        const uint8_t *wit, size_t wit_len,
                        uint8_t ans_out[S5_ANSWER_MAX], size_t *ans_len_out,
                        S4Digest *after_root_out, uint32_t *code_out) {
  static uint8_t in[T1_INPUT_CAP], pay[T1_OUTPUT_CAP];
  uint8_t pbuf[640], lbuf[S5_LEDGER_MAX], vbuf[256], plbuf[4096];
  unsigned plen, llen, vlen = 0, pllen = 0;
  size_t off = 0, pay_len = 0, n32 = 0;
  char *in_hex, *w_hex;
  char op_s[16], c_s[16], h_s[16];
  char hexbuf[T1_OUTPUT_CAP * 2 + 16];
  ProcRes pr;
  uint32_t alen;

  plen = t1_pack_policy(pol, pbuf, sizeof pbuf); assert(plen > 0);
  llen = s5_pack_ledger(bef, lbuf, sizeof lbuf); assert(llen > 0);
  if (exp_v) { vlen = s5_pack_view(exp_v, vbuf, sizeof vbuf); assert(vlen > 0); }
  if (op == T1_OP_APPLY_PROPOSAL && plan) {
    pllen = t1_pack_proposal(plan, plbuf, sizeof plbuf);
    assert(pllen > 0);
  }
  s4_u32(in + off, plen); off += 4; memcpy(in + off, pbuf, plen); off += plen;
  s4_u32(in + off, llen); off += 4; memcpy(in + off, lbuf, llen); off += llen;
  s4_u32(in + off, vlen); off += 4; if (vlen) { memcpy(in + off, vbuf, vlen); off += vlen; }
  s4_u32(in + off, (uint32_t)wlen); off += 4; if (wlen) { memcpy(in + off, wire, wlen); off += wlen; }
  if (op == T1_OP_APPLY_PROPOSAL) {
    s4_u32(in + off, pllen); off += 4; if (pllen) { memcpy(in + off, plbuf, pllen); off += pllen; }
  }
  assert(off <= sizeof in);

  in_hex = malloc(2u * off + 1u);
  w_hex = malloc(2u * wit_len + 1u);
  assert(in_hex && w_hex);
  hex_encode(in, off, in_hex);
  hex_encode(wit, wit_len, w_hex);
  snprintf(op_s, sizeof op_s, "%u", op);
  snprintf(c_s, sizeof c_s, "%u", caller);
  snprintf(h_s, sizeof h_s, "%u", height);

  if (wit_len) {
    char *argv[] = {"node", (char *)mjs_path, "call", op_s, in_hex,
                    "--caller", c_s, "--height", h_s, "--witness", w_hex, NULL};
    run_guarded(NULL, 0, argv, &pr);
  } else {
    char *argv[] = {"node", (char *)mjs_path, "call", op_s, in_hex,
                    "--caller", c_s, "--height", h_s, NULL};
    run_guarded(NULL, 0, argv, &pr);
  }
  free(in_hex);
  free(w_hex);
  ++g_t1_calls;
  if (!pr.exited || pr.exit_code != 0) {
    fprintf(stderr, "node T1 mjs failed: %s\n", pr.err ? (char *)pr.err : "");
    assert(0);
  }
  assert(json_u32((const char *)pr.out, "code", code_out));
  assert(json_str((const char *)pr.out, "after", hexbuf, sizeof hexbuf)
         && hex_decode(hexbuf, after_root_out->b, 32, &n32) && n32 == 32);
  assert(json_str((const char *)pr.out, "payload", hexbuf, sizeof hexbuf)
         && hex_decode(hexbuf, pay, sizeof pay, &pay_len) && pay_len >= 4u);
  proc_free(&pr);
  alen = s4_read32(pay);
  assert(4u + alen <= pay_len && alen <= S5_ANSWER_MAX);
  memcpy(ans_out, pay + 4u, alen);
  *ans_len_out = alen;
}

static void write_lang_with_policy(const char *path, const T1Manifest *m, const char *mname) {
  char ph[65], polh[65], rth[65], vh[65];
  FILE *f = fopen(path, "wb");
  assert(f != NULL);
  hex_encode(m->site.program.b, 32, ph);
  hex_encode(m->policy.b, 32, polh);
  hex_encode(m->root.b, 32, rth);
  hex_encode(m->verifier.b, 32, vh);
  /* Encode digests directly via hashBytes or byte literals: use bytes 32 (octets ...) */
  {
    const uint8_t *ds[4] = {m->site.program.b, m->policy.b, m->root.b, m->verifier.b};
    const char *names[4] = {"progH", "polH", "rootH", "verH"};
    unsigned k, i;
    for (k = 0; k < 4u; ++k) {
      fprintf(f, "def %s : Digest := digestValue (decodeDigest (bytes 32 (octets", names[k]);
      for (i = 0; i < 32u; ++i) fprintf(f, " %u", ds[k][i]);
      fputs(")))\n", f);
    }
  }
  fprintf(f, "def siteP : Site := chainSite progH %u %u %u %u\n",
          m->site.chain, m->site.contract, m->site.retained, m->site.leaves);
  fprintf(f, "def %s : Manifest := publicManifest %s siteP polH rootH %u %u verH %u %u %u %u %u\n",
          mname, m->target == T1_TARGET_EVM ? "targetT2" : "targetT1",
          m->n, m->t, m->input_cap, m->output_cap, m->memory_cap, m->step_cap, m->perm_cap);
  fprintf(f, "def okLaw : Path Target (manifestTarget %s) %s := refl\n",
          mname, m->target == T1_TARGET_EVM ? "targetT2" : "targetT1");
  assert(fclose(f) == 0);
}

/* ==================== Test 1: CLI Refusals & Determinism ==================== */
static void test_cli_and_refusals(void) {
  char dir[128], out1[256], out2[256], rt_out[256], bad_out[256], bad_lang[256], pol_file[256];
  ProcRes pr;
  S5Policy pol;
  uint8_t sec[S4_LEAVES][32];
  uint8_t pbuf[640];
  unsigned plen;

  make_fresh_dir(dir, "t2cli");
  snprintf(out1, sizeof out1, "%s/b1.json", dir);
  snprintf(out2, sizeof out2, "%s/b2.json", dir);
  snprintf(rt_out, sizeof rt_out, "%s/rt.hex", dir);
  snprintf(bad_out, sizeof bad_out, "%s/never.json", dir);
  snprintf(bad_lang, sizeof bad_lang, "%s/bad.lang", dir);
  snprintf(pol_file, sizeof pol_file, "%s/pol.bin", dir);

  /* 1. Refuses uncovered scalar entries */
  {
    char *argv[] = {"build/langc", "build", "test/s7/t2_scalar.lang", "--t2",
                    "--manifest", "t2Scalar", "--policy", pol_file, "-o", bad_out, NULL};
    run_guarded(NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 1 && !file_exists(bad_out));
    assert(strstr((const char *)pr.err, "T2_UNCOVERED_ENTRY") != NULL);
    proc_free(&pr);
  }

  /* 2. Refuses targetT1 manifest on --t2 */
  {
    char *argv[] = {"build/langc", "build", "test/s7/t2_chain.lang", "--t2",
                    "--manifest", "t1Same", "--policy", pol_file, "-o", bad_out, NULL};
    run_guarded(NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 1 && !file_exists(bad_out));
    assert(strstr((const char *)pr.err, "MANIFEST_TARGET") != NULL);
    proc_free(&pr);
  }

  /* 3. Refuses offlineSite targetT2 manifest on --t2 */
  {
    char off_lang[256];
    const char *src =
      "def p : Digest := hashBytes 20 (bytes 3 (octets 1 2 3))\n"
      "def s : Site := offlineSite p 12 4 4\n"
      "def v : Digest := hashBytes 20 (bytes 3 (octets 4 5 6))\n"
      "def m : Manifest := publicManifest targetT2 s p p 3 2 v 8192 8192 131072 16000000 1024\n";
    snprintf(off_lang, sizeof off_lang, "%s/off_t2.lang", dir);
    write_whole_file(off_lang, (const uint8_t *)src, strlen(src));
    {
      char *argv[] = {"build/langc", "build", off_lang, "--t2",
                      "--manifest", "m", "--policy", pol_file, "-o", bad_out, NULL};
      run_guarded(NULL, 0, argv, &pr);
      assert(pr.exited && pr.exit_code == 1 && !file_exists(bad_out));
      assert(strstr((const char *)pr.err, "MANIFEST_TARGET") != NULL);
      assert(strstr((const char *)pr.err, "chainSite") != NULL);
      proc_free(&pr);
    }
  }

  /* 4. Refuses missing policy on --t2 build */
  {
    char *argv[] = {"build/langc", "build", "test/s7/t2_policy.lang", "--t2",
                    "--manifest", "t2FromPolicy", "-o", bad_out, NULL};
    run_guarded(NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 1 && !file_exists(bad_out));
    assert(strstr((const char *)pr.err, "MANIFEST_POLICY") != NULL);
    proc_free(&pr);
  }

  /* 5. Refuses mismatched policy file */
  make_policy(5, 5, 7, 3, 2, 99, &pol, sec);
  plen = t1_pack_policy(&pol, pbuf, sizeof pbuf);
  assert(plen > 0);
  write_whole_file(pol_file, pbuf, plen);
  {
    char *argv[] = {"build/langc", "build", "test/s7/t2_policy.lang", "--t2",
                    "--manifest", "t2FromPolicy", "--policy", pol_file, "-o", bad_out, NULL};
    run_guarded(NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 1 && !file_exists(bad_out));
    assert(strstr((const char *)pr.err, "MANIFEST_POLICY") != NULL);
    proc_free(&pr);
  }

  /* 5b. Refuses --policy + --policy-def conflict (exit 2 USAGE), --runtime without --t2 (exit 2 USAGE),
         and missing --policy file IO error (exit 2 IO). */
  {
    char *a_both[] = {"build/langc", "build", "test/s7/t2_policy.lang", "--t2",
                      "--manifest", "t2FromPolicy", "--policy", pol_file,
                      "--policy-def", "pol3", "-o", bad_out, NULL};
    char *a_rt[] = {"build/langc", "build", "test/s2/word.lang", "--runtime", "-o", bad_out, NULL};
    char *a_io[] = {"build/langc", "build", "test/s7/t2_policy.lang", "--t2",
                    "--manifest", "t2FromPolicy", "--policy", "build/no-such-policy.bin", "-o", bad_out, NULL};
    run_guarded(NULL, 0, a_both, &pr);
    assert(pr.exited && pr.exit_code == 2 && !file_exists(bad_out));
    assert(strstr((const char *)pr.err, "USAGE") != NULL);
    proc_free(&pr);
    run_guarded(NULL, 0, a_rt, &pr);
    assert(pr.exited && pr.exit_code == 2 && !file_exists(bad_out));
    assert(strstr((const char *)pr.err, "USAGE") != NULL);
    proc_free(&pr);
    run_guarded(NULL, 0, a_io, &pr);
    assert(pr.exited && pr.exit_code == 2 && !file_exists(bad_out));
    assert(strstr((const char *)pr.err, "IO:") != NULL);
    proc_free(&pr);
  }

  /* 6. Refuses unproven gas / memory / input / output / perm caps & gas > 30M before emission */
  {
    T1Manifest base_m;
    S4Digest pg, vr;
    unsigned k;
    make_digest('P', &pg); make_digest('V', &vr);
    memset(&base_m, 0, sizeof base_m);
    base_m.target = T1_TARGET_EVM;
    base_m.site = (S5Site){pg, 1, 11, 12, 4, 4};
    base_m.policy = pol.id;
    base_m.root = pol.root;
    base_m.n = 3; base_m.t = 2;
    base_m.verifier = vr;
    base_m.input_cap = 8192; base_m.output_cap = 8192;
    base_m.memory_cap = 131072; base_m.step_cap = 16000000; base_m.perm_cap = 1024;
    for (k = 0; k < 6u; ++k) {
      T1Manifest tm = base_m;
      if (k == 0) tm.input_cap = 100;       /* too small */
      if (k == 1) tm.output_cap = 100;      /* too small */
      if (k == 2) tm.memory_cap = 4096;     /* < 20480 peak */
      if (k == 3) tm.perm_cap = 10;         /* < worst_perms */
      if (k == 4) tm.step_cap = 100000;     /* < worst_exec_gas */
      if (k == 5) tm.step_cap = 31000000;   /* > 30M block gas cap */
      write_lang_with_policy(bad_lang, &tm, "badCap");
      {
        char *argv[] = {"build/langc", "build", bad_lang, "--t2",
                        "--manifest", "badCap", "--policy", pol_file, "-o", bad_out, NULL};
        run_guarded(NULL, 0, argv, &pr);
        assert(pr.exited && pr.exit_code == 1 && !file_exists(bad_out));
        assert(strstr((const char *)pr.err, "MANIFEST_BOUND") != NULL);
        proc_free(&pr);
      }
    }
  }

  /* 7. Deterministic build + --runtime hex + manifest JSON + abi selectors + zero-secret scan */
  {
    char *a1[] = {"build/langc", "build", "test/s7/t2_policy.lang", "--t2",
                  "--manifest", "t2FromPolicy", "--policy-def", "pol3", "-o", out1, NULL};
    char *a2[] = {"build/langc", "build", "test/s7/t2_policy.lang", "--t2",
                  "--manifest", "t2FromPolicy", "--policy-def", "pol3", "-o", out2, NULL};
    char *ar[] = {"build/langc", "build", "test/s7/t2_policy.lang", "--t2", "--runtime",
                  "--manifest", "t2FromPolicy", "--policy-def", "pol3", "-o", rt_out, NULL};
    char *am[] = {"build/langc", "manifest", "test/s7/t2_policy.lang", "--t2",
                  "--manifest", "t2FromPolicy", "--policy-def", "pol3", NULL};
    char *ab[] = {"build/langc", "abi", "test/s7/t2_policy.lang", "--t2",
                  "--manifest", "t2FromPolicy", NULL};
    size_t blen = 0, rlen = 0;
    uint8_t *bbuf, *rbuf;
    char want_wit_hex[3][65];
    uint8_t wraw[3][32];
    unsigned w, j;

    run_guarded(NULL, 0, a1, &pr); assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
    run_guarded(NULL, 0, a2, &pr); assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
    assert(files_equal(out1, out2));

    run_guarded(NULL, 0, ar, &pr); assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
    bbuf = read_whole_file(out1, &blen);
    rbuf = read_whole_file(rt_out, &rlen);
    while (rlen && (rbuf[rlen - 1] == '\n' || rbuf[rlen - 1] == '\r')) rbuf[--rlen] = 0;
    assert(strstr((const char *)bbuf, (const char *)rbuf) != NULL);

    /* Zero-secret scan: wit0 (11..42), wit1 (43..74), wit2 (75..106) must NEVER appear! */
    for (w = 0; w < 3u; ++w) {
      for (j = 0; j < 32u; ++j) wraw[w][j] = (uint8_t)(11u + 32u * w + j);
      hex_encode(wraw[w], 32, want_wit_hex[w]);
      assert(strstr((const char *)bbuf, want_wit_hex[w]) == NULL);
      assert(strstr((const char *)rbuf, want_wit_hex[w]) == NULL);
    }
    free(bbuf);
    free(rbuf);

    run_guarded(NULL, 0, am, &pr);
    assert(pr.exited && pr.exit_code == 0);
    assert(strstr((const char *)pr.out, "\"target\":\"T2\"") != NULL);
    assert(strstr((const char *)pr.out, "\"proof_status\":\"s7_fixture_pending_s8_s9\"") != NULL);
    proc_free(&pr);

    run_guarded(NULL, 0, ab, &pr);
    assert(pr.exited && pr.exit_code == 0);
    assert(strstr((const char *)pr.out, "issue(bytes,bytes)") != NULL);
    assert(strstr((const char *)pr.out, "verify(bytes,bytes32,bytes32,bytes32,bytes)") != NULL);
    proc_free(&pr);
  }
  printf("S7 CLI & refusals: 14 pre-emission refusals, deterministic bundle, zero-secret scan ok\n");
}

/* ==================== Test 2: Creation Deployment in Geth evm ==================== */
static uint64_t verify_creation_deploy(const T2Artifact *art, const char *label) {
  char dir[128], cr_p[256], pre_p[256], env_p[256], txs_p[256], alloc_p[256], res_p[256];
  char *cr_hex = malloc(2u * art->creation_len + 1u);
  uint8_t *got_rt = malloc(art->runtime_len + 256u);
  size_t got_len = 0, res_len = 0;
  ProcRes pr;
  FILE *f;
  uint64_t create_tx_gas = 0, st_val = 0;
  uint8_t k[32];

  assert(cr_hex && got_rt);
  make_fresh_dir(dir, label);
  hex_encode(art->creation_code, art->creation_len, cr_hex);

  /* 1. Direct evm run --create: verify exact returned runtime bytes & keccak256 */
  snprintf(cr_p, sizeof cr_p, "%s/create.hex", dir);
  write_whole_file(cr_p, (const uint8_t *)cr_hex, strlen(cr_hex));
  snprintf(pre_p, sizeof pre_p, "%s/pre.json", dir);
  f = fopen(pre_p, "wb"); assert(f != NULL);
  fprintf(f, "{\"config\":{\"chainId\":%u,\"homesteadBlock\":0,\"eip150Block\":0,\"eip155Block\":0,"
             "\"eip158Block\":0,\"byzantiumBlock\":0,\"constantinopleBlock\":0,\"petersburgBlock\":0,"
             "\"istanbulBlock\":0,\"berlinBlock\":0,\"londonBlock\":0,\"shanghaiTime\":0,\"cancunTime\":0,"
             "\"terminalTotalDifficulty\":0,\"terminalTotalDifficultyPassed\":true},"
             "\"difficulty\":\"0x0\",\"gasLimit\":\"0x1c9c380\",\"number\":\"0x0\",\"timestamp\":\"0x0\","
             "\"alloc\":{\"%s\":{\"balance\":\"0x1000000000000000000\"}}}\n",
          art->manifest.site.chain, EOA_ADDR);
  assert(fclose(f) == 0);
  {
    char *argv[] = {"evm", "run", "--prestate", pre_p, "--codefile", cr_p,
                    "--create", "--gas", "30000000", "--sender", (char *)EOA_ADDR, NULL};
    run_guarded(NULL, 0, argv, &pr);
  }
  ++g_evm_calls;
  assert(pr.exited && pr.exit_code == 0);
  {
    const char *s = (const char *)pr.out;
    size_t slen = pr.out_len;
    while (slen && (s[slen - 1] == '\n' || s[slen - 1] == '\r')) --slen;
    assert(slen >= 2 && s[0] == '0' && s[1] == 'x');
    {
      char *tmp = malloc(slen - 1u);
      assert(tmp != NULL);
      memcpy(tmp, s + 2, slen - 2u);
      tmp[slen - 2u] = 0;
      assert(hex_decode(tmp, got_rt, art->runtime_len + 256u, &got_len));
      free(tmp);
    }
  }
  proc_free(&pr);
  assert(got_len == art->runtime_len && memcmp(got_rt, art->runtime_code, got_len) == 0);
  t2_keccak256(got_rt, got_len, k);
  assert(memcmp(k, art->runtime_keccak, 32) == 0);

  /* 2. Full CREATE transaction via evm t8n (Cancun): verify receipt status==1, exact initial storage,
        and total creation gas (including 21k + 32k + init calldata + 200*runtime_len) <= bounds.creation_gas! */
  snprintf(alloc_p, sizeof alloc_p, "%s/alloc.json", dir);
  f = fopen(alloc_p, "wb"); assert(f != NULL);
  fprintf(f, "{\"%s\":{\"balance\":\"0x10000000000000000000000\",\"nonce\":\"0x0\"}}\n", EOA_ADDR);
  assert(fclose(f) == 0);
  snprintf(env_p, sizeof env_p, "%s/env.json", dir);
  f = fopen(env_p, "wb"); assert(f != NULL);
  fprintf(f, "{\"currentCoinbase\":\"0x0000000000000000000000000000000000000000\","
             "\"currentDifficulty\":\"0x0\",\"currentRandom\":\"0x0000000000000000000000000000000000000000000000000000000000000001\","
             "\"currentGasLimit\":\"0x1c9c380\",\"currentNumber\":\"0x1\",\"currentTimestamp\":\"0x1\","
             "\"currentBaseFee\":\"0x0\",\"currentExcessBlobGas\":\"0x0\",\"currentBlobGasUsed\":\"0x0\","
             "\"parentBeaconBlockRoot\":\"0x0000000000000000000000000000000000000000000000000000000000000000\","
             "\"withdrawals\":[]}\n");
  assert(fclose(f) == 0);
  snprintf(txs_p, sizeof txs_p, "%s/txs.json", dir);
  f = fopen(txs_p, "wb"); assert(f != NULL);
  fprintf(f, "[{\"type\":\"0x0\",\"nonce\":\"0x0\",\"gasPrice\":\"0x0\",\"gas\":\"0x1c9c380\","
             "\"value\":\"0x0\",\"input\":\"0x%s\",\"v\":\"0x1b\",\"r\":\"0x1\",\"s\":\"0x1\"}]\n",
          cr_hex);
  assert(fclose(f) == 0);
  {
    char cid[16];
    snprintf(cid, sizeof cid, "%u", art->manifest.site.chain);
    char *argv[] = {"evm", "t8n", "--state.fork", "Cancun", "--state.chainid", cid,
                    "--state.reward", "-1", "--input.alloc", alloc_p, "--input.env", env_p,
                    "--input.txs", txs_p, "--output.basedir", dir,
                    "--output.alloc", "out_alloc.json", "--output.result", "result.json", NULL};
    run_guarded(NULL, 0, argv, &pr);
  }
  ++g_evm_calls;
  assert(pr.exited && pr.exit_code == 0);
  proc_free(&pr);
  snprintf(res_p, sizeof res_p, "%s/result.json", dir);
  {
    uint8_t *rb = read_whole_file(res_p, &res_len);
    char ck_hex[65], sr_hex[65], oa_p[256];
    uint8_t *oab;
    size_t oal = 0;
    assert(json_get_u64_hex((const char *)rb, "status", &st_val) && st_val == 1);
    assert(json_get_u64_hex((const char *)rb, "gasUsed", &create_tx_gas));
    free(rb);
    assert(create_tx_gas <= art->bounds.creation_gas);
    /* Verify initial checkpoint and initial state root were written to storage */
    snprintf(oa_p, sizeof oa_p, "%s/out_alloc.json", dir);
    oab = read_whole_file(oa_p, &oal);
    hex_encode(art->initial_checkpoint.b, 32, ck_hex);
    hex_encode(art->initial_state_root.b, 32, sr_hex);
    assert(strstr((const char *)oab, ck_hex) != NULL);
    assert(strstr((const char *)oab, sr_hex) != NULL);
    free(oab);
  }
  /* Verify creation with non-zero msg.value deploys empty code with 0 writes (0 reverts). */
  {
    char *argv[] = {"evm", "run", "--prestate", pre_p, "--codefile", cr_p,
                    "--create", "--value", "1", "--gas", "30000000", "--sender", (char *)EOA_ADDR, NULL};
    run_guarded(NULL, 0, argv, &pr);
    ++g_evm_calls;
    assert(pr.exited && pr.exit_code == 0);
    assert(pr.out != NULL && (pr.out[0] == '\0' || strcmp((const char *)pr.out, "0x\n") == 0
                              || strcmp((const char *)pr.out, "0x") == 0 || strcmp((const char *)pr.out, "\n") == 0));
    proc_free(&pr);
  }
  free(cr_hex);
  free(got_rt);
  return create_tx_gas;
}

/* Helper: build an S5Proposal + 208-byte T2 proposal via C99 reference. */
static void make_t2_proposal(const S5Policy *pol, const S5Ledger *bef, const S5Host *host,
                             const uint8_t *wire, size_t wlen, const S5Witness *wit,
                             const S4Digest *verifier,
                             S5Reply *rep_out, S5Proposal *plan_out,
                             uint8_t prop_bytes[T2_PROPOSAL_BYTES]) {
  assert(s5_wire(pol, bef, host, (Slice){wire, wlen}, wit, rep_out) == S5_OK);
  assert(rep_out->writes != 0);
  assert(s5_proposal(&bef->digest, host, (Slice){wire, wlen}, rep_out, plan_out));
  assert(t2_pack_proposal(plan_out, verifier, prop_bytes) == T2_PROPOSAL_BYTES);
}

static void compute_event_dig(unsigned n, const S5Event *ev, S4Digest *out) {
  uint8_t bits[2];
  unsigned mlen = s5_pack_mask(n, ev->mask, bits);
  assert(mlen > 0);
  assert(s5_hash(H_EVENT, 7, (Slice[]){
    NUMBER(ev->issuer), NUMBER(ev->id), DIGEST(ev->root),
    NUMBER(ev->t), {bits, mlen}, DIGEST(ev->commitment), DIGEST(ev->record)
  }, out));
}

/* ==================== Test 3: 3-of-2 Lifecycle + T1/C99/H_ACTUAL Parity ==================== */
static void test_lifecycle_3of2(void) {
  S5Policy pol;
  uint8_t sec[S4_LEAVES][32];
  S4Digest prog_d, ver_d, msg_d, aud_d, chal_d, zero_d = {{0}};
  T1Manifest manif_t2, manif_t1, tmp_m;
  T2Bounds bounds;
  T2Artifact art;
  T2Chain ch;
  S5Ledger led;
  S4Paths key_paths;
  uint8_t sels[7][4], topic0[32];
  char dir[128], t1_lang[256], t1_mjs[256];
  uint32_t actors[4] = {5u, 7u, 9u, 99u};
  uint8_t wire[S5_CALL_MAX], cd[T1_INPUT_CAP], prop[T2_PROPOSAL_BYTES];
  uint8_t ref_ans[S5_ANSWER_MAX], t1_ans[S5_ANSWER_MAX];
  uint8_t got_root[32], got_ckpt[32];
  size_t wlen, cd_len, t1_ans_len;
  uint32_t t1_code;
  S4Digest t1_after;
  T2TxRes tx;
  S5Opening open1;
  S5Request req1;
  S5Share sh0, sh2;
  S5Certificate cert1;
  S5Batch batch1;
  S5Reply rep;
  S5Proposal plan;
  S5Command cmd;
  S5Host host;
  uint64_t cr_gas;

  make_policy(5, 5, 7, 3, 2, 10, &pol, sec);
  assert(s5_policy_paths(&pol, &key_paths));
  make_digest('1', &prog_d);
  make_digest('2', &ver_d);
  make_digest('M', &msg_d);
  make_digest('A', &aud_d);
  make_digest('C', &chal_d);

  memset(&tmp_m, 0, sizeof tmp_m);
  tmp_m.target = T1_TARGET_EVM;
  tmp_m.site = (S5Site){prog_d, 1, 11, 12, 4, 4};
  tmp_m.policy = pol.id;
  tmp_m.root = pol.root;
  tmp_m.n = 3; tmp_m.t = 2;
  tmp_m.verifier = ver_d;
  tmp_m.input_cap = 8192; tmp_m.output_cap = 8192;
  tmp_m.memory_cap = 131072; tmp_m.step_cap = 16000000; tmp_m.perm_cap = 1024;
  assert(t1_manifest_build(&tmp_m, &manif_t2));
  tmp_m.target = T1_TARGET_WASM;
  assert(t1_manifest_build(&tmp_m, &manif_t1));

  t2_compute_bounds(&manif_t2, &bounds);
  assert(t2_compile_contract(&manif_t2, &pol, &bounds, &art, stderr));
  cr_gas = verify_creation_deploy(&art, "cr3");
  t2_entry_selectors(sels);
  t2_completed_topic0(topic0);

  /* Build matching T1 NAME.mjs bundle on the exact same site/policy for differential comparison! */
  make_fresh_dir(dir, "t2diff");
  snprintf(t1_lang, sizeof t1_lang, "%s/t1.lang", dir);
  snprintf(t1_mjs, sizeof t1_mjs, "build/s7-diff-t1.mjs");
  write_lang_with_policy(t1_lang, &manif_t1, "t1Diff");
  {
    ProcRes pr;
    char *argv[] = {"build/langc", "build", t1_lang, "--protocol",
                    "--manifest", "t1Diff", "-o", t1_mjs, NULL};
    run_guarded(NULL, 0, argv, &pr);
    assert(pr.exited && pr.exit_code == 0);
    proc_free(&pr);
  }

  chain_init(&ch, "lc3", 11, 12, &art, actors, 4);
  assert(s5_start(&pol, &manif_t2.site, &led));

  /* Prepare opening & request1 */
  open1.message = msg_d;
  { unsigned i; for (i = 0; i < 32u; ++i) open1.coins[i] = (uint8_t)(0x40u + i); }
  {
    S5Terms terms = {5, 1, 20, 7, {{0}}};
    assert(s5_commit(&open1, &terms.commitment));
    assert(s5_request(&pol, &manif_t2.site, &terms, &req1));
  }

  /* Step 1: Read on empty ledger -> matches C99 + T1 NAME.mjs byte-for-byte */
  memset(&cmd, 0, sizeof cmd);
  cmd.op = S5_READ;
  cmd.request = req1;
  wlen = s5_pack_command(&cmd, wire, sizeof wire); assert(wlen == 100);
  cd_len = abi_encode_one_bytes(sels[5], wire, wlen, cd, sizeof cd);
  chain_call(&ch, 0, 5, 10, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.exec_gas <= bounds.read_gas);
  host = (S5Host){5, 10, NULL};
  assert(s5_wire(&pol, &led, &host, (Slice){wire, wlen}, NULL, &rep) == S5_OK);
  assert(s5_pack_answer(S5_READ, &rep, ref_ans, sizeof ref_ans) == tx.ans_len);
  assert(memcmp(ref_ans, tx.ans, tx.ans_len) == 0);
  call_t1_mjs(t1_mjs, T1_OP_WIRE_STEP, 5, 10, &pol, &led, NULL, wire, wlen, NULL, NULL, 0,
              t1_ans, &t1_ans_len, &t1_after, &t1_code);
  assert(t1_code == S5_OK && t1_ans_len == tx.ans_len && memcmp(t1_ans, tx.ans, tx.ans_len) == 0);
  verify_t2_actual_cli(&manif_t2, cd, cd_len, 5, 10, &led.digest, &led.digest,
                       S5_OK, 0, 0, bounds.read_gas, 0, &zero_d, tx.ans, tx.ans_len, 1);

  /* Step 2: Issue (stale -> StaleState, bad tag -> BadProof, valid -> Ok) */
  memset(&cmd, 0, sizeof cmd);
  cmd.op = S5_ISSUE;
  cmd.request = req1;
  assert(s5_issue_digest(&req1, &cmd.claim));
  wlen = s5_pack_command(&cmd, wire, sizeof wire); assert(wlen == 248);
  host = (S5Host){5, 10, NULL};
  {
    S5Witness wit = {&open1, {NULL, 0}, NULL, NULL};
    uint8_t wit_env[65];
    wit_env[0] = 1; memcpy(wit_env + 1, open1.message.b, 32); memcpy(wit_env + 33, open1.coins, 32);
    make_t2_proposal(&pol, &led, &host, wire, wlen, &wit, &ver_d, &rep, &plan, prop);

    /* 2a: Stale proposal (flip before_root) -> StaleState (13), 0 writes, 0 logs */
    {
      uint8_t badp[T2_PROPOSAL_BYTES];
      memcpy(badp, prop, sizeof badp);
      badp[0] ^= 1u;
      cd_len = abi_encode_two_bytes(sels[0], wire, wlen, badp, sizeof badp, cd, sizeof cd);
      chain_call(&ch, 0, 5, 10, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_STALE_STATE);
      assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, got_root) && memcmp(got_root, led.digest.b, 32) == 0);
      verify_t2_actual_cli(&manif_t2, cd, cd_len, 5, 10, &led.digest, &led.digest,
                           S5_STALE_STATE, 0, 0, bounds.issue_gas, 0, &zero_d, tx.ans, tx.ans_len, 1);
    }

    /* 2b: Bad proof tag (flip proof_tag) -> BadProof (12), 0 writes, 0 logs */
    {
      uint8_t badp[T2_PROPOSAL_BYTES];
      memcpy(badp, prop, sizeof badp);
      badp[176] ^= 1u;
      cd_len = abi_encode_two_bytes(sels[0], wire, wlen, badp, sizeof badp, cd, sizeof cd);
      chain_call(&ch, 0, 5, 10, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF);
      assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, got_root) && memcmp(got_root, led.digest.b, 32) == 0);
    }

    /* 2c: Valid Issue -> Ok, matches C99 + T1 NAME.mjs! */
    cd_len = abi_encode_two_bytes(sels[0], wire, wlen, prop, sizeof prop, cd, sizeof cd);
    chain_call(&ch, 0, 5, 10, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.exec_gas <= bounds.issue_gas);
    assert(s5_pack_answer(S5_ISSUE, &rep, ref_ans, sizeof ref_ans) == tx.ans_len);
    assert(memcmp(ref_ans, tx.ans, tx.ans_len) == 0);
    assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, got_root) && memcmp(got_root, rep.after.digest.b, 32) == 0);
    call_t1_mjs(t1_mjs, T1_OP_APPLY_PROPOSAL, 5, 10, &pol, &led, NULL, wire, wlen, &plan,
                wit_env, sizeof wit_env, t1_ans, &t1_ans_len, &t1_after, &t1_code);
    assert(t1_code == S5_OK && t1_ans_len == tx.ans_len && memcmp(t1_ans, tx.ans, tx.ans_len) == 0);
    assert(same_digest(t1_after, rep.after.digest));
    verify_t2_actual_cli(&manif_t2, cd, cd_len, 5, 10, &led.digest, &rep.after.digest,
                         S5_OK, rep.writes, 0, bounds.issue_gas, 1, &zero_d, tx.ans, tx.ans_len, 1);
    /* Negative H_ACTUAL tamper check */
    verify_t2_actual_cli(&manif_t2, cd, cd_len, 5, 10, &led.digest, &rep.after.digest,
                         S5_OK, rep.writes, 0, bounds.issue_gas, 1, &zero_d, tx.ans, tx.ans_len, 0);
    led = rep.after;
  }

  /* Step 3: Live retry Issue (writes=0, empty proposal) -> Ok! */
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, NULL, 0, cd, sizeof cd);
  chain_call(&ch, 0, 5, 12, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.exec_gas <= bounds.issue_gas);
  assert(memcmp(ref_ans, tx.ans, tx.ans_len) == 0);
  assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, got_root) && memcmp(got_root, led.digest.b, 32) == 0);

  /* Step 4: Conflict on same (issuer=5, id=1) with different commitment -> WrongRequest */
  {
    S5Terms conflict_terms = req1.terms;
    S5Request conflict_req;
    S5Command c2;
    uint8_t w2[512];
    size_t w2l;
    make_digest('X', &conflict_terms.commitment);
    assert(s5_request(&pol, &manif_t2.site, &conflict_terms, &conflict_req));
    memset(&c2, 0, sizeof c2);
    c2.op = S5_ISSUE; c2.request = conflict_req;
    assert(s5_issue_digest(&conflict_req, &c2.claim));
    w2l = s5_pack_command(&c2, w2, sizeof w2);
    cd_len = abi_encode_two_bytes(sels[0], w2, w2l, NULL, 0, cd, sizeof cd);
    chain_call(&ch, 0, 5, 12, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_WRONG_REQUEST);
  }

  /* Step 5: Share member 0 (negative index/key/path/chal tests + valid Ok) */
  {
    uint8_t p0[S4_PATH_CAP], p2[S4_PATH_CAP];
    unsigned p0l = s4_path_bytes(&key_paths.at[0], p0, sizeof p0);
    unsigned p2l = s4_path_bytes(&key_paths.at[2], p2, sizeof p2);
    assert(p0l > 0 && p2l > 0);
    assert(s5_share_relation(&pol, &req1, 0, (Slice){p0, p0l}, (Slice){sec[0], 32}, &sh0));
    assert(s5_share_relation(&pol, &req1, 2, (Slice){p2, p2l}, (Slice){sec[2], 32}, &sh2));

    /* 5a: Bad member indices 3 and 0xffffffff -> NotMember; wrong key -> NotMember */
    {
      S5Share bad = sh0;
      bad.index = 3u;
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req1; cmd.share = bad;
      wlen = s5_pack_command(&cmd, wire, sizeof wire);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, NULL, 0, cd, sizeof cd);
      chain_call(&ch, 0, 5, 13, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_NOT_MEMBER);

      bad.index = 0xffffffffu;
      cmd.share = bad; wlen = s5_pack_command(&cmd, wire, sizeof wire);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, NULL, 0, cd, sizeof cd);
      chain_call(&ch, 0, 5, 13, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_NOT_MEMBER);

      bad = sh0; bad.key = pol.keys[1];
      cmd.share = bad; wlen = s5_pack_command(&cmd, wire, sizeof wire);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, NULL, 0, cd, sizeof cd);
      chain_call(&ch, 0, 5, 13, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_NOT_MEMBER);
    }

    /* 5b: Tampered sibling, challenge, issue -> BadProof */
    {
      S5Share bad = sh0;
      bad.path[32] ^= 1u;
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req1; cmd.share = bad;
      wlen = s5_pack_command(&cmd, wire, sizeof wire);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, NULL, 0, cd, sizeof cd);
      chain_call(&ch, 0, 5, 13, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF);

      bad = sh0; bad.challenge.b[0] ^= 1u;
      cmd.share = bad; wlen = s5_pack_command(&cmd, wire, sizeof wire);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, NULL, 0, cd, sizeof cd);
      chain_call(&ch, 0, 5, 13, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF);

      bad = sh0; bad.issue.b[0] ^= 1u;
      cmd.share = bad; wlen = s5_pack_command(&cmd, wire, sizeof wire);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, NULL, 0, cd, sizeof cd);
      chain_call(&ch, 0, 5, 13, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF);
    }

    /* 5c: Valid share 0 -> Ok, matches C99 + T1 */
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req1; cmd.share = sh0;
    wlen = s5_pack_command(&cmd, wire, sizeof wire);
    host = (S5Host){9, 13, NULL};
    {
      S5Witness wit = {NULL, {sec[0], 32}, NULL, NULL};
      uint8_t wit_env[33];
      wit_env[0] = 2; memcpy(wit_env + 1, sec[0], 32);
      make_t2_proposal(&pol, &led, &host, wire, wlen, &wit, &ver_d, &rep, &plan, prop);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, prop, sizeof prop, cd, sizeof cd);
      chain_call(&ch, 0, 9, 13, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.log_count == 0 && tx.exec_gas <= bounds.share_gas);
      assert(s5_pack_answer(S5_SHARE, &rep, ref_ans, sizeof ref_ans) == tx.ans_len);
      assert(memcmp(ref_ans, tx.ans, tx.ans_len) == 0);
      assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, got_root) && memcmp(got_root, rep.after.digest.b, 32) == 0);
      call_t1_mjs(t1_mjs, T1_OP_APPLY_PROPOSAL, 9, 13, &pol, &led, NULL, wire, wlen, &plan,
                  wit_env, sizeof wit_env, t1_ans, &t1_ans_len, &t1_after, &t1_code);
      assert(t1_code == S5_OK && t1_ans_len == tx.ans_len && memcmp(t1_ans, tx.ans, tx.ans_len) == 0);
      assert(same_digest(t1_after, rep.after.digest));
      verify_t2_actual_cli(&manif_t2, cd, cd_len, 9, 13, &led.digest, &rep.after.digest,
                           S5_OK, rep.writes, 0, bounds.share_gas, 1, &zero_d, tx.ans, tx.ans_len, 1);
      led = rep.after;
    }

    /* Step 6: Duplicate share 0 -> Duplicate (8) */
    cd_len = abi_encode_two_bytes(sels[1], wire, wlen, NULL, 0, cd, sizeof cd);
    chain_call(&ch, 0, 9, 13, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_DUPLICATE);

    /* Step 7: Combine with 1 share (< t=2) -> Missing (9) */
    batch1.count = 2; batch1.parts[0] = sh0; batch1.parts[1] = sh2;
    {
      S5Witnesses ws = {{ {sec[0], 32}, {sec[2], 32} }};
      assert(s5_combine(&pol, &manif_t2.site, &req1, 5u, &batch1, &ws, &cert1));
    }
    memset(&cmd, 0, sizeof cmd);
    cmd.op = S5_COMBINE; cmd.request = req1; cmd.cert = cert1; cmd.batch = batch1;
    wlen = s5_pack_command(&cmd, wire, sizeof wire);
    cd_len = abi_encode_two_bytes(sels[2], wire, wlen, NULL, 0, cd, sizeof cd);
    chain_call(&ch, 0, 9, 13, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_MISSING);

    /* Step 8: Share member 2 -> Ok, mask 0x05 */
    {
      S4Digest root_before_sh2 = led.digest;
      S5Witness wit = {NULL, {sec[2], 32}, NULL, NULL};
      uint8_t wit_env[33];
      wit_env[0] = 2; memcpy(wit_env + 1, sec[2], 32);
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req1; cmd.share = sh2;
      wlen = s5_pack_command(&cmd, wire, sizeof wire);
      host = (S5Host){9, 14, NULL};
      make_t2_proposal(&pol, &led, &host, wire, wlen, &wit, &ver_d, &rep, &plan, prop);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, prop, sizeof prop, cd, sizeof cd);
      chain_call(&ch, 0, 9, 14, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.log_count == 0 && tx.exec_gas <= bounds.share_gas);
      assert(s5_pack_answer(S5_SHARE, &rep, ref_ans, sizeof ref_ans) == tx.ans_len);
      assert(memcmp(ref_ans, tx.ans, tx.ans_len) == 0);
      led = rep.after;

      /* Step 9: Combine (mask 0x05): StaleState before BadProof, tampered cert, valid Ok + 1 LOG4! */
      memset(&cmd, 0, sizeof cmd);
      cmd.op = S5_COMBINE; cmd.request = req1; cmd.cert = cert1; cmd.batch = batch1;
      wlen = s5_pack_command(&cmd, wire, sizeof wire);
      host = (S5Host){9, 15, NULL};
      {
        S5Witnesses ws = {{ {sec[0], 32}, {sec[2], 32} }};
        S5Witness cw = {NULL, {NULL, 0}, &ws, NULL};
        uint8_t wit_env_c[2 + 64];
        S4Digest ev_dig;
        wit_env_c[0] = 3; wit_env_c[1] = 2;
        memcpy(wit_env_c + 2, sec[0], 32); memcpy(wit_env_c + 34, sec[2], 32);
        make_t2_proposal(&pol, &led, &host, wire, wlen, &cw, &ver_d, &rep, &plan, prop);
        compute_event_dig(pol.n, &rep.event, &ev_dig);

        /* 9a: Stale before_root AND bad proof_tag -> MUST return StaleState (13) BEFORE BadProof! */
        {
          uint8_t stale_p[T2_PROPOSAL_BYTES];
          memcpy(stale_p, prop, sizeof stale_p);
          memcpy(stale_p, root_before_sh2.b, 32);
          stale_p[176] ^= 0xffu;
          cd_len = abi_encode_two_bytes(sels[2], wire, wlen, stale_p, sizeof stale_p, cd, sizeof cd);
          chain_call(&ch, 0, 9, 15, bounds.worst_tx_gas, cd, cd_len, &tx);
          assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_STALE_STATE);
        }

        /* 9b: Tampered cert record -> BadProof (12), 0 writes, 0 logs */
        {
          S5Command bad_c = cmd;
          uint8_t bw[S5_CALL_MAX];
          size_t bwl;
          bad_c.cert.record.b[0] ^= 1u;
          bwl = s5_pack_command(&bad_c, bw, sizeof bw);
          cd_len = abi_encode_two_bytes(sels[2], bw, bwl, prop, sizeof prop, cd, sizeof cd);
          chain_call(&ch, 0, 9, 15, bounds.worst_tx_gas, cd, cd_len, &tx);
          assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF);
        }

        /* 9c: Valid Combine -> Ok, exact cert reply, 1 LOG4 Completed, matches C99 + T1 + H_ACTUAL! */
        cd_len = abi_encode_two_bytes(sels[2], wire, wlen, prop, sizeof prop, cd, sizeof cd);
        chain_call(&ch, 0, 9, 15, bounds.worst_tx_gas, cd, cd_len, &tx);
        assert(tx.status == 1 && tx.exec_gas <= bounds.combine_gas);
        assert(s5_pack_answer(S5_COMBINE, &rep, ref_ans, sizeof ref_ans) == tx.ans_len);
        assert(memcmp(ref_ans, tx.ans, tx.ans_len) == 0);
        assert(read_storage_slot(&ch, ES_HDR_CHECKPOINT, got_ckpt) && memcmp(got_ckpt, rep.after.checkpoint.b, 32) == 0);
        assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, got_root) && memcmp(got_root, rep.after.digest.b, 32) == 0);
        /* Verify EXACT single LOG4 Completed event! */
        assert(tx.log_count == 1 && tx.log_data_len == 160u);
        assert(memcmp(tx.log_topics[0], topic0, 32) == 0);
        assert(s4_read32(tx.log_topics[1] + 28) == rep.event.issuer);
        assert(s4_read32(tx.log_topics[2] + 28) == rep.event.id);
        assert(memcmp(tx.log_topics[3], rep.event.record.b, 32) == 0);
        assert(memcmp(tx.log_data + 0, rep.event.root.b, 32) == 0);
        assert(s4_read32(tx.log_data + 60) == rep.event.t);
        assert(s4_read32(tx.log_data + 92) == rep.event.mask);
        assert(memcmp(tx.log_data + 96, rep.event.commitment.b, 32) == 0);
        assert(memcmp(tx.log_data + 128, ev_dig.b, 32) == 0);
        /* Differential parity vs T1 NAME.mjs! */
        call_t1_mjs(t1_mjs, T1_OP_APPLY_PROPOSAL, 9, 15, &pol, &led, NULL, wire, wlen, &plan,
                    wit_env_c, sizeof wit_env_c, t1_ans, &t1_ans_len, &t1_after, &t1_code);
        assert(t1_code == S5_OK && t1_ans_len == tx.ans_len && memcmp(t1_ans, tx.ans, tx.ans_len) == 0);
        assert(same_digest(t1_after, rep.after.digest));
        verify_t2_actual_cli(&manif_t2, cd, cd_len, 9, 15, &led.digest, &rep.after.digest,
                             S5_OK, rep.writes, 1, bounds.combine_gas, 1, &ev_dig, tx.ans, tx.ans_len, 1);
        /* Exhaustive 14-field H_ACTUAL tamper suite: flipping ANY field causes exit 1! */
        {
          uint8_t mb[T1_MANIFEST_BYTES];
          T1ActualEvidence act;
          S4Digest ok_dig;
          uint8_t cd_tamper[T1_INPUT_CAP], ans_tamper[S5_ANSWER_MAX];
          unsigned tf;
          assert(t1_manifest_pack(&manif_t2, mb, sizeof mb) == T1_MANIFEST_BYTES);
          memset(&act, 0, sizeof act);
          assert(s5_instance(&manif_t2.site, &act.instance));
          act.policy = manif_t2.policy;
          assert(t1_call_digest((Slice){cd, cd_len}, &act.calldata_digest));
          act.caller = 9; act.height = 15;
          act.before_root = led.digest; act.after_root = rep.after.digest;
          act.code = S5_OK; act.writes = rep.writes; act.events = 1;
          act.gas_limit = bounds.combine_gas; act.proposal_ok = 1;
          act.event_digest = ev_dig;
          assert(t1_call_digest((Slice){tx.ans, tx.ans_len}, &act.reply_digest));
          assert(t1_actual_digest(&act, &ok_dig));
          /* Flip each of the 14 bound fields one by one against ok_dig -> every one MUST exit 1! */
          for (tf = 0; tf < 14u; ++tf) {
            char mhex[2u * T1_MANIFEST_BYTES + 1u], bhex[65], ahex[65], evhex[65], acthex[65];
            char *cdh = malloc(2u * cd_len + 1u), *ansh = malloc(2u * tx.ans_len + 1u);
            char sc[16], sh[16], sk[16], sw[16], se[16], sg[16], sp[16];
            uint32_t tc = 9, th = 15, tcode = S5_OK, tw = rep.writes, tev = 1, tg = bounds.combine_gas, tp = 1;
            T1Manifest tm = manif_t2;
            S4Digest tb = led.digest, ta = rep.after.digest, tevd = ev_dig, tact = ok_dig;
            ProcRes tpr;
            assert(cdh && ansh);
            memcpy(cd_tamper, cd, cd_len);
            memcpy(ans_tamper, tx.ans, tx.ans_len);
            if (tf == 0) { tm.site.contract ^= 1u; assert(t1_manifest_build(&tm, &tm)); }
            if (tf == 1) { tm.policy.b[0] ^= 1u; assert(t1_manifest_build(&tm, &tm)); }
            if (tf == 2) cd_tamper[0] ^= 1u;
            if (tf == 3) tc ^= 1u;
            if (tf == 4) th ^= 1u;
            if (tf == 5) tb.b[0] ^= 1u;
            if (tf == 6) ta.b[0] ^= 1u;
            if (tf == 7) tcode = S5_BAD_PROOF;
            if (tf == 8) tw ^= 1u;
            if (tf == 9) tev = 0u;
            if (tf == 10) tg -= 1u;
            if (tf == 11) tp = 0u;
            if (tf == 12) tevd.b[0] ^= 1u;
            if (tf == 13) ans_tamper[0] ^= 1u;
            assert(t1_manifest_pack(&tm, mb, sizeof mb) == T1_MANIFEST_BYTES);
            hex_encode(mb, T1_MANIFEST_BYTES, mhex);
            hex_encode(cd_tamper, cd_len, cdh);
            hex_encode(ans_tamper, tx.ans_len, ansh);
            hex_encode(tb.b, 32, bhex); hex_encode(ta.b, 32, ahex);
            hex_encode(tevd.b, 32, evhex); hex_encode(tact.b, 32, acthex);
            snprintf(sc, sizeof sc, "%u", tc); snprintf(sh, sizeof sh, "%u", th);
            snprintf(sk, sizeof sk, "%u", tcode); snprintf(sw, sizeof sw, "%u", tw);
            snprintf(se, sizeof se, "%u", tev); snprintf(sg, sizeof sg, "%u", tg);
            snprintf(sp, sizeof sp, "%u", tp);
            {
              char *argv[] = {(char *)t2_verify_bin(), "--t2-actual", mhex, cdh, sc, sh,
                              bhex, ahex, sk, sw, se, sg, sp, evhex, ansh, acthex, NULL};
              run_guarded(NULL, 0, argv, &tpr);
            }
            ++g_verify_calls;
            assert(tpr.exited && tpr.exit_code == 1);
            proc_free(&tpr);
            free(cdh); free(ansh);
          }
        }
        led = rep.after;
      }
    }
  }

  /* Step 10: Post-Done terminal checks -> ALL 5 mutating ops return Closed (3), 0 writes, 0 logs! */
  {
    S5Command c_done;
    memset(&c_done, 0, sizeof c_done);
    c_done.op = S5_ISSUE; c_done.request = req1; assert(s5_issue_digest(&req1, &c_done.claim));
    wlen = s5_pack_command(&c_done, wire, sizeof wire);
    cd_len = abi_encode_two_bytes(sels[0], wire, wlen, NULL, 0, cd, sizeof cd);
    chain_call(&ch, 0, 5, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_CLOSED);

    memset(&c_done, 0, sizeof c_done); c_done.op = S5_SHARE; c_done.request = req1; c_done.share = sh0;
    wlen = s5_pack_command(&c_done, wire, sizeof wire);
    cd_len = abi_encode_two_bytes(sels[1], wire, wlen, NULL, 0, cd, sizeof cd);
    chain_call(&ch, 0, 5, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_CLOSED);

    memset(&c_done, 0, sizeof c_done); c_done.op = S5_COMBINE; c_done.request = req1; c_done.cert = cert1; c_done.batch = batch1;
    wlen = s5_pack_command(&c_done, wire, sizeof wire);
    cd_len = abi_encode_two_bytes(sels[2], wire, wlen, NULL, 0, cd, sizeof cd);
    chain_call(&ch, 0, 5, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_CLOSED);

    memset(&c_done, 0, sizeof c_done); c_done.op = S5_ABORT; c_done.request = req1;
    wlen = s5_pack_command(&c_done, wire, sizeof wire);
    cd_len = abi_encode_two_bytes(sels[3], wire, wlen, NULL, 0, cd, sizeof cd);
    chain_call(&ch, 0, 7, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_CLOSED);

    memset(&c_done, 0, sizeof c_done); c_done.op = S5_EXPIRE; c_done.request = req1;
    wlen = s5_pack_command(&c_done, wire, sizeof wire);
    cd_len = abi_encode_two_bytes(sels[4], wire, wlen, NULL, 0, cd, sizeof cd);
    chain_call(&ch, 0, 99, 25, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_CLOSED);
  }

  /* Step 11: Read after Done -> verified by s5_read_answer + exact match to C99 & T1 */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_READ; cmd.request = req1;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_one_bytes(sels[5], wire, wlen, cd, sizeof cd);
  chain_call(&ch, 0, 5, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.exec_gas <= bounds.read_gas);
  {
    S5Reply parsed;
    assert(s5_read_answer(&pol, &led.digest, (Slice){wire, wlen}, (Slice){tx.ans, tx.ans_len}, &parsed));
    assert(parsed.selected == 1 && parsed.after.count == 1 && parsed.after.slots[0].phase == S5_DONE);
    call_t1_mjs(t1_mjs, T1_OP_WIRE_STEP, 5, 16, &pol, &led, NULL, wire, wlen, NULL, NULL, 0,
                t1_ans, &t1_ans_len, &t1_after, &t1_code);
    assert(t1_code == S5_OK && t1_ans_len == tx.ans_len && memcmp(t1_ans, tx.ans, tx.ans_len) == 0);
  }

  /* Step 12: Verify after Done (Ok + 7 negative WrongRequest / BadProof checks) */
  {
    S5View v;
    S4Digest claim, pf_tag, bad_d;
    memset(&v, 0, sizeof v);
    v.site = manif_t2.site;
    v.policy = pol.id;
    v.message = msg_d;
    v.audience = aud_d;
    v.challenge = chal_d;
    v.count = led.count;
    v.root = led.checkpoint;
    assert(s5_statement(&v, &claim));
    assert(t2_fixture_proof(&ver_d, &claim, &pf_tag));
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_VERIFY; cmd.view = v; cmd.claim = claim;
    wlen = s5_pack_command(&cmd, wire, sizeof wire); assert(wlen == 260);
    cd_len = abi_encode_verify(sels[6], wire, wlen, &msg_d, &aud_d, &chal_d, pf_tag.b, 32, cd, sizeof cd);
    chain_call(&ch, 0, 99, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0 && tx.exec_gas <= bounds.verify_gas);
    assert(tx.ans_len == 10 && tx.ans[0] == 0 && tx.ans[3] == S5_VERIFY + 8 && tx.ans[9] == 1);
    verify_t2_actual_cli(&manif_t2, cd, cd_len, 99, 16, &led.digest, &led.digest,
                         S5_OK, 0, 0, bounds.verify_gas, 0, &zero_d, tx.ans, tx.ans_len, 1);

    /* Negative Verify checks */
    make_digest('Z', &bad_d);
    cd_len = abi_encode_verify(sels[6], wire, wlen, &bad_d, &aud_d, &chal_d, pf_tag.b, 32, cd, sizeof cd);
    chain_call(&ch, 0, 99, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_WRONG_REQUEST);

    cd_len = abi_encode_verify(sels[6], wire, wlen, &msg_d, &bad_d, &chal_d, pf_tag.b, 32, cd, sizeof cd);
    chain_call(&ch, 0, 99, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_WRONG_REQUEST);

    cd_len = abi_encode_verify(sels[6], wire, wlen, &msg_d, &aud_d, &bad_d, pf_tag.b, 32, cd, sizeof cd);
    chain_call(&ch, 0, 99, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_WRONG_REQUEST);

    /* Bad proof tag -> BadProof */
    pf_tag.b[0] ^= 1u;
    cd_len = abi_encode_verify(sels[6], wire, wlen, &msg_d, &aud_d, &chal_d, pf_tag.b, 32, cd, sizeof cd);
    chain_call(&ch, 0, 99, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF);

    /* Empty proof -> BadProof */
    cd_len = abi_encode_verify(sels[6], wire, wlen, &msg_d, &aud_d, &chal_d, NULL, 0, cd, sizeof cd);
    chain_call(&ch, 0, 99, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF);

    /* Offline view (mode=0, 180 B) -> WrongRequest */
    {
      S5View ov = v;
      ov.site.mode = 0; ov.site.chain = 0; ov.count = 0; ov.root = zero_d;
      assert(s5_statement(&ov, &claim));
      cmd.view = ov; cmd.claim = claim;
      wlen = s5_pack_command(&cmd, wire, sizeof wire); assert(wlen == 224);
      cd_len = abi_encode_verify(sels[6], wire, wlen, &msg_d, &aud_d, &chal_d, pf_tag.b, 32, cd, sizeof cd);
      chain_call(&ch, 0, 99, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_WRONG_REQUEST);
    }
  }

  /* Step 13: Cross-chain replay (chain_id=99 != 11) -> WrongRequest */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_READ; cmd.request = req1;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_one_bytes(sels[5], wire, wlen, cd, sizeof cd);
  chain_call(&ch, 99, 5, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_WRONG_REQUEST);

  /* Zero-secret scan on final alloc.json */
  {
    char ap[256], shex[65];
    size_t al = 0;
    uint8_t *ab;
    unsigned i;
    snprintf(ap, sizeof ap, "%s/alloc.json", ch.dir);
    ab = read_whole_file(ap, &al);
    for (i = 0; i < 3u; ++i) {
      hex_encode(sec[i], 32, shex);
      assert(strstr((const char *)ab, shex) == NULL);
    }
    hex_encode(open1.coins, 32, shex);
    assert(strstr((const char *)ab, shex) == NULL);
    free(ab);
  }

  printf("S7 3-of-2 lifecycle + T1/C99/H_ACTUAL parity: ok (create_gas=%llu/%u)\n",
         (unsigned long long)cr_gas, bounds.creation_gas);
  t2_artifact_free(&art);
}

/* ==================== Test 4: Asymmetric Caps, Deadlines, Abort, Expire ==================== */
static void test_caps_and_deadlines(void) {
  S5Policy pol;
  uint8_t sec[S4_LEAVES][32];
  S4Digest prog_d, ver_d, msg_d;
  T1Manifest manif, tmp_m;
  T2Bounds bounds;
  T2Artifact art;
  T2Chain ch;
  S5Ledger led;
  uint8_t sels[7][4];
  uint32_t actors[4] = {5u, 7u, 9u, 99u};
  uint8_t wire[S5_CALL_MAX], cd[T1_INPUT_CAP], prop[T2_PROPOSAL_BYTES], ref_ans[S5_ANSWER_MAX];
  size_t wlen, cd_len;
  T2TxRes tx;
  S5Opening open1;
  S5Request r1, r2, r3;
  S5Command cmd;
  S5Reply rep;
  S5Proposal plan;
  S5Host host;
  uint64_t abort_gas = 0, expire_gas = 0;

  make_policy(5, 5, 7, 3, 2, 33, &pol, sec);
  make_digest('Q', &prog_d); make_digest('W', &ver_d); make_digest('E', &msg_d);
  memset(&tmp_m, 0, sizeof tmp_m);
  tmp_m.target = T1_TARGET_EVM;
  tmp_m.site = (S5Site){prog_d, 1, 11, 13, 2, 1}; /* retained=2, leaves=1! */
  tmp_m.policy = pol.id; tmp_m.root = pol.root;
  tmp_m.n = 3; tmp_m.t = 2; tmp_m.verifier = ver_d;
  tmp_m.input_cap = 8192; tmp_m.output_cap = 8192;
  tmp_m.memory_cap = 131072; tmp_m.step_cap = 16000000; tmp_m.perm_cap = 1024;
  assert(t1_manifest_build(&tmp_m, &manif));
  t2_compute_bounds(&manif, &bounds);
  assert(t2_compile_contract(&manif, &pol, &bounds, &art, stderr));
  t2_entry_selectors(sels);

  chain_init(&ch, "caps", 11, 13, &art, actors, 4);
  assert(s5_start(&pol, &manif.site, &led));

  open1.message = msg_d;
  { unsigned i; for (i = 0; i < 32u; ++i) open1.coins[i] = (uint8_t)(0x70u + i); }
  {
    S5Terms t1 = {5, 1, 20, 7, {{0}}};
    S5Terms t2 = {7, 1, 30, 7, {{0}}};
    S5Terms t3 = {5, 2, 40, 7, {{0}}};
    assert(s5_commit(&open1, &t1.commitment));
    t2.commitment = t1.commitment; t3.commitment = t1.commitment;
    assert(s5_request(&pol, &manif.site, &t1, &r1));
    assert(s5_request(&pol, &manif.site, &t2, &r2));
    assert(s5_request(&pol, &manif.site, &t3, &r3));
  }

  /* Issue r1 wire */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = r1;
  assert(s5_issue_digest(&r1, &cmd.claim));
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, NULL, 0, cd, sizeof cd);

  /* Direct foreign EOA call (actor_id=0) -> Denied (6) */
  chain_call(&ch, 0, 0, 10, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_DENIED);

  /* Wrong actor (7 instead of 5) -> Denied (6) */
  chain_call(&ch, 0, 7, 10, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_DENIED);

  /* Late issue at height == expiry (20) -> Late (4) */
  chain_call(&ch, 0, 5, 20, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_LATE);

  /* Valid Issue r1 (slot 1, used=1, reserved=1, leaves=1) */
  host = (S5Host){5, 10, NULL};
  {
    S5Witness wit = {&open1, {NULL, 0}, NULL, NULL};
    make_t2_proposal(&pol, &led, &host, wire, wlen, &wit, &ver_d, &rep, &plan, prop);
    cd_len = abi_encode_two_bytes(sels[0], wire, wlen, prop, sizeof prop, cd, sizeof cd);
    chain_call(&ch, 0, 5, 10, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0);
    led = rep.after;
  }

  /* Second Issue r2 hits leaves=1 cap -> Full (10)! */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = r2;
  assert(s5_issue_digest(&r2, &cmd.claim));
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, NULL, 0, cd, sizeof cd);
  chain_call(&ch, 0, 7, 11, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_FULL);

  /* Expire r1 at height 19 < 20 -> Early (5) */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_EXPIRE; cmd.request = r1;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_two_bytes(sels[4], wire, wlen, NULL, 0, cd, sizeof cd);
  chain_call(&ch, 0, 99, 19, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_EARLY);

  /* Abort r1 by unauthorized caller 5 (!= aborter 7) -> Denied (6) */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ABORT; cmd.request = r1;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_two_bytes(sels[3], wire, wlen, NULL, 0, cd, sizeof cd);
  chain_call(&ch, 0, 5, 15, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_DENIED);

  /* Authorized Abort r1 by caller 7 at height 15 -> Ok (phase=3, 0 logs, frees leaf!) */
  host = (S5Host){7, 15, NULL};
  make_t2_proposal(&pol, &led, &host, wire, wlen, NULL, &ver_d, &rep, &plan, prop);
  cd_len = abi_encode_two_bytes(sels[3], wire, wlen, prop, sizeof prop, cd, sizeof cd);
  chain_call(&ch, 0, 7, 15, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.exec_gas <= bounds.abort_gas);
  assert(s5_pack_answer(S5_ABORT, &rep, ref_ans, sizeof ref_ans) == tx.ans_len);
  assert(memcmp(ref_ans, tx.ans, tx.ans_len) == 0);
  abort_gas = tx.exec_gas;
  led = rep.after;

  /* Retry aborted r1 -> Closed (3) */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = r1;
  assert(s5_issue_digest(&r1, &cmd.claim));
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, NULL, 0, cd, sizeof cd);
  chain_call(&ch, 0, 5, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_CLOSED);

  /* Now Issue r2 succeeds (used=2, reserved=1, leaf freed by Abort!) */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = r2;
  assert(s5_issue_digest(&r2, &cmd.claim));
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  host = (S5Host){7, 16, NULL};
  {
    S5Witness wit = {&open1, {NULL, 0}, NULL, NULL};
    make_t2_proposal(&pol, &led, &host, wire, wlen, &wit, &ver_d, &rep, &plan, prop);
    cd_len = abi_encode_two_bytes(sels[0], wire, wlen, prop, sizeof prop, cd, sizeof cd);
    chain_call(&ch, 0, 7, 16, bounds.worst_tx_gas, cd, cd_len, &tx);
    assert(tx.status == 1 && tx.log_count == 0);
    led = rep.after;
  }

  /* Abort r2 at height 30 >= 30 -> Late (4) */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ABORT; cmd.request = r2;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_two_bytes(sels[3], wire, wlen, NULL, 0, cd, sizeof cd);
  chain_call(&ch, 0, 7, 30, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.ans_len == 1 && tx.ans[0] == S5_LATE);

  /* Expire r2 at aliased 64-bit block.number >= 2^32 using height-30 proposal -> BadProof, 0 writes, 0 logs! */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_EXPIRE; cmd.request = r2;
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  host = (S5Host){99, 30, NULL};
  make_t2_proposal(&pol, &led, &host, wire, wlen, NULL, &ver_d, &rep, &plan, prop);
  cd_len = abi_encode_two_bytes(sels[4], wire, wlen, prop, sizeof prop, cd, sizeof cd);
  chain_call_ex(&ch, 0, 99, (4ULL << 32) + 30ULL, 0, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF);
  chain_call_ex(&ch, 0, 99, (1ULL << 32) + 30ULL, 0, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_PROOF);
  /* Expire r2 at height 30 >= 30 (any caller=99!) -> Ok (phase=4, 0 logs) */
  chain_call(&ch, 0, 99, 30, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.exec_gas <= bounds.expire_gas);
  assert(s5_pack_answer(S5_EXPIRE, &rep, ref_ans, sizeof ref_ans) == tx.ans_len);
  assert(memcmp(ref_ans, tx.ans, tx.ans_len) == 0);
  expire_gas = tx.exec_gas;
  led = rep.after;

  /* Third Issue r3 hits retained=2 cap (even with reserved=0, count=0!) -> Full (10)! */
  memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = r3;
  assert(s5_issue_digest(&r3, &cmd.claim));
  wlen = s5_pack_command(&cmd, wire, sizeof wire);
  cd_len = abi_encode_two_bytes(sels[0], wire, wlen, NULL, 0, cd, sizeof cd);
  chain_call(&ch, 0, 5, 31, bounds.worst_tx_gas, cd, cd_len, &tx);
  assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_FULL);

  printf("S7 asymmetric caps & deadlines: ok (abort_gas=%llu/%u expire_gas=%llu/%u)\n",
         (unsigned long long)abort_gas, bounds.abort_gas,
         (unsigned long long)expire_gas, bounds.expire_gas);
  t2_artifact_free(&art);
}

/* ==================== Test 5: 23 Malformed / Non-Zero Value Calldata Cases ==================== */
static void test_malformed_calldata(void) {
  S5Policy pol;
  uint8_t sec[S4_LEAVES][32];
  S4Digest prog_d, ver_d;
  T1Manifest manif, tmp_m;
  T2Bounds bounds;
  T2Artifact art;
  T2Chain ch;
  uint8_t sels[7][4];
  uint8_t cd[9000], got_root[32];
  size_t cd_len;
  T2TxRes tx;
  uint64_t max_ref_gas = 0;
  unsigned cases = 0;

  make_policy(5, 5, 7, 3, 2, 55, &pol, sec);
  make_digest('F', &prog_d); make_digest('G', &ver_d);
  memset(&tmp_m, 0, sizeof tmp_m);
  tmp_m.target = T1_TARGET_EVM;
  tmp_m.site = (S5Site){prog_d, 1, 11, 14, 4, 4};
  tmp_m.policy = pol.id; tmp_m.root = pol.root;
  tmp_m.n = 3; tmp_m.t = 2; tmp_m.verifier = ver_d;
  tmp_m.input_cap = 8192; tmp_m.output_cap = 8192;
  tmp_m.memory_cap = 131072; tmp_m.step_cap = 16000000; tmp_m.perm_cap = 1024;
  assert(t1_manifest_build(&tmp_m, &manif));
  t2_compute_bounds(&manif, &bounds);
  assert(t2_compile_contract(&manif, &pol, &bounds, &art, stderr));
  t2_entry_selectors(sels);
  chain_init(&ch, "fuzz", 11, 14, &art, NULL, 0);

#define CHECK_BAD_INPUT(PTR, LEN) do { \
    chain_call(&ch, 0, 0, 10, bounds.worst_tx_gas, (PTR), (LEN), &tx); \
    assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 1 && tx.ans[0] == S5_BAD_INPUT); \
    assert(tx.exec_gas <= bounds.bad_input_max_gas && tx.exec_gas <= bounds.refusal_max_gas); \
    if (tx.exec_gas > max_ref_gas) max_ref_gas = tx.exec_gas; \
    assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, got_root) \
           && memcmp(got_root, art.initial_state_root.b, 32) == 0); \
    ++cases; \
  } while (0)

  /* 1-3: Empty, 1B, 3B */
  cd[0] = 0xaa; cd[1] = 0xbb; cd[2] = 0xcc;
  CHECK_BAD_INPUT(cd, 0);
  CHECK_BAD_INPUT(cd, 1);
  CHECK_BAD_INPUT(cd, 3);
  /* 4: Unknown selector */
  cd[0] = 0xde; cd[1] = 0xad; cd[2] = 0xbe; cd[3] = 0xef;
  CHECK_BAD_INPUT(cd, 4);
  /* 5-8: Valid selector with truncated ABI head (4, 36, 68, 100 B) */
  memset(cd, 0, 128); memcpy(cd, sels[0], 4);
  CHECK_BAD_INPUT(cd, 4);
  CHECK_BAD_INPUT(cd, 36);
  CHECK_BAD_INPUT(cd, 68);
  CHECK_BAD_INPUT(cd, 100);
  /* 9: Huge offset 0xffffffff */
  memset(cd, 0, 132); memcpy(cd, sels[0], 4); u256_u32(cd + 4, 0xffffffffu);
  CHECK_BAD_INPUT(cd, 132);
  /* 10: Non-canonical offset 0x60 instead of 0x40 */
  memset(cd, 0, 132); memcpy(cd, sels[0], 4); u256_u32(cd + 4, 0x60u); u256_u32(cd + 36, 0x80u);
  CHECK_BAD_INPUT(cd, 132);
  /* 11: Non-zero ABI padding byte in read(bytes) */
  {
    uint8_t dummy[5] = {1, 3, 45, 1, 0};
    cd_len = abi_encode_one_bytes(sels[5], dummy, 5, cd, sizeof cd);
    cd[68 + 5] = 0x01; /* non-zero padding */
    CHECK_BAD_INPUT(cd, cd_len);
  }
  /* 12: Trailing extra 32B word on read(bytes) */
  {
    uint8_t dummy[5] = {1, 3, 45, 1, 0};
    cd_len = abi_encode_one_bytes(sels[5], dummy, 5, cd, sizeof cd);
    memset(cd + cd_len, 0, 32);
    CHECK_BAD_INPUT(cd, cd_len + 32);
  }
  /* 13: Oversize calldata > input_cap (8193 B) -> typed BadInput, zero revert! */
  memset(cd, 0, 8193); memcpy(cd, sels[0], 4);
  CHECK_BAD_INPUT(cd, 8193);
  /* 14: Empty wire bytes to issue */
  cd_len = abi_encode_two_bytes(sels[0], NULL, 0, NULL, 0, cd, sizeof cd);
  CHECK_BAD_INPUT(cd, cd_len);
  /* 15: Present tag 46 sent to issue selector */
  {
    uint8_t w[4] = {1, 3, S5_PRESENT, 3};
    cd_len = abi_encode_two_bytes(sels[0], w, 4, NULL, 0, cd, sizeof cd);
    CHECK_BAD_INPUT(cd, cd_len);
  }
  /* 16: Unknown wire tag 39 sent to read selector */
  {
    uint8_t w[4] = {1, 3, 39, 1};
    cd_len = abi_encode_one_bytes(sels[5], w, 4, cd, sizeof cd);
    CHECK_BAD_INPUT(cd, cd_len);
  }
  /* 17: Wrong op tag (Read tag 45 sent to Issue selector) */
  {
    uint8_t w[100] = {1, 3, S5_READ, 1};
    cd_len = abi_encode_two_bytes(sels[0], w, 100, NULL, 0, cd, sizeof cd);
    CHECK_BAD_INPUT(cd, cd_len);
  }
  /* 18: Truncated Read wire (99 B instead of 100 B) */
  {
    uint8_t w[99] = {1, 3, S5_READ, 1, 0, 0, 0, 92};
    cd_len = abi_encode_one_bytes(sels[5], w, 99, cd, sizeof cd);
    CHECK_BAD_INPUT(cd, cd_len);
  }
  /* 19: Trailing byte on Read wire (101 B) */
  {
    uint8_t w[101] = {1, 3, S5_READ, 1, 0, 0, 0, 92};
    cd_len = abi_encode_one_bytes(sels[5], w, 101, cd, sizeof cd);
    CHECK_BAD_INPUT(cd, cd_len);
  }
  /* 20: Non-canonical Goldilocks digest word (0xffffffff00000001) in Read site.program */
  {
    uint8_t w[100];
    memset(w, 0, sizeof w);
    w[0] = 1; w[1] = 3; w[2] = S5_READ; w[3] = 1; u32_be(w + 4, 92);
    /* program word 0 = GOLD_P (big-endian: ff ff ff ff 00 00 00 01) */
    gold_encode(w + 8, GOLD_P);
    u32_be(w + 8 + 32, 1); u32_be(w + 8 + 36, 11); u32_be(w + 8 + 40, 14);
    u32_be(w + 8 + 44, 4); u32_be(w + 8 + 48, 4); u32_be(w + 8 + 84, 5);
    cd_len = abi_encode_one_bytes(sels[5], w, 100, cd, sizeof cd);
    CHECK_BAD_INPUT(cd, cd_len);
  }
  /* 21: Verify with truncated ABI head (100 B) */
  memset(cd, 0, 100); memcpy(cd, sels[6], 4);
  CHECK_BAD_INPUT(cd, 100);
  /* 22: Verify with non-zero ABI padding byte */
  {
    uint8_t w[5] = {1, 3, S5_VERIFY, 2, 0};
    cd_len = abi_encode_verify(sels[6], w, 5, &prog_d, &prog_d, &prog_d, NULL, 0, cd, sizeof cd);
    cd[196 + 5] = 0x80;
    CHECK_BAD_INPUT(cd, cd_len);
  }
  /* 23: Non-zero msg.value on valid read selector -> typed BadInput (96B abi.encode(bytes1)), 0 reverts! */
  {
    uint8_t w[100], out_b[128], ans_b[32];
    char rt_p[256], pre_p[256], in_hex[512];
    char *rt_hex = malloc(2u * art.runtime_len + 1u);
    size_t out_len = 0, ans_len = 0;
    ProcRes pr;
    FILE *f;
    assert(rt_hex != NULL);
    memset(w, 0, sizeof w);
    w[0] = 1; w[1] = 3; w[2] = S5_READ; w[3] = 1; u32_be(w + 4, 92);
    cd_len = abi_encode_one_bytes(sels[5], w, 100, cd, sizeof cd);
    hex_encode(art.runtime_code, art.runtime_len, rt_hex);
    hex_encode(cd, cd_len, in_hex);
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
    ++cases;
  }
#undef CHECK_BAD_INPUT

  printf("S7 malformed calldata: %u cases, 0 reverts, 0 writes, 0 logs (max_bad_input_gas=%llu/%u)\n",
         cases, (unsigned long long)max_ref_gas, bounds.bad_input_max_gas);
  t2_artifact_free(&art);
}

/* ==================== Test 6: 16-of-16 Worst-Case Gas & Insufficient Gas Control ==================== */
static void test_full16_worst_case_gas(void) {
  S5Policy pol;
  uint8_t sec[S4_LEAVES][32];
  S4Digest prog_d, ver_d, msg_d;
  T1Manifest manif, tmp_m;
  T2Bounds bounds;
  T2Artifact art;
  T2Chain ch;
  S5Ledger led;
  S4Paths key_paths;
  uint8_t sels[7][4];
  uint32_t actors[2] = {5u, 7u};
  uint8_t wire[S5_CALL_MAX], cd[T1_INPUT_CAP], prop[T2_PROPOSAL_BYTES], ref_ans[S5_ANSWER_MAX];
  size_t wlen, cd_len;
  T2TxRes tx;
  S5Opening open1;
  uint64_t cr_gas, max_issue = 0, max_share = 0, max_combine = 0, max_combine_tx = 0, max_read = 0, ver_gas = 0;
  unsigned slot_i, m;

  make_policy(5, 5, 7, 16, 16, 77, &pol, sec);
  assert(s5_policy_paths(&pol, &key_paths));
  make_digest('8', &prog_d); make_digest('9', &ver_d); make_digest('0', &msg_d);
  memset(&tmp_m, 0, sizeof tmp_m);
  tmp_m.target = T1_TARGET_EVM;
  tmp_m.site = (S5Site){prog_d, 1, 11, 16, 4, 4};
  tmp_m.policy = pol.id; tmp_m.root = pol.root;
  tmp_m.n = 16; tmp_m.t = 16; tmp_m.verifier = ver_d;
  tmp_m.input_cap = 8192; tmp_m.output_cap = 8192;
  tmp_m.memory_cap = 131072; tmp_m.step_cap = 30000000; tmp_m.perm_cap = 2048;
  assert(t1_manifest_build(&tmp_m, &manif));
  t2_compute_bounds(&manif, &bounds);
  assert(t2_compile_contract(&manif, &pol, &bounds, &art, stderr));
  cr_gas = verify_creation_deploy(&art, "cr16");
  t2_entry_selectors(sels);

  chain_init(&ch, "full16", 11, 16, &art, actors, 2);
  assert(s5_start(&pol, &manif.site, &led));

  open1.message = msg_d;
  { unsigned i; for (i = 0; i < 32u; ++i) open1.coins[i] = (uint8_t)(0x90u + i); }

  /* Drive ALL 4 slots through full 16-of-16 Issue -> 16 Shares -> Combine!
     On slot 4 (4th leaf, 4 slots x 16 shares), hits the exact worst-case gas envelope! */
  for (slot_i = 0; slot_i < 4u; ++slot_i) {
    S5Terms terms = {5u, slot_i + 1u, 1000u, 7u, {{0}}};
    S5Request req;
    S5Command cmd;
    S5Reply rep;
    S5Proposal plan;
    S5Host host;
    S5Batch batch;
    S5Certificate cert;
    S5Witnesses ws;

    assert(s5_commit(&open1, &terms.commitment));
    assert(s5_request(&pol, &manif.site, &terms, &req));

    /* Issue */
    memset(&cmd, 0, sizeof cmd); cmd.op = S5_ISSUE; cmd.request = req;
    assert(s5_issue_digest(&req, &cmd.claim));
    wlen = s5_pack_command(&cmd, wire, sizeof wire);
    host = (S5Host){5u, 10u + slot_i * 20u, NULL};
    {
      S5Witness wit = {&open1, {NULL, 0}, NULL, NULL};
      make_t2_proposal(&pol, &led, &host, wire, wlen, &wit, &ver_d, &rep, &plan, prop);
      cd_len = abi_encode_two_bytes(sels[0], wire, wlen, prop, sizeof prop, cd, sizeof cd);
      chain_call(&ch, 0, 5u, host.height, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.log_count == 0);
      if (tx.exec_gas > max_issue) max_issue = tx.exec_gas;
      led = rep.after;
    }

    /* All 16 Shares */
    memset(&batch, 0, sizeof batch);
    memset(&ws, 0, sizeof ws);
    batch.count = 16;
    for (m = 0; m < 16u; ++m) {
      uint8_t pb[S4_PATH_CAP];
      unsigned pbl = s4_path_bytes(&key_paths.at[m], pb, sizeof pb);
      S5Witness wit = {NULL, {sec[m], 32}, NULL, NULL};
      assert(pbl > 0);
      assert(s5_share_relation(&pol, &req, m, (Slice){pb, pbl}, (Slice){sec[m], 32}, &batch.parts[m]));
      ws.at[m] = (Slice){sec[m], 32};
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_SHARE; cmd.request = req; cmd.share = batch.parts[m];
      wlen = s5_pack_command(&cmd, wire, sizeof wire);
      host = (S5Host){7u, 11u + slot_i * 20u + m, NULL};
      make_t2_proposal(&pol, &led, &host, wire, wlen, &wit, &ver_d, &rep, &plan, prop);
      cd_len = abi_encode_two_bytes(sels[1], wire, wlen, prop, sizeof prop, cd, sizeof cd);
      chain_call(&ch, 0, 7u, host.height, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.log_count == 0);
      if (tx.exec_gas > max_share) max_share = tx.exec_gas;
      led = rep.after;
    }

    /* 16-of-16 Combine! */
    assert(s5_combine(&pol, &manif.site, &req, 0xffffu, &batch, &ws, &cert));
    memset(&cmd, 0, sizeof cmd);
    cmd.op = S5_COMBINE; cmd.request = req; cmd.cert = cert; cmd.batch = batch;
    wlen = s5_pack_command(&cmd, wire, sizeof wire);
    host = (S5Host){7u, 28u + slot_i * 20u, NULL};
    {
      S5Witness cw = {NULL, {NULL, 0}, &ws, NULL};
      make_t2_proposal(&pol, &led, &host, wire, wlen, &cw, &ver_d, &rep, &plan, prop);
      cd_len = abi_encode_two_bytes(sels[2], wire, wlen, prop, sizeof prop, cd, sizeof cd);

      /* On the 4th (worst-case!) slot, test:
         (a) max-envelope 16-share BadInput refusal (bad 16th share path header) -> <= refusal_max_gas
         (b) worst-case 16-of-16 BadProof refusal (bad proof_tag after full checks) -> <= combine_gas
         (c) insufficient caller gas (outside guarantee / Q7) -> status 0 OOG, 0 writes, 0 logs! */
      if (slot_i == 3u) {
        T2TxRes ref_tx, oog;
        uint8_t cur_root[32], bad_w[S5_CALL_MAX], bad_p[T2_PROPOSAL_BYTES], bad_cd[T1_INPUT_CAP];
        size_t bad_cd_len;
        /* (a) Max-envelope BadInput: corrupt 16th share path header byte in 6186 B Combine wire */
        memcpy(bad_w, wire, wlen);
        bad_w[wlen - 160u] ^= 0xffu; /* corrupt last share's path header version byte */
        bad_cd_len = abi_encode_two_bytes(sels[2], bad_w, wlen, prop, sizeof prop, bad_cd, sizeof bad_cd);
        chain_call(&ch, 0, 7u, host.height, bounds.worst_tx_gas, bad_cd, bad_cd_len, &ref_tx);
        assert(ref_tx.status == 1 && ref_tx.log_count == 0 && ref_tx.ans_len == 1 && ref_tx.ans[0] == S5_BAD_INPUT);
        assert(ref_tx.exec_gas <= bounds.bad_input_max_gas && ref_tx.exec_gas <= bounds.refusal_max_gas);
        /* (b) Worst-case BadProof: flip proof_tag after full 16-of-16 verification */
        memcpy(bad_p, prop, sizeof bad_p);
        bad_p[176] ^= 1u;
        bad_cd_len = abi_encode_two_bytes(sels[2], wire, wlen, bad_p, sizeof bad_p, bad_cd, sizeof bad_cd);
        chain_call(&ch, 0, 7u, host.height, bounds.worst_tx_gas, bad_cd, bad_cd_len, &ref_tx);
        assert(ref_tx.status == 1 && ref_tx.log_count == 0 && ref_tx.ans_len == 1 && ref_tx.ans[0] == S5_BAD_PROOF);
        assert(ref_tx.exec_gas <= bounds.combine_gas);
        /* (c) Insufficient caller gas (both stubbed and direct EOA!) */
        chain_call(&ch, 0, 7u, host.height, 2000000u, cd, cd_len, &oog);
        assert(oog.status == 0 && oog.log_count == 0);
        chain_call(&ch, 0, 0u, host.height, 120000u, cd, cd_len, &oog);
        assert(oog.status == 0 && oog.log_count == 0);
        assert(read_storage_slot(&ch, ES_HDR_STATE_ROOT, cur_root)
               && memcmp(cur_root, led.digest.b, 32) == 0);
      }

      chain_call(&ch, 0, 7u, host.height, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.log_count == 1);
      assert(s5_pack_answer(S5_COMBINE, &rep, ref_ans, sizeof ref_ans) == tx.ans_len);
      assert(memcmp(ref_ans, tx.ans, tx.ans_len) == 0);
      if (tx.exec_gas > max_combine) max_combine = tx.exec_gas;
      if (tx.tx_gas > max_combine_tx) max_combine_tx = tx.tx_gas;
      led = rep.after;
    }

    /* Worst-case Read on 4th slot (4 slots x 16 receipts = 2,749 B answer!) */
    if (slot_i == 3u) {
      S5Reply parsed;
      S5View v;
      S4Digest claim, pf_tag;
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_READ; cmd.request = req;
      wlen = s5_pack_command(&cmd, wire, sizeof wire);
      cd_len = abi_encode_one_bytes(sels[5], wire, wlen, cd, sizeof cd);
      chain_call(&ch, 0, 5u, 100u, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.log_count == 0);
      assert(s5_read_answer(&pol, &led.digest, (Slice){wire, wlen}, (Slice){tx.ans, tx.ans_len}, &parsed));
      assert(parsed.after.used == 4 && parsed.after.count == 4);
      max_read = tx.exec_gas;

      /* Verify on 4-leaf checkpoint */
      memset(&v, 0, sizeof v);
      v.site = manif.site; v.policy = pol.id;
      v.message = msg_d; v.audience = prog_d; v.challenge = ver_d;
      v.count = led.count; v.root = led.checkpoint;
      assert(s5_statement(&v, &claim));
      assert(t2_fixture_proof(&ver_d, &claim, &pf_tag));
      memset(&cmd, 0, sizeof cmd); cmd.op = S5_VERIFY; cmd.view = v; cmd.claim = claim;
      wlen = s5_pack_command(&cmd, wire, sizeof wire);
      cd_len = abi_encode_verify(sels[6], wire, wlen, &msg_d, &prog_d, &ver_d, pf_tag.b, 32, cd, sizeof cd);
      chain_call(&ch, 0, 7u, 101u, bounds.worst_tx_gas, cd, cd_len, &tx);
      assert(tx.status == 1 && tx.log_count == 0 && tx.ans_len == 10 && tx.ans[9] == 1);
      ver_gas = tx.exec_gas;
    }
  }

  printf("S7 16-of-16 worst-case gas (measured/bound): create=%llu/%u issue=%llu/%u share=%llu/%u "
         "combine=%llu/%u combine_tx=%llu/%u read=%llu/%u verify=%llu/%u\n",
         (unsigned long long)cr_gas, bounds.creation_gas,
         (unsigned long long)max_issue, bounds.issue_gas,
         (unsigned long long)max_share, bounds.share_gas,
         (unsigned long long)max_combine, bounds.combine_gas,
         (unsigned long long)max_combine_tx, bounds.worst_tx_gas,
         (unsigned long long)max_read, bounds.read_gas,
         (unsigned long long)ver_gas, bounds.verify_gas);

  assert(cr_gas <= bounds.creation_gas);
  assert(max_issue <= bounds.issue_gas);
  assert(max_share <= bounds.share_gas);
  assert(max_combine <= bounds.combine_gas);
  assert(max_combine_tx <= bounds.worst_tx_gas && max_combine_tx <= T2_BLOCK_GAS_CAP);
  assert(max_read <= bounds.read_gas);
  assert(ver_gas <= bounds.verify_gas);
  t2_artifact_free(&art);
}

/* ==================== Test 7: Format 4 Public Storage Isolation ==================== */
static void test_format4_t2_storage(void) {
  char db[256], wal[272], shm[272];
  ProcRes pr;
  if (!file_exists("build/signet-db-s6")) {
    printf("S7 Format 4 storage: skipped (no SQLITE_DIR build/signet-db-s6)\n");
    return;
  }
  snprintf(db, sizeof db, "build/s7-f4-t2-%ld.db", (long)getpid());
  snprintf(wal, sizeof wal, "%s-wal", db);
  snprintf(shm, sizeof shm, "%s-shm", db);
  (void)unlink(db); (void)unlink(wal); (void)unlink(shm);
  {
    char *a1[] = {"build/signet-db-s6", "init", db, NULL};
    char *a2[] = {"build/signet-db-s6", "edit", db, "t2", "0", "test/s7/t2_chain.lang", NULL};
    char *a3[] = {"build/signet-db-s6", "type", db, "t2", "1", "t2Chain", NULL};
    char *a4[] = {"build/signet-db-s6", "edit", db, "priv", "0", "test/s7/t2_policy.lang", NULL};
    run_guarded(NULL, 0, a1, &pr); assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
    run_guarded(NULL, 0, a2, &pr); assert(pr.exited && pr.exit_code == 0); proc_free(&pr);
    run_guarded(NULL, 0, a3, &pr);
    assert(pr.exited && pr.exit_code == 0
           && strstr((const char *)pr.out, "name t2Chain edit 1") != NULL
           && strstr((const char *)pr.out, "4d616e6966657374") != NULL);
    proc_free(&pr);
    run_guarded(NULL, 0, a4, &pr);
    assert(pr.exited && pr.exit_code == 1
           && (strstr((const char *)pr.err, "DB_PRIVATE") != NULL
               || strstr((const char *)pr.out, "DB_PRIVATE") != NULL));
    proc_free(&pr);
  }
  (void)unlink(db); (void)unlink(wal); (void)unlink(shm);
  printf("S7 Format 4 storage: public targetT2 manifest stored/queried, private policyManifest refused (DB_PRIVATE)\n");
}

int main(void) {
  (void)copy_file;
  (void)b64_decode;
  (void)json_str;
  (void)json_u32;
  (void)wasi_pack_req;
  test_cli_and_refusals();
  test_lifecycle_3of2();
  test_caps_and_deadlines();
  test_malformed_calldata();
  test_full16_worst_case_gas();
  test_format4_t2_storage();
  printf("S7 T2 EVM suite: PASS (evm_calls=%u t1_calls=%u verify_calls=%u total_children=%u)\n",
         g_evm_calls, g_t1_calls, g_verify_calls, s6_proc_calls);
  return 0;
}
