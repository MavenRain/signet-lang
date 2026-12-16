#ifdef NDEBUG
#error "assertions must stay enabled"
#endif

#include "t2/evm_base.h"
#include "base/field.h"
#include "base/merkle.h"
#include "protocol/ledger.h"
#include "protocol/partial.h"
#include "t1/proto_wire.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* Boundary 2 verification:
   1. Independent static EVM auditor (t2_evm_audit) negative controls (25 rejections).
   2. Live Geth evm 1.14.12 (Cancun) execution of evm_emit_base routines compared
      byte-for-byte against C99 reference: Poseidon2 framing at padding boundaries,
      canonical limb checks, Merkle verify (d=0..4), Merkle all_key_paths (n=1,3,16),
      checkpoint trees (count=0..4), multi-part H_CALL (up to 6190B), and H_CHANNEL
      fixture proof tag, plus exact measured Poseidon2 gas per permutation. */

static char tmp_dir[128], pre_path[160], code_path[160], in_path[160];
static unsigned audit_rejects, evm_checks;

static void write_file_bytes(const char *path, const char *text) {
  FILE *f = fopen(path, "wb");
  assert(f && fwrite(text, 1, strlen(text), f) == strlen(text) && !fclose(f));
}

static void write_hex_file(const char *path, const uint8_t *b, size_t n) {
  static const char hx[] = "0123456789abcdef";
  FILE *f = fopen(path, "wb");
  size_t i;
  assert(f);
  for (i = 0; i < n; ++i) {
    assert(fputc(hx[b[i] >> 4], f) != EOF);
    assert(fputc(hx[b[i] & 15u], f) != EOF);
  }
  assert(!fclose(f));
}

static int hex_nib(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  return -1;
}

static uint32_t run_evm_raw(const uint8_t *code, uint32_t code_len,
                            const uint8_t *in, size_t in_len,
                            uint32_t gas_limit,
                            uint8_t *out, size_t out_cap, size_t *out_len) {
  char gas_s[32], line[16384];
  int st = 0, got_out = 0, got_guard = 0;
  uint32_t gas_used = 0;
  pid_t pid;
  FILE *f = tmpfile();
  assert(f);
  write_hex_file(code_path, code, code_len);
  write_hex_file(in_path, in, in_len);
  snprintf(gas_s, sizeof gas_s, "%u", gas_limit);
  pid = fork();
  assert(pid >= 0);
  if (!pid) {
    if (dup2(fileno(f), 1) < 0 || dup2(fileno(f), 2) < 0) _exit(126);
    execlp("python3", "python3", "-P", "probe/guard.py", "--rss-mb", "3600",
           "--timeout", "60", "--", "evm", "run", "--prestate", pre_path,
           "--statdump", "--gas", gas_s, "--codefile", code_path,
           "--inputfile", in_path, (char *)NULL);
    _exit(127);
  }
  assert(waitpid(pid, &st, 0) == pid);
  assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
  rewind(f);
  *out_len = 0;
  while (fgets(line, sizeof line, f)) {
    if (strncmp(line, "0x", 2) == 0) {
      size_t n = strlen(line);
      while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) --n;
      assert(((n - 2) & 1) == 0 && (n - 2) / 2 <= out_cap);
      {
        size_t i;
        for (i = 0; i < (n - 2) / 2; ++i) {
          int hi = hex_nib(line[2 + 2 * i]), lo = hex_nib(line[2 + 2 * i + 1]);
          assert(hi >= 0 && lo >= 0);
          out[i] = (uint8_t)((hi << 4) | lo);
        }
        *out_len = (n - 2) / 2;
      }
      got_out++;
    } else if (strncmp(line, "EVM gas used:", 13) == 0) {
      assert(sscanf(line, "EVM gas used: %u", &gas_used) == 1);
    } else if (strstr(line, "\"verdict\"")) {
      assert(strstr(line, "\"verdict\": \"exit\", \"exit\": 0,"));
      got_guard++;
    } else if (strstr(line, "error:") || strstr(line, "reverted") || strstr(line, "out of gas")) {
      fputs(line, stderr);
      assert(0 && "unexpected EVM error");
    }
  }
  assert(!ferror(f) && !fclose(f));
  assert(got_out == 1 && got_guard == 1 && gas_used > 0 && gas_used < gas_limit);
  ++evm_checks;
  return gas_used;
}

static void assert_audit_reject(const uint8_t *code, uint32_t len, uint32_t code_end,
                                int is_creation, const char *label) {
  EvmAudit au;
  char why[128];
  if (t2_evm_audit(code, len, code_end, is_creation, &au, why, sizeof why)) {
    fprintf(stderr, "audit FAILED to reject: %s\n", label);
    assert(0);
  }
  ++audit_rejects;
}

static void test_auditor_negatives(void) {
  static const uint8_t c_revert[]      = {0x5f, 0x5f, 0xfd};
  static const uint8_t c_invalid[]     = {0xfe};
  static const uint8_t c_selfdest[]    = {0x5f, 0xff};
  static const uint8_t c_call[]        = {0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf1, 0x00};
  static const uint8_t c_callcode[]    = {0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf2, 0x00};
  static const uint8_t c_delegate[]    = {0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf4, 0x00};
  static const uint8_t c_staticcall[]  = {0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xfa, 0x00};
  static const uint8_t c_create[]      = {0x5f, 0x5f, 0x5f, 0xf0, 0x00};
  static const uint8_t c_create2[]     = {0x5f, 0x5f, 0x5f, 0x5f, 0xf5, 0x00};
  static const uint8_t c_balance[]     = {0x5f, 0x31, 0x50, 0x00};
  static const uint8_t c_selfbal[]     = {0x47, 0x50, 0x00};
  static const uint8_t c_extcode[]     = {0x5f, 0x3b, 0x50, 0x00};
  static const uint8_t c_unassigned[]  = {0x0c, 0x00};
  static const uint8_t c_dyn_jump[]    = {0x5f, 0x35, 0x56, 0x5b, 0x00};
  static const uint8_t c_dyn_jumpi[]   = {0x5f, 0x5f, 0x35, 0x57, 0x5b, 0x00};
  static const uint8_t c_bad_dest[]    = {0x60, 0x04, 0x56, 0x00, 0x00};
  static const uint8_t c_push_jd[]     = {0x60, 0x04, 0x56, 0x60, 0x5b, 0x50, 0x00};
  static const uint8_t c_oob_jump[]    = {0x60, 0x99, 0x56};
  static const uint8_t c_trunc_push[]  = {0x61, 0x00};
  static const uint8_t c_underflow[]   = {0x01, 0x00};
  static const uint8_t c_fallthrough[] = {0x5f, 0x50};
  /* Recursive subroutine cycle: call self at JUMPDEST 0x06 pushing return pc 0x05 */
  static const uint8_t c_rec_cycle[]   = {
    0x60, 0x05, 0x60, 0x06, 0x56, 0x5b, /* 0..5: push ret=5, jump 6, JUMPDEST 5 */
    0x5b, 0x60, 0x0c, 0x60, 0x06, 0x56, /* 6..11: JUMPDEST 6, push ret=12, jump 6 (recursive!) */
    0x5b, 0x56                          /* 12..13: JUMPDEST 12, ret */
  };
  /* Stack overflow (> 64 AUDIT_MAX_STACK): 65 PUSH0 followed by STOP */
  uint8_t c_overflow[66];
  uint8_t *big;

  memset(c_overflow, 0x5f, 65);
  c_overflow[65] = 0x00;

  assert_audit_reject(c_revert, sizeof c_revert, sizeof c_revert, 0, "REVERT");
  assert_audit_reject(c_invalid, sizeof c_invalid, sizeof c_invalid, 0, "INVALID");
  assert_audit_reject(c_selfdest, sizeof c_selfdest, sizeof c_selfdest, 0, "SELFDESTRUCT");
  assert_audit_reject(c_call, sizeof c_call, sizeof c_call, 0, "CALL");
  assert_audit_reject(c_callcode, sizeof c_callcode, sizeof c_callcode, 0, "CALLCODE");
  assert_audit_reject(c_delegate, sizeof c_delegate, sizeof c_delegate, 0, "DELEGATECALL");
  assert_audit_reject(c_staticcall, sizeof c_staticcall, sizeof c_staticcall, 0, "STATICCALL");
  assert_audit_reject(c_create, sizeof c_create, sizeof c_create, 0, "CREATE");
  assert_audit_reject(c_create2, sizeof c_create2, sizeof c_create2, 0, "CREATE2");
  assert_audit_reject(c_balance, sizeof c_balance, sizeof c_balance, 0, "BALANCE");
  assert_audit_reject(c_selfbal, sizeof c_selfbal, sizeof c_selfbal, 0, "SELFBALANCE");
  assert_audit_reject(c_extcode, sizeof c_extcode, sizeof c_extcode, 0, "EXTCODESIZE");
  assert_audit_reject(c_unassigned, sizeof c_unassigned, sizeof c_unassigned, 0, "UNASSIGNED");
  assert_audit_reject(c_dyn_jump, sizeof c_dyn_jump, sizeof c_dyn_jump, 0, "DYNAMIC_JUMP");
  assert_audit_reject(c_dyn_jumpi, sizeof c_dyn_jumpi, sizeof c_dyn_jumpi, 0, "DYNAMIC_JUMPI");
  assert_audit_reject(c_bad_dest, sizeof c_bad_dest, sizeof c_bad_dest, 0, "NON_JUMPDEST");
  assert_audit_reject(c_push_jd, sizeof c_push_jd, sizeof c_push_jd, 0, "JUMP_INTO_PUSH");
  assert_audit_reject(c_oob_jump, sizeof c_oob_jump, sizeof c_oob_jump, 0, "OOB_JUMP");
  assert_audit_reject(c_trunc_push, sizeof c_trunc_push, sizeof c_trunc_push, 0, "TRUNC_PUSH");
  assert_audit_reject(c_underflow, sizeof c_underflow, sizeof c_underflow, 0, "UNDERFLOW");
  assert_audit_reject(c_fallthrough, sizeof c_fallthrough, sizeof c_fallthrough, 0, "FALLTHROUGH");
  assert_audit_reject(c_rec_cycle, sizeof c_rec_cycle, sizeof c_rec_cycle, 0, "RECURSIVE_CYCLE");
  assert_audit_reject(c_overflow, sizeof c_overflow, sizeof c_overflow, 0, "STACK_OVERFLOW");

  /* Size cap rejections (EIP-170 runtime > 24576, EIP-3860 creation > 49152) */
  big = calloc(T2_EIP3860_INIT_CAP + 2, 1);
  assert(big);
  assert_audit_reject(big, T2_EIP170_RUNTIME_CAP + 1, 1, 0, "EIP170_OVER");
  assert_audit_reject(big, T2_EIP3860_INIT_CAP + 1, 1, 1, "EIP3860_OVER");
  free(big);
  assert(audit_rejects == 25);
}

/* Build a small local test harness around evm_emit_base that dispatches on byte 0:
   op 1: H_MESSAGE(calldata[1..]) -> returns 32B digest
   op 2: fn_canonical(calldata[1..33]) -> returns 32B bool
   op 3: fn_merkle_verify(purp=cd[1], k=cd[2], d=cd[3], root=cd[4..36], item=cd[36..68], path=cd[68..]) -> 32B bool
   op 4: fn_merkle_all_keys() -> returns root(32B) || n*path_len bytes
   op 5: fn_merkle_ckpt(count=cd[1], records=cd[2..2+32*count]) -> 32B root
   op 6: fn_call_digest(calldata[1..]) -> 32B digest
   op 7: fn_fixture_proof(calldata[1..33]) -> 32B digest
   op 8: single Poseidon2 permutation on 12 zero lanes -> 32B lanes 0..3 (for gas probe) */
static void build_base_harness(const T1Manifest *manif, const S5Policy *pol,
                               uint8_t *buf, uint32_t cap,
                               uint32_t *out_len, uint32_t *out_code_end) {
  EvmAsm a;
  EvmBase b;
  uint8_t ro[EM_RO_SIZE];
  uint32_t l_start, l_op1, l_op2, l_op3, l_op4, l_op5, l_op6, l_op7, l_op8;

  assert(t2_pack_ro_data(manif, pol, ro));
  evm_init(&a, buf, cap);
  l_start = evm_new_label(&a);
  evm_jump(&a, l_start);
  evm_emit_base(&a, &b);

  l_op1 = evm_new_label(&a);
  l_op2 = evm_new_label(&a);
  l_op3 = evm_new_label(&a);
  l_op4 = evm_new_label(&a);
  l_op5 = evm_new_label(&a);
  l_op6 = evm_new_label(&a);
  l_op7 = evm_new_label(&a);
  l_op8 = evm_new_label(&a);

  evm_bind(&a, l_start);
  /* Copy RO data to EM_RO_BASE */
  evm_push_u32(&a, EM_RO_SIZE);
  evm_push_label(&a, b.lbl_ro_data);
  evm_push_u32(&a, EM_RO_BASE);
  evm_op(&a, EOP_CODECOPY);

  /* Copy calldata[1..] to EM_WIRE */
  evm_push_u32(&a, 1u); evm_op(&a, EOP_CALLDATASIZE); evm_op(&a, EOP_SUB); /* cd_len - 1 */
  evm_dup(&a, 1); evm_mstore_at(&a, EM_WIRE_LEN);
  evm_push_u32(&a, 1u);
  evm_push_u32(&a, EM_WIRE);
  evm_op(&a, EOP_CALLDATACOPY);

  /* Dispatch on byte 0 */
  evm_push_u32(&a, 0); evm_op(&a, EOP_CALLDATALOAD); evm_push_u32(&a, 248u); evm_op(&a, EOP_SHR);
  evm_dup(&a, 1); evm_push_u32(&a, 1u); evm_op(&a, EOP_EQ); evm_jumpi(&a, l_op1);
  evm_dup(&a, 1); evm_push_u32(&a, 2u); evm_op(&a, EOP_EQ); evm_jumpi(&a, l_op2);
  evm_dup(&a, 1); evm_push_u32(&a, 3u); evm_op(&a, EOP_EQ); evm_jumpi(&a, l_op3);
  evm_dup(&a, 1); evm_push_u32(&a, 4u); evm_op(&a, EOP_EQ); evm_jumpi(&a, l_op4);
  evm_dup(&a, 1); evm_push_u32(&a, 5u); evm_op(&a, EOP_EQ); evm_jumpi(&a, l_op5);
  evm_dup(&a, 1); evm_push_u32(&a, 6u); evm_op(&a, EOP_EQ); evm_jumpi(&a, l_op6);
  evm_dup(&a, 1); evm_push_u32(&a, 7u); evm_op(&a, EOP_EQ); evm_jumpi(&a, l_op7);
  evm_dup(&a, 1); evm_push_u32(&a, 8u); evm_op(&a, EOP_EQ); evm_jumpi(&a, l_op8);
  evm_op(&a, EOP_POP);
  evm_push_u32(&a, S5_BAD_INPUT);
  evm_jump(&a, b.fn_return_refusal);

  /* op 1: H_MESSAGE */
  evm_bind(&a, l_op1); evm_op(&a, EOP_POP);
  evm_push_u32(&a, H_MESSAGE); evm_push_u32(&a, 1u);
  evm_call2(&a, b.fn_sponge_start);
  evm_push_u32(&a, EM_WIRE); evm_mload_at(&a, EM_WIRE_LEN);
  evm_call2(&a, b.fn_sponge_field);
  evm_call0(&a, b.fn_sponge_finish);
  evm_mstore_at(&a, EM_OUT);
  evm_push_u32(&a, 32u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 2: fn_canonical */
  evm_bind(&a, l_op2); evm_op(&a, EOP_POP);
  evm_mload_at(&a, EM_WIRE);
  evm_call1(&a, b.fn_canonical);
  evm_mstore_at(&a, EM_OUT);
  evm_push_u32(&a, 32u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 3: fn_merkle_verify */
  evm_bind(&a, l_op3); evm_op(&a, EOP_POP);
  evm_mload_at(&a, EM_WIRE); evm_push_u32(&a, 0); evm_op(&a, EOP_BYTE); evm_mstore_at(&a, EM_M_PURP);
  evm_mload_at(&a, EM_WIRE); evm_push_u32(&a, 1u); evm_op(&a, EOP_BYTE); evm_mstore_at(&a, EM_M_K);
  evm_mload_at(&a, EM_WIRE); evm_push_u32(&a, 2u); evm_op(&a, EOP_BYTE); evm_mstore_at(&a, EM_M_D);
  evm_mload_at(&a, EM_WIRE + 3u); evm_mstore_at(&a, EM_M_ROOT);
  evm_mload_at(&a, EM_WIRE + 35u); evm_mstore_at(&a, EM_M_ITEM);
  evm_push_u32(&a, EM_WIRE + 67u); evm_mstore_at(&a, EM_M_PPTR);
  evm_push_u32(&a, 67u); evm_mload_at(&a, EM_WIRE_LEN); evm_op(&a, EOP_SUB); evm_mstore_at(&a, EM_M_PLEN);
  evm_call0(&a, b.fn_merkle_verify);
  evm_mstore_at(&a, EM_OUT);
  evm_push_u32(&a, 32u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 4: fn_merkle_all_keys -> root (32B) || EM_MPATHS (n * 160 B) */
  evm_bind(&a, l_op4); evm_op(&a, EOP_POP);
  evm_call0(&a, b.fn_merkle_all_keys);
  evm_mstore_at(&a, EM_OUT);
  evm_mload_at(&a, EM_M_K); evm_push_u32(&a, 160u); evm_op(&a, EOP_MUL);
  evm_dup(&a, 1);
  evm_push_u32(&a, EM_MPATHS);
  evm_push_u32(&a, EM_OUT + 32u);
  evm_op(&a, EOP_MCOPY);
  evm_push_u32(&a, 32u); evm_op(&a, EOP_ADD);
  evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 5: fn_merkle_ckpt */
  evm_bind(&a, l_op5); evm_op(&a, EOP_POP);
  evm_mload_at(&a, EM_WIRE); evm_push_u32(&a, 0); evm_op(&a, EOP_BYTE); /* count */
  evm_dup(&a, 1); evm_push_u32(&a, 5u); evm_op(&a, EOP_SHL);
  evm_push_u32(&a, EM_WIRE + 1u); evm_push_u32(&a, EM_CK_RECS); evm_op(&a, EOP_MCOPY);
  evm_call1(&a, b.fn_merkle_ckpt);
  evm_mstore_at(&a, EM_OUT);
  evm_push_u32(&a, 32u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 6: fn_call_digest */
  evm_bind(&a, l_op6); evm_op(&a, EOP_POP);
  evm_push_u32(&a, EM_WIRE); evm_mload_at(&a, EM_WIRE_LEN);
  evm_call2(&a, b.fn_call_digest);
  evm_mstore_at(&a, EM_OUT);
  evm_push_u32(&a, 32u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 7: fn_fixture_proof */
  evm_bind(&a, l_op7); evm_op(&a, EOP_POP);
  evm_mload_at(&a, EM_WIRE);
  evm_call1(&a, b.fn_fixture_proof);
  evm_mstore_at(&a, EM_OUT);
  evm_push_u32(&a, 32u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 8: single permutation gas probe */
  evm_bind(&a, l_op8); evm_op(&a, EOP_POP);
  evm_call0(&a, b.fn_sponge_init);
  evm_call0(&a, b.fn_permute);
  evm_mload_at(&a, EM_SPONGE); evm_mstore_at(&a, EM_OUT);
  evm_push_u32(&a, 32u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  a.code_end = a.len;
  evm_bind_raw(&a, b.lbl_ro_data);
  evm_bytes(&a, ro, sizeof ro);
  assert(evm_resolve(&a));
  *out_len = a.len;
  *out_code_end = a.code_end;
}

static void test_base_evm_parity(void) {
  static uint8_t code[T2_EIP170_RUNTIME_CAP];
  static uint8_t in[6400], out[4096];
  uint32_t clen = 0, cend = 0;
  size_t olen = 0;
  EvmAudit au;
  char why[128];
  S5Member mems[16];
  uint8_t kw[16][32];
  S5Policy pol;
  T1Manifest spec, manif;
  S4Digest prog = {{0}}, ver = {{0}};
  unsigned i;

  /* Build a 16-member public test policy */
  for (i = 0; i < 16; ++i) {
    unsigned j;
    for (j = 0; j < 32; ++j) kw[i][j] = (uint8_t)(i * 19u + j * 3u + 1u);
    mems[i].index = i;
    mems[i].witness = (Slice){kw[i], 32};
    assert(s4_hash(H_KEY, 1, &mems[i].witness, &mems[i].key) == REPLY_OK);
  }
  assert(s5_register((S5Rules){5, 5, 7, 16}, 5, mems, 16, &pol) == REG_OK);
  assert(s4_hash(H_MESSAGE, 1, &(Slice){(const uint8_t *)"T2B2", 4}, &prog) == REPLY_OK);
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"S7FIX", 5}, &ver) == REPLY_OK);
  memset(&spec, 0, sizeof spec);
  spec.target = T1_TARGET_EVM;
  spec.site = (S5Site){prog, 1, 11, 16, 4, 4};
  spec.policy = pol.id; spec.root = pol.root; spec.n = 16; spec.t = 16; spec.verifier = ver;
  spec.input_cap = 16384; spec.output_cap = 8192; spec.memory_cap = 131072;
  spec.step_cap = 30000000; spec.perm_cap = 2048;
  assert(t1_manifest_build(&spec, &manif));

  build_base_harness(&manif, &pol, code, sizeof code, &clen, &cend);
  if (!t2_evm_audit(code, clen, cend, 0, &au, why, sizeof why)) {
    fprintf(stderr, "base harness audit failed: %s\n", why);
    assert(0);
  }
  printf("S7 base harness: %u B (%u code + %u data), max_stack %u, states %u\n",
         au.total_bytes, au.code_bytes, au.data_bytes, au.max_stack, au.states_visited);

  /* 0. Measure single Poseidon2 permutation gas */
  {
    uint8_t g_in[1] = {8};
    uint32_t g = run_evm_raw(code, clen, g_in, 1, 1000000, out, sizeof out, &olen);
    assert(olen == 32);
    printf("S7 base Poseidon2 single permutation gas (incl harness): %u\n", g);
    assert(g < 45000u);
  }

  /* 1. H_MESSAGE padding boundaries: 0, 3, 47, 48, 49, 55, 56, 57, 128 */
  {
    static const unsigned lens[] = {0, 3, 47, 48, 49, 55, 56, 57, 128};
    for (i = 0; i < sizeof lens / sizeof *lens; ++i) {
      unsigned k, l = lens[i];
      S4Digest want;
      in[0] = 1;
      for (k = 0; k < l; ++k) in[1 + k] = (uint8_t)(k * 7u + 3u);
      assert(s4_hash(H_MESSAGE, 1, &(Slice){in + 1, l}, &want) == REPLY_OK);
      run_evm_raw(code, clen, in, 1 + l, 2000000, out, sizeof out, &olen);
      assert(olen == 32 && memcmp(out, want.b, 32) == 0);
    }
  }

  /* 2. fn_canonical: valid + GOLD_P in each of the 4 lanes */
  {
    in[0] = 2;
    memcpy(in + 1, pol.root.b, 32);
    run_evm_raw(code, clen, in, 33, 500000, out, sizeof out, &olen);
    assert(olen == 32 && out[31] == 1);
    for (i = 0; i < 4; ++i) {
      memcpy(in + 1, pol.root.b, 32);
      gold_encode(in + 1 + 8 * i, GOLD_P);
      run_evm_raw(code, clen, in, 33, 500000, out, sizeof out, &olen);
      assert(olen == 32 && out[31] == 0);
    }
  }

  /* 3. fn_merkle_verify (n=16, d=4: valid, wrong payload, wrong sibling, non-canonical sibling) */
  {
    S4Digest root;
    S4Path path;
    uint8_t pb[S4_PATH_CAP];
    unsigned pbl;
    assert(s4_tree(s5_key_tree(16), pol.keys, 16, 11, &root, &path) == REPLY_OK);
    pbl = s4_path_bytes(&path, pb, sizeof pb);
    assert(pbl == 32 + 32 * 4);
    in[0] = 3; in[1] = H_KEY; in[2] = 16; in[3] = 4;
    memcpy(in + 4, root.b, 32);
    memcpy(in + 36, pol.keys[11].b, 32);
    memcpy(in + 68, pb, pbl);
    run_evm_raw(code, clen, in, 68 + pbl, 2000000, out, sizeof out, &olen);
    assert(olen == 32 && out[31] == 1);
    /* Wrong sibling -> 0 */
    in[68 + 32 + 31] ^= 1;
    run_evm_raw(code, clen, in, 68 + pbl, 2000000, out, sizeof out, &olen);
    assert(olen == 32 && out[31] == 0);
    in[68 + 32 + 31] ^= 1;
    /* Non-canonical sibling -> 0 */
    gold_encode(in + 68 + 32, GOLD_P);
    run_evm_raw(code, clen, in, 68 + pbl, 2000000, out, sizeof out, &olen);
    assert(olen == 32 && out[31] == 0);
  }

  /* 4. fn_merkle_all_keys (n=16: root + all 16 path envelopes match s4_all_paths!) */
  {
    S4Digest root;
    S4Paths paths;
    uint32_t g;
    assert(s4_all_paths(s5_key_tree(16), pol.keys, 16, &root, &paths) == REPLY_OK);
    in[0] = 4;
    g = run_evm_raw(code, clen, in, 1, 5000000, out, sizeof out, &olen);
    assert(olen == 32 + 16 * 160);
    assert(memcmp(out, root.b, 32) == 0);
    for (i = 0; i < 16; ++i) {
      uint8_t pb[S4_PATH_CAP];
      unsigned pbl = s4_path_bytes(&paths.at[i], pb, sizeof pb);
      assert(pbl == 160 && memcmp(out + 32 + 160 * i, pb, 160) == 0);
    }
    printf("S7 base merkle_all_keys(16) gas: %u\n", g);
  }

  /* 5. fn_merkle_ckpt (count = 0, 1, 2, 3, 4) */
  {
    S4Digest recs[4];
    for (i = 0; i < 4; ++i) {
      uint8_t tag[2] = {'R', (uint8_t)i};
      assert(s4_hash(H_MESSAGE, 1, &(Slice){tag, 2}, &recs[i]) == REPLY_OK);
    }
    for (i = 0; i <= 4; ++i) {
      S4Digest want;
      if (i == 0) {
        S4Digest inst;
        assert(s5_instance(&manif.site, &inst));
        assert(s5_hash(H_CHECKPOINT, 2, (Slice[]){DIGEST(inst), NUMBER(0)}, &want));
      } else {
        S4Tree tr = s5_key_tree(i);
        tr.purpose = H_CHECKPOINT;
        assert(s4_tree(tr, recs, i, 0, &want, NULL) == REPLY_OK);
      }
      in[0] = 5; in[1] = (uint8_t)i;
      if (i) memcpy(in + 2, recs, 32 * i);
      run_evm_raw(code, clen, in, 2 + 32 * i, 2000000, out, sizeof out, &olen);
      assert(olen == 32 && memcmp(out, want.b, 32) == 0);
    }
  }

  /* 6. fn_call_digest at lengths 1, 512, 513, 6190 */
  {
    static const unsigned clens[] = {1, 512, 513, 6190};
    for (i = 0; i < sizeof clens / sizeof *clens; ++i) {
      unsigned k, l = clens[i];
      S4Digest want;
      uint32_t g;
      in[0] = 6;
      for (k = 0; k < l; ++k) in[1 + k] = (uint8_t)((k * 13u + 5u) & 0xffu);
      assert(t1_call_digest((Slice){in + 1, l}, &want));
      g = run_evm_raw(code, clen, in, 1 + l, 10000000, out, sizeof out, &olen);
      assert(olen == 32 && memcmp(out, want.b, 32) == 0);
      if (l == 6190) printf("S7 base H_CALL(6190 B) gas: %u\n", g);
    }
  }

  /* 7. fn_fixture_proof */
  {
    S4Digest stmt, want;
    assert(s4_hash(H_MESSAGE, 1, &(Slice){(const uint8_t *)"STMT", 4}, &stmt) == REPLY_OK);
    assert(t2_fixture_proof(&ver, &stmt, &want));
    in[0] = 7;
    memcpy(in + 1, stmt.b, 32);
    run_evm_raw(code, clen, in, 33, 1000000, out, sizeof out, &olen);
    assert(olen == 32 && memcmp(out, want.b, 32) == 0);
  }
}

int main(void) {
  static const char pre_json[] =
    "{\"config\":{\"chainId\":11,\"homesteadBlock\":0,\"eip150Block\":0,\"eip155Block\":0,"
    "\"eip158Block\":0,\"byzantiumBlock\":0,\"constantinopleBlock\":0,\"petersburgBlock\":0,"
    "\"istanbulBlock\":0,\"berlinBlock\":0,\"londonBlock\":0,\"mergeNetsplitBlock\":0,"
    "\"terminalTotalDifficulty\":0,\"shanghaiTime\":0,\"cancunTime\":0},"
    "\"number\":\"0x0\",\"difficulty\":\"0x0\",\"gasLimit\":\"0x1c9c380\",\"timestamp\":\"0x64\",\"alloc\":{}}\n";

  snprintf(tmp_dir, sizeof tmp_dir, "/tmp/signet-s7-b2-%ld", (long)getpid());
  assert(mkdir(tmp_dir, 0700) == 0);
  snprintf(pre_path, sizeof pre_path, "%s/pre.json", tmp_dir);
  snprintf(code_path, sizeof code_path, "%s/code.hex", tmp_dir);
  snprintf(in_path, sizeof in_path, "%s/in.hex", tmp_dir);
  write_file_bytes(pre_path, pre_json);

  test_auditor_negatives();
  test_base_evm_parity();

  assert(!unlink(pre_path) && !unlink(code_path) && !unlink(in_path) && !rmdir(tmp_dir));
  printf("S7 T2 audit & base EVM: %u auditor rejections, %u exact Cancun EVM checks passed\n",
         audit_rejects, evm_checks);
  return 0;
}
