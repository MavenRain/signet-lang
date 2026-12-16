#ifndef SIGNET_T2_EVM_ASM_H
#define SIGNET_T2_EVM_ASM_H

#include <stddef.h>
#include <stdint.h>

/* Pinned local EVM fork limits (Geth evm 1.14.12-stable, Cancun). */
#define T2_EIP170_RUNTIME_CAP 24576u
#define T2_EIP3860_INIT_CAP   49152u
#define T2_BLOCK_GAS_CAP      30000000u

/* Cancun EVM opcodes emitted by signet-lang Target T2.
   Zero REVERT, INVALID, SELFDESTRUCT, external CALL/CREATE, or dynamic JUMP. */
enum {
  EOP_STOP         = 0x00,
  EOP_ADD          = 0x01,
  EOP_MUL          = 0x02,
  EOP_SUB          = 0x03,
  EOP_DIV          = 0x04,
  EOP_MOD          = 0x06,
  EOP_ADDMOD       = 0x08,
  EOP_MULMOD       = 0x09,
  EOP_LT           = 0x10,
  EOP_GT           = 0x11,
  EOP_EQ           = 0x14,
  EOP_ISZERO       = 0x15,
  EOP_AND          = 0x16,
  EOP_OR           = 0x17,
  EOP_XOR          = 0x18,
  EOP_NOT          = 0x19,
  EOP_BYTE         = 0x1a,
  EOP_SHL          = 0x1b,
  EOP_SHR          = 0x1c,
  EOP_KECCAK256    = 0x20,
  EOP_ADDRESS      = 0x30,
  EOP_CALLER       = 0x33,
  EOP_CALLVALUE    = 0x34,
  EOP_CALLDATALOAD = 0x35,
  EOP_CALLDATASIZE = 0x36,
  EOP_CALLDATACOPY = 0x37,
  EOP_CODESIZE     = 0x38,
  EOP_CODECOPY     = 0x39,
  EOP_NUMBER       = 0x43,
  EOP_CHAINID      = 0x46,
  EOP_POP          = 0x50,
  EOP_MLOAD        = 0x51,
  EOP_MSTORE       = 0x52,
  EOP_MSTORE8      = 0x53,
  EOP_SLOAD        = 0x54,
  EOP_SSTORE       = 0x55,
  EOP_JUMP         = 0x56,
  EOP_JUMPI        = 0x57,
  EOP_PC           = 0x58,
  EOP_MSIZE        = 0x59,
  EOP_GAS          = 0x5a,
  EOP_JUMPDEST     = 0x5b,
  EOP_MCOPY        = 0x5e,
  EOP_PUSH0        = 0x5f,
  EOP_PUSH1        = 0x60,
  EOP_PUSH2        = 0x61,
  EOP_PUSH3        = 0x62,
  EOP_PUSH4        = 0x63,
  EOP_PUSH8        = 0x67,
  EOP_PUSH20       = 0x73,
  EOP_PUSH32       = 0x7f,
  EOP_DUP1         = 0x80,
  EOP_SWAP1        = 0x90,
  EOP_LOG0         = 0xa0,
  EOP_LOG4         = 0xa4,
  EOP_RETURN       = 0xf3
};

#define EVM_MAX_LABELS 1024u
#define EVM_MAX_FIXUPS 4096u

typedef struct {
  uint32_t patch_off;
  uint32_t label_id;
} EvmFixup;

typedef struct {
  uint8_t *code;
  uint32_t len;
  uint32_t cap;
  uint32_t code_end; /* Offset where executable code ends and RO data starts */
  int error;
  uint32_t labels[EVM_MAX_LABELS];
  uint8_t label_bound[EVM_MAX_LABELS];
  uint32_t label_count;
  EvmFixup fixups[EVM_MAX_FIXUPS];
  uint32_t fixup_count;
} EvmAsm;

typedef struct {
  uint32_t total_bytes;
  uint32_t code_bytes;
  uint32_t data_bytes;
  uint32_t jumpdests;
  uint32_t jumps;
  uint32_t jumpis;
  uint32_t sloads;
  uint32_t sstores;
  uint32_t logs;
  uint32_t max_stack;
  uint32_t states_visited;
  uint32_t reverts;
  uint32_t invalids;
  uint32_t selfdestructs;
  uint32_t ext_calls;
  uint32_t dynamic_jumps;
} EvmAudit;

void evm_init(EvmAsm *a, uint8_t *buf, uint32_t cap);
void evm_op(EvmAsm *a, uint8_t op);
void evm_byte(EvmAsm *a, uint8_t b);
void evm_bytes(EvmAsm *a, const uint8_t *src, uint32_t n);
void evm_push_u32(EvmAsm *a, uint32_t v);
void evm_push_u64(EvmAsm *a, uint64_t v);
void evm_push_u256_be(EvmAsm *a, const uint8_t b[32]);
void evm_dup(EvmAsm *a, uint32_t n);  /* 1..16 */
void evm_swap(EvmAsm *a, uint32_t n); /* 1..16 */

uint32_t evm_new_label(EvmAsm *a);
void evm_bind(EvmAsm *a, uint32_t label);
void evm_bind_raw(EvmAsm *a, uint32_t label); /* Data label without JUMPDEST */
void evm_push_label(EvmAsm *a, uint32_t label);
void evm_jump(EvmAsm *a, uint32_t label);
void evm_jumpi(EvmAsm *a, uint32_t label);

/* Call subroutine with 0, 1, 2, or 3 arguments already on stack.
   Return PC is pushed BELOW the arguments so callee returns via JUMP / SWAP1 JUMP. */
void evm_call0(EvmAsm *a, uint32_t fn_label);
void evm_call1(EvmAsm *a, uint32_t fn_label);
void evm_call2(EvmAsm *a, uint32_t fn_label);
void evm_call3(EvmAsm *a, uint32_t fn_label);

int evm_resolve(EvmAsm *a);

/* Independent static bytecode auditor.
   Verifies size caps, zero forbidden opcodes, valid PUSH boundaries,
   bounded stack depth, and zero dynamic/invalid jumps via abstract stack
   interpretation over [0, code_end). Returns 1 only if every check passes. */
int t2_evm_audit(const uint8_t *code, uint32_t total_len, uint32_t code_end,
                 int is_creation, EvmAudit *out, char *reason, size_t reason_cap);

/* Standalone Keccak-256 (Ethereum / EVM native hash for selectors, code hash, slot keys). */
void t2_keccak256(const uint8_t *data, size_t len, uint8_t out[32]);
void t2_selector(const char *sig, uint8_t out[4]);

#endif
