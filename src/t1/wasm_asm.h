#ifndef SIGNET_T1_WASM_ASM_H
#define SIGNET_T1_WASM_ASM_H

#include <stddef.h>
#include <stdint.h>

enum {
  W_I32 = 0x7F,
  W_I64 = 0x7E,
  W_VOID = 0x40
};

enum {
  W_OP_UNREACHABLE = 0x00,
  W_OP_BLOCK = 0x02,
  W_OP_LOOP = 0x03,
  W_OP_IF = 0x04,
  W_OP_ELSE = 0x05,
  W_OP_END = 0x0B,
  W_OP_BR = 0x0C,
  W_OP_BR_IF = 0x0D,
  W_OP_RETURN = 0x0F,
  W_OP_CALL = 0x10,
  W_OP_CALL_INDIRECT = 0x11,
  W_OP_DROP = 0x1A,
  W_OP_SELECT = 0x1B,
  W_OP_LOCAL_GET = 0x20,
  W_OP_LOCAL_SET = 0x21,
  W_OP_LOCAL_TEE = 0x22,
  W_OP_GLOBAL_GET = 0x23,
  W_OP_GLOBAL_SET = 0x24,
  W_OP_I32_LOAD = 0x28,
  W_OP_I64_LOAD = 0x29,
  W_OP_I32_LOAD8_U = 0x2D,
  W_OP_I32_STORE = 0x36,
  W_OP_I64_STORE = 0x37,
  W_OP_I32_STORE8 = 0x3A,
  W_OP_MEMORY_SIZE = 0x3F,
  W_OP_MEMORY_GROW = 0x40,
  W_OP_I32_CONST = 0x41,
  W_OP_I64_CONST = 0x42,
  W_OP_I32_EQZ = 0x45,
  W_OP_I32_EQ = 0x46,
  W_OP_I32_NE = 0x47,
  W_OP_I32_LT_U = 0x49,
  W_OP_I32_GT_U = 0x4B,
  W_OP_I32_LE_U = 0x4D,
  W_OP_I32_GE_U = 0x4F,
  W_OP_I64_EQZ = 0x50,
  W_OP_I64_EQ = 0x51,
  W_OP_I64_NE = 0x52,
  W_OP_I64_LT_U = 0x54,
  W_OP_I64_GT_U = 0x56,
  W_OP_I64_LE_U = 0x58,
  W_OP_I64_GE_U = 0x5A,
  W_OP_I32_ADD = 0x6A,
  W_OP_I32_SUB = 0x6B,
  W_OP_I32_MUL = 0x6C,
  W_OP_I32_DIV_S = 0x6D,
  W_OP_I32_DIV_U = 0x6E,
  W_OP_I32_REM_S = 0x6F,
  W_OP_I32_REM_U = 0x70,
  W_OP_I32_AND = 0x71,
  W_OP_I32_OR = 0x72,
  W_OP_I32_XOR = 0x73,
  W_OP_I32_SHL = 0x74,
  W_OP_I32_SHR_U = 0x76,
  W_OP_I64_ADD = 0x7C,
  W_OP_I64_SUB = 0x7D,
  W_OP_I64_MUL = 0x7E,
  W_OP_I64_DIV_S = 0x7F,
  W_OP_I64_DIV_U = 0x80,
  W_OP_I64_REM_S = 0x81,
  W_OP_I64_REM_U = 0x82,
  W_OP_I64_AND = 0x83,
  W_OP_I64_OR = 0x84,
  W_OP_I64_XOR = 0x85,
  W_OP_I64_SHL = 0x86,
  W_OP_I64_SHR_U = 0x88,
  W_OP_I32_WRAP_I64 = 0xA7,
  W_OP_I64_EXTEND_I32_U = 0xAD
};

typedef struct {
  uint8_t *data;
  size_t len;
  size_t cap;
  int failed;
} WBuf;

typedef struct {
  uint8_t params[20];
  uint8_t nparams;
  uint8_t results[2];
  uint8_t nresults;
} WType;

typedef struct {
  const char *mod;
  const char *name;
  uint32_t type_idx;
} WImport;

typedef struct {
  uint32_t type_idx;
  uint32_t n_i32;
  uint32_t n_i64;
  WBuf body;
} WFunc;

typedef struct {
  uint8_t valtype;
  uint8_t mut_flag;
  uint64_t init;
} WGlobal;

typedef struct {
  const char *name;
  uint8_t kind; /* 0 = func, 2 = memory */
  uint32_t index;
} WExport;

typedef struct {
  uint32_t offset;
  const uint8_t *data;
  size_t len;
} WData;

typedef struct {
  WType *types;
  size_t ntypes, cap_types;
  WImport *imports;
  size_t nimports, cap_imports;
  WFunc *funcs;
  size_t nfuncs, cap_funcs;
  WGlobal *globals;
  size_t nglobals, cap_globals;
  WExport *exports;
  size_t nexports, cap_exports;
  WData *datas;
  size_t ndatas, cap_datas;
  uint32_t min_pages;
  uint32_t max_pages;
  int failed;
} WMod;

typedef struct {
  uint32_t import_count;
  uint32_t func_count;
  uint32_t min_pages;
  uint32_t max_pages;
  uint32_t unreachables;
  uint32_t mem_grows;
  uint32_t indirect_calls;
  uint32_t i32_divs;
  uint32_t i64_divs;
  uint32_t max_depth;
  int acyclic;
} WasmAudit;

void wmod_init(WMod *m, uint32_t min_pages, uint32_t max_pages);
void wmod_free(WMod *m);
uint32_t wmod_type(WMod *m, unsigned nparams, const uint8_t *params, unsigned nresults, const uint8_t *results);
uint32_t wmod_import(WMod *m, const char *mod_name, const char *name, uint32_t type_idx);
uint32_t wmod_decl(WMod *m, uint32_t type_idx, uint32_t n_i32, uint32_t n_i64);
WFunc *wmod_func(WMod *m, uint32_t fn_idx);
uint32_t wmod_global(WMod *m, uint8_t valtype, uint8_t mut_flag, uint64_t init);
void wmod_export(WMod *m, const char *name, uint8_t kind, uint32_t index);
void wmod_data(WMod *m, uint32_t offset, const uint8_t *data, size_t len);
int wmod_emit(const WMod *m, uint8_t *out, size_t cap, size_t *out_len);

/* Low-level instruction emission helpers. */
void w_op(WFunc *f, uint8_t op);
void w_u(WFunc *f, uint8_t op, uint32_t imm);
void w_i32(WFunc *f, int32_t v);
void w_i64(WFunc *f, uint64_t v);
void w_get(WFunc *f, uint32_t loc);
void w_set(WFunc *f, uint32_t loc);
void w_tee(WFunc *f, uint32_t loc);
void w_gget(WFunc *f, uint32_t g);
void w_gset(WFunc *f, uint32_t g);
void w_call(WFunc *f, uint32_t fn);
void w_load8u(WFunc *f, uint32_t off);
void w_store8(WFunc *f, uint32_t off);
void w_load32(WFunc *f, uint32_t off);
void w_store32(WFunc *f, uint32_t off);
void w_load64(WFunc *f, uint32_t off);
void w_store64(WFunc *f, uint32_t off);
void w_block(WFunc *f, uint8_t bt);
void w_loop(WFunc *f, uint8_t bt);
void w_if(WFunc *f, uint8_t bt);
void w_else(WFunc *f);
void w_end(WFunc *f);
void w_br(WFunc *f, uint32_t depth);
void w_br_if(WFunc *f, uint32_t depth);
void w_ret(WFunc *f);
void w_drop(WFunc *f);
void w_select(WFunc *f);

/* Independent Wasm 1.0 binary safety and call-graph auditor.
   for_wasi: 0 = require 0 imports, 1 = require exact 3 WASI imports,
             -1 = allow either 0 imports or the exact 3 WASI imports.
   div_begin..div_end: half-open function index range allowed to contain
   checked unsigned i64.div_u / i64.rem_u (empty range forbids all div/rem). */
int t1_wasm_audit_scoped(const uint8_t *wasm, size_t len, int for_wasi,
                         uint32_t div_begin, uint32_t div_end, WasmAudit *out);
int t1_wasm_audit(const uint8_t *wasm, size_t len, int allow_i64_div, WasmAudit *out);

#endif
