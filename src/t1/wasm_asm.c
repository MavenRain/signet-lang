#include "t1/wasm_asm.h"

#include <stdlib.h>
#include <string.h>

static void wbuf_put(WBuf *b, uint8_t v) {
  if (b->failed) return;
  if (b->len == b->cap) {
    size_t ncap = b->cap ? b->cap * 2 : 256;
    uint8_t *p = realloc(b->data, ncap);
    if (!p) {
      b->failed = 1;
      return;
    }
    b->data = p;
    b->cap = ncap;
  }
  b->data[b->len++] = v;
}

static void wbuf_bytes(WBuf *b, const uint8_t *p, size_t n) {
  size_t i;
  for (i = 0; i < n && !b->failed; ++i) wbuf_put(b, p[i]);
}

static void wbuf_uleb(WBuf *b, uint64_t v) {
  for (; v >= 0x80u; v >>= 7) wbuf_put(b, (uint8_t)((v & 0x7Fu) | 0x80u));
  wbuf_put(b, (uint8_t)v);
}

static void wbuf_sleb(WBuf *b, uint64_t v) {
  for (;;) {
    uint64_t fill = (v >> 63) ? ~(~(uint64_t)0 >> 7) : 0;
    uint8_t low = (uint8_t)(v & 0x7Fu);
    uint64_t rest = (v >> 7) | fill;
    int last = (rest == 0 && (low & 0x40u) == 0)
            || (rest == ~(uint64_t)0 && (low & 0x40u) != 0);
    wbuf_put(b, last ? low : (uint8_t)(low | 0x80u));
    if (last) break;
    v = rest;
  }
}

static void wbuf_sleb32(WBuf *b, int32_t v) {
  wbuf_sleb(b, (uint64_t)(int64_t)v);
}

static void wbuf_name(WBuf *b, const char *s) {
  size_t n = strlen(s);
  wbuf_uleb(b, n);
  wbuf_bytes(b, (const uint8_t *)s, n);
}

void wmod_init(WMod *m, uint32_t min_pages, uint32_t max_pages) {
  memset(m, 0, sizeof *m);
  m->min_pages = min_pages;
  m->max_pages = max_pages;
}

void wmod_free(WMod *m) {
  size_t i;
  if (!m) return;
  for (i = 0; i < m->nfuncs; ++i) free(m->funcs[i].body.data);
  free(m->types);
  free(m->imports);
  free(m->funcs);
  free(m->globals);
  free(m->exports);
  free(m->datas);
  memset(m, 0, sizeof *m);
}

#define GROW(arr, n, cap, elem) do { \
  if ((n) == (cap)) { \
    size_t nc = (cap) ? (cap) * 2 : 16; \
    void *np = realloc((arr), nc * sizeof(elem)); \
    if (!np) { m->failed = 1; return 0; } \
    (arr) = np; (cap) = nc; \
  } \
} while (0)

#define GROW_VOID(arr, n, cap, elem) do { \
  if ((n) == (cap)) { \
    size_t nc = (cap) ? (cap) * 2 : 16; \
    void *np = realloc((arr), nc * sizeof(elem)); \
    if (!np) { m->failed = 1; return; } \
    (arr) = np; (cap) = nc; \
  } \
} while (0)

uint32_t wmod_type(WMod *m, unsigned nparams, const uint8_t *params,
                   unsigned nresults, const uint8_t *results) {
  size_t i;
  WType t;
  if (m->failed || nparams > 20 || nresults > 2) {
    m->failed = 1;
    return 0;
  }
  memset(&t, 0, sizeof t);
  t.nparams = (uint8_t)nparams;
  t.nresults = (uint8_t)nresults;
  if (nparams) memcpy(t.params, params, nparams);
  if (nresults) memcpy(t.results, results, nresults);
  for (i = 0; i < m->ntypes; ++i) {
    if (m->types[i].nparams == t.nparams && m->types[i].nresults == t.nresults
        && (!nparams || !memcmp(m->types[i].params, t.params, nparams))
        && (!nresults || !memcmp(m->types[i].results, t.results, nresults)))
      return (uint32_t)i;
  }
  GROW(m->types, m->ntypes, m->cap_types, WType);
  m->types[m->ntypes] = t;
  return (uint32_t)m->ntypes++;
}

uint32_t wmod_import(WMod *m, const char *mod_name, const char *name, uint32_t type_idx) {
  if (m->failed || m->nfuncs) {
    m->failed = 1;
    return 0;
  }
  GROW(m->imports, m->nimports, m->cap_imports, WImport);
  m->imports[m->nimports] = (WImport){mod_name, name, type_idx};
  return (uint32_t)m->nimports++;
}

uint32_t wmod_decl(WMod *m, uint32_t type_idx, uint32_t n_i32, uint32_t n_i64) {
  uint32_t idx;
  if (m->failed) return 0;
  GROW(m->funcs, m->nfuncs, m->cap_funcs, WFunc);
  idx = (uint32_t)(m->nimports + m->nfuncs);
  memset(&m->funcs[m->nfuncs], 0, sizeof(WFunc));
  m->funcs[m->nfuncs].type_idx = type_idx;
  m->funcs[m->nfuncs].n_i32 = n_i32;
  m->funcs[m->nfuncs].n_i64 = n_i64;
  m->nfuncs++;
  return idx;
}

WFunc *wmod_func(WMod *m, uint32_t fn_idx) {
  if (fn_idx < m->nimports || fn_idx - m->nimports >= m->nfuncs) return NULL;
  return &m->funcs[fn_idx - m->nimports];
}

uint32_t wmod_global(WMod *m, uint8_t valtype, uint8_t mut_flag, uint64_t init) {
  if (m->failed) return 0;
  GROW(m->globals, m->nglobals, m->cap_globals, WGlobal);
  m->globals[m->nglobals] = (WGlobal){valtype, mut_flag, init};
  return (uint32_t)m->nglobals++;
}

void wmod_export(WMod *m, const char *name, uint8_t kind, uint32_t index) {
  if (m->failed) return;
  GROW_VOID(m->exports, m->nexports, m->cap_exports, WExport);
  m->exports[m->nexports++] = (WExport){name, kind, index};
}

void wmod_data(WMod *m, uint32_t offset, const uint8_t *data, size_t len) {
  if (m->failed) return;
  GROW_VOID(m->datas, m->ndatas, m->cap_datas, WData);
  m->datas[m->ndatas++] = (WData){offset, data, len};
}

void w_op(WFunc *f, uint8_t op) { wbuf_put(&f->body, op); }
void w_u(WFunc *f, uint8_t op, uint32_t imm) { wbuf_put(&f->body, op); wbuf_uleb(&f->body, imm); }
void w_i32(WFunc *f, int32_t v) { wbuf_put(&f->body, W_OP_I32_CONST); wbuf_sleb32(&f->body, v); }
void w_i64(WFunc *f, uint64_t v) { wbuf_put(&f->body, W_OP_I64_CONST); wbuf_sleb(&f->body, v); }
void w_get(WFunc *f, uint32_t loc) { w_u(f, W_OP_LOCAL_GET, loc); }
void w_set(WFunc *f, uint32_t loc) { w_u(f, W_OP_LOCAL_SET, loc); }
void w_tee(WFunc *f, uint32_t loc) { w_u(f, W_OP_LOCAL_TEE, loc); }
void w_gget(WFunc *f, uint32_t g) { w_u(f, W_OP_GLOBAL_GET, g); }
void w_gset(WFunc *f, uint32_t g) { w_u(f, W_OP_GLOBAL_SET, g); }
void w_call(WFunc *f, uint32_t fn) { w_u(f, W_OP_CALL, fn); }
static void w_mem(WFunc *f, uint8_t op, uint32_t off) {
  wbuf_put(&f->body, op);
  wbuf_uleb(&f->body, 0); /* align = 0: valid for any byte offset */
  wbuf_uleb(&f->body, off);
}
void w_load8u(WFunc *f, uint32_t off) { w_mem(f, W_OP_I32_LOAD8_U, off); }
void w_store8(WFunc *f, uint32_t off) { w_mem(f, W_OP_I32_STORE8, off); }
void w_load32(WFunc *f, uint32_t off) { w_mem(f, W_OP_I32_LOAD, off); }
void w_store32(WFunc *f, uint32_t off) { w_mem(f, W_OP_I32_STORE, off); }
void w_load64(WFunc *f, uint32_t off) { w_mem(f, W_OP_I64_LOAD, off); }
void w_store64(WFunc *f, uint32_t off) { w_mem(f, W_OP_I64_STORE, off); }
void w_block(WFunc *f, uint8_t bt) { wbuf_put(&f->body, W_OP_BLOCK); wbuf_put(&f->body, bt); }
void w_loop(WFunc *f, uint8_t bt) { wbuf_put(&f->body, W_OP_LOOP); wbuf_put(&f->body, bt); }
void w_if(WFunc *f, uint8_t bt) { wbuf_put(&f->body, W_OP_IF); wbuf_put(&f->body, bt); }
void w_else(WFunc *f) { wbuf_put(&f->body, W_OP_ELSE); }
void w_end(WFunc *f) { wbuf_put(&f->body, W_OP_END); }
void w_br(WFunc *f, uint32_t depth) { w_u(f, W_OP_BR, depth); }
void w_br_if(WFunc *f, uint32_t depth) { w_u(f, W_OP_BR_IF, depth); }
void w_ret(WFunc *f) { wbuf_put(&f->body, W_OP_RETURN); }
void w_drop(WFunc *f) { wbuf_put(&f->body, W_OP_DROP); }
void w_select(WFunc *f) { wbuf_put(&f->body, W_OP_SELECT); }

static void emit_sec(WBuf *dst, uint8_t id, const WBuf *sec) {
  if (!sec->len) return;
  wbuf_put(dst, id);
  wbuf_uleb(dst, sec->len);
  wbuf_bytes(dst, sec->data, sec->len);
}

int wmod_emit(const WMod *m, uint8_t *out, size_t cap, size_t *out_len) {
  static const uint8_t hdr[8] = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};
  WBuf all = {0}, sec = {0}, fb = {0};
  size_t i;
  int ok = 0;
  if (!m || m->failed || !out || !out_len) return 0;
  for (i = 0; i < m->nfuncs; ++i) if (m->funcs[i].body.failed) return 0;
  wbuf_bytes(&all, hdr, sizeof hdr);

  /* Section 1: Type */
  wbuf_uleb(&sec, m->ntypes);
  for (i = 0; i < m->ntypes; ++i) {
    wbuf_put(&sec, 0x60);
    wbuf_uleb(&sec, m->types[i].nparams);
    wbuf_bytes(&sec, m->types[i].params, m->types[i].nparams);
    wbuf_uleb(&sec, m->types[i].nresults);
    wbuf_bytes(&sec, m->types[i].results, m->types[i].nresults);
  }
  emit_sec(&all, 1, &sec);

  /* Section 2: Import (optional, WASI comparison only) */
  if (m->nimports) {
    sec.len = 0;
    wbuf_uleb(&sec, m->nimports);
    for (i = 0; i < m->nimports; ++i) {
      wbuf_name(&sec, m->imports[i].mod);
      wbuf_name(&sec, m->imports[i].name);
      wbuf_put(&sec, 0x00);
      wbuf_uleb(&sec, m->imports[i].type_idx);
    }
    emit_sec(&all, 2, &sec);
  }

  /* Section 3: Function */
  sec.len = 0;
  wbuf_uleb(&sec, m->nfuncs);
  for (i = 0; i < m->nfuncs; ++i) wbuf_uleb(&sec, m->funcs[i].type_idx);
  emit_sec(&all, 3, &sec);

  /* Section 5: Memory (fixed min == max) */
  if (m->max_pages) {
    sec.len = 0;
    wbuf_uleb(&sec, 1);
    wbuf_put(&sec, 1); /* has max */
    wbuf_uleb(&sec, m->min_pages);
    wbuf_uleb(&sec, m->max_pages);
    emit_sec(&all, 5, &sec);
  }

  /* Section 6: Global */
  if (m->nglobals) {
    sec.len = 0;
    wbuf_uleb(&sec, m->nglobals);
    for (i = 0; i < m->nglobals; ++i) {
      wbuf_put(&sec, m->globals[i].valtype);
      wbuf_put(&sec, m->globals[i].mut_flag);
      if (m->globals[i].valtype == W_I32) {
        wbuf_put(&sec, W_OP_I32_CONST);
        wbuf_sleb32(&sec, (int32_t)m->globals[i].init);
      } else {
        wbuf_put(&sec, W_OP_I64_CONST);
        wbuf_sleb(&sec, m->globals[i].init);
      }
      wbuf_put(&sec, W_OP_END);
    }
    emit_sec(&all, 6, &sec);
  }

  /* Section 7: Export */
  if (m->nexports) {
    sec.len = 0;
    wbuf_uleb(&sec, m->nexports);
    for (i = 0; i < m->nexports; ++i) {
      wbuf_name(&sec, m->exports[i].name);
      wbuf_put(&sec, m->exports[i].kind);
      wbuf_uleb(&sec, m->exports[i].index);
    }
    emit_sec(&all, 7, &sec);
  }

  /* Section 10: Code */
  sec.len = 0;
  wbuf_uleb(&sec, m->nfuncs);
  for (i = 0; i < m->nfuncs; ++i) {
    const WFunc *fn = &m->funcs[i];
    unsigned groups = (fn->n_i32 ? 1u : 0u) + (fn->n_i64 ? 1u : 0u);
    fb.len = 0;
    wbuf_uleb(&fb, groups);
    if (fn->n_i32) { wbuf_uleb(&fb, fn->n_i32); wbuf_put(&fb, W_I32); }
    if (fn->n_i64) { wbuf_uleb(&fb, fn->n_i64); wbuf_put(&fb, W_I64); }
    wbuf_bytes(&fb, fn->body.data, fn->body.len);
    wbuf_put(&fb, W_OP_END);
    wbuf_uleb(&sec, fb.len);
    wbuf_bytes(&sec, fb.data, fb.len);
  }
  emit_sec(&all, 10, &sec);

  /* Section 11: Data */
  if (m->ndatas) {
    sec.len = 0;
    wbuf_uleb(&sec, m->ndatas);
    for (i = 0; i < m->ndatas; ++i) {
      wbuf_uleb(&sec, 0); /* memory 0 */
      wbuf_put(&sec, W_OP_I32_CONST);
      wbuf_sleb32(&sec, (int32_t)m->datas[i].offset);
      wbuf_put(&sec, W_OP_END);
      wbuf_uleb(&sec, m->datas[i].len);
      wbuf_bytes(&sec, m->datas[i].data, m->datas[i].len);
    }
    emit_sec(&all, 11, &sec);
  }

  if (!all.failed && !sec.failed && !fb.failed && all.len <= cap) {
    memcpy(out, all.data, all.len);
    *out_len = all.len;
    ok = 1;
  }
  free(all.data);
  free(sec.data);
  free(fb.data);
  return ok;
}

/* Independent binary decoder and static safety + call-DAG auditor. */
typedef struct {
  const uint8_t *p;
  size_t pos;
  size_t len;
} Rdr;

static int rd_u8(Rdr *r, uint8_t *out) {
  if (r->pos >= r->len) return 0;
  *out = r->p[r->pos++];
  return 1;
}

static int rd_uleb32(Rdr *r, uint32_t *out) {
  uint32_t v = 0;
  unsigned shift = 0;
  for (;;) {
    uint8_t b;
    if (!rd_u8(r, &b)) return 0;
    if (shift == 28u && (b & 0xF0u) != 0) return 0;
    v |= (uint32_t)(b & 0x7Fu) << shift;
    if (!(b & 0x80u)) { *out = v; return 1; }
    if (shift == 28u) return 0;
    shift += 7u;
  }
}

static int rd_sleb32(Rdr *r) {
  unsigned shift = 0;
  for (;;) {
    uint8_t b;
    if (!rd_u8(r, &b)) return 0;
    if (shift == 28u) {
      if (b & 0x80u) return 0;
      return ((b & 0x78u) == 0 || (b & 0x78u) == 0x78u);
    }
    if (!(b & 0x80u)) return 1;
    shift += 7u;
  }
}

static int rd_sleb64(Rdr *r) {
  unsigned shift = 0;
  for (;;) {
    uint8_t b;
    if (!rd_u8(r, &b)) return 0;
    if (shift == 63u) {
      if (b & 0x80u) return 0;
      return ((b & 0x7Fu) == 0 || (b & 0x7Fu) == 0x7Fu);
    }
    if (!(b & 0x80u)) return 1;
    shift += 7u;
  }
}

static int is_allowed_zero_imm_op(uint8_t op) {
  if (op == 0x01u) return 1;                   /* nop */
  if (op >= 0x45u && op <= 0x5Au) return 1;    /* i32/i64 comparisons */
  if (op >= 0x67u && op <= 0x6Cu) return 1;    /* i32 clz..mul */
  if (op >= 0x71u && op <= 0x7Eu) return 1;    /* i32 bitops + i64 clz..mul */
  if (op >= 0x83u && op <= 0x8Au) return 1;    /* i64 bitops */
  if (op == 0xA7u || op == 0xACu || op == 0xADu) return 1; /* wrap/extend */
  return 0;
}

static int rd_str_eq(Rdr *r, const char *want) {
  uint32_t n;
  size_t wn = strlen(want);
  if (!rd_uleb32(r, &n) || n > r->len - r->pos) return 0;
  r->pos += n;
  return n == wn && memcmp(r->p + r->pos - n, want, wn) == 0;
}

int t1_wasm_audit_scoped(const uint8_t *wasm, size_t len, int for_wasi,
                         uint32_t div_begin, uint32_t div_end, WasmAudit *out) {
  static const uint8_t hdr[8] = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};
  Rdr r = {wasm, 0, len};
  WasmAudit a;
  uint8_t *adj = NULL;
  uint32_t total_funcs = 0;
  int prev_sid = 0, have_mem = 0, have_code = 0, bad_div_scope = 0, ok = 0;
  unsigned wasi_mask = 0;
  memset(&a, 0, sizeof a);
  if (!wasm || len < 8 || memcmp(wasm, hdr, 8) != 0) return 0;
  r.pos = 8;
  while (r.pos < r.len) {
    uint8_t sid;
    uint32_t slen;
    size_t end;
    Rdr sec;
    if (!rd_u8(&r, &sid) || !rd_uleb32(&r, &slen) || slen > r.len - r.pos) goto done;
    /* Strictly increasing allowlisted MVP sections only (no Custom/Table/Start/Elem). */
    if (sid != 1u && sid != 2u && sid != 3u && sid != 5u && sid != 6u
        && sid != 7u && sid != 10u && sid != 11u) goto done;
    if ((int)sid <= prev_sid) goto done;
    prev_sid = (int)sid;
    end = r.pos + (size_t)slen;
    sec = (Rdr){wasm, r.pos, end};
    if (sid == 2u) {
      uint32_t cnt, i;
      if (!rd_uleb32(&sec, &cnt) || cnt > 16u) goto done;
      if (for_wasi == 0 && cnt != 0) goto done;
      if ((for_wasi == 1 || cnt > 0) && cnt != 3u) goto done;
      for (i = 0; i < cnt; ++i) {
        uint32_t idx, fn_len;
        uint8_t kind;
        const uint8_t *fn_ptr;
        if (!rd_str_eq(&sec, "wasi_snapshot_preview1")) goto done;
        if (!rd_uleb32(&sec, &fn_len) || fn_len > sec.len - sec.pos) goto done;
        fn_ptr = sec.p + sec.pos;
        sec.pos += fn_len;
        if (fn_len == 7u && memcmp(fn_ptr, "fd_read", 7) == 0) wasi_mask |= 1u;
        else if (fn_len == 8u && memcmp(fn_ptr, "fd_write", 8) == 0) wasi_mask |= 2u;
        else if (fn_len == 9u && memcmp(fn_ptr, "proc_exit", 9) == 0) wasi_mask |= 4u;
        else goto done;
        if (!rd_u8(&sec, &kind) || kind != 0 || !rd_uleb32(&sec, &idx)) goto done;
        a.import_count++;
      }
      if (cnt && wasi_mask != 7u) goto done;
      if (sec.pos != sec.len) goto done;
    } else if (sid == 3u) {
      uint32_t cnt, i;
      if (!rd_uleb32(&sec, &cnt) || cnt > 1200u) goto done;
      for (i = 0; i < cnt; ++i) {
        uint32_t tidx;
        if (!rd_uleb32(&sec, &tidx)) goto done;
      }
      if (sec.pos != sec.len) goto done;
      a.func_count = cnt;
      total_funcs = a.import_count + a.func_count;
      adj = calloc((size_t)total_funcs * (size_t)total_funcs + 1u, 1);
      if (!adj) goto done;
    } else if (sid == 5u) {
      uint32_t cnt, mn, mx;
      uint8_t flags;
      if (!rd_uleb32(&sec, &cnt) || cnt != 1u || !rd_u8(&sec, &flags) || flags != 1u
          || !rd_uleb32(&sec, &mn) || !rd_uleb32(&sec, &mx) || sec.pos != sec.len) goto done;
      if (mn != 2u || mx != 2u) goto done;
      a.min_pages = mn;
      a.max_pages = mx;
      have_mem = 1;
    } else if (sid == 10u) {
      uint32_t cnt, i;
      if (!rd_uleb32(&sec, &cnt) || cnt != a.func_count) goto done;
      for (i = 0; i < cnt; ++i) {
        uint32_t blen, ng, g;
        uint32_t caller = a.import_count + i;
        Rdr body;
        if (caller >= total_funcs || !rd_uleb32(&sec, &blen) || blen > sec.len - sec.pos) goto done;
        body = (Rdr){wasm, sec.pos, sec.pos + (size_t)blen};
        sec.pos += (size_t)blen;
        if (!rd_uleb32(&body, &ng)) goto done;
        for (g = 0; g < ng; ++g) {
          uint32_t lc;
          uint8_t lt;
          if (!rd_uleb32(&body, &lc) || !rd_u8(&body, &lt)) goto done;
          if (lt != W_I32 && lt != W_I64) goto done;
        }
        while (body.pos < body.len) {
          uint8_t op, bt;
          uint32_t imm1, imm2;
          if (!rd_u8(&body, &op)) goto done;
          switch (op) {
            case W_OP_UNREACHABLE: a.unreachables++; break;
            case W_OP_BLOCK: case W_OP_LOOP: case W_OP_IF:
              if (!rd_u8(&body, &bt) || (bt != W_VOID && bt != W_I32 && bt != W_I64)) goto done;
              break;
            case W_OP_ELSE: case W_OP_END: case W_OP_RETURN: case W_OP_DROP:
            case W_OP_SELECT:
              break;
            case W_OP_BR: case W_OP_BR_IF:
            case W_OP_LOCAL_GET: case W_OP_LOCAL_SET: case W_OP_LOCAL_TEE:
            case W_OP_GLOBAL_GET: case W_OP_GLOBAL_SET:
              if (!rd_uleb32(&body, &imm1)) goto done;
              break;
            case W_OP_CALL:
              if (!rd_uleb32(&body, &imm1) || imm1 >= total_funcs) goto done;
              if (adj) adj[(size_t)caller * (size_t)total_funcs + (size_t)imm1] = 1;
              break;
            case W_OP_CALL_INDIRECT:
              a.indirect_calls++;
              if (!rd_uleb32(&body, &imm1) || !rd_uleb32(&body, &imm2)) goto done;
              break;
            case W_OP_I32_LOAD: case W_OP_I64_LOAD: case W_OP_I32_LOAD8_U:
            case W_OP_I32_STORE: case W_OP_I64_STORE: case W_OP_I32_STORE8:
              if (!rd_uleb32(&body, &imm1) || !rd_uleb32(&body, &imm2)) goto done;
              break;
            case W_OP_MEMORY_SIZE:
              if (!rd_u8(&body, &bt) || bt != 0) goto done;
              break;
            case W_OP_MEMORY_GROW:
              a.mem_grows++;
              if (!rd_u8(&body, &bt) || bt != 0) goto done;
              break;
            case W_OP_I32_CONST:
              if (!rd_sleb32(&body)) goto done;
              break;
            case W_OP_I64_CONST:
              if (!rd_sleb64(&body)) goto done;
              break;
            case W_OP_I32_DIV_S: case W_OP_I32_DIV_U:
            case W_OP_I32_REM_S: case W_OP_I32_REM_U:
            case W_OP_I64_DIV_S: case W_OP_I64_REM_S:
              a.i32_divs++;
              break;
            case W_OP_I64_DIV_U: case W_OP_I64_REM_U:
              a.i64_divs++;
              if (caller < div_begin || caller >= div_end) bad_div_scope = 1;
              break;
            default:
              if (is_allowed_zero_imm_op(op)) break;
              goto done;
          }
        }
        if (body.pos != body.len) goto done;
      }
      if (sec.pos != sec.len) goto done;
      have_code = 1;
    }
    r.pos = end;
  }

  /* Verify call graph is a DAG (no recursion) and compute exact max call depth. */
  if (adj && total_funcs) {
    uint32_t *indeg = calloc(total_funcs, sizeof *indeg);
    uint32_t *depth = calloc(total_funcs, sizeof *depth);
    uint32_t *queue = calloc(total_funcs, sizeof *queue);
    uint32_t u, v, head = 0, tail = 0, seen = 0, best = 0;
    if (!indeg || !depth || !queue) {
      free(indeg); free(depth); free(queue); goto done;
    }
    for (u = 0; u < total_funcs; ++u)
      for (v = 0; v < total_funcs; ++v)
        if (adj[(size_t)u * total_funcs + v]) indeg[v]++;
    for (u = 0; u < total_funcs; ++u)
      if (!indeg[u]) { depth[u] = 1; queue[tail++] = u; }
    while (head < tail) {
      u = queue[head++];
      ++seen;
      if (depth[u] > best) best = depth[u];
      for (v = 0; v < total_funcs; ++v) {
        if (adj[(size_t)u * total_funcs + v]) {
          if (depth[u] + 1 > depth[v]) depth[v] = depth[u] + 1;
          if (--indeg[v] == 0) queue[tail++] = v;
        }
      }
    }
    a.acyclic = (seen == total_funcs);
    a.max_depth = best;
    free(indeg); free(depth); free(queue);
  } else {
    a.acyclic = 1;
    a.max_depth = 1;
  }

  ok = (have_mem && a.min_pages == 2u && a.max_pages == 2u
        && (a.func_count == 0 || have_code)
        && (for_wasi == 0 ? a.import_count == 0
                          : (for_wasi == 1 ? a.import_count == 3u
                                           : (a.import_count == 0 || a.import_count == 3u)))
        && a.unreachables == 0 && a.mem_grows == 0 && a.indirect_calls == 0
        && a.i32_divs == 0 && !bad_div_scope
        && a.acyclic == 1 && a.max_depth <= 32u);
  if (out) *out = a;
done:
  free(adj);
  return ok;
}

int t1_wasm_audit(const uint8_t *wasm, size_t len, int allow_i64_div, WasmAudit *out) {
  return t1_wasm_audit_scoped(wasm, len, -1, 0, allow_i64_div ? UINT32_MAX : 0u, out);
}
