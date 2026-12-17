#include "front/json.h"
#include "kernel/internal.h"
#include "safety/proof.h"
#include "safety/reply.h"
#include "t1/t1.h"

#include <inttypes.h>
#include <string.h>

/* File names in diagnostics can be arbitrary non-NUL bytes. Decode one
   Unicode scalar, or map a single invalid byte to its U+00xx value. */
static unsigned scalar(const unsigned char **input) {
  const unsigned char *s = *input;
  unsigned c = *s++, n, i, value;
  *input = s;
  if (c < 0xc2 || c > 0xf4) return c;
  n = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
  value = c & (0x3f >> n);
  for (i = 0; i < n; ++i) {
    if ((s[i] & 0xc0) != 0x80) return c;
    value = (value << 6) | (s[i] & 0x3f);
  }
  if ((n == 2 && value < 0x800) || (n == 3 && value < 0x10000) ||
      (value >= 0xd800 && value <= 0xdfff) || value > 0x10ffff) return c;
  *input += n;
  return value;
}

static void string(FILE *out, const char *text) {
  const unsigned char *p = (const unsigned char *)text;
  if (!p) {
    fputs("null", out);
    return;
  }
  fputc('"', out);
  while (*p) {
    unsigned c = scalar(&p);
    if (32 <= c && c < 127) {
      if (c == '"' || c == '\\') fputc('\\', out);
      fputc((int)c, out);
    } else if (c < 0x10000) fprintf(out, "\\u%04x", c);
    else {
      c -= 0x10000;
      fprintf(out, "\\u%04x\\u%04x", 0xd800 + (c >> 10), 0xdc00 + (c & 1023));
    }
  }
  fputc('"', out);
}

/* Open a checked function type with fresh variables, as in conversion.
   A type application can compute Eq. A local named Eq is just a variable.
   Keep the evaluator cache, fuel, allocations and diagnostic independent
   of the checker, including after a later declaration failed. */
static int scalar_law(const DefInfo *f, const Machine *m, Machine *read) {
  const Value *type = f->type;
  const Core *r = f->annotation;
  uint32_t level = 0;
  if (type->kind != VAL_PI) return val_is(type, OP_EQ);
  /* Direct results and aliases require no evaluation of their arguments. */
  while (r->kind == CORE_PI || r->kind == CORE_GLOBAL)
    r = r->kind == CORE_PI ? r->b : m->defs[r->index].body;
  if (r->kind == CORE_OP && r->op == OP_EQ) return 1;
  if (r->kind == CORE_OP && (r->op == OP_NAT || r->op == OP_FLAG)) return 0;
  if (!read->defs) {
    size_t n = m->def_count * sizeof *m->defs;
    read->defs = arena_alloc(read->arena, n);
    if (!read->defs) return 0;
    memcpy(read->defs, m->defs, n);
  }
  diag_init(read->diag);
  read->def = f->name;
  read->depth = 0;
  read->fuel = EVAL_FUEL_STEPS;
  while (type && type->kind == VAL_PI)
    type = closure_apply(read, type, val_var(read, level++));
  return val_is(type, OP_EQ);
}

/* Count declarations, never proof nodes or term occurrences. */
static int law(const Decl *d, const Machine *m, Machine *read, size_t *next) {
  const Term *type = d->type;
  const Term *t;
  if (*next < m->def_count && m->defs[*next].name == d->name)
    return scalar_law(m->defs + (*next)++, m, read);
  while (type->kind == TERM_PI) type = type->right;
  t = head(type);
  return named(t, "Path") || named(t, "PathP")
      || named(t, "DimEq") || named(t, "FaceEq") || named(t, "OnDim") || named(t, "Entails");
}

static void counts(FILE *out, const CheckProgress *p, const DeclList *decls, const Machine *m) {
  size_t i, next = 0, typed = 0, laws = 0, domain = 0, domain_laws = 0;
  Machine read = *m;
  Arena scratch;
  Diag diag;
  arena_init(&scratch, m->arena ? m->arena->limit_bytes : 0);
  read.arena = &scratch;
  read.diag = &diag;
  read.defs = NULL;
  for (i = 0; i < p->checked; ++i) {
    const Decl *d = decls->items + i;
    if (d->origin == ORIGIN_PROGRAM) {
      ++typed;
      if (d->kind == DECL_DEF && law(d, m, &read, &next)) ++laws;
    } else if (d->kind == DECL_DEF) {
      ++domain;
      if (law(d, m, &read, &next)) ++domain_laws;
    }
  }
  arena_release(&scratch);
  fprintf(out, "{\"parsed\":%zu,\"typed\":%zu,\"laws\":%zu,"
               "\"domain\":{\"defs\":%zu,\"laws\":%zu}}",
          p->parsed, typed, laws, domain, domain_laws);
}

static void scalar_summary(FILE *out, const IrFunc *f) {
  const IrEvidence *e = f->evidence;
  fprintf(out, "\"kind\":\"scalar\",\"target\":null,\"safety\":{"
               "\"params\":%zu,\"result\":\"%s\","
               "\"low\":\"%" PRIu64 "\",\"high\":\"%" PRIu64 "\","
               "\"steps\":%" PRIu32 ",\"code_bytes\":%" PRIu32 ",\"stack_words\":%" PRIu32 "}",
          f->param_count, f->result == IR_SCALAR_FLAG ? "Flag" : "Nat",
          e->low, e->high, e->steps, e->code_bytes, e->stack_words);
}

static void manifest_summary(FILE *out, const T1Manifest *m) {
  fprintf(out, "\"kind\":\"manifest\",\"target\":\"%s\",\"safety\":{"
               "\"input_cap\":%" PRIu32 ",\"output_cap\":%" PRIu32 ",\"memory_cap\":%" PRIu32 ","
               "\"step_cap\":%" PRIu32 ",\"perm_cap\":%" PRIu32 "}",
          m->target == T1_TARGET_WASM ? "T1" : "T2", m->input_cap, m->output_cap,
          m->memory_cap, m->step_cap, m->perm_cap);
}

/* The admitted IR is in source order. Interleave the closed request
   states and checked manifest values. Do not lower or build a target. */
static void entries(FILE *out, const DeclList *decls, const Machine *m) {
  const IrProgram *program = &m->admission->program;
  size_t i, next = 0;
  int comma = 0;
  for (i = 0; i < decls->count; ++i) {
    const Decl *d = decls->items + i;
    const IrFunc *f = NULL;
    T1Manifest manifest;
    int state;
    if (d->origin != ORIGIN_PROGRAM) continue;
    state = named(d->type, "WordState");
    if (next < program->func_count && !strcmp(d->name, program->funcs[next].name))
      f = program->funcs + next++;
    if (!f && !state) {
      Machine read = *m;
      Arena scratch;
      int found;
      if (!named(d->type, "Manifest")) continue;
      arena_init(&scratch, m->arena->limit_bytes);
      read.arena = &scratch;
      found = kernel_find_manifest(&read, d->name, &manifest);
      arena_release(&scratch);
      if (found != 1) continue;
    }
    if (comma) fputc(',', out);
    comma = 1;
    fputs("{\"name\":", out);
    string(out, d->name);
    fputc(',', out);
    if (f) scalar_summary(out, f);
    else if (state)
      fprintf(out, "\"kind\":\"state\",\"target\":null,\"safety\":{\"envelope_bytes\":%u}",
              ENVELOPE_BYTES);
    else manifest_summary(out, &manifest);
    fputc('}', out);
  }
}

static void diagnostic(FILE *out, const Diag *d, const DeclList *decls) {
  const CheckProgress *p = d->progress;
  const char *code = d->set ? d->code : "INTERNAL";
  int line = p->line, col = p->col;
  size_t i;
  /* A name can occur twice in a refused program. Prefer the original
     declaration pointer over a spelling match or the bounded text name. */
  if (!line && p->def) {
    for (i = 0; i < decls->count; ++i) {
      const Decl *decl = decls->items + i;
      if (decl->name == p->def || !strcmp(decl->name, p->def)) {
        line = decl->line;
        col = decl->col;
        if (decl->name == p->def) break;
      }
    }
  }
  fputs("{\"code\":", out);
  string(out, code);
  fputs(",\"def\":", out);
  string(out, p->def);
  if (!strcmp(code, "IO") || !strcmp(code, "IO_SIZE") || !strcmp(code, "USAGE"))
    fputs(",\"line\":null,\"col\":null", out);
  else fprintf(out, ",\"line\":%d,\"col\":%d", line ? line : 1, col ? col : 1);
  fputs(",\"message\":", out);
  string(out, p->long_message ? p->long_message : d->set ? d->msg : "check failed");
  fputs(",\"hint\":", out);
  string(out, check_hint(code));
  fputc('}', out);
}

int write_check_json(FILE *out, const Diag *diag, const DeclList *decls, const Machine *m, int ok) {
  fprintf(out, "{\"schema\":\"signet-check-v1\",\"ok\":%s,\"counts\":",
          ok ? "true" : "false");
  counts(out, diag->progress, decls, m);
  fputs(",\"entries\":[", out);
  if (ok) entries(out, decls, m);
  fputs("],\"diagnostics\":[", out);
  if (!ok) diagnostic(out, diag, decls);
  fputs("]}\n", out);
  return !ferror(out) && fflush(out) == 0;
}
