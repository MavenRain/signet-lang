/* Decode only the source part of an object. S2 must derive every other
   byte again, including the stored inference and type fields. */
#include "editor/wire.h"
#include "editor/revision.h"

typedef struct {
  Arena *a;
  Diag *d;
  const Stored *rows;
  unsigned index;
  const char *bound[SG_DEPTH];
  Bytes links;
  unsigned work;
} Reader;

int identifier(Arena *a, const char *name, Diag *d) {
  TokenList ts;
  size_t n = strlen(name);
  if (!n || n > SG_NAME || !lex_source(a, "name", name, n, &ts, d)
      || ts.count != 2 || ts.items[0].kind != TOK_IDENT || ts.items[0].len != n
      || builtin_symbol(name))
    return diag_fail(d, "REFUSE_NAME", name, "need a free identifier");
  return 1;
}

static int take(Bytes *in, unsigned n, Bytes *out) {
  if (in->n < n) return 0;
  *out = (Bytes){in->p, n};
  in->p += n;
  in->n -= n;
  return 1;
}

static int get32(Bytes *in, uint32_t *x) {
  Bytes b;
  if (!take(in, 4, &b)) return 0;
  *x = ((uint32_t)b.p[0] << 24) | ((uint32_t)b.p[1] << 16)
       | ((uint32_t)b.p[2] << 8) | b.p[3];
  return 1;
}

static int get_field(Bytes *in, Bytes *out) {
  uint32_t n;
  return get32(in, &n) && n > 0 && take(in, n, out);
}

static const Term *no_space(Reader *r) {
  diag_fail(r->d, "OOM", r->rows[r->index].name, "no space to decode the tree");
  return NULL;
}

static const Term *tree(Reader *r, Bytes *in, unsigned level, unsigned depth) {
  Bytes b, h;
  Term *t;
  uint32_t hi, lo;
  unsigned tag, arity;
  if (depth >= SG_DEPTH || ++r->work > SG_VISITS ||
      !get_field(in, &b) || !take(&b, 2, &h)) return NULL;
  t = arena_alloc(r->a, sizeof *t);
  if (!t) return no_space(r);
  t->line = r->rows[r->index].line;
  t->col = r->rows[r->index].col;
  tag = h.p[0];
  arity = h.p[1];
  if (tag == LOCAL || tag == SYMBOL || tag == GLOBAL) {
    if (arity) return NULL;
    t->kind = TERM_VAR;
    if (tag == LOCAL) {
      if (!get32(&b, &lo) || lo >= level) return NULL;
      t->name = r->bound[level - 1 - lo];
    } else if (tag == GLOBAL) {
      if (!get32(&r->links, &lo) || lo >= r->index || b.n != 32
          || memcmp(b.p, r->rows[lo].hash.b, 32)) return NULL;
      t->name = r->rows[lo].name;
      b.n = 0;
    } else {
      if (!b.n || b.n > SG_NAME || memchr(b.p, 0, b.n)) return NULL;
      t->name = arena_strndup(r->a, (const char *)b.p, b.n);
      if (!t->name) return no_space(r);
      if (!builtin_symbol(t->name)) return NULL;
      b.n = 0;
    }
  } else if (tag == NUMBER || tag == LEVEL) {
    if (arity || !get32(&b, &hi) || !get32(&b, &lo)) return NULL;
    t->kind = tag == NUMBER ? TERM_NAT : TERM_UNIV;
    t->nat = ((uint64_t)hi << 32) | lo;
  } else {
    if (tag < APPLY || tag > SIGMA || (arity != 2 && !(tag == BIND && arity == 1)))
      return NULL;
    if (arity == 2 && !(t->left = tree(r, &b, level, depth + 1))) return NULL;
    if (tag == APPLY) t->kind = TERM_APP;
    else {
      char *name = arena_alloc(r->a, 24);
      if (!name) return no_space(r);
      snprintf(name, 24, "%%bound%u", level);
      t->name = r->bound[level++] = name;
      t->kind = tag == BIND ? TERM_LAM : tag == ARROW ? TERM_PI : TERM_SIGMA;
    }
    if (!(t->right = tree(r, &b, level, depth + 1))) return NULL;
  }
  return b.n ? NULL : t;
}

static int decode(Reader *r, Decl *decl) {
  const Stored *o = r->rows + r->index;
  Bytes b = o->code, h, type, rest;
  if (b.n > SG_BLOB || o->links.n > 4 * SG_VISITS || o->line <= 0 || o->col <= 0
      || !take(&b, 2, &h) || h.p[0] != SG_FORMAT || h.p[1] > 1
      || !get_field(&b, &type)) return 0;
  r->links = o->links;
  r->work = 0;
  *decl = (Decl){.origin = ORIGIN_PROGRAM, .kind = DECL_DEF, .name = o->name,
                 .line = o->line, .col = o->col};
  if (h.p[1]) {
    decl->type = tree(r, &type, 0, 0);
    if (!decl->type || type.n) return 0;
  }
  decl->body = tree(r, &b, 0, 0);
  return decl->body && !r->links.n && get_field(&b, &rest) && get_field(&b, &rest) && !b.n;
}

/* Give the next check its own syntax and names. The private local
   binder alphabet cannot capture a user name after a rename. */
int restore(Arena *a, const Batch *old, Decl *items, Diag *d) {
  Stored *rows = arena_alloc(a, old->count * sizeof *rows);
  Reader r = {.a = a, .d = d, .rows = rows};
  if (!rows) return diag_fail(d, "OOM", NULL, "no space for previous members");
  for (r.index = 0; r.index < old->count; ++r.index) {
    const Object *o = old->items + r.index;
    const Decl *decl = o->decl;
    const char *name = arena_strndup(a, decl->name, strlen(decl->name));
    if (!name) return diag_fail(d, "OOM", decl->name, "no space for member name");
    rows[r.index] = (Stored){name, o->code, o->links, o->hash, decl->line, decl->col};
    if (!decode(&r, items + r.index))
      return diag_fail(d, "DB_RECORD", name, "cannot read previous syntax");
  }
  return 1;
}

Batch *checked_records(Arena *a, const Stored *rows, unsigned n, Diag *d) {
  DeclList list;
  Decl *items;
  Reader r = {.a = a, .d = d, .rows = rows};
  Batch *b;
  unsigned i;
  if (!n || n > SG_DEFS) {
    diag_fail(d, "DB_LIMIT", NULL, "snapshot size out of range");
    return NULL;
  }
  if (!front_load(a, "snapshot", "", 0, &list, d)) return NULL;
  items = arena_alloc(a, (list.count + n) * sizeof *items);
  if (!items) {
    diag_fail(d, "OOM", NULL, "no space for the snapshot");
    return NULL;
  }
  memcpy(items, list.items, list.count * sizeof *items);
  for (i = 0; i < n; ++i) {
    r.index = i;
    if (!identifier(a, rows[i].name, d) || !decode(&r, items + list.count + i)) {
      diag_fail(d, "DB_RECORD", rows[i].name, "bad tree, reference or field");
      return NULL;
    }
  }
  list.items = items;
  list.cap = list.count += n;
  b = checked_list(a, list, d);
  if (!b) return NULL;
  for (i = 0; i < n; ++i) {
    const Object *o = b->items + i;
    if (!digest_eq(o->hash, rows[i].hash) || !same_bytes(o->code, rows[i].code)
        || !same_bytes(o->links, rows[i].links)) {
      diag_fail(d, "DB_RECORD", rows[i].name, "hash or canonical bytes differ");
      return NULL;
    }
  }
  return b;
}
