/* Syntax only. Keep names, levels, binder annotations and argument order.
   Build a list of tokens before choosing spaces and line breaks. Joining
   lists takes constant time, even for a long left spine. */
#include "front/format.h"
#include <inttypes.h>
#include <string.h>

typedef struct Part Part;
struct Part {
  const char *text;
  size_t len;
  Part *next;
  int declaration;
};

typedef struct {
  Part *first, *last;
} Doc;

typedef struct {
  Arena *arena;
  Diag *diag;
  const char *name;
} Printer;

static void join(Doc *dst, Doc src) {
  if (!src.first) return;
  if (dst->last) dst->last->next = src.first;
  else dst->first = src.first;
  dst->last = src.last;
}

static void oom(Printer *p) {
  diag_fail(p->diag, "OOM", p->name, "no space for formatted source");
}

static void put(Printer *p, Doc *d, const char *text) {
  Part *part;
  if (p->diag->set) return;
  part = arena_alloc(p->arena, sizeof *part);
  if (!part || !text) {
    oom(p);
    return;
  }
  part->text = text;
  part->len = strlen(text);
  join(d, (Doc){part, part});
}

static int equal(Doc a, Doc b) {
  Part *x = a.first, *y = b.first;
  while (x && y) {
    if (x->len != y->len || memcmp(x->text, y->text, x->len)) return 0;
    x = x->next;
    y = y->next;
  }
  return !x && !y;
}

typedef enum { TERM, APPLICATION, ATOM } Position;

static void term(Printer *p, Doc *d, const Term *t, Position position);

/* The parser expands a group into adjacent binders sharing one type.
   Print that type once. Also merge equal annotations from distinct groups
   by comparing their complete canonical token sequences, before layout. */
typedef struct {
  const Term *previous;
  Doc names, type;
} Group;

static void finish(Printer *p, Doc *d, Group *g, const char *op) {
  if (!g->names.first) return;
  if (g->type.first) put(p, d, "(");
  join(d, g->names);
  if (g->type.first) {
    put(p, d, ":");
    join(d, g->type);
    put(p, d, ")");
  }
  if (op) put(p, d, op);
  *g = (Group){0};
}

static void binder(Printer *p, Doc *d, Group *g, const char *name,
                   const Term *type, const char *op) {
  if (g->previous != type) {
    Doc annotation = {0};
    if (type) term(p, &annotation, type, TERM);
    if (!equal(g->type, annotation)) {
      finish(p, d, g, op);
      g->type = annotation;
    }
    g->previous = type;
  }
  put(p, &g->names, name);
}

static const Term *binders(Printer *p, Doc *d, const Term *t) {
  TermKind kind = t->kind;
  const char *op = kind == TERM_LAM ? NULL : kind == TERM_PI ? "->" : "*";
  Group group = {0};
  if (kind == TERM_LAM) put(p, d, "fun");
  do {
    binder(p, d, &group, t->name, t->left, op);
    t = t->right;
  } while (!p->diag->set && t->kind == kind && t->name);
  finish(p, d, &group, op);
  if (kind == TERM_LAM) put(p, d, "=>");
  return t;
}

static void application(Printer *p, Doc *d, const Term *t) {
  Doc args = {0};
  while (t->kind == TERM_APP && !p->diag->set) {
    Doc arg = {0};
    term(p, &arg, t->right, ATOM);
    join(&arg, args);
    args = arg;
    t = t->left;
  }
  if (p->diag->set) return;
  term(p, d, t, ATOM);
  join(d, args);
}

static void term(Printer *p, Doc *d, const Term *t, Position position) {
  int paren = (t->kind == TERM_APP && position == ATOM) ||
    ((t->kind == TERM_PI || t->kind == TERM_SIGMA || t->kind == TERM_LAM) && position != TERM);
  if (paren) put(p, d, "(");
  while (!p->diag->set) {
    switch (t->kind) {
      case TERM_VAR: put(p, d, t->name); break;
      case TERM_NAT:
      case TERM_UNIV: {
        char number[21];
        if (t->kind == TERM_UNIV) put(p, d, "Type");
        snprintf(number, sizeof number, "%" PRIu64, t->nat);
        put(p, d, arena_strndup(p->arena, number, strlen(number)));
        break;
      }
      case TERM_APP: application(p, d, t); break;
      case TERM_PI:
      case TERM_SIGMA:
      case TERM_LAM:
        if (t->name) t = binders(p, d, t);
        else {
          term(p, d, t->left, APPLICATION);
          put(p, d, "->");
          t = t->right;
        }
        continue;
    }
    break;
  }
  if (paren) put(p, d, ")");
}

static void fields(Printer *p, Doc *d, const Field *f, size_t n) {
  Group group = {0};
  size_t i;
  for (i = 0; i < n && !p->diag->set; ++i)
    binder(p, d, &group, f[i].name, f[i].type, NULL);
  finish(p, d, &group, NULL);
}

static void declaration(Printer *p, Doc *d, const Decl *x) {
  size_t i;
  p->name = x->name;
  switch (x->kind) {
    case DECL_DEF:
    case DECL_AXIOM:
      put(p, d, x->kind == DECL_DEF ? "def" : "axiom");
      if (x->is_rec) put(p, d, "rec");
      put(p, d, x->name);
      if (x->type) {
        put(p, d, ":");
        term(p, d, x->type, TERM);
      }
      if (x->body) {
        put(p, d, ":=");
        term(p, d, x->body, TERM);
      }
      break;
    case DECL_FAMILY:
      put(p, d, "family");
      put(p, d, x->name);
      fields(p, d, x->params, x->param_count);
      put(p, d, ":=");
      for (i = 0; i < x->ctor_count && !p->diag->set; ++i) {
        const Ctor *c = x->ctors + i;
        if (i) put(p, d, "|");
        put(p, d, c->name);
        fields(p, d, c->fields, c->field_count);
      }
      break;
  }
  if (d->first) d->first->declaration = 1;
}

static int word(const Part *p) {
  unsigned char c = (unsigned char)p->text[0];
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
         (c >= 'A' && c <= 'Z') || c == '_';
}

static int space(const Part *a, const Part *b) {
  return a->text[0] != '(' && b->text[0] != ')';
}

#define WIDTH 96u

/* Look ahead at most WIDTH bytes. After := try the entire body.
   Else keep an argument, its closing parentheses and a following
   binder or definition operator together when possible. */
static int fits(const Part *p, size_t col, int body) {
  unsigned depth = 0;
  for (; p && !p->declaration; p = p->next) {
    col += p->len;
    if (col > WIDTH) return 0;
    if (p->text[0] == '(') ++depth;
    if (p->text[0] == ')' && depth) --depth;
    if (p->next && space(p, p->next)) {
      if (!body && !depth && (word(p->next) || p->next->text[0] == '(')) break;
      ++col;
    }
  }
  return 1;
}

/* Measure before allocating the exact result. At the source size boundary
   retain only lexical separators. Both layouts depend solely on the tree. */
static size_t layout(Doc doc, int compact, char *buf) {
  const Part *prev = NULL, *p;
  size_t n = 0, col = 0, depth = 0;
  for (p = doc.first; p; prev = p, p = p->next) {
    if (prev && !compact && p->declaration) {
      if (buf) memcpy(buf+n, "\n\n", 2);
      n += 2;
      col = 0;
    } else if (prev && (compact ? word(prev) && word(p) : space(prev, p))) {
      if (!compact && !fits(p, col+1, !strcmp(prev->text, ":="))) {
        col = depth < 3 ? 2 + depth * 2 : 8;
        if (buf) memcpy(buf+n, "\n        ", 1+col);
        n += 1+col;
      } else {
        if (buf) buf[n] = ' ';
        ++n;
        ++col;
      }
    }
    if (p->text[0] == '(') ++depth;
    if (p->text[0] == ')') --depth;
    if (buf) memcpy(buf+n, p->text, p->len);
    n += p->len;
    col += p->len;
  }
  if (n && !compact) {
    if (buf) buf[n] = '\n';
    ++n;
  }
  return n;
}

int format_program(Arena *a, const DeclList *list, Formatted *out, Diag *d) {
  Printer p = {a, d, NULL};
  Doc doc = {0};
  size_t i, n;
  int compact;
  char *buf;
  *out = (Formatted){0};
  for (i = 0; i < list->count; ++i) {
    Doc next = {0};
    if (list->items[i].origin != ORIGIN_PROGRAM) continue;
    declaration(&p, &next, list->items + i);
    if (d->set) return 0;
    join(&doc, next);
  }
  n = layout(doc, 0, NULL);
  compact = n > SOURCE_MAX_BYTES;
  if (compact) n = layout(doc, 1, NULL);
  if (n > SOURCE_MAX_BYTES)
    return diag_fail(d, "IO_SIZE", NULL, "formatted source exceeds the input limit");
  buf = arena_alloc(a, n+1);
  if (!buf) return diag_fail(d, "OOM", NULL, "no space for formatted source");
  layout(doc, compact, buf);
  buf[n] = 0;
  *out = (Formatted){buf, n};
  return 1;
}

int format_source(Arena *a, const char *source, const char *text, size_t n,
                  Formatted *out, Diag *d) {
  DeclList list;
  *out = (Formatted){0};
  if (n > SOURCE_MAX_BYTES)
    return diag_fail(d, "IO_SIZE", NULL, "source exceeds the input limit");
  return parse_for_format(a, source, text, n, &list, d) && format_program(a, &list, out, d);
}
