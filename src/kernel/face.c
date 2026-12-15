#include "kernel/cube.h"

/* Even and odd bits constrain a name to i1 and i0, respectively.
   Only face formulas discard impossible conjunctions. */
int consistent(uint64_t mask) {
  return !(mask & (mask >> 1) & UINT64_C(0x5555555555555555));
}

int holds(Dnf face, uint64_t mask) {
  unsigned i;
  for (i = 0; i < face.count; ++i)
    if ((face.terms[i] & mask) == face.terms[i]) return 1;
  return 0;
}

int entails(Kernel *k, Dnf premise, Dnf result) {
  unsigned i;
  if (!charge(k, 1 + premise.count * result.count)) return 0;
  for (i = 0; i < premise.count; ++i)
    if (!holds(result, premise.terms[i])) return 0;
  return 1;
}

/* Retain free axes at their original levels. Restriction is idempotent. */
int agree_dim(Kernel *k, Dnf face, Dim d, Dim e) {
  unsigned i, j;
  Dim images[DIM_MAX], left, right;
  for (i = 0; i < face.count; ++i) {
    uint64_t mask = face.terms[i];
    for (j = 0; j < k->axes; ++j, mask >>= 2) {
      if (mask & 3) images[j] = endpoint(mask & 1);
      else if (!axis(k, j, &images[j])) return 0;
    }
    if (!substitute(k, d, k->axes, images, &left)
        || !substitute(k, e, k->axes, images, &right)
        || !same_dim(left, right)) return 0;
  }
  return 1;
}

static int prune(Kernel *k, Dnf p, Dnf *out) {
  unsigned i, n = 0;
  uint64_t *buf;
  for (i = 0; i < p.count; ++i)
    if (consistent(p.terms[i])) ++n;
  if (n == p.count) {
    *out = p;
    return 1;
  }
  if (!n) {
    *out = endpoint(0).pos;
    return 1;
  }
  buf = kalloc(k, n * sizeof *buf);
  if (!buf) return 0;
  n = 0;
  for (i = 0; i < p.count; ++i)
    if (consistent(p.terms[i])) buf[n++] = p.terms[i];
  *out = (Dnf){n, buf};
  return 1;
}

int face_op(Kernel *k, Dnf a, Dnf b, int bothFaces, Dnf *out) {
  Dnf p;
  return combine(k, a, b, bothFaces, &p) && prune(k, p, out);
}

int pull_face(Kernel *k, Dnf src, unsigned n, const Dim *images, Dnf *out) {
  Dnf p;
  return subst_dnf(k, src, n, images, &p) && prune(k, p, out);
}

static int face(Kernel *k, const Term *t, Dnf *out) {
  const Term *a[2];
  const Static *s;
  Dim d, *images;
  Dnf p, q;
  if (named(t, "fullFace") || named(t, "emptyFace")) {
    *out = endpoint(named(t, "fullFace")).pos;
    return 1;
  }
  if (args(t, "at0", 1, a) || args(t, "at1", 1, a))
    return read_dim(k, a[0], &d) && prune(k, named(head(t), "at1") ? d.pos : d.neg, out);
  if (args(t, "bothFaces", 2, a) || args(t, "eitherFace", 2, a))
    return read_face(k, a[0], &p) && read_face(k, a[1], &q)
      && face_op(k, p, q, named(head(t), "bothFaces"), out);
  s = lookup(k, head(t));
  if (s && s->kind == STATIC_FACE)
    return images_of(k, t, s, &images) && pull_face(k, s->face, s->arity, images, out);
  return KFAIL(k, "FACE_FORM", "expected an endpoint face at %d:%d", t->line, t->col);
}

int read_face(Kernel *k, const Term *t, Dnf *out) {
  int ok;
  if (!charge(k, 1)) return 0;
  if (k->depth >= 256) return KFAIL(k, "DIM_LIMIT", "face nesting exceeds 256");
  ++k->depth;
  ok = face(k, t, out);
  --k->depth;
#ifdef SIGNET_EDITOR
  if (ok) return record_judgment(k, t, J_FACE, out);
#endif
  return ok;
}

static int branches(Kernel *k, const Term *t, System *out, unsigned depth) {
  const Term *a[3];
  Side *s;
  if (!charge(k, 1)) return 0;
  if (depth > 64) return KFAIL(k, "SYSTEM_LIMIT", "system nesting exceeds 64");
  if (named(t, "voidSystem")) return 1;
  if (args(t, "system", 2, a))
    return branches(k, a[0], out, depth + 1) && branches(k, a[1], out, depth + 1);
  if (!args(t, "side", 3, a))
    return KFAIL(k, "SYSTEM_FORM", "expected side, system or voidSystem");
  if (out->count == 64) return KFAIL(k, "SYSTEM_LIMIT", "more than 64 sides");
  s = kalloc(k, sizeof *s);
  if (!s || !read_face(k, a[0], &s->face)
      || !face_op(k, out->cover, s->face, 0, &out->cover)) return 0;
  s->type = a[1];
  s->term = a[2];
  s->next = out->sides;
  out->sides = s;
  ++out->count;
  return 1;
}

int read_system(Kernel *k, const Term *term, System *out) {
  memset(out, 0, sizeof *out);
  return branches(k, term, out, 0);
}

typedef struct Piece {
  uint64_t mask;
  const Cube *section;
  const struct Piece *prev;
} Piece;

/* Check the actual restricted sections. Compare their pullbacks on
   every common refinement, even within a single disjunctive face. */
static int sections(Kernel *k, const Side *s, const Piece **all) {
  unsigned i;
  for (i = 0; i < (s->face.count ? s->face.count : 1); ++i) {
    uint64_t saved = k->fixed;
    uint64_t mask = s->face.count ? s->face.terms[i] : 0;
    const CType *ty;
    const Cube *v;
    const Piece *p;
    Piece *next;
    k->fixed = saved | mask;
    ty = read_type(k, s->type);
    v = ty ? check_cube(k, s->term, ty) : NULL;
    k->fixed = saved;
    if (!v) return 0;
    if (!s->face.count) return 1;
    for (p = *all; p; p = p->prev) {
      const Pull *both;
      const Cube *left, *right;
      if (!charge(k, 1)) return 0;
      if (!consistent(mask | p->mask)) continue;
      both = restrict_to(k, mask | p->mask);
      if (!both) return 0;
      left = pull_cube(k, v, both);
      right = pull_cube(k, p->section, both);
      if (!left || !right) return 0;
      if (!same_type(k, left->type, right->type))
        return KFAIL(k, "SYSTEM_TYPE", "types differ on overlap");
      if (!same_grid(k, left->data, right->data))
        return KFAIL(k, "SYSTEM_VALUE", "sections differ on overlap");
    }
    next = kalloc(k, sizeof *next);
    if (!next) return 0;
    *next = (Piece){mask, v, *all};
    *all = next;
  }
  return 1;
}

int check_system(Kernel *k, Dnf cover, const Term *body) {
  System sys;
  const Piece *pieces = NULL;
  const Side *a, *b;
  Dim dims[64];
  unsigned i, j;
  if (!read_system(k, body, &sys)) return 0;
  if (!same_dnf(cover, sys.cover))
    return KFAIL(k, "SYSTEM_FACE", "the branches do not have the given support");
  for (a = sys.sides, i = 0; a; a = a->next, ++i) {
    int dim = named(a->type, "I");
    if (dim) {
      if (!read_dim(k, a->term, &dims[i])) return 0;
    } else if (!sections(k, a, &pieces)) return 0;
    for (b = sys.sides, j = 0; b != a; b = b->next, ++j) {
      Dnf overlap;
      if (!dim && !named(b->type, "I")) continue;
      if (!face_op(k, a->face, b->face, 1, &overlap)) return 0;
      if (!overlap.count) continue;
      if (dim != named(b->type, "I")) return KFAIL(k, "SYSTEM_TYPE", "types differ on overlap");
      if (!agree_dim(k, overlap, dims[i], dims[j]))
        return KFAIL(k, "SYSTEM_VALUE", "values differ on overlap");
    }
  }
  return 1;
}
