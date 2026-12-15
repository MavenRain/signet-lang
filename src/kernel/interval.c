#include "kernel/internal.h"

static const uint64_t empty = 0;
static const Dnf bottom = {0, NULL}, top = {1, &empty};

Dim endpoint(int one) {
  return one ? (Dim){top, bottom} : (Dim){bottom, top};
}

int same_dnf(Dnf p, Dnf q) {
  return p.count == q.count &&
    (!p.count || !memcmp(p.terms, q.terms, sizeof *p.terms * p.count));
}

int same_dim(Dim d, Dim e) {
  return same_dnf(d.pos, e.pos) && same_dnf(d.neg, e.neg);
}

/* Store an antichain in increasing mask order. A subset absorbs every
   larger clause that contains it. The caller owns the scratch buffer. */
static int insert(Kernel *k, uint64_t *buf, unsigned *n, uint64_t mask) {
  unsigned i, j = 0;
  if (!charge(k, 1 + *n)) return 0;
  for (i = 0; i < *n; ++i)
    if ((mask & buf[i]) == buf[i]) return 1;
  for (i = 0; i < *n; ++i)
    if ((mask & buf[i]) != mask) buf[j++] = buf[i];
  if (j == DNF_MAX) return KFAIL(k, "DIM_LIMIT", "more than %u clauses", DNF_MAX);
  *n = j + 1;
  while (j && buf[j - 1] > mask) {
    buf[j] = buf[j - 1];
    --j;
  }
  buf[j] = mask;
  return 1;
}

int combine(Kernel *k, Dnf p, Dnf q, int meet, Dnf *out) {
  uint64_t buf[DNF_MAX], *data;
  unsigned i, j, n = 0;
  if (meet) {
    for (i = 0; i < p.count; ++i)
      for (j = 0; j < q.count; ++j)
        if (!insert(k, buf, &n, p.terms[i] | q.terms[j])) return 0;
  } else {
    for (i = 0; i < p.count; ++i)
      if (!insert(k, buf, &n, p.terms[i])) return 0;
    for (i = 0; i < q.count; ++i)
      if (!insert(k, buf, &n, q.terms[i])) return 0;
  }
  if (!n) {
    *out = bottom;
    return 1;
  }
  data = kalloc(k, sizeof *data * n);
  if (!data) return 0;
  memcpy(data, buf, sizeof *data * n);
  *out = (Dnf){n, data};
  return 1;
}

int lattice(Kernel *k, Dim d, Dim e, int meet, Dim *out) {
  return combine(k, d.pos, e.pos, meet, &out->pos)
      && combine(k, d.neg, e.neg, !meet, &out->neg);
}

/* Map each generator to one component of a complete image. In particular
   no generator inside that image is a new substitution site. */
int subst_dnf(Kernel *k, Dnf src, unsigned n, const Dim *images, Dnf *out) {
  Dnf sum = bottom;
  unsigned i;
  for (i = 0; i < src.count; ++i) {
    unsigned bit;
    uint64_t mask = src.terms[i];
    Dnf product = top;
    for (bit = 0; mask; ++bit, mask >>= 1) {
      const Dim *d;
      if (!(mask & 1)) continue;
      if (bit / 2 >= n) return KFAIL(k, "DIM_SCOPE", "missing dimension image");
      d = &images[bit / 2];
      if (!combine(k, product, (bit & 1) ? d->neg : d->pos, 1, &product)) return 0;
    }
    if (!combine(k, sum, product, 0, &sum)) return 0;
  }
  *out = sum;
  return 1;
}

int substitute(Kernel *k, Dim src, unsigned n, const Dim *images, Dim *out) {
  Dim res;
  if (!subst_dnf(k, src.pos, n, images, &res.pos) ||
      !subst_dnf(k, src.neg, n, images, &res.neg)) return 0;
  *out = res;
  return 1;
}

int axis(Kernel *k, unsigned i, Dim *out) {
  uint64_t *g;
  if (i >= k->axes || i >= DIM_MAX) return KFAIL(k, "DIM_SCOPE", "free dimension");
  g = kalloc(k, 2 * sizeof *g);
  if (!g) return 0;
  g[0] = UINT64_C(1) << (2 * i);
  g[1] = g[0] << 1;
  out->pos = (Dnf){1, g};
  out->neg = (Dnf){1, g + 1};
  return 1;
}

static int dimension(Kernel *k, const Term *t, Dim *out) {
  const Term *a[2];
  const Static *s;
  Dim *images;
  unsigned i;
  if (!charge(k, 1)) return 0;
  for (i = k->axes; i > 0; --i) {
    if (k->names[i - 1] && named(t, k->names[i - 1])) {
      uint64_t fixed = k->fixed >> (2 * (i - 1));
      if (!(fixed & 3)) return axis(k, i - 1, out);
      *out = endpoint(fixed & 1);
      return 1;
    }
  }
  if (named(t, "i0") || named(t, "i1")) {
    *out = endpoint(named(t, "i1"));
    return 1;
  }
  if (args(t, "rev", 1, a)) {
    Dim d;
    if (!read_dim(k, a[0], &d)) return 0;
    out->pos = d.neg;
    out->neg = d.pos;
    return 1;
  }
  if (args(t, "meet", 2, a) || args(t, "join", 2, a)) {
    Dim d, e;
    return read_dim(k, a[0], &d) && read_dim(k, a[1], &e)
      && lattice(k, d, e, named(head(t), "meet"), out);
  }
  s = lookup(k, head(t));
  if (s && s->kind == STATIC_DIM)
    return images_of(k, t, s, &images) && substitute(k, s->dim, s->arity, images, out);
  return KFAIL(k, "DIM_SCOPE", "expected a dimension in scope at %d:%d", t->line, t->col);
}

int read_dim(Kernel *k, const Term *t, Dim *out) {
  int ok;
  if (k->depth >= 256) return KFAIL(k, "DIM_LIMIT", "dimension nesting exceeds 256");
  ++k->depth;
  ok = dimension(k, t, out);
  --k->depth;
#ifdef SIGNET_EDITOR
  if (ok) return record_judgment(k, t, J_DIM, out);
#endif
  return ok;
}
