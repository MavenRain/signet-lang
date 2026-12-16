#include "kernel/block.h"
#include "base/merkle.h"
#include "protocol/state.h"

int byte_name(const char *name) {
  static const char *const names[] = {
    "Bytes", "bytes", "byteCount", "joinBytes", "byteAt"
  };
  unsigned i;
  for (i = 0; i < sizeof names / sizeof *names; ++i)
    if (!strcmp(name, names[i])) return 1;
  return 0;
}

static unsigned simple(const Term *t) {
  if (named(t, "Digest")) return B_DIGEST;
  if (named(t, "DigestReply")) return B_DIGEST_REPLY;
  if (named(t, "Message")) return B_MESSAGE;
  if (named(t, "Opening")) return B_OPENING;
  if (named(t, "Commitment")) return B_COMMITMENT;
  if (named(t, "KeyWitness")) return B_KEY;
  if (T1_ENABLED && named(t, "Manifest")) return B_MANIFEST;
  return PROTOCOL_ENABLED ? protocol_kind(t) : 0;
}

int block_form(const Term *t) {
  const Term *h = head(t);
  return named(h, "Bytes") || simple(t) || named(h, "DigestVec")
    || named(h, "MerklePath") || named(h, "Root");
}

static const CType *fixed(Kernel *k, unsigned shape) {
  CType *ty = kalloc(k, sizeof *ty);
  if (!ty) return NULL;
  ty->tag = C_BLOCK;
  ty->shape = shape;
  return ty;
}

const CType *block_type(Kernel *k, const Term *t) {
  const Term *a[1];
  unsigned kind = simple(t);
  if (kind) return fixed(k, simple_shape(kind));
  if (!named(head(t), "Bytes")) {
    unsigned shape = merkle_shape(k,t);
    return shape ? fixed(k, shape) : NULL;
  }
  if (args(t, "Bytes", 1, a) && a[0]->kind == TERM_NAT && a[0]->nat <= BYTE_LIMIT)
    return fixed(k, bytes_shape((unsigned)a[0]->nat));
  KFAIL(k, "BASE_BOUND", "give a byte bound from 0 to %u", BYTE_LIMIT);
  return NULL;
}

/* Split at the middle down to words. The length fixes the tree and
   the number of octets in every word. No pointer enters equality. */
static int pack(Kernel *k, const uint8_t *data, unsigned n, Point *out) {
  unsigned i;
  Point *p;
  if (n <= 8) {
    uint64_t x = 0;
    for (i = 0; i < n; ++i) x = (x << 8) | data[i];
    *out = word(x);
    return 1;
  }
  p = kalloc(k, 2 * sizeof *p);
  if (!p) return 0;
  *out = (Point){.parts = p};
  return pack(k, data, n/2, p) && pack(k, data+n/2, n-n/2, p+1);
}

static int unpack(Point p, uint8_t *data, unsigned n) {
  unsigned i;
  if (n <= 8) {
    if (p.parts || (n < 8 && (p.value >> (8*n)))) return 0;
    for (i = 0; i < n; ++i) data[n-1-i] = (uint8_t)(p.value >> (8*i));
    return 1;
  }
  return !p.value && p.parts && unpack(p.parts[0], data, n/2)
    && unpack(p.parts[1], data+n/2, n-n/2);
}

/* Check the complete representation before an index can select a word.
   The same rule checks a value after conversion and projection. */
static unsigned storage_limit(unsigned kind) {
  if (PROTOCOL_ENABLED && kind == B_STEP) return S5_LEDGER_MAX+16;
  if (PROTOCOL_ENABLED && kind == B_LEDGER) return S5_LEDGER_MAX;
  return BYTE_LIMIT;
}

static int valid(Kernel *k, unsigned shape, ReplyCode code, const uint8_t *data, unsigned n) {
  unsigned kind = block_kind(shape), grade = block_grade(shape), i;
  S4Tree t = {(shape >> 3) & 31u,grade,shape & 7u};
  if (n > storage_limit(kind) || (n && !data)) return 0;
  if (code != REPLY_OK)
    return code == BAD_INPUT && shape == simple_shape(B_DIGEST_REPLY) && !n;
  switch (kind) {
    case B_BYTES:
      return grade <= BYTE_LIMIT && n <= grade && shape == bytes_shape(grade);
    case B_VECTOR:
      if (grade > S4_LEAVES || n != 32*grade || shape != block_shape(kind,grade,0,0)) return 0;
      for (i = 0; i < grade; ++i)
        if (!s4_canonical((Slice){data+32*i,32})) return 0;
      return 1;
    case B_PATH:
      return s4_path_for(t,(Slice){data,n});
    case B_ROOT:
      return s4_context(t) && s4_canonical((Slice){data,n});
    case B_OPENING:
      return shape == simple_shape(kind) && n == 64 && s4_canonical((Slice){data,32});
    case B_KEY:
      return shape == simple_shape(kind) && n == 32;
    case B_MESSAGE: case B_DIGEST: case B_DIGEST_REPLY: case B_COMMITMENT:
      return shape == simple_shape(kind) && s4_canonical((Slice){data,n});
    default:
#if T1_ENABLED
      if (kind == B_MANIFEST && shape == simple_shape(B_MANIFEST))
        return manifest_valid(k, (Slice){data, n});
#endif
      return PROTOCOL_ENABLED && shape == simple_shape(kind)
        && protocol_valid(k,kind,(Slice){data,n});
  }
}

const Cube *block(Kernel *k, unsigned shape, ReplyCode code, const uint8_t *data, unsigned n) {
  Point *pair;
  if (!valid(k,shape, code, data, n)) {
    KFAIL(k, "BASE_BOUND", "invalid bounded result");
    return NULL;
  }
  if (!charge(k, 2*n + 2)) return NULL;
  pair = kalloc(k, 2 * sizeof *pair);
  if (!pair || !pack(k, data, n, pair+1)) return NULL;
  pair[0] = word(code);
  return cube(k, fixed(k, shape), constant(k, (Point){.value = n, .parts = pair}));
}

int read_block(Kernel *k, const Term *t, unsigned kind, Block *out) {
  const Cube *v = check_cube(k, t, NULL);
  const Point *p;
  if (!v) return 0;
  if (v->type->tag != C_BLOCK || (kind && block_kind(v->type->shape) != kind))
    return KFAIL(k, "CUBE_TYPE", "wrong bounded type at %d:%d", t->line, t->col);
  p = v->data->points;
  if (!p->parts || p->value > storage_limit(block_kind(v->type->shape))
      || p->parts[0].parts || p->parts[0].value >= REPLY_COUNT)
    return KFAIL(k, "CUBE_TYPE", "invalid bounded observation");
  if (!charge(k, 2*p->value + 2)) return 0;
  out->shape = v->type->shape;
  out->code = (ReplyCode)p->parts[0].value;
  out->n = (unsigned)p->value;
  out->data = kalloc(k, out->n ? out->n : 1);
  if (!out->data) return 0;
  if (!unpack(p->parts[1], out->data, out->n)
      || !valid(k,out->shape, out->code, out->data, out->n))
    return KFAIL(k, "CUBE_TYPE", "invalid word tree");
  return 1;
}

static int octets_items(Kernel *k, const Term *t, unsigned *count, const Term ***out) {
  const Term *h = t;
  unsigned i = 0;
  while (h->kind == TERM_APP) {
    if (++i > BYTE_LIMIT)
      return KFAIL(k, "BASE_BOUND", "byte sequence exceeds %u octets", BYTE_LIMIT);
    h = h->left;
  }
  if (!named(h, "octets"))
    return KFAIL(k, "TABLE_FORM", "expected octets at %d:%d", h->line, h->col);
  if (!charge(k, i + 1)) return 0;
  *count = i;
  *out = kalloc(k, (i + 1) * sizeof **out);
  if (!*out) return 0;
  while (i) {
    (*out)[--i] = t->right;
    t = t->left;
  }
  return 1;
}

const Cube *byte_term(Kernel *k, const Term *t) {
  const Term *a[2], **xs;
  Block b, c;
  uint8_t *data;
  unsigned i, n;
  if (args(t, "bytes", 2, a)) {
    if (!octets_items(k, a[1], &n, &xs)) return NULL;
    if (a[0]->kind != TERM_NAT || a[0]->nat > BYTE_LIMIT || n > a[0]->nat) {
      KFAIL(k, "BASE_BOUND", "byte sequence exceeds its bound");
      return NULL;
    }
    data = kalloc(k, n+1);
    if (!data) return NULL;
    for (i = 0; i < n; ++i) {
      if (xs[i]->kind != TERM_NAT || xs[i]->nat > 255) {
        KFAIL(k, "SAFETY_BYTE", "expected a byte at position %u", i);
        return NULL;
      }
      data[i] = (uint8_t)xs[i]->nat;
    }
    return block(k, bytes_shape((unsigned)a[0]->nat), REPLY_OK, data, n);
  }
  if (args(t, "joinBytes", 2, a)) {
    if (!read_block(k, a[0], B_BYTES, &b) || !read_block(k, a[1], B_BYTES, &c)) return NULL;
    n = block_grade(b.shape) + block_grade(c.shape);
    if (n > BYTE_LIMIT || b.n + c.n > n) {
      KFAIL(k, "BASE_BOUND", "combined byte bound exceeds %u", BYTE_LIMIT);
      return NULL;
    }
    data = kalloc(k, n+1);
    if (!data) return NULL;
    memcpy(data, b.data, b.n);
    memcpy(data+b.n, c.data, c.n);
    return block(k, bytes_shape(n), REPLY_OK, data, b.n + c.n);
  }
  if (args(t, "byteCount", 1, a) || args(t, "byteAt", 2, a)) {
    const Cube *index;
    if (!read_block(k, a[0], B_BYTES, &b)) return NULL;
    if (named(head(t), "byteCount")) return scalar(k, &nat_code, b.n);
    index = at_code(k, index_code(k, b.n), a[1]);
    return index ? scalar(k, index_code(k, 256), b.data[rank_of(index)]) : NULL;
  }
  KFAIL(k, "BASE_FORM", "expected a complete byte operation");
  return NULL;
}
