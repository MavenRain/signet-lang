#include "kernel/base.h"
#include "kernel/block.h"
#include "base/field.h"

static const Code field_code = {.tag = SET_FIELD, .size = GOLD_P};
/* Successful residues occupy their own ranks. Two disjoint ranks
   represent BadInput and ZeroDivisor. Neither carries a field value. */
static const Code field_reply = {.tag = SET_FIELD_REPLY, .size = GOLD_P + 2};

const Code *base_code(const Term *t) {
  if (named(t, "Goldilocks")) return &field_code;
  if (named(t, "FieldReply")) return &field_reply;
  if (named(t, "PathReply")) return &path_reply;
#if T1_ENABLED
  if (named(t, "Target")) return &target_code;
#endif
  return NULL;
}

int base_name(const char *name) {
  static const char *const words[] = {
    "Goldilocks", "FieldReply", "field", "fieldWord", "fieldStatus", "fieldValue",
    "fAdd", "fSub", "fMul", "fInv", "encodeF", "decodeF"
  };
  unsigned i;
  for (i = 0; i < sizeof words / sizeof *words; ++i)
    if (!strcmp(name, words[i])) return 1;
  return byte_name(name) || hash_name(name) || merkle_name(name)
#if PROTOCOL_ENABLED
    || protocol_name(name)
#endif
#if T1_ENABLED
    || manifest_name(name)
#endif
    ;
}

static const Cube *result(Kernel *k, GoldReply r) {
  return scalar(k, &field_reply, r.code == REPLY_OK ? r.value : GOLD_P + (r.code == ZERO_DIVISOR));
}

const Cube *base_term(Kernel *k, const Term *t) {
  const Term *a[2];
  const Term *h = head(t);
  const Cube *x, *y;
  uint64_t u, v;
  if (byte_name(h->name)) return byte_term(k, t);
  if (hash_name(h->name)) return hash_term(k, t);
  if (merkle_name(h->name)) return merkle_term(k, t);
#if T1_ENABLED
  if (manifest_name(h->name)) return manifest_term(k, t);
#endif
#if PROTOCOL_ENABLED
  if (protocol_name(h->name)) return protocol_term(k, t);
#endif
  if (args(t, "encodeF", 1, a)) {
    uint8_t buf[8];
    x = at_code(k, &field_code, a[0]);
    if (!x) return NULL;
    gold_encode(buf, x->data->points[0].value);
    return block(k, bytes_shape(8), REPLY_OK, buf, 8);
  }
  if (args(t, "decodeF", 1, a)) {
    Block b;
    if (!read_block(k, a[0], B_BYTES, &b)) return NULL;
    return result(k, gold_decode(b.data, b.n));
  }
  if (args(t, "field", 1, a)) {
    x = at_code(k, &nat_code, a[0]);
    if (!x) return NULL;
    if (x->data->points[0].value >= GOLD_P) {
      KFAIL(k, "FIELD_RANGE", "field expects a residue less than p");
      return NULL;
    }
    return scalar(k, &field_code, x->data->points[0].value);
  }
  if (args(t, "fAdd", 2, a) || args(t, "fSub", 2, a) || args(t, "fMul", 2, a)) {
    x = at_code(k, &field_code, a[0]);
    if (!x) return NULL;
    y = at_code(k, &field_code, a[1]);
    if (!y || !charge(k, named(h, "fMul") ? 32 : 4)) return NULL;
    u = x->data->points[0].value;
    v = y->data->points[0].value;
    return scalar(k, &field_code, named(h, "fMul") ? gold_mul(u,v) :
                  named(h, "fSub") ? gold_sub(u,v) : gold_add(u,v));
  }
  if (args(t, "fInv", 1, a) || args(t, "fieldWord", 1, a)) {
    x = at_code(k, &field_code, a[0]);
    if (!x) return NULL;
    u = x->data->points[0].value;
    if (named(h, "fieldWord")) return scalar(k, &nat_code, u);
    return charge(k, 64 * 68) ? result(k, gold_inv(u)) : NULL;
  }
  if (args(t, "fieldStatus", 1, a) || args(t, "fieldValue", 1, a)) {
    x = at_code(k, &field_reply, a[0]);
    if (!x) return NULL;
    u = x->data->points[0].value;
    if (named(h, "fieldStatus"))
      return scalar(k, &reply_code, u < GOLD_P ? REPLY_OK : u == GOLD_P ? BAD_INPUT : ZERO_DIVISOR);
    if (u < GOLD_P) return scalar(k, &field_code, u);
    KFAIL(k, "BASE_REFUSAL", "a refused operation has no field value");
    return NULL;
  }
  KFAIL(k, "BASE_FORM", "give a complete base operation at %d:%d", t->line, t->col);
  return NULL;
}
