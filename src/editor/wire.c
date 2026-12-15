#include "editor/wire.h"

int same_bytes(Bytes a, Bytes b) {
  return a.n == b.n && (!a.n || !memcmp(a.p, b.p, a.n));
}

void put(Writer *w, const void *src, unsigned n) {
  if (w->d->set || !n) return;
  if (n > SG_BLOB - w->n) {
    diag_fail(w->d, "DB_SIZE", w->name, "record exceeds the byte limit");
    return;
  }
  if (w->n + n > w->cap) {
    unsigned cap = w->cap ? w->cap : 128;
    unsigned char *data;
    while (cap < w->n + n) cap *= 2;
    data = w->a ? arena_alloc(w->a, cap) : NULL;
    if (!data) {
      diag_fail(w->d, "OOM", w->name, "no space for the record");
      return;
    }
    if (w->n) memcpy(data, w->data, w->n);
    w->data = data;
    w->cap = cap;
  }
  memcpy(w->data + w->n, src, n);
  w->n += n;
}

void byte(Writer *w, unsigned x) {
  unsigned char b = (unsigned char)x;
  if (x > 255) diag_fail(w->d, "DB_TAG", w->name, "tag out of range");
  put(w, &b, 1);
}

static void be32(unsigned char *p, uint32_t x) {
  p[0] = (unsigned char)(x >> 24);
  p[1] = (unsigned char)(x >> 16);
  p[2] = (unsigned char)(x >> 8);
  p[3] = (unsigned char)x;
}

void u32(Writer *w, uint32_t x) {
  unsigned char b[4];
  be32(b, x);
  put(w, b, 4);
}

void u64(Writer *w, uint64_t x) {
  u32(w, (uint32_t)(x >> 32));
  u32(w, (uint32_t)x);
}

void field(Writer *w, Bytes b) {
  u32(w, b.n);
  put(w, b.p, b.n);
}

void finish_field(Writer *w, unsigned start) {
  if (!w->d->set) be32(w->data + start, w->n - start - 4);
}

Bytes written(const Writer *w) {
  return (Bytes){w->data, w->n};
}
