#ifndef SIGNET_WIRE_H
#define SIGNET_WIRE_H

#include "editor/checked.h"
#include <string.h>

enum { LOCAL = 1, SYMBOL, NUMBER, LEVEL, APPLY, BIND, ARROW, SIGMA, GLOBAL };

typedef struct {
  Arena *a;
  Diag *d;
  const char *name;
  unsigned char *data;
  unsigned n, cap;
} Writer;

void put(Writer *w, const void *src, unsigned n);
void byte(Writer *w, unsigned x);
void u32(Writer *w, uint32_t x);
void u64(Writer *w, uint64_t x);
void field(Writer *w, Bytes b);
void finish_field(Writer *w, unsigned start);
Bytes written(const Writer *w);
int kernel_record(Batch *b, unsigned i, Writer *inferred, Writer *normal);
int kernel_signature(Batch *b, const Term *type, Writer *w);
struct CType;
int scalar_sort(const struct CType *type, Writer *w);
const Term *parse_query_type(Arena *a, const char *text, size_t n, Diag *d);
const Core *scalar_query(Machine *m, const Term *type);

#endif
