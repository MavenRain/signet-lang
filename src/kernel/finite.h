#ifndef SIGNET_FINITE_H
#define SIGNET_FINITE_H

#include "kernel/cube.h"

#define GRADE_MAX 64u

/* A node records the domain at this assignment. Leaves keep the
   checked cube with its type and boundaries, including higher paths. */
typedef struct Instance {
  const Code *sort;
  struct Instance *cases;
  const Cube *result;
} Instance;

typedef struct Presentation {
  const Code *sort;
  unsigned bound;
} Presentation;

/* The constructors of the finite signature have no unchecked form. */
int finite_sort(Kernel *k, const Code *code);
const Code *admit_code(Kernel *k, Code code);
const Code *co_form(Kernel *k, const Term *t);
int co_representative(const Code *c, unsigned rank);
int co_term(const Term *h);
const Cube *cocell(Kernel *k, const Term *t, const CType *expected);
int table_representative(const Code *c, unsigned rank);
int finite_law(Kernel *k, const Term *type, const Term *body, Static *s);
const Cube *instantiate(Kernel *k, const Term *t, const Static *s);
int check_signature(Kernel *k, Static *s, const Term *body);
int check_algebra(Kernel *k, Static *s, const Term *sig, const Term *body);
int cell_witness(const Code *sort, unsigned rank);
const Code *cell_sort(Kernel *k, const Term *t);
const Cube *cell_term(Kernel *k, const Term *t);
int check_history(Kernel *k, Static *s, const Term *body);
int history_witness(const Code *sort, unsigned rank);
const Code *history_sort(Kernel *k, const Term *t);
int history_form(const Term *h);
const Cube *history_term(Kernel *k, const Term *t);
const Code *table_form(Kernel *k, const Term *t);
const Cube *table_term(Kernel *k, const Term *t, const CType *expected);
const Presentation *presentation(Kernel *k, const Term *t);
int finite_form(const Term *t);
const Code *form_code(Kernel *k, const Term *t);
const CType *product_type(Kernel *k, const Term *x, const Term *y);
const Cube *finite_term(Kernel *k, const Term *t, const CType *expected);
int word_head(const Machine *m, const Term *t);
const Code *word_sort(Machine *m, const Term *t);
const Cube *word_term(Kernel *k, const Term *t);
const Cube *at_code(Kernel *k, const Code *code, const Term *t);
const Code *value_code(Kernel *k, const Cube *v);
unsigned rank_of(const Cube *v);
int read_table(Kernel *k, const Term *t, unsigned size, const Code *dst, unsigned *out);
int observed_table(Kernel *k, const Term *t, const Code *src, const Code *dst, unsigned *out);
const Code *list_code(Kernel *k, const Code *base, uint64_t grade);
unsigned unpack_list(const Code *list, unsigned x, unsigned *out);
unsigned pack_list(const Code *list, unsigned n, const unsigned *xs);

#endif
