#ifndef SIGNET_INTERNAL_H
#define SIGNET_INTERNAL_H

#include "kernel/kernel.h"
#include <string.h>

/* Two bits per level. Older levels keep their indices under weakening. */
#define DIM_MAX 32
#define DNF_MAX 256
#define KERNEL_WORK UINT64_C(16000000)
#define PROTOCOL_WORK UINT64_C(40000000)

typedef struct Static Static;
typedef struct Local {
  const struct Local *prev;
  const char *name;
  const struct Code *sort;
  unsigned rank;
} Local;

typedef struct Kernel {
  Machine *m;
#ifdef SIGNET_EDITOR
  Static *checking;
#endif
  const Static *defs;
  const Local *locals;
  const struct Code *codes;
  unsigned depth;
  uint64_t work;
  unsigned axes;
  uint64_t fixed;
  unsigned slots, consumed;
  const char *names[DIM_MAX];
} Kernel;

int binder_ok(Kernel *k, const char *name);

#define KFAIL(k, code, ...) diag_fail((k)->m->diag, code, (k)->m->def, __VA_ARGS__)

void *kalloc(Kernel *k, size_t bytes);
int charge(Kernel *k, uint64_t work);
int named(const Term *t, const char *name);
const Term *head(const Term *t);
int args(const Term *t, const char *name, unsigned n, const Term **a);

/* A conjunction is a set of generator bits. A DNF is its minimal terms. */
typedef struct {
  unsigned count;
  const uint64_t *terms;
} Dnf;

typedef struct {
  Dnf pos, neg;
} Dim;

typedef struct Cube Cube;
typedef enum {
  STATIC_LAW, STATIC_DIM, STATIC_FACE, STATIC_CUBE, STATIC_DESCENT, STATIC_PRESENTATION,
  STATIC_SIGNATURE, STATIC_ALGEBRA, STATIC_HISTORY, STATIC_STATE, STATIC_REPLY, STATIC_TICKET
} StaticKind;

struct Static {
#ifdef SIGNET_EDITOR
  struct Judgment *judgments;
#endif
  const Decl *decl;
  const Static *prev;
  StaticKind kind;
  unsigned arity;
  Dim dim;
  Dnf face;
  const Cube *cube;
  const struct Instance *instances;
  const struct Descent *descent;
  const struct Presentation *presentation;
  const struct Signature *signature;
  const struct Algebra *algebra;
  const struct History *history;
  const struct WordReply *reply;
  unsigned slot;
};

#ifdef SIGNET_EDITOR
/* Keep only successful judgments, in a private checker arena. */
enum { J_DIM = 1, J_FACE, J_FORM, J_CUBE };
int record_judgment(Kernel *k, const Term *t, unsigned kind, const void *value);
#endif

Dim endpoint(int one);
int substitute(Kernel *k, Dim src, unsigned n, const Dim *images, Dim *out);
const Static *lookup(Kernel *k, const Term *t);
int computed_set(Kernel *k, const Term *t);
int images_of(Kernel *k, const Term *t, const Static *s, Dim **out);
int same_dim(Dim d, Dim e);
int combine(Kernel *k, Dnf p, Dnf q, int meet, Dnf *out);
int lattice(Kernel *k, Dim d, Dim e, int meet, Dim *out);
int axis(Kernel *k, unsigned i, Dim *out);
int read_dim(Kernel *k, const Term *t, Dim *out);
int subst_dnf(Kernel *k, Dnf src, unsigned n, const Dim *images, Dnf *out);
int same_dnf(Dnf p, Dnf q);
int consistent(uint64_t mask);
int face_op(Kernel *k, Dnf a, Dnf b, int bothFaces, Dnf *out);
int pull_face(Kernel *k, Dnf src, unsigned n, const Dim *images, Dnf *out);
int read_face(Kernel *k, const Term *t, Dnf *out);
int holds(Dnf face, uint64_t mask);
int entails(Kernel *k, Dnf premise, Dnf result);
int agree_dim(Kernel *k, Dnf face, Dim d, Dim e);

typedef struct Side Side;
struct Side {
  Dnf face;
  const Term *type;
  const Term *term;
  Side *next;
};

typedef struct {
  Dnf cover;
  Side *sides;
  unsigned count;
} System;

int read_system(Kernel *k, const Term *term, System *out);
int check_system(Kernel *k, Dnf cover, const Term *body);

#endif
