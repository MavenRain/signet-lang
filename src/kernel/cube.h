#ifndef SIGNET_CUBE_H
#define SIGNET_CUBE_H

#include "kernel/internal.h"

/* Each axis has a generic point and two endpoint restrictions. */
#define GRID_MAX 6561u
#define FINITE_MAX 256u
typedef enum {
  SET_NAT, SET_FLAG, SET_INDEX, SET_QUOT, SET_TRUNC, SET_PROD, SET_SUM, SET_OPTION,
  SET_LIST, SET_CO, SET_TABLE, SET_SECTION, SET_SIGMA, SET_CELL, SET_HIST, SET_REPLY,
  SET_FIELD, SET_FIELD_REPLY, SET_PATH_REPLY, SET_TARGET
} SetTag;
typedef struct Code Code;
struct Code {
  SetTag tag;
  uint64_t size; /* Nat has 2^64 inhabitants. Test its tag first. */
  const Code *base;
  const Code *other;
  const Code *child;
  const Code *const *fibers;
  const struct Signature *signature;
  const struct History *history;
  unsigned grade;
  const unsigned *classes;
  const unsigned *reps;
  const Code *next;
};
typedef struct Descent {
  const Code *quot;
  const Cube **section;
} Descent;
typedef struct Perm Perm;
struct Perm {
  unsigned size;
  const unsigned *image;
  const Perm *inverse;
};
extern const Perm identity;
int same_perm(const Perm *p, const Perm *q);
uint64_t act(const Perm *p, uint64_t index);
const Perm *compose(Kernel *k, const Perm *f, const Perm *g);
const Perm *change(Kernel *k, const Perm *to, const Perm *from);
typedef struct Point Point;
struct Point {
  const Code *code;  /* A universe point, or NULL for a data point. */
  uint64_t value;
  const Perm *map;   /* A universe chart or an equivalence. */
  const Point *parts; /* Two checked observations, never an entry. */
};
Point object(const Code *c);
Point word(uint64_t value);
Point arrow(const Perm *map);
typedef struct {
  unsigned count;
  Point *points;
} Grid;

typedef enum { C_DATA, C_UNIVERSE, C_PATH, C_EQUIV, C_OBSERVATION, C_BLOCK } CTypeTag;
typedef struct CType CType;
struct CType {
  CTypeTag tag;
  uint32_t shape;            /* Fixed bounded observations only. */
  const Grid *family;       /* C_DATA */
  const CType *over;        /* C_PATH, one more axis */
  const Cube *end[2];       /* C_PATH, in the original context */
  const Grid *target;       /* C_EQUIV, source is family */
  const CType *part[2];     /* C_OBSERVATION */
};
struct Cube {
  const CType *type;
  const Grid *data;
};

/* A map acts on the context axes. It fixes any later path axes. */
typedef struct {
  unsigned size, old;
  unsigned *index;
} Pull;

extern const CType universe;
extern const Code nat_code, flag_code, reply_code;
int command_name(const char *name);
int check_command(Kernel *k, Static *s, const Term *type, const Term *body);
const Cube *command_observation(Kernel *k, const Term *t);
int same_code(const Code *a, const Code *b);
const Code *index_code(Kernel *k, uint64_t size);
const Code *intern(Kernel *k, Code code);
int items(Kernel *k, const Term *t, const char *name, unsigned *count, const Term ***out);
const Code *fixed_code(Kernel *k, const Term *t);
const Code *fixed_grid(Kernel *k, const Grid *g);
const Cube *quot_type(Kernel *k, const Term *base, const Term *classes, const Term *reps);
const Cube *mk_quot(Kernel *k, const Term *type, const Term *value);
const Cube *quot_path(Kernel *k, const Term **a, int parallel);
int check_descent(Kernel *k, Static *s, const Term *q, const Term *body);
const Cube *elim_quot(Kernel *k, const Term **a, int motive);
const Cube *trunc_type(Kernel *k, const Term *source, const Term *intro);
const Cube *trunc_elim(Kernel *k, const Term *target, const Term *cases, const Term *x);
const Cube *squash(Kernel *k, const Term *x, const Term *y);
const Cube *constant_path(Kernel *k, const Cube *left, const Cube *right);
const Cube *scalar(Kernel *k, const Code *code, uint64_t x);
unsigned width(Kernel *k, unsigned axes);
Grid *grid(Kernel *k, unsigned n);
Grid *constant(Kernel *k, Point p);
Pull *selection(Kernel *k, unsigned size, unsigned old);
Pull *weaken(Kernel *k, unsigned size);
Pull *specialize(Kernel *k, Dim at);
Pull *restrict_to(Kernel *k, uint64_t mask);
int push_axis(Kernel *k, const Term *binder);
uint64_t assignment(unsigned point);
unsigned position(Dim d, uint64_t mask);
Pull *reindex(Kernel *k, unsigned n, const Dim *images);
const Grid *pull_grid(Kernel *k, const Grid *g, const Pull *p);
const CType *pull_type(Kernel *k, const CType *t, const Pull *p);
const Cube *pull_cube(Kernel *k, const Cube *c, const Pull *p);
int same_type(Kernel *k, const CType *a, const CType *b);
int same_cube(Kernel *k, const Cube *a, const Cube *b);
const CType *element(Kernel *k, const Grid *g);
int same_grid(Kernel *k, const Grid *a, const Grid *b);
int same_value(Kernel *k, Point a, Point b);
const CType *observation(Kernel *k, const CType *a, const CType *b);
int same_size(const Code *a, const Code *b);
const CType *equivalence(Kernel *k, const Grid *a, const Grid *b);
const Grid *small(Kernel *k, const Term *t);
const Cube *read_equiv(Kernel *k, const Term *t, const CType *expected);
const Cube *map_equiv(Kernel *k, const Cube *e, const Term *x, int back);
int coherent(Kernel *k, const Cube *v);

typedef struct {
  const Grid *base;
  Grid *types;
  Grid *maps;
  Dnf face;
} Gluing;
const Gluing *gluing(Kernel *k, const Term *t);
const Cube *glued(Kernel *k, const Term *type, const Term *term, const Term *sides);
const Cube *ua(Kernel *k, const Cube *e);
const Cube *path_equiv(Kernel *k, const Cube *p);
const Cube *ua_eta(Kernel *k, const Cube *p);
const Cube *cube(Kernel *k, const CType *ty, const Grid *g);
const CType *read_type(Kernel *k, const Term *t);
const CType *family(Kernel *k, const Term *binder);
const Cube *apply_path(Kernel *k, const Cube *p, Dim at);
const Cube *fill(Kernel *k, const CType *over, const Cube *cap, const System *sys);
const Cube *check_cube(Kernel *k, const Term *term, const CType *expected);

#endif
