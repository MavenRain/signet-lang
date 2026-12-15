#ifndef SIGNET_CHECKED_H
#define SIGNET_CHECKED_H

#include "front/front.h"
#include "safety/proof.h"
#include "editor/digest.h"

#define SG_DEFS 2048u
#define SG_DEPTH 256u
#define SG_VISITS 262144u
#define SG_BLOB (4u * 1024u * 1024u)
#define SG_NAME 63u
#define SG_EDGES 65536u
#define SG_GRAPH_WORK 16000000u

/* TERM_EDGE and TYPE_EDGE count syntax. The other bits describe the
   obligations for which a body must remain available. */
enum {
  TERM_EDGE = 1, TYPE_EDGE = 2, PROOF = 4, TEST = 8, CONTRACT = 16,
  CONVERSION = 32, NORMALIZE = 64, TOTALITY = 128, RANGE_CHECK = 256,
  CARRY = 512, DIVISOR = 1024, ADMISSION = 2048, ERASURE = 4096,
  LOWERING = 8192, BOUNDS = 16384
};

typedef struct {
  unsigned target, kinds, terms, types;
} Edge;

typedef struct Reference {
  unsigned index;
  int in_type;
  struct Reference *next;
} Reference;

typedef struct {
  const Decl *decl;
  const DefInfo *scalar;
  const struct Static *kernel;
  Reference *refs;
  Bytes code, syntax, inferred, normal, links;
  Digest hash, type;
  Bytes evidence;
  Digest dependencies;
  unsigned edges, obligations, representative;
  Edge *out;
} Object;

typedef struct {
  Machine machine;
  Object *items;
  unsigned count;
  unsigned edges, graph_work;
} Batch;

typedef struct {
  const char *name;
  Bytes code, links;
  Digest hash;
  int line, col;
} Stored;

int same_bytes(Bytes a, Bytes b);
Batch *checked_text(Arena *a, const char *text, size_t n, Diag *d);
int builtin_symbol(const char *name);
int identifier(Arena *a, const char *name, Diag *d);
Batch *checked_list(Arena *a, DeclList list, Diag *d);
Batch *checked_records(Arena *a, const Stored *rows, unsigned n, Diag *d);
int construct_graph(Batch *b, Diag *d);
Bytes normalized_query(Batch *b, const char *key);

#endif
