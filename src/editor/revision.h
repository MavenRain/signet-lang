#ifndef SIGNET_REVISION_H
#define SIGNET_REVISION_H

#include "editor/checked.h"

/* One entry per name before the edit. Use the original member
   position, even when two names have the same code hash. */
typedef struct {
  unsigned position;
  unsigned supplied, affected;
} Previous;

typedef struct Revision {
  const Batch *old;
  Batch *partial;
  const Decl *failed;
  Previous *prior;
  unsigned *source;
  unsigned parsed, hashed, reused;
  unsigned changed;
  size_t first;
  DeclList list;
} Revision;

int prepare_revision(Arena *a, Revision *p, const char *text, size_t n, Diag *d);
int substitute_words(Revision *p, Machine *m, const Decl *d, size_t index);
int equal_word_signature(Machine *m, const Value *type, Bytes previous);
int complete_repairs(Revision *p, const Batch *next, Diag *d);
int restore(Arena *a, const Batch *old, Decl *items, Diag *d);
Batch *checked_revision(Arena *a, Revision *p, Diag *d);
Bytes attempted_type(const Revision *p, const char *name);

#endif
