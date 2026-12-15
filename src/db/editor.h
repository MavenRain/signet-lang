#ifndef SIGNET_EDITOR_H
#define SIGNET_EDITOR_H

#include "editor/checked.h"

/* One thread per process. Use a distinct handle for each reader. */
typedef struct Editor Editor;
enum { DB_READ, DB_WRITE, DB_CREATE };

typedef struct {
  Digest id, before, after;
  int version;
  unsigned parsed, hashed, reused, replayed;
} Receipt;

typedef struct {
  char name[SG_NAME+1];
  Digest hash, type;
  Bytes code, syntax, normal, inferred;
  int version, line, col;
} Definition;

/* The bytes in a Problem last until the next action on the handle. */
typedef struct {
  Diag reason;
  char subject[SG_NAME+1];
  int line, col, width;
  Digest detail, old_type, new_type;
  Bytes old_normal, new_normal;
} Problem;

#define SG_PAGE 64u
enum { CALLERS, DEPENDENTS, MATCH };
typedef struct {
  unsigned offset;
  Digest binding;
} TokenPage;

typedef struct {
  char name[SG_NAME+1];
  Digest hash, type;
  unsigned kinds, terms, types, length;
  Digest *path;
} Hit;

typedef struct {
  unsigned count;
  Hit items[SG_PAGE];
  TokenPage next;
} Page;

Editor *editor_open(const char *path, int mode, Diag *error);
int editor_copy(const char *from, const char *dest, Diag *error);
int editor_close(Editor *e);
int editor_problem(const Editor *e, Problem *out);
int editor_explain(Editor *e, const char *ns, int version, const char *source, size_t n,
                   Digest key, Problem *out);
void editor_notices(Editor *e, FILE *out);
int editor_reconcile(Editor *e, const char *ns, Digest id, Receipt *out);
int editor_edit(Editor *e, const char *ns, int expected, const char *source, size_t n, Receipt *r);
int editor_version(Editor *e, const char *ns, int *version);
int editor_rename(Editor *e, const char *ns, int version, const char *from,
                  Digest expected, const char *dest);
int editor_type(Editor *e, Arena *a, const char *ns, int version, const char *name,
                const Digest *history, Definition *out);
int editor_page(Editor *e, Arena *a, const char *ns, int version, int kind, const char *key,
                unsigned limit, const TokenPage *cursor, Page *out);

#endif
