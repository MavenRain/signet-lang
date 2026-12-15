#ifndef SIGNET_DB_INTERNAL_H
#define SIGNET_DB_INTERNAL_H

#include "db/editor.h"
#include "editor/wire.h"
#include "kernel/kernel.h"
#include "sqlite3.h"

#define DB_PAGES 32768
#define DB_EDITS 256
#define DB_MEMBERS 8192
#define DB_EDGES 131072
#define DB_BUSY_MS 80
#define DB_PROGRESS 250000
#define DB_ARENA ((size_t)1 << 30)

struct Editor {
  sqlite3 *db;
  Diag d;
  Arena details;
  Problem problem;
  Digest problem_context;
  int writable;
  int version;
  sqlite3_int64 changes;
  unsigned work;
  struct Snapshot *cache;
  FILE *notice;
#ifdef SIGNET_DB_TEST
  void (*before_lock)(Editor *);
  void (*before_commit)(Editor *);
#endif
};

typedef struct {
  int rev, stamp;
  unsigned count;
  Digest id, root;
} Head;

typedef struct {
  const char *ns;
  Head old;
  Receipt result;
  Bytes manifest;
} Edit;

int head_of(Editor *e, const char *ns, Head *out);
int valid_namespace(Editor *e, const char *ns);
int receipt(Editor *e, const Batch *b, Edit *edit);
int name_seal(Editor *e, const char *ns, const char *name, int rev, int stamp,
              unsigned pos, Digest h, Digest *out);
int check_object(Editor *e, const Batch *b, unsigned pos, int save);
int check_verdicts(Editor *e, const Edit *edit, const Object *o, unsigned pos, int save);
int check_history_db(Editor *e);
int check_counts(Editor *e);
Batch *load_batch(Editor *e, Arena *a, const char *ns, int rev, unsigned n, int live);
int locked(Editor *e, const char *ns, Head old);
int publish(Editor *e, const Edit *edit, const Batch *b);
void forget_batch(Editor *e);
struct Revision;
void explain_failure(Editor *e, const struct Revision *p, const Edit *edit,
                     const char *source, size_t n);

typedef struct {
  int type;
  int number;
  Bytes value;
} Arg;

typedef struct {
  Editor *e;
  sqlite3_stmt *s;
} Rows;

Arg num(int n);
Arg str(const char *s);
Arg blob(Bytes b);
#define ID(x) blob((Bytes){(x).b, 32})
Rows statement(Editor *e, const char *q, const Arg *args);
#define query(e,q,...) statement(e,q,(const Arg[]){__VA_ARGS__, {0}})
#define plain(e,q) statement(e,q,NULL)
int step(Rows *r);
int finish(Rows *r);
int execute(Rows r);
int single(Rows r, int *out);
int number(Rows *r, int col);
Bytes data(Rows *r, int col);
Bytes copy_blob(Arena *a, Rows *r, int col);
Digest hash_at(Rows *r, int col);
const char *text_at(Rows *r, int col);
int db_fail(Editor *e, const char *code, const char *why);
int local_path(const char *file);
int no_sidecar(const char *file, Diag *d);
int sql_error(Editor *e, int rc);
int run_sql(Editor *e, const char *q);
int check_schema(Editor *e);
int begin_read(Editor *e);
int commit(Editor *e);
int cancel(Editor *e);
int audit(Editor *e);

#endif
