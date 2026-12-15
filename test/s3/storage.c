#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include "db/internal.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <errno.h>
#include <dirent.h>
#include <unistd.h>

static char dir[] = "build/storage-XXXXXX";
static char path[256];

static Editor *open_at(const char *file, int mode) {
  Diag d;
  Editor *e = editor_open(file, mode, &d);
  if (!e) diag_print(&d, stderr);
  assert(e && !d.set);
  return e;
}

static void close_ok(Editor *e) {
  int ok = editor_close(e);
  assert(ok);
}

static void sql(sqlite3 *db, const char *text) {
  int rc = sqlite3_exec(db, text, NULL, NULL, NULL);
  if (rc) fprintf(stderr, "query failed: %s\n", sqlite3_errmsg(db));
  assert(rc == SQLITE_OK);
}

static int scalar(sqlite3 *db, const char *text) {
  sqlite3_stmt *s = NULL;
  int rc, n;
  rc = sqlite3_prepare_v2(db, text, -1, &s, NULL);
  assert(!rc);
  rc = sqlite3_step(s);
  assert(rc == SQLITE_ROW);
  n = sqlite3_column_int(s, 0);
  rc = sqlite3_step(s);
  assert(rc == SQLITE_DONE);
  rc = sqlite3_finalize(s);
  assert(!rc);
  return n;
}

static void schema(void) {
  Diag d;
  struct stat st;
  Editor *e = open_at(path, DB_CREATE), *other;
  int rc, i;
  rc = stat(path, &st);
  assert(!rc && (st.st_mode & 0777) == 0600);
  assert(!strcmp(sqlite3_libversion(), "3.54.1") && !sqlite3_threadsafe());
  assert(sqlite3_compileoption_used("DISABLE_INTRINSIC") && sqlite3_compileoption_used("THREADSAFE=0"));
  printf("SQLite %s source %s\n", sqlite3_libversion(), sqlite3_sourceid());
  for (i = 0; sqlite3_compileoption_get(i); ++i)
    printf("option %s\n", sqlite3_compileoption_get(i));
  assert(scalar(e->db, "PRAGMA foreign_keys") == 1);
  assert(scalar(e->db, "PRAGMA synchronous") == 2);
  assert(scalar(e->db, "SELECT journal_mode='delete' FROM pragma_journal_mode"));
  assert(scalar(e->db, "SELECT count(*) FROM objects") == 0);
  rc = sqlite3_exec(e->db, "INSERT INTO edges VALUES(zeroblob(32),zeroblob(32),1,1,0)", NULL, NULL, NULL);
  assert((rc & 255) == SQLITE_CONSTRAINT);
  close_ok(e);
  other = editor_open(path, DB_CREATE, &d);
  assert(!other && d.set);
  close_ok(open_at(path, DB_READ));
  e = open_at(path, DB_WRITE);
  sql(e->db, "UPDATE profile SET suite=0");
  close_ok(e);
  other = editor_open(path, DB_WRITE, &d);
  assert(!other && d.set && !strcmp(d.code, "DB_PROFILE"));
  puts("S3 storage: options, schema, foreign keys, file mode and suite refusal passed");
}

static Receipt apply(Editor *e, const char *ns, int version, const char *source) {
  Receipt r;
  int ok = editor_edit(e, ns, version, source, strlen(source), &r);
  if (!ok) diag_print(&e->d, stderr);
  assert(ok && !e->d.set && r.version == version + 1);
  return r;
}

static void reject_open(const char *file, const char *code) {
  Diag d;
  Editor *bad = editor_open(file, DB_WRITE, &d);
  if (!bad && d.set && strcmp(d.code, code)) diag_print(&d, stderr);
  assert(!bad && d.set && !strcmp(d.code, code));
}

static void records(void) {
  static const char source[] =
    "def base := 41\ndef twice := natAdd base base\n"
    "def next : Nat := natAdd base 1\ndef law : Eq Nat next 42 := refl";
  static const char *const break_it[] = {
    "DELETE FROM edges WHERE terms>0", "DELETE FROM verdicts WHERE kind=4",
    "UPDATE verdicts SET checker=9", "UPDATE verdicts SET profile=2",
    "UPDATE names SET name='lost' WHERE name='base'",
    "UPDATE edits SET after_root=zeroblob(32)", "UPDATE members SET links=x'' WHERE pos=1",
    "UPDATE objects SET code=zeroblob(10)", "UPDATE types SET normal=x'01'",
    "DROP INDEX reverse_edges", "UPDATE edges SET dst=zeroblob(32) WHERE terms=2"
  };
  static const char *const why[] = {
    "DB_GRAPH", "DB_VERDICT", "DB_VERDICT", "DB_VERDICT", "DB_HEAD",
    "DB_ROOT", "DB_RECORD", "DB_RECORD", "DB_COLLISION", "DB_PROFILE", "DB_FOREIGN"
  };
  unsigned i;
  for (i = 0; i < sizeof break_it / sizeof *break_it; ++i) {
    Receipt r, other;
    Editor *e, *reader, *other_writer;
    int ok, version;
    snprintf(path, sizeof path, "%s/damage%u.db", dir, i);
    e = open_at(path, DB_CREATE);
    r = apply(e, "alpha", 0, source);
    other = apply(e, "beta", 0, source);
    assert(!digest_eq(r.id, other.id) && !digest_eq(r.before, r.after));
    assert(scalar(e->db, "SELECT count(*) FROM objects") == 4);
    assert(scalar(e->db, "SELECT count(*) FROM types") == 2);
    assert(scalar(e->db, "SELECT count(*) FROM edges") == 4);
    assert(scalar(e->db, "SELECT count(*) FROM edges WHERE terms=2") == 1);
    assert(scalar(e->db, "SELECT count(*) FROM names") == 8);
    assert(scalar(e->db, "SELECT count(*) FROM verdicts WHERE kind=4") == 2);
    ok = editor_edit(e, "alpha", 0, source, strlen(source), &other);
    assert(!ok && !strcmp(e->d.code, "DB_STALE"));
    reader = open_at(path, DB_READ);
    other_writer = open_at(path, DB_WRITE);
    if (!strcmp(why[i], "DB_FOREIGN")) sql(other_writer->db, "PRAGMA foreign_keys=OFF");
    sql(other_writer->db, break_it[i]);
    close_ok(other_writer);
    ok = editor_edit(e, "beta", 1, source, strlen(source), &other);
    assert(!ok && !strcmp(e->d.code, why[i]));
    ok = editor_version(reader, "beta", &version);
    assert(!ok && !strcmp(reader->d.code, why[i]));
    assert(scalar(e->db, "SELECT count(*) FROM edits") == 2);
    close_ok(reader);
    close_ok(e);
    reject_open(path, why[i]);
  }
  puts("S3 records: two namespaces, 11 damaged stores refused on edit, read and reopen");
}

static void collisions(void) {
  static const char source[] = "def a := 1\ndef b := 2\ndef c := flagYes";
  Arena a;
  Batch *b;
  Editor *e;
  int ok;
  snprintf(path, sizeof path, "%s/collision.db", dir);
  e = open_at(path, DB_CREATE);
  apply(e, "local", 0, source);
  arena_init(&a, 16u << 20);
  b = checked_text(&a, source, strlen(source), &e->d);
  assert(b && b->count == 3);
  b->items[1].hash = b->items[0].hash;
  ok = check_object(e, b, 1, 0);
  assert(!ok && !strcmp(e->d.code, "DB_COLLISION"));
  diag_init(&e->d);
  b->items[2].type = b->items[0].type;
  ok = check_object(e, b, 2, 0);
  assert(!ok && !strcmp(e->d.code, "DB_COLLISION"));
  arena_release(&a);
  close_ok(e);
  close_ok(open_at(path, DB_READ));
  puts("S3 IDs: injected CODE and TYPE collisions refused");
}

static const char *read_source(const char *file) {
  static char buf[SOURCE_MAX_BYTES + 1];
  FILE *f = fopen(file, "rb");
  size_t n;
  int rc;
  assert(f);
  n = fread(buf, 1, sizeof buf, f);
  assert(!ferror(f) && n && n < sizeof buf);
  rc = fclose(f);
  assert(!rc);
  buf[n] = 0;
  return buf;
}

static void corpus(void) {
  FILE *list = fopen("test/s2/accept.txt", "r");
  char line[256], ns[24], file[300];
  Editor *e;
  int n = 0, rc;
  assert(list);
  snprintf(path, sizeof path, "%s/corpus.db", dir);
  e = open_at(path, DB_CREATE);
  while (fscanf(list, "%255s", line) == 1) {
    snprintf(ns, sizeof ns, "file%d", ++n);
    snprintf(file, sizeof file, "test/s2/%s", line);
    apply(e, ns, 0, read_source(file));
  }
  assert(n == 65 && feof(list) && !ferror(list));
  rc = fclose(list);
  assert(!rc);
  close_ok(e);
  e = open_at(path, DB_READ);
  assert(scalar(e->db, "SELECT count(*) FROM edits") == n);
  printf("S3 reopened: %d programs, %d members, %d objects, %d edges, %d verdicts, %d pages\n",
         n, scalar(e->db, "SELECT count(*) FROM members"), scalar(e->db, "SELECT count(*) FROM objects"),
         scalar(e->db, "SELECT count(*) FROM edges"), scalar(e->db, "SELECT count(*) FROM verdicts"),
         scalar(e->db, "PRAGMA page_count"));
  close_ok(e);
}

static Definition definition(Editor *e, Arena *a, const char *ns, int v, const char *name) {
  Definition d;
  int ok = editor_type(e, a, ns, v, name, NULL, &d);
  if (!ok) diag_print(&e->d, stderr);
  assert(ok && !strcmp(d.name, name) && d.syntax.n && d.normal.n && d.inferred.n);
  return d;
}

static Page page(Editor *e, Arena *a, const char *ns, int v, int kind,
                 const char *key, unsigned limit, const TokenPage *cursor) {
  Page p;
  int ok = editor_page(e, a, ns, v, kind, key, limit, cursor, &p);
  if (!ok) diag_print(&e->d, stderr);
  assert(ok && p.count <= limit);
  return p;
}

static void queries(void) {
  static const char source[] =
    "def Word : Type 0 := Nat\ndef base : Word := 41\n"
    "def sum := natAdd base 1\ndef back := natSub sum 1\n"
    "def check : Eq Nat sum 42 := refl\ndef pathLaw : Path Nat sum 42 := refl";
  Editor *e;
  Arena a;
  Definition x, y, old;
  Page p, q;
  int ok, v;
  TokenPage token;
  snprintf(path, sizeof path, "%s/queries.db", dir);
  e = open_at(path, DB_CREATE);
  apply(e, "demo", 0, source);
  apply(e, "other", 0, "def base := flagNo");
  arena_init(&a, 16u << 20);
  ok = editor_version(e, "demo", &v);
  assert(ok && v == 1);
  x = definition(e, &a, "demo", 1, "base");
  y = definition(e, &a, "demo", 1, "sum");
  assert(same_bytes(x.normal, y.normal) && !same_bytes(x.syntax, y.syntax));
  ok = editor_type(e, &a, "demo", 1, NULL, &x.hash, &old);
  assert(ok && digest_eq(old.hash, x.hash) && same_bytes(x.inferred, old.inferred));
  ok = editor_type(e, &a, "other", 1, NULL, &x.hash, &old);
  assert(!ok && !strcmp(e->d.code, "DB_MISSING"));
  p = page(e, &a, "demo", 1, CALLERS, "base", 4, NULL);
  assert(p.count == 1 && digest_eq(p.items[0].hash, y.hash) && p.items[0].terms == 1);
  p = page(e, &a, "demo", 1, DEPENDENTS, "base", 2, NULL);
  assert(p.count == 2 && !strcmp(p.items[0].name, "back") && !strcmp(p.items[1].name, "check"));
  assert(p.items[0].length == 3 && digest_eq(p.items[0].path[1], y.hash));
  assert((p.items[1].kinds & PROOF) && p.next.offset == 2);
  token = p.next;
  q = page(e, &a, "demo", 1, DEPENDENTS, "base", 2, &token);
  assert(q.count == 2 && !q.next.offset && !strcmp(q.items[0].name, "pathLaw"));
  ok = editor_page(e, &a, "other", 1, DEPENDENTS, "base", 2, &token, &q);
  assert(!ok && !strcmp(e->d.code, "DB_CURSOR"));
  ok = editor_page(e, &a, "demo", 1, CALLERS, "base", 2, &token, &q);
  assert(!ok && !strcmp(e->d.code, "DB_CURSOR"));
  ok = editor_page(e, &a, "demo", 1, DEPENDENTS, "base", 3, &token, &q);
  assert(!ok && !strcmp(e->d.code, "DB_CURSOR"));
  ok = editor_page(e, &a, "demo", 1, MATCH, "Nat", 0, NULL, &q);
  assert(!ok && !strcmp(e->d.code, "DB_PAGE"));
  ok = editor_page(e, &a, "demo", 1, MATCH, "Nat", SG_PAGE+1, NULL, &q);
  assert(!ok && !strcmp(e->d.code, "DB_PAGE"));
  p = page(e, &a, "demo", 1, MATCH, "Word", 16, NULL);
  assert(p.count == 3 && !strcmp(p.items[0].name, "back") && !strcmp(p.items[2].name, "sum"));
  p = page(e, &a, "demo", 1, MATCH, "Eq Nat (natAdd 40 2) 42", 16, NULL);
  assert(p.count == 1 && !strcmp(p.items[0].name, "check"));
  p = page(e, &a, "demo", 1, MATCH, "Path Nat 42 42", 16, NULL);
  assert(p.count == 1 && !strcmp(p.items[0].name, "pathLaw"));
  ok = editor_page(e, &a, "demo", 1, MATCH, "Nat def x := 9", 16, NULL, &p);
  assert(!ok);
  close_ok(e);
  arena_release(&a);
  puts("S3 queries: type, explicit history, callers, paths, matches and page controls passed");
}

typedef struct {
  unsigned statements, steps, scans;
} Work;

static int measure(unsigned event, void *arg, void *stmt, void *time_ns) {
  Work *m = arg;
  (void)time_ns;
  assert(event == SQLITE_TRACE_PROFILE);
  ++m->statements;
  m->steps += sqlite3_stmt_status(stmt, SQLITE_STMTSTATUS_VM_STEP, 0);
  m->scans += sqlite3_stmt_status(stmt, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
  return 0;
}

static double now(void) {
  struct timeval t;
  int rc = gettimeofday(&t, NULL);
  assert(!rc);
  return t.tv_sec + t.tv_usec / 1e6;
}

static Work rename_graph(unsigned n) {
  char source[128*1024];
  Editor *e;
  Arena a;
  Work w = {0};
  Receipt r;
  Definition x, y;
  Page p;
  TokenPage saved;
  sqlite3_int64 before;
  double start, elapsed;
  int ok, v, rc;
  unsigned i, count = 0;
  size_t used = snprintf(source, sizeof source, "def root : Eq Nat 0 0 := refl\n");
  for (i = 0; i < n; ++i) {
    used += snprintf(source + used, sizeof source - used,
                     "def p%u : Eq Nat %u %u := cong (fun (x : Nat) => %u) root\n", i, i, i, i);
    assert(used < sizeof source);
  }
  snprintf(path, sizeof path, "%s/rename%u.db", dir, n);
  e = open_at(path, DB_CREATE);
  r = apply(e, "refs", 0, source);
  assert(r.parsed == n+1);
  assert(scalar(e->db, "SELECT count(*) FROM edges WHERE terms=1") == (int)n);
  arena_init(&a, 128u << 20);
  x = definition(e, &a, "refs", 1, "root");
  p = page(e, &a, "refs", 1, CALLERS, "root", 1, NULL);
  saved = p.next;
  assert(saved.offset == 1);
  ok = editor_rename(e, "refs", 1, "root", r.id, "fresh");
  assert(!ok && !strcmp(e->d.code, "DB_STALE"));
  ok = editor_rename(e, "refs", 1, "root", x.hash, "p0");
  assert(!ok && !strcmp(e->d.code, "DB_OCCUPIED"));
  ok = editor_rename(e, "refs", 1, "root", x.hash, "Nat");
  assert(!ok && !strcmp(e->d.code, "REFUSE_NAME"));
  ok = editor_rename(e, "refs", 1, "root", x.hash, "rest");
  assert(!ok && !strcmp(e->d.code, "REFUSE_NAME"));
  ok = editor_rename(e, "refs", 1, "root", x.hash, "bad.name");
  assert(!ok);
  before = sqlite3_total_changes64(e->db);
  rc = sqlite3_trace_v2(e->db, SQLITE_TRACE_PROFILE, measure, &w);
  assert(!rc);
  start = now();
  ok = editor_rename(e, "refs", 1, "root", x.hash, "fresh");
  elapsed = now() - start;
  rc = sqlite3_trace_v2(e->db, 0, NULL, NULL);
  if (!ok) diag_print(&e->d, stderr);
  assert(ok && !rc && sqlite3_total_changes64(e->db) - before == 1);
  assert(scalar(e->db, "SELECT count(*) FROM edits") == 1);
  ok = editor_version(e, "refs", &v);
  assert(ok && v == 2);
  ok = editor_type(e, &a, "refs", v, "root", NULL, &y);
  assert(!ok && !strcmp(e->d.code, "DB_MISSING"));
  ok = editor_page(e, &a, "refs", 1, CALLERS, "root", 1, &saved, &p);
  assert(!ok && !strcmp(e->d.code, "DB_STALE"));
  ok = editor_page(e, &a, "refs", 2, CALLERS, "fresh", 1, &saved, &p);
  assert(!ok && !strcmp(e->d.code, "DB_CURSOR"));
  close_ok(e);
  e = open_at(path, DB_READ);
  y = definition(e, &a, "refs", 2, "fresh");
  assert(digest_eq(x.hash, y.hash) && same_bytes(x.normal, y.normal));
  do {
    p = page(e, &a, "refs", 2, CALLERS, "fresh", SG_PAGE, count ? &p.next : NULL);
    count += p.count;
  } while (p.next.offset);
  assert(count == n);
  close_ok(e);
  arena_release(&a);
  printf("S3 rename: %u callers, 1 row, %u statements, %u VM steps, %u scan steps, %.6f s\n",
         n, w.statements, w.steps, w.scans, elapsed);
  return w;
}

static void renames(void) {
  Work small = rename_graph(2);
  Work large = rename_graph(1002);
  assert(small.statements && small.statements == large.statements);
  assert(small.steps && small.steps == large.steps && small.scans == large.scans);
}

/* Use the complete source as an independent S2 decision. On success
   compare the entire stored result, including the dependency graph. */
static Receipt compare_edit(Editor *e, const char *ns, int version, const char *delta,
                            const char *full, const char *failure) {
  Diag d;
  Arena a;
  Batch *b;
  Receipt r;
  Head old, current;
  sqlite3_int64 changes = sqlite3_total_changes64(e->db);
  int ok;
  unsigned i;
  diag_init(&d);
  arena_init(&a, DB_ARENA);
  b = checked_text(&a, full, strlen(full), &d);
  if (!!b == !!failure || (failure && (!d.set || strcmp(d.code, failure))))
    diag_print(&d, stderr);
  assert(!!b != !!failure && (!failure || (d.set && !strcmp(d.code, failure))));
  ok = begin_read(e) && head_of(e, ns, &old) && commit(e);
  assert(ok && old.stamp == version);
  ok = editor_edit(e, ns, version, delta, strlen(delta), &r);
  if (!!ok != !!b || (!ok && (!e->d.set || strcmp(e->d.code, d.code))))
    diag_print(&e->d, stderr);
  assert(!!ok == !!b);
  if (!b) {
    assert(e->d.set && !strcmp(e->d.code, d.code) && !strcmp(e->d.def, d.def));
    assert(sqlite3_total_changes64(e->db) == changes);
  }
  ok = begin_read(e) && head_of(e, ns, &current);
  assert(ok);
  if (!b) {
    assert(current.stamp == version && digest_eq(old.id, current.id));
    assert(digest_eq(old.root, current.root));
  } else {
    assert(current.count == b->count && current.stamp == version+1);
    assert(digest_eq(r.before, old.root) && digest_eq(r.after, current.root));
    assert(digest_eq(current.id, r.id));
    for (i = 0; i < b->count; ++i) {
      const Object *o = b->items + i;
      Rows rows = query(e, "SELECT m.h FROM names n JOIN members m USING(ns,rev,pos)"
                        " WHERE n.ns=? AND n.name=?", str(ns), str(o->decl->name));
      ok = step(&rows);
      assert(ok && digest_eq(o->hash, hash_at(&rows, 0)));
      ok = finish(&rows) && check_object(e, b, i, 0);
      if (!ok) diag_print(&e->d, stderr);
      assert(ok);
    }
  }
  ok = commit(e);
  assert(ok);
  arena_release(&a);
  return r;
}

static void amounts(void) {
  Editor *e;
  Receipt r;
  const char *file;
  Definition old, proof, x, y, past;
  Arena a;
  int ok;
  snprintf(path, sizeof path, "%s/amount.db", dir);
  e = open_at(path, DB_CREATE);
  arena_init(&a, 16u << 20);
  file = read_source("probe/s1/before.lang");
  compare_edit(e, "all", 0, file, file, NULL);
  compare_edit(e, "part", 0, file, file, NULL);
  old = definition(e, &a, "part", 1, "amount");
  proof = definition(e, &a, "part", 1, "okAmount");
  file = read_source("probe/s1/same.lang");
  compare_edit(e, "all", 1, file, file, NULL);
  r = compare_edit(e, "part", 1, "def amount : Nat := natAdd 40 1", file, NULL);
  assert(r.parsed == 1 && r.hashed == 2 && r.replayed == 2);
  x = definition(e, &a, "part", 2, "amount");
  y = definition(e, &a, "part", 2, "okAmount");
  assert(!digest_eq(old.hash, x.hash) && same_bytes(old.normal, x.normal));
  assert(!digest_eq(proof.hash, y.hash) && !same_bytes(proof.syntax, y.syntax));
  assert(same_bytes(proof.normal, y.normal));
  file = read_source("probe/s1/after.lang");
  compare_edit(e, "all", 2, file, file, "TYPE_REFL");
  compare_edit(e, "part", 2, "def amount : Nat := 40", file, "TYPE_REFL");
  file = read_source("probe/s1/typed.lang");
  compare_edit(e, "all", 2, file, file, "TYPE_MISMATCH");
  file = read_source("probe/s1/updated.lang");
  compare_edit(e, "all", 2, file, file, NULL);
  compare_edit(e, "part", 2, file, file, NULL);
  close_ok(e);
  e = open_at(path, DB_READ);
  ok = editor_type(e, &a, "part", 3, NULL, &old.hash, &past);
  assert(ok && past.version == 1 && same_bytes(past.inferred, old.inferred));
  ok = editor_type(e, &a, "part", 3, NULL, &y.hash, &past);
  assert(ok && past.version == 2 && same_bytes(past.syntax, y.syntax));
  x = definition(e, &a, "part", 3, "amount");
  assert(!same_bytes(x.normal, old.normal));
  close_ok(e);
  arena_release(&a);
  puts("S3 edits: all five amount programs, partial edits, old proofs and history passed");
}

/* The full program still checks. Omitting a repair is a separate
   editor error even if the old text admits a different derivation. */
static void incomplete(Editor *e, const char *ns, const char *delta,
                       const char *full, const char *missing) {
  Head old, next;
  Receipt r;
  Arena a;
  Diag d;
  Batch *b;
  sqlite3_int64 changes;
  int ok;
  arena_init(&a, DB_ARENA);
  diag_init(&d);
  b = checked_text(&a, full, strlen(full), &d);
  if (!b) diag_print(&d, stderr);
  assert(b);
  arena_release(&a);
  ok = begin_read(e) && head_of(e, ns, &old) && commit(e);
  assert(ok);
  changes = sqlite3_total_changes64(e->db);
  ok = editor_edit(e, ns, old.stamp, delta, strlen(delta), &r);
  if (!ok && strcmp(e->d.code, "DB_REPAIR")) diag_print(&e->d, stderr);
  assert(!ok && !strcmp(e->d.code, "DB_REPAIR") && !strcmp(e->d.def, missing));
  assert(sqlite3_total_changes64(e->db) == changes);
  ok = begin_read(e) && head_of(e, ns, &next) && commit(e);
  assert(ok && digest_eq(old.id, next.id) && digest_eq(old.root, next.root));
}

static void repairs(void) {
  static const char start[] = "def a := 41\ndef x := a\ndef y := x";
  static const char end[] = "def a := flagYes\ndef x := a\ndef y := x";
  static const char paths[] = "def n : Nat := 41\ndef law : Eq Nat n n := refl\ndef backLaw := symm law";
  static const char changed[] = "def n : Nat := 40\ndef law : Eq Nat n n := refl\ndef backLaw := symm law";
  static const char prefix[] = "def n : Nat := 40\ndef backLaw := symm law";
  Editor *e;
  Receipt r;
  int ok;
  snprintf(path, sizeof path, "%s/repairs.db", dir);
  e = open_at(path, DB_CREATE);
  apply(e, "inferred", 0, start);
  incomplete(e, "inferred", "def a := flagYes", end, "x");
  incomplete(e, "inferred", "def a := flagYes\ndef x := a", end, "y");
  compare_edit(e, "inferred", 1, end, end, NULL);
  apply(e, "explicit", 0, "def a : Nat := 41\ndef x := a\ndef y := x");
  incomplete(e, "explicit", "def a : Flag := flagYes",
             "def a : Flag := flagYes\ndef x := a\ndef y := x", "x");
  apply(e, "normal", 0, paths);
  incomplete(e, "normal", "def n : Nat := 40", changed, "backLaw");
  r = compare_edit(e, "normal", 1, prefix, changed, NULL);
  assert(r.parsed == 2 && r.hashed == 3);
  ok = editor_edit(e, "normal", 2, "def n := n", strlen("def n := n"), &r);
  assert(!ok && !strcmp(e->d.code, "REFUSE_REC"));
  ok = editor_edit(e, "normal", 2, "def n := backLaw", strlen("def n := backLaw"), &r);
  assert(!ok && !strcmp(e->d.code, "REFUSE_REC"));
  ok = editor_edit(e, "normal", 2, "def n := m\ndef m := 1", strlen("def n := m\ndef m := 1"), &r);
  assert(!ok && !strcmp(e->d.code, "REFUSE_REC"));
  close_ok(e);
  close_ok(open_at(path, DB_READ));
  puts("S3 repairs: explicit, inferred, normalized changes and ordering controls passed");
}

static void obligations(void) {
  static const struct {
    const char *ns, *old, *change, *caller, *failure;
  } tests[] = {
    {"range", "def a := 41", "def a := 18446744073709551615",
     "def b := natAdd a 1", "SAFETY_RANGE"},
    {"carry", "def a := 1", "def a := 2",
     "def b : Nat -> Nat := fun n => natAdd a (natMul 2 (natDiv n 2))", "SAFETY_RANGE"},
    {"divisor", "def a := 2", "def a := 0",
     "def b : Nat -> Nat := fun n => natDiv n a", "SAFETY_DIVISOR"},
    {"bound", "def a := 64", "def a := 65",
     "def b : Nat := fold (fun x => x) 42 a", "SAFETY_WORK"},
    {"admission", "def A : Type 0 := Index 2", "def A : Type 0 := Index 3",
     "def b : Presentation := present A 2", "PRESENT_BOUND"}
  };
  static const char before[] =
    "def amount := 20\ndef untouched := 7\ndef twice := natAdd amount amount\n"
    "def result : Nat := natAdd twice 2\ndef law : Eq Nat result 42 := refl";
  static const char after[] =
    "def amount := natAdd 19 1\ndef untouched := 7\ndef twice := natAdd amount amount\n"
    "def result : Nat := natAdd twice 2\ndef law : Eq Nat result 42 := refl";
  static const char renamed[] =
    "def value := 20\ndef untouched := 7\ndef twice := natAdd value value\n"
    "def result : Nat := natAdd twice 2\ndef law : Eq Nat result 42 := refl";
  Editor *e;
  Receipt r;
  Arena a;
  Definition x;
  unsigned i;
  int ok;
  snprintf(path, sizeof path, "%s/obligations.db", dir);
  e = open_at(path, DB_CREATE);
  arena_init(&a, 16u << 20);
  for (i = 0; i < sizeof tests / sizeof *tests; ++i) {
    char text[512];
    snprintf(text, sizeof text, "%s\n%s", tests[i].old, tests[i].caller);
    compare_edit(e, tests[i].ns, 0, text, text, NULL);
    snprintf(text, sizeof text, "%s\n%s", tests[i].change, tests[i].caller);
    compare_edit(e, tests[i].ns, 1, tests[i].change, text, tests[i].failure);
  }
  apply(e, "chain", 0, before);
  x = definition(e, &a, "chain", 1, "untouched");
  r = compare_edit(e, "chain", 1, "def amount := natAdd 19 1", after, NULL);
  assert(r.parsed == 1 && r.hashed == 4 && r.replayed == 5 && r.reused == 2);
  assert(digest_eq(x.hash, definition(e, &a, "chain", 2, "untouched").hash));
  x = definition(e, &a, "chain", 2, "amount");
  ok = editor_rename(e, "chain", 2, "amount", x.hash, "value");
  assert(ok);
  r = compare_edit(e, "chain", 3, "def value := 20", renamed, NULL);
  assert(r.parsed == 1 && r.hashed == 4 && r.replayed == 5 && r.reused == 2);
  close_ok(e);
  close_ok(open_at(path, DB_READ));
  arena_release(&a);
  puts("S3 replay: range, carry, divisor, work, admission and checked substitution passed");
}

static void diagnostics(void) {
  Editor *e;
  Receipt r;
  Problem p, q;
  Arena a;
  Definition law;
  const char *bad = "def amount : Nat := 40";
  int ok;
  snprintf(path, sizeof path, "%s/diagnostics.db", dir);
  e = open_at(path, DB_CREATE);
  arena_init(&a, 16u << 20);
  apply(e, "diag", 0, read_source("probe/s1/before.lang"));
  law = definition(e, &a, "diag", 1, "okAmount");
  ok = editor_edit(e, "diag", 1, bad, strlen(bad), &r);
  assert(!ok && editor_problem(e, &p));
  assert(!strcmp(p.reason.def, "okAmount") && !strcmp(p.reason.code, "TYPE_REFL"));
  assert(p.line == 2 && p.col == 1 && p.width == 3 && !strcmp(p.subject, "okAmount"));
  assert(digest_eq(p.old_type, law.type) && !digest_eq(p.old_type, p.new_type));
  assert(same_bytes(p.old_normal, law.normal) && p.new_normal.n);
  assert(digest_eq(p.new_type, identify(TYPE_ID, p.new_normal)));
  assert(!digest_eq(p.detail, (Digest){{0}}));
  ok = editor_edit(e, "diag", 1, bad, strlen(bad), &r);
  assert(!ok && editor_problem(e, &q) && digest_eq(p.detail, q.detail));
  ok = editor_explain(e, "diag", 1, bad, strlen(bad), p.detail, &q);
  assert(ok && digest_eq(p.detail, q.detail) && same_bytes(law.normal, q.old_normal));
  bad = "def amount : Nat := natAdd 39 1";
  ok = editor_explain(e, "diag", 1, bad, strlen(bad), p.detail, &q);
  assert(!ok && !strcmp(e->d.code, "DB_DETAIL"));
  ok = editor_explain(e, "diag", 1, "def amount := 41", strlen("def amount := 41"), p.detail, &q);
  assert(!ok && !strcmp(e->d.code, "DB_DETAIL"));
  apply(e, "other", 0, "def a := 41\n  def b := a");
  bad = "def a := flagYes";
  ok = editor_edit(e, "other", 1, bad, strlen(bad), &r);
  assert(!ok && editor_problem(e, &q) && !digest_eq(p.detail, q.detail));
  assert(!strcmp(q.reason.def, "b") && !strcmp(q.subject, "a"));
  assert(q.line == 2 && q.col == 3 && q.width == 3 && !strcmp(q.reason.code, "DB_REPAIR"));
  assert(q.old_normal.n && q.new_normal.n && !digest_eq(q.old_type, q.new_type));
  bad = "\ndef x := @";
  ok = editor_edit(e, "diag", 1, bad, strlen(bad), &r);
  assert(!ok && editor_problem(e, &q) && q.line == 2 && q.col == 10 && q.width == 1);
  assert(!q.old_normal.n && !q.new_normal.n);
  definition(e, &a, "diag", 1, "amount");
  assert(!editor_problem(e, &q));
  close_ok(e);
  arena_release(&a);
  puts("S3 diagnostics: failed proof, missing repair, lexical span and detail keys passed");
}

static const char old_program[] = "def a := 41\ndef b := natAdd a 1";
static const char replacement[] = "def a := 40";

static void missing_receipt(Editor *e, const char *ns, Digest id) {
  Receipt out;
  int ok = editor_reconcile(e, ns, id, &out);
  assert(!ok && !strcmp(e->d.code, "DB_UNCOMMITTED"));
}

static void same_receipt(Editor *e, const char *ns, Receipt expected) {
  Receipt got;
  int ok = editor_reconcile(e, ns, expected.id, &got);
  if (!ok) diag_print(&e->d, stderr);
  assert(ok && got.version == expected.version && digest_eq(got.id, expected.id));
  assert(digest_eq(got.before, expected.before) && digest_eq(got.after, expected.after));
}

static Editor *racer;
static Receipt winner, first;
static int inspected;

static void change_first(Editor *e) {
  e->before_lock = NULL;
  winner = apply(racer, "main", 2, "def a := 39");
}

static void see_old(Editor *e) {
  Head h;
  int ok = head_of(racer, "main", &h);
  assert(ok && digest_eq(h.id, first.id) && digest_eq(h.root, first.after));
  assert(sqlite3_txn_state(e->db, "main") == SQLITE_TXN_WRITE);
  assert(sqlite3_txn_state(racer->db, "main") == SQLITE_TXN_READ);
  ++inspected;
}

static void conflicts(void) {
  Editor *e, *w, *reader;
  Arena a;
  Receipt r, second;
  Definition x, y;
  Head h;
  double start, lock_time, commit_time;
  int ok;
  snprintf(path, sizeof path, "%s/conflict.db", dir);
  e = open_at(path, DB_CREATE);
  first = apply(e, "main", 0, old_program);
  w = open_at(path, DB_WRITE);
  reader = open_at(path, DB_READ);
  arena_init(&a, 16u << 20);
  x = definition(reader, &a, "main", 1, "b");
  sql(w->db, "BEGIN IMMEDIATE");
  start = now();
  ok = editor_edit(e, "main", 1, replacement, strlen(replacement), &r);
  lock_time = now() - start;
  assert(!ok && !strcmp(e->d.code, "DB_BUSY") && lock_time >= DB_BUSY_MS / 2000.0);
  sql(w->db, "ROLLBACK");
  assert(r.version == 2);
  missing_receipt(e, "main", r.id);
  racer = reader;
  ok = begin_read(reader) && head_of(reader, "main", &h);
  assert(ok && h.stamp == 1);
  e->before_commit = see_old;
  start = now();
  ok = editor_edit(e, "main", 1, replacement, strlen(replacement), &r);
  commit_time = now() - start;
  assert(!ok && !strcmp(e->d.code, "DB_BUSY") && inspected == 1);
  assert(commit_time >= DB_BUSY_MS / 2000.0);
  e->before_commit = NULL;
  ok = head_of(reader, "main", &h) && commit(reader);
  assert(ok && h.stamp == 1 && digest_eq(first.id, h.id));
  missing_receipt(e, "main", r.id);
  assert(digest_eq(definition(e, &a, "main", 1, "b").hash, x.hash));
  second = apply(e, "main", 1, replacement);
  assert(digest_eq(second.id, r.id));
  y = definition(reader, &a, "main", 2, "b");
  assert(!digest_eq(x.hash, y.hash));
  same_receipt(reader, "main", second);
  missing_receipt(reader, "other", second.id);
  racer = w;
  e->before_lock = change_first;
  ok = editor_edit(e, "main", 2, "def a := 38", strlen("def a := 38"), &r);
  assert(!ok && !strcmp(e->d.code, "DB_STALE"));
  assert(!digest_eq(r.id, winner.id));
  missing_receipt(e, "main", r.id);
  same_receipt(e, "main", winner);
  same_receipt(reader, "main", first);
  assert(!digest_eq(definition(e, &a, "main", 3, "b").hash, y.hash));
  ok = editor_edit(e, "main", 2, replacement, strlen(replacement), &r);
  assert(!ok && !strcmp(e->d.code, "DB_STALE"));
  racer = NULL;
  arena_release(&a);
  close_ok(w);
  close_ok(reader);
  close_ok(e);
  close_ok(open_at(path, DB_READ));
  printf("S3 writers: old/new snapshot, lock %.6f s, busy commit %.6f s, stale result refused\n",
         lock_time, commit_time);
}

static void stop_before_commit(Editor *e) {
  int rc = sqlite3_db_cacheflush(e->db);
  assert(rc == SQLITE_OK && sqlite3_txn_state(e->db, "main") == SQLITE_TXN_WRITE);
  _exit(73);
}

static void absent(const char *file, const char *suffix) {
  char name[512];
  int rc = snprintf(name, sizeof name, "%s%s", file, suffix);
  assert(rc > 0 && rc < (int)sizeof name);
  rc = access(name, F_OK);
  assert(rc == -1 && errno == ENOENT);
}

static void no_side_files(const char *file) {
  absent(file, "-journal");
  absent(file, "-wal");
  absent(file, "-shm");
}

/* No SQLite handles cross the fork. The parent gets the proposed
   edit ID, but no success or failure reply from the editor. */
static Digest interrupt(int after) {
  int status, rc, fds[2];
  pid_t child, ended;
  FILE *notice;
  char hex[65];
  Digest id;
  unsigned i;
  rc = pipe(fds);
  assert(!rc);
  child = fork();
  assert(child >= 0);
  if (!child) {
    Editor *e = open_at(path, DB_WRITE);
    int ok;
    Receipt r;
    close(fds[0]);
    notice = fdopen(fds[1], "w");
    assert(notice);
    editor_notices(e, notice);
    if (!after) e->before_commit = stop_before_commit;
    ok = editor_edit(e, "main", 1, replacement, strlen(replacement), &r);
    if (!ok) diag_print(&e->d, stderr);
    assert(ok && after);
    _exit(74);
  }
  close(fds[1]);
  notice = fdopen(fds[0], "r");
  assert(notice);
  rc = fscanf(notice, "pending %64s", hex);
  assert(rc == 1 && strlen(hex) == 64);
  for (i = 0; i < 32; ++i) {
    unsigned b;
    rc = sscanf(hex + 2*i, "%2x", &b);
    assert(rc == 1);
    id.b[i] = (unsigned char)b;
  }
  rc = fclose(notice);
  assert(!rc);
  ended = waitpid(child, &status, 0);
  assert(ended == child && WIFEXITED(status) && WEXITSTATUS(status) == (after ? 74 : 73));
  return id;
}

static void recovery(void) {
  static const unsigned char magic[] = {0xd9,0xd5,0x05,0xf9,0x20,0xa1,0x63,0xd7};
  unsigned char header[8];
  char journal[512];
  Editor *e;
  Arena a;
  Receipt before, written;
  Digest id, again;
  Definition x;
  FILE *f;
  struct stat st;
  int rc;
  size_t n;
  snprintf(path, sizeof path, "%s/recover.db", dir);
  snprintf(journal, sizeof journal, "%s-journal", path);
  e = open_at(path, DB_CREATE);
  before = apply(e, "main", 0, old_program);
  arena_init(&a, 16u << 20);
  x = definition(e, &a, "main", 1, "b");
  close_ok(e);
  no_side_files(path);
  id = interrupt(0);
  rc = stat(journal, &st);
  assert(!rc && st.st_size > 512);
  f = fopen(journal, "rb");
  assert(f);
  n = fread(header, 1, sizeof header, f);
  rc = fclose(f);
  assert(!rc && n == 8 && !memcmp(header, magic, 8));
  e = open_at(path, DB_WRITE);
  missing_receipt(e, "main", id);
  same_receipt(e, "main", before);
  assert(digest_eq(definition(e, &a, "main", 1, "b").hash, x.hash));
  assert(scalar(e->db, "SELECT count(*) FROM objects") == 2);
  close_ok(e);
  no_side_files(path);
  again = interrupt(1);
  assert(digest_eq(id, again));
  e = open_at(path, DB_WRITE);
  rc = editor_reconcile(e, "main", id, &written);
  assert(rc && written.version == 2 && digest_eq(written.before, before.after));
  assert(!digest_eq(written.before, written.after));
  assert(!digest_eq(definition(e, &a, "main", 2, "b").hash, x.hash));
  close_ok(e);
  no_side_files(path);
  arena_release(&a);
  printf("S3 recovery: %lld journal bytes, recovered old graph, reconciled lost commit reply\n",
         (long long)st.st_size);
}

typedef struct {
  Definition live, old;
  Page calls, deps, tail, types;
} Observations;

static Observations observe(Editor *e, Arena *a, Receipt first_edit, Digest old) {
  Observations seen;
  int ok, rev;
  ok = editor_version(e, "sample", &rev);
  assert(ok && rev == 3);
  same_receipt(e, "sample", first_edit);
  seen.live = definition(e, a, "sample", 3, "price");
  ok = editor_type(e, a, "sample", 3, NULL, &old, &seen.old);
  assert(ok && seen.old.version == 1 && !digest_eq(seen.old.hash, seen.live.hash));
  seen.calls = page(e, a, "sample", 3, CALLERS, "price", 8, NULL);
  seen.deps = page(e, a, "sample", 3, DEPENDENTS, "price", 2, NULL);
  seen.tail = page(e, a, "sample", 3, DEPENDENTS, "price", 2, &seen.deps.next);
  seen.types = page(e, a, "sample", 3, MATCH, "Nat", 8, NULL);
  assert(seen.calls.count == 1 && seen.deps.count == 2 && seen.tail.count == 1);
  assert(seen.types.count == 3 && !seen.tail.next.offset);
  return seen;
}

static void same_page(const Page *before, const Page *after) {
  unsigned i, j;
  assert(before->count == after->count && before->next.offset == after->next.offset);
  assert(digest_eq(before->next.binding, after->next.binding));
  for (i = 0; i < before->count; ++i) {
    const Hit *x = before->items+i, *y = after->items+i;
    assert(!strcmp(x->name, y->name) && digest_eq(x->hash, y->hash) && digest_eq(x->type, y->type));
    assert(x->kinds == y->kinds && x->terms == y->terms && x->types == y->types);
    assert(x->length == y->length);
    for (j = 0; j < x->length; ++j) assert(digest_eq(x->path[j], y->path[j]));
  }
}

static void same_definition(const Definition *x, const Definition *y) {
  assert(!strcmp(x->name, y->name) && digest_eq(x->hash, y->hash) && digest_eq(x->type, y->type));
  assert(x->line == y->line && x->col == y->col && x->version == y->version);
  assert(same_bytes(x->normal, y->normal) && same_bytes(x->syntax, y->syntax));
  assert(same_bytes(x->code, y->code) && digest_eq(identify(CODE_ID, x->code), x->hash));
  assert(same_bytes(x->inferred, y->inferred));
}

static void transfer(void) {
  const char *source =
    "def n := 41\ndef more := natAdd n 1\ndef less := natSub more 1\n"
    "def proofN : Eq Nat more 42 := refl";
  char folder[256], dest[300], marker[300];
  Editor *e;
  Diag d;
  Arena a;
  FILE *f;
  Receipt first_edit;
  int ok, rc, count = 0;
  DIR *files;
  struct dirent *ent;
  struct stat st;
  Definition x, latest;
  Observations before, after;
  arena_init(&a, 32u << 20);
  snprintf(path, sizeof path, "%s/closed.db", dir);
  snprintf(folder, sizeof folder, "%s/moved", dir);
  snprintf(dest, sizeof dest, "%s/one.db", folder);
  snprintf(marker, sizeof marker, "%s-journal", path);
  rc = mkdir(folder, 0700);
  assert(!rc);
  f = fopen(marker, "wb");
  assert(f);
  rc = fclose(f);
  assert(!rc);
  e = editor_open(path, DB_CREATE, &d);
  assert(!e && !strcmp(d.code, "DB_SIDECAR"));
  absent(path, "");
  rc = unlink(marker);
  assert(!rc);
  e = open_at(path, DB_CREATE);
  first_edit = apply(e, "sample", 0, source);
  x = definition(e, &a, "sample", 1, "n");
  apply(e, "sample", 1, "def n := natAdd 40 1");
  latest = definition(e, &a, "sample", 2, "n");
  ok = editor_rename(e, "sample", 2, "n", latest.hash, "price");
  assert(ok);
  before = observe(e, &a, first_edit, x.hash);
  close_ok(e);
  no_side_files(path);
  f = fopen(marker, "wb");
  assert(f);
  rc = fclose(f);
  assert(!rc);
  ok = editor_copy(path, dest, &d);
  assert(!ok && !strcmp(d.code, "DB_SIDECAR"));
  absent(dest, "");
  rc = unlink(marker);
  assert(!rc);
  ok = editor_copy(path, marker, &d);
  assert(!ok && !strcmp(d.code, "DB_FILE"));
  absent(marker, "");
  e = editor_open(marker, DB_CREATE, &d);
  assert(!e && !strcmp(d.code, "DB_FILE"));
  absent(marker, "");
  ok = editor_copy(path, dest, &d);
  if (!ok) diag_print(&d, stderr);
  assert(ok);
  ok = editor_copy(path, dest, &d);
  assert(!ok && !strcmp(d.code, "DB_FILE"));
  no_side_files(path);
  no_side_files(dest);
  rc = stat(dest, &st);
  assert(!rc && (st.st_mode & 0777) == 0600);
  files = opendir(folder);
  assert(files);
  while ((ent = readdir(files))) {
    if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
    assert(!strcmp(ent->d_name, "one.db"));
    ++count;
  }
  rc = closedir(files);
  assert(!rc && count == 1);
  e = open_at(dest, DB_READ);
  after = observe(e, &a, first_edit, x.hash);
  same_definition(&before.live, &after.live);
  same_definition(&before.old, &after.old);
  same_page(&before.calls, &after.calls);
  same_page(&before.deps, &after.deps);
  same_page(&before.tail, &after.tail);
  same_page(&before.types, &after.types);
  close_ok(e);
  no_side_files(dest);
  arena_release(&a);
  printf("S3 transfer: %lld bytes, one file, closed handles, all queries matched\n",
         (long long)st.st_size);
}

static void aliases(void) {
  const char *initial = "def a := 4\ndef b := 4\ndef x := a\ndef y := b";
  const char *reordered = "def b := 4\ndef a := 4\ndef y := b\ndef x := a";
  const char *delta = "def a := flagYes\ndef x := a";
  const char *full = "def a := flagYes\ndef b := 4\ndef x := a\ndef y := b";
  Editor *e;
  Arena a;
  Receipt r;
  Definition x, y, kept;
  Page p;
  snprintf(path, sizeof path, "%s/aliases.db", dir);
  e = open_at(path, DB_CREATE);
  arena_init(&a, 16u << 20);
  apply(e, "sample", 0, initial);
  apply(e, "reordered", 0, reordered);
  x = definition(e, &a, "sample", 1, "x");
  y = definition(e, &a, "sample", 1, "y");
  kept = definition(e, &a, "sample", 1, "x");
  same_definition(&x, &kept);
  assert(digest_eq(x.hash, y.hash) && same_bytes(x.code, y.code));
  assert(digest_eq(x.hash, definition(e, &a, "reordered", 1, "x").hash));
  assert(scalar(e->db, "SELECT count(*) FROM objects") == 2);
  p = page(e, &a, "sample", 1, CALLERS, "a", 8, NULL);
  assert(p.count == 2);
  incomplete(e, "sample", "def a := flagYes", full, "x");
  r = compare_edit(e, "sample", 1, delta, full, NULL);
  assert(r.hashed == 3 && r.parsed == 2);
  close_ok(e);
  e = open_at(path, DB_READ);
  kept = definition(e, &a, "sample", 2, "y");
  assert(digest_eq(kept.hash, y.hash) && same_bytes(kept.code, y.code));
  assert(!digest_eq(kept.hash, definition(e, &a, "sample", 2, "x").hash));
  p = page(e, &a, "sample", 2, CALLERS, "a", 8, NULL);
  assert(p.count == 1 && !strcmp(p.items[0].name, "x"));
  p = page(e, &a, "sample", 2, CALLERS, "b", 8, NULL);
  assert(p.count == 1 && !strcmp(p.items[0].name, "y"));
  close_ok(e);
  arena_release(&a);
  puts("S3 aliases: shared code and evidence, independent reference routes passed");
}

static void signatures(void) {
  Editor *e;
  Arena a;
  Page p;
  int ok;
  snprintf(path, sizeof path, "%s/signatures.db", dir);
  e = open_at(path, DB_CREATE);
  arena_init(&a, 16u << 20);
  apply(e, "boxes", 0, read_source("test/s2/box.lang"));
  p = page(e, &a, "boxes", 1, MATCH, "Sigma (u : Nat) (Eq Nat u (natAdd 40 2))", 8, NULL);
  assert(p.count == 1 && !strcmp(p.items[0].name, "exact"));
  p = page(e, &a, "boxes", 1, MATCH, "Path Nat 1 2", 8, NULL);
  assert(!p.count);
  apply(e, "alias", 0, read_source("test/s2/aliases.lang"));
  p = page(e, &a, "alias", 1, MATCH, "(p : Flag) -> Path Flag p p", 8, NULL);
  assert(p.count == 1 && !strcmp(p.items[0].name, "aliasLaw"));
  p = page(e, &a, "alias", 1, MATCH, "Path Nat 42 42", 8, NULL);
  assert(p.count == 1 && !strcmp(p.items[0].name, "answer"));
  apply(e, "dim", 0, "def self : (i : I) -> DimEq i i := fun j => refl");
  p = page(e, &a, "dim", 1, MATCH, "(r : I) -> DimEq (rev (rev r)) r", 8, NULL);
  assert(p.count == 1 && !strcmp(p.items[0].name, "self"));
  ok = editor_page(e, &a, "dim", 1, MATCH, "(i : I) -> DimEq i j", 8, NULL, &p);
  assert(!ok);
  arena_release(&a);
  close_ok(e);
  puts("S3 signatures: scalar Sigma, empty path, finite law, aliases and dimension equality passed");
}

static void refused_programs(void) {
  FILE *list = fopen("test/s2/refuse/expect.txt", "r");
  Editor *e;
  unsigned n = 0, errors = 0;
  sqlite3_int64 changes;
  int rc;
  char file[256], relative[160], code[100];
  assert(list);
  snprintf(path, sizeof path, "%s/refuse.db", dir);
  e = open_at(path, DB_CREATE);
  changes = sqlite3_total_changes64(e->db);
  while (fscanf(list, "%159s %99s", relative, code) == 2) {
    Receipt r;
    const char *source;
    int ok;
    snprintf(file, sizeof file, "test/s2/refuse/%s", relative);
    source = read_source(file);
    ok = editor_edit(e, "empty", 0, source, strlen(source), &r);
    if (ok || !e->d.set || strcmp(code, e->d.code)) {
      fprintf(stderr, "%s expected %s, got %s\n", file, code, e->d.set ? e->d.code : "no refusal");
      ++errors;
    }
    assert(!ok && sqlite3_total_changes64(e->db) == changes);
    ++n;
  }
  assert(n == 320 && !errors && feof(list) && !ferror(list));
  rc = fclose(list);
  assert(!rc);
  assert(!scalar(e->db, "SELECT count(*) FROM edits"));
  close_ok(e);
  printf("S3 refusal corpus: %u exact S2 errors, no writes\n", n);
}

static void limits(void) {
  char text[65536];
  char command[128];
  Editor *e;
  Arena a;
  Receipt r, last;
  Definition x, y;
  unsigned i;
  size_t used = 0;
  int ok, version, count;
  snprintf(path, sizeof path, "%s/limits.db", dir);
  e = open_at(path, DB_CREATE);
  arena_init(&a, 16u << 20);
  apply(e, "main", 0, old_program);
  x = definition(e, &a, "main", 1, "b");
  ok = editor_edit(e, "main", 1, "def a := 0\0ignored", 18, &r);
  assert(!ok && !strcmp(e->d.code, "DB_INPUT"));
  ok = editor_edit(e, "main", 1, text, SOURCE_MAX_BYTES + 1, &r);
  assert(!ok && !strcmp(e->d.code, "DB_INPUT"));
  for (i = 0; i <= SG_DEFS; ++i) {
    used += snprintf(text + used, sizeof text - used, "def v%u := %u\n", i, i);
    assert(used < sizeof text);
  }
  ok = editor_edit(e, "main", 1, text, used, &r);
  assert(!ok && !strcmp(e->d.code, "DB_LIMIT"));
  used = (size_t)snprintf(text, sizeof text, "def nested := long");
  for (i = 0; i < SG_DEPTH + 1; ++i) {
    used += snprintf(text + used, sizeof text - used, " 0");
    assert(used < sizeof text);
  }
  ok = editor_edit(e, "main", 1, text, used, &r);
  assert(!ok && !strcmp(e->d.code, "DB_LIMIT"));
  count = scalar(e->db, "PRAGMA page_count");
  snprintf(command, sizeof command, "PRAGMA max_page_count=%d", count);
  assert(scalar(e->db, command) == count);
  used = 0;
  for (i = 0; i < 50; ++i)
    used += snprintf(text + used, sizeof text - used, "def b%u := natAdd a %u\n", i, i);
  ok = editor_edit(e, "main", 1, text, used, &r);
  assert(!ok && !strcmp(e->d.code, "DB_LIMIT"));
  close_ok(e);
  e = open_at(path, DB_WRITE);
  y = definition(e, &a, "main", 1, "b");
  same_definition(&x, &y);
  assert(scalar(e->db, "SELECT count(*) FROM edits") == 1);
  assert(scalar(e->db, "SELECT count(*) FROM objects") == 2);
  for (i = 1; i < DB_EDITS; ++i) {
    snprintf(text, sizeof text, "def a := %u", i);
    last = apply(e, "main", (int)i, text);
  }
  ok = editor_edit(e, "main", DB_EDITS, replacement, strlen(replacement), &r);
  assert(!ok && !strcmp(e->d.code, "DB_LIMIT"));
  close_ok(e);
  e = open_at(path, DB_READ);
  ok = editor_version(e, "main", &version);
  assert(ok && version == DB_EDITS);
  same_receipt(e, "main", last);
  assert(scalar(e->db, "SELECT count(*) FROM edits") == DB_EDITS);
  close_ok(e);
  arena_release(&a);
  printf("S3 limits: input, names, depth, full database, %d edits and rollback passed\n", DB_EDITS);
}

static void function_edits(void) {
  static const char initial[] =
    "def count : Flag -> Nat := fun f => flagIf f 2 3\n"
    "def addOne := fun (f : Flag) => natAdd (count f) 1\n"
    "def value := addOne flagYes\n"
    "def loop : Flag -> Nat := fun f => fold (fun n => natAdd n 1) 0 (count f)";
  static const char new_fn[] =
    "def count : Flag -> Nat := fun x => flagIf x 4 1";
  static const char bad_fn[] =
    "def count : Flag -> Nat := fun x => flagIf x 65 1";
  static const char with_alias[] =
    "def Word : Type 0 := Nat\ndef indexWord : Word := 2\n"
    "def twiceWord : Word := natAdd indexWord indexWord";
  static const char after_alias[] =
    "def Word : Type 0 := Nat\ndef indexWord : Word := 3\n"
    "def twiceWord : Word := natAdd indexWord indexWord";
  Editor *e;
  Receipt r;
  const char *callers = strchr(initial, '\n');
  char full[512];
  snprintf(path, sizeof path, "%s/functions.db", dir);
  e = open_at(path, DB_CREATE);
  apply(e, "fn", 0, initial);
  snprintf(full, sizeof full, "%s%s", new_fn, callers);
  r = compare_edit(e, "fn", 1, new_fn, full, NULL);
  assert(r.reused == 3 && r.hashed == 4 && r.replayed == 4);
  snprintf(full, sizeof full, "%s%s", bad_fn, callers);
  compare_edit(e, "fn", 2, bad_fn, full, "SAFETY_WORK");
  apply(e, "alias", 0, with_alias);
  r = compare_edit(e, "alias", 1, "def indexWord : Word := 3", after_alias, NULL);
  assert(r.reused == 1 && r.hashed == 2);
  compare_edit(e, "alias", 2, "def Word : Type 0 := Flag",
               "def Word : Type 0 := Flag\ndef indexWord : Word := 3\n"
               "def twiceWord : Word := natAdd indexWord indexWord", "TYPE_MISMATCH");
  close_ok(e);
  close_ok(open_at(path, DB_READ));
  puts("S3 substitutions: functions, applications, folds and type aliases passed");
}

static void command_replay(void) {
  Editor *e;
  Arena a;
  Problem detail;
  Receipt r;
  Definition proof, again;
  const char *initial = read_source("test/s2/bytes.lang");
  const char *delta = "def start : WordState := wordState 44 7 2";
  char full[8192];
  Page p;
  int ok;
  unsigned i, checks = 0;
  snprintf(path, sizeof path, "%s/command.db", dir);
  arena_init(&a, 16u << 20);
  e = open_at(path, DB_CREATE);
  apply(e, "bytes", 0, initial);
  proof = definition(e, &a, "bytes", 1, "verified");
  p = page(e, &a, "bytes", 1, DEPENDENTS, "start", SG_PAGE, NULL);
  for (i = 0; i < p.count; ++i) {
    const Hit *h = p.items + i;
    if (!strcmp(h->name, "valid") && (h->kinds & CONTRACT) && h->length == 2) ++checks;
    if (!strcmp(h->name, "verified") && (h->kinds & PROOF) && h->length == 3) ++checks;
  }
  assert(checks == 2);
  ok = snprintf(full, sizeof full, "%s%s", delta, strchr(initial, '\n'));
  assert(ok > 0 && ok < (int)sizeof full);
  compare_edit(e, "bytes", 1, delta, full, "PATH_ENDPOINT");
  ok = editor_edit(e, "bytes", 1, delta, strlen(delta), &r);
  assert(!ok && editor_problem(e, &detail));
  assert(!strcmp(detail.reason.def, "verified") && detail.line == proof.line);
  assert(detail.old_normal.n && detail.new_normal.n);
  assert(same_bytes(detail.old_normal, proof.normal));
  assert(!digest_eq(detail.new_type, detail.old_type));
  close_ok(e);
  e = open_at(path, DB_READ);
  again = definition(e, &a, "bytes", 1, "verified");
  same_definition(&proof, &again);
  close_ok(e);
  arena_release(&a);
  puts("S3 local command: changed state replays reply and path, old graph stays visible");
}

static void branches(void) {
  char other[256];
  Editor *left, *right;
  Arena a;
  Digest old;
  Page first_page, next_page;
  const char *bad = "def x := @";
  Receipt r;
  Problem f, g;
  int ok;
  snprintf(path, sizeof path, "%s/branch.db", dir);
  snprintf(other, sizeof other, "%s/fork.db", dir);
  left = open_at(path, DB_CREATE);
  right = open_at(other, DB_CREATE);
  arena_init(&a, 16u << 20);
  apply(left, "main", 0, old_program);
  apply(right, "main", 0, old_program);
  old = definition(left, &a, "main", 1, "a").hash;
  first_page = page(left, &a, "main", 1, MATCH, "Nat", 1, NULL);
  next_page = page(right, &a, "main", 1, MATCH, "Nat", 1, &first_page.next);
  assert(next_page.count == 1 && !strcmp(next_page.items[0].name, "b"));
  ok = editor_edit(left, "main", 1, bad, strlen(bad), &r);
  assert(!ok && editor_problem(left, &f));
  ok = editor_explain(right, "main", 1, bad, strlen(bad), f.detail, &g);
  assert(ok && digest_eq(f.detail, g.detail));
  ok = editor_rename(left, "main", 1, "a", old, "aa");
  assert(ok);
  ok = editor_rename(right, "main", 1, "a", old, "zz");
  assert(ok);
  first_page = page(left, &a, "main", 2, MATCH, "Nat", 1, NULL);
  assert(first_page.next.offset == 1 && !strcmp(first_page.items[0].name, "aa"));
  ok = editor_page(right, &a, "main", 2, MATCH, "Nat", 1, &first_page.next, &next_page);
  assert(!ok && !strcmp(right->d.code, "DB_CURSOR"));
  ++first_page.next.offset;
  ok = editor_page(left, &a, "main", 2, MATCH, "Nat", 1, &first_page.next, &next_page);
  assert(!ok && !strcmp(left->d.code, "DB_CURSOR"));
  ok = editor_edit(left, "main", 2, bad, strlen(bad), &r);
  assert(!ok && editor_problem(left, &f));
  ok = editor_explain(right, "main", 2, bad, strlen(bad), f.detail, &g);
  assert(!ok && !strcmp(right->d.code, "DB_DETAIL"));
  close_ok(right);
  close_ok(left);
  arena_release(&a);
  puts("S3 branches: identical edit and version, different names, stale cursor and detail refused");
}

static void remove_tree(const char *root) {
  DIR *d = opendir(root);
  struct dirent *ent;
  int rc;
  assert(d);
  while ((ent = readdir(d)) != NULL) {
    char child[512];
    struct stat st;
    int n;
    if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
    n = snprintf(child, sizeof child, "%s/%s", root, ent->d_name);
    assert(n > 0 && n < (int)sizeof child);
    rc = lstat(child, &st);
    assert(!rc);
    if (S_ISDIR(st.st_mode)) remove_tree(child);
    else {
      rc = unlink(child);
      assert(!rc);
    }
  }
  rc = closedir(d);
  assert(!rc);
  rc = rmdir(root);
  assert(!rc);
}

static int submit(Editor *e, const char *ns, int version, const char *text, Receipt *r) {
  return editor_edit(e, ns, version, text, strlen(text), r);
}

static void review_regressions(void) {
  static char fuel_src[32768];
  Editor *e;
  Arena a;
  Receipt r;
  Problem p;
  Page pg;
  Rows rows;
  char name63[64], name64[65], src[512];
  size_t pos = 0;
  unsigned i;
  int ok;
  arena_init(&a, 32u << 20);
  /* F01/F07: type-valued subterms in term position keep TYPE_EDGE across edits and reopen. */
  snprintf(path, sizeof path, "%s/review-sub.db", dir);
  e = open_at(path, DB_CREATE);
  apply(e, "s1", 0, "def a : Nat := 1\ndef Word : Type 0 := Nat\n"
                    "def k : Nat := (fun (T : Type 0) => natAdd a 1) Word");
  compare_edit(e, "s1", 1, "def a : Nat := 2",
               "def a : Nat := 2\ndef Word : Type 0 := Nat\n"
               "def k : Nat := (fun (T : Type 0) => natAdd a 1) Word", NULL);
  pg = page(e, &a, "s1", 2, CALLERS, "Word", SG_PAGE, NULL);
  assert(pg.count == 0);
  apply(e, "s2", 0, "def a : Nat := 1\n"
                    "def f : Nat := (fun (A : Type 0) => 0) ((fun (x : Nat) => Nat) a)");
  compare_edit(e, "s2", 1, "def a : Nat := 2",
               "def a : Nat := 2\n"
               "def f : Nat := (fun (A : Type 0) => 0) ((fun (x : Nat) => Nat) a)", NULL);
  pg = page(e, &a, "s2", 2, CALLERS, "a", SG_PAGE, NULL);
  assert(pg.count == 0);
  /* F09: embedded Path proof in kernel def appears with PROOF|TEST in DEPENDENTS. */
  apply(e, "kpath", 0, "def a : Nat := 1\ndef k : Nat := at (asTerm (Path Nat a 1) refl) i0");
  pg = page(e, &a, "kpath", 1, DEPENDENTS, "a", SG_PAGE, NULL);
  assert(pg.count == 1 && !strcmp(pg.items[0].name, "k") &&
         (pg.items[0].kinds & (PROOF | TEST)) == (PROOF | TEST));
  /* F05/F02: attempted_type populates new_normal/new_type on failed History, CellAlgebra, and scalar-annotated kernel defs. */
  ok = submit(e, "hist", 0,
              "def H : History := signerHistory 1 1\n"
              "def bad : Path (Hist H) (hUnit H) (hLetter H 0) := refl", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "PATH_ENDPOINT") && p.new_normal.n);
  apply(e, "hist", 0,
        "def H : History := signerHistory 1 1\n"
        "def a : Hist H := hUnit H\n"
        "def ok : Path (Hist H) a (hUnit H) := refl");
  ok = submit(e, "hist", 1, "def a : Hist H := hLetter H 0", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "PATH_ENDPOINT"));
  assert(p.old_normal.n && p.new_normal.n && !digest_eq(p.old_type, p.new_type));
  {
    const char *alg = read_source("test/s2/refuse/algebra-law.lang");
    ok = submit(e, "alg", 0, alg, &r);
    assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "CELL_EQUATION") && p.new_normal.n);
  }
  ok = submit(e, "kscalar", 0, "def n : Nat := indexNat (ix 2 9)", &r);
  assert(!ok && editor_problem(e, &p) && p.new_normal.n);
  ok = submit(e, "kfuel", 0,
              "def f : Nat -> Nat := fun (k : Nat) => fold (fun x => fold (fun y => fold (fun z => z) y k) x k) 0 k\n"
              "def bad : Nat := natAdd (f 300) (indexNat (ix 2 0))", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "EVAL_FUEL") && p.new_normal.n);
  ok = submit(e, "sfuel", 0,
              "def f : Nat -> Nat := fun (k : Nat) => fold (fun x => fold (fun y => fold (fun z => z) y k) x k) 0 k\n"
              "def bad : Nat -> Nat := (fun (q : Eq Nat (f 300) 0) => fun (x : Nat) => x) refl", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "EVAL_FUEL") && p.new_normal.n);
  /* F10: merge() refuses reserved/builtin/domain names with REFUSE_NAME on the offending decl. */
  apply(e, "res", 0, "def a : Nat := 1");
  ok = submit(e, "res", 1, "def x : Nat := 2\ndef Nat : Flag := flagYes", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "REFUSE_NAME") &&
         !strcmp(p.reason.def, "Nat") && p.line == 2 && p.col == 1 && !p.new_normal.n);
  ok = submit(e, "res", 1, "def Nat : Nat := 1", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "REFUSE_NAME") && !p.new_normal.n);
  ok = submit(e, "res", 1, "def lineTotal : Nat := lineTotal", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "REFUSE_NAME") &&
         !strcmp(p.reason.def, "lineTotal") && !p.new_normal.n);
  /* F15/F16: truncated >63-byte names, duplicate spans, and domain collisions. */
  memset(name63, 'a', 63);
  name63[63] = 0;
  memset(name64, 'a', 64);
  name64[64] = 0;
  snprintf(src, sizeof src, "def %s : Nat := 1", name64);
  ok = submit(e, "long0", 0, src, &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "REFUSE_NAME") &&
         p.line == 1 && p.col == 1 && p.width == 3 && !strcmp(p.subject, "-") &&
         !p.old_normal.n && !p.new_normal.n);
  snprintf(src, sizeof src, "def %s : Nat := 1", name63);
  apply(e, "long1", 0, src);
  snprintf(src, sizeof src, "\n\n\n\ndef %s : Flag := flagYes", name64);
  ok = submit(e, "long1", 1, src, &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "REFUSE_NAME") &&
         p.line == 5 && p.col == 1 && !strcmp(p.subject, "-") && !p.old_normal.n);
  snprintf(src, sizeof src, "def %s : Nat := )", name64);
  ok = submit(e, "long1", 1, src, &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "PARSE_EXPECT") &&
         !strcmp(p.subject, "-") && !p.old_normal.n);
  ok = submit(e, "dup0", 0, "def x : Nat := 1\ndef x : Flag := flagYes", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "REFUSE_NAME") &&
         p.line == 2 && p.col == 1 && !p.new_normal.n);
  ok = submit(e, "res", 1, "def x : Nat := 1\ndef x : Flag := flagYes", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "REFUSE_NAME") &&
         p.line == 2 && p.col == 1 && !p.new_normal.n);
  ok = submit(e, "dom0", 0, "def lineTotal : Flag := flagYes", &r);
  assert(!ok && editor_problem(e, &p) && !strcmp(p.reason.code, "REFUSE_NAME") && !p.new_normal.n);
  /* F13: sql.c checks sqlite3_column_type() before converting BLOB to TEXT. */
  diag_init(&e->d);
  rows = plain(e, "SELECT x'6162'");
  ok = step(&rows);
  assert(ok);
  (void)text_at(&rows, 0);
  ok = finish(&rows);
  assert(!ok && !strcmp(e->d.code, "DB_RECORD"));
  diag_init(&e->d);
  close_ok(e);
  close_ok(open_at(path, DB_READ));
  /* F08: per-declaration elaboration fuel stays consistent across reuse and full reopen/audit. */
  snprintf(path, sizeof path, "%s/review-fuel.db", dir);
  e = open_at(path, DB_CREATE);
  pos += (size_t)snprintf(fuel_src + pos, sizeof fuel_src - pos,
                          "def n : Nat := 1\ndef id : Nat -> Nat := fun (x : Nat) => x\n");
  for (i = 0; i < 200; ++i) {
    int w = snprintf(fuel_src + pos, sizeof fuel_src - pos,
                     "def f%u : Nat := id (fold (fun x => fold (fun y => fold (fun z => z) y n) x n) 0 n)\n",
                     i);
    assert(w > 0 && pos + (size_t)w < sizeof fuel_src);
    pos += (size_t)w;
  }
  apply(e, "fuel", 0, fuel_src);
  r = apply(e, "fuel", 1, "def n : Nat := 38");
  assert(r.reused == 200);
  close_ok(e);
  close_ok(open_at(path, DB_READ));
  arena_release(&a);
  puts("S3 review regressions: type roles, fuel, nominal diagnostics, names, SQLite types passed");
}

int main(void) {
  char *tmp = mkdtemp(dir);
  assert(tmp);
  snprintf(path, sizeof path, "%s/version.db", dir);
  schema();
  branches();
  command_replay();
  records();
  collisions();
  corpus();
  queries();
  renames();
  amounts();
  repairs();
  obligations();
  diagnostics();
  conflicts();
  recovery();
  transfer();
  aliases();
  signatures();
  refused_programs();
  limits();
  function_edits();
  review_regressions();
  remove_tree(dir);
  return 0;
}
