#include "db/internal.h"
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

#define SQL_ID "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76"
#define APP_ID 1397175041

/* Exact schema text is part of this version. Do not accept extra
   triggers, views, virtual tables or replacement indexes. */
static const char *const schema[] = {
  "CREATE TABLE profile(one INTEGER PRIMARY KEY CHECK(one=1),format INTEGER NOT NULL,"
  "suite INTEGER NOT NULL,version INTEGER NOT NULL,checker INTEGER NOT NULL,"
  "profile INTEGER NOT NULL,code INTEGER NOT NULL,type INTEGER NOT NULL) STRICT",

  "CREATE TABLE types(t BLOB PRIMARY KEY CHECK(length(t)=32),normal BLOB NOT NULL)"
  " STRICT, WITHOUT ROWID",
  "CREATE TABLE objects(h BLOB PRIMARY KEY CHECK(length(h)=32),code BLOB NOT NULL,"
  "syntax BLOB NOT NULL,inferred BLOB NOT NULL,t BLOB NOT NULL REFERENCES types,"
  "deps BLOB NOT NULL CHECK(length(deps)=32),checks INTEGER NOT NULL,"
  "evidence BLOB NOT NULL) STRICT, WITHOUT ROWID",
  "CREATE INDEX by_type ON objects(t,h)",
  "CREATE TABLE edges(src BLOB NOT NULL REFERENCES objects,dst BLOB NOT NULL REFERENCES objects,"
  "kinds INTEGER NOT NULL,terms INTEGER NOT NULL,types INTEGER NOT NULL,"
  "PRIMARY KEY(src,dst)) STRICT, WITHOUT ROWID",
  "CREATE INDEX reverse_edges ON edges(dst,src)",

  "CREATE TABLE edits(ns TEXT NOT NULL,rev INTEGER NOT NULL,id BLOB NOT NULL UNIQUE,"
  "parent BLOB NOT NULL,before_root BLOB NOT NULL,after_root BLOB NOT NULL,"
  "members INTEGER NOT NULL,manifest BLOB NOT NULL,PRIMARY KEY(ns,rev)) STRICT, WITHOUT ROWID",
  "CREATE TABLE members(ns TEXT NOT NULL,rev INTEGER NOT NULL,pos INTEGER NOT NULL,"
  "name TEXT NOT NULL,h BLOB NOT NULL REFERENCES objects,links BLOB NOT NULL,"
  "line INTEGER NOT NULL,col INTEGER NOT NULL,PRIMARY KEY(ns,rev,pos),UNIQUE(ns,rev,name),"
  "FOREIGN KEY(ns,rev) REFERENCES edits) STRICT, WITHOUT ROWID",
  "CREATE INDEX history ON members(ns,h,rev,pos)",
  "CREATE INDEX used_objects ON members(h)",
  "CREATE TABLE verdicts(ns TEXT NOT NULL,rev INTEGER NOT NULL,pos INTEGER NOT NULL,"
  "kind INTEGER NOT NULL,h BLOB NOT NULL REFERENCES objects,deps BLOB NOT NULL,"
  "checker INTEGER NOT NULL,profile INTEGER NOT NULL,passed INTEGER NOT NULL,seal BLOB NOT NULL,"
  "PRIMARY KEY(ns,rev,pos,kind),FOREIGN KEY(ns,rev,pos) REFERENCES members) STRICT, WITHOUT ROWID",
  "CREATE TABLE names(ns TEXT NOT NULL,name TEXT NOT NULL,rev INTEGER NOT NULL,"
  "pos INTEGER NOT NULL,stamp INTEGER NOT NULL,seal BLOB NOT NULL,"
  "PRIMARY KEY(ns,name),UNIQUE(ns,pos),FOREIGN KEY(ns,rev,pos) REFERENCES members)"
  " STRICT, WITHOUT ROWID",
  "CREATE INDEX newest ON names(ns,stamp)"
};

static int install(Editor *e) {
  unsigned i;
  if (!run_sql(e, "PRAGMA application_id=1397175041") || !run_sql(e, "PRAGMA user_version=1")) return 0;
  for (i = 0; i < sizeof schema / sizeof *schema; ++i)
    if (!run_sql(e, schema[i])) return 0;
  return execute(query(e, "INSERT INTO profile VALUES(1,?,?,?,?,?,?,?)", num(SG_FORMAT),
                       num(SG_SUITE), num(SG_VERSION), num(SG_CHECKER), num(SG_PROFILE),
                       num(CODE_ID), num(TYPE_ID)));
}

static int expect_int(Editor *e, const char *q, int want) {
  int got;
  return single(plain(e, q), &got) && (got == want || db_fail(e, "DB_PROFILE", "wrong file or settings"));
}

static int expect_text(Editor *e, const char *q, const char *want) {
  Rows r = plain(e, q);
  if (!step(&r) || strcmp(text_at(&r, 0), want) || step(&r))
    db_fail(e, "DB_INTEGRITY", "unexpected journal mode or integrity result");
  return finish(&r);
}

int check_schema(Editor *e) {
  int count;
  unsigned i;
  Rows r;
  if (!expect_int(e, "PRAGMA application_id", APP_ID) ||
      !expect_int(e, "PRAGMA user_version", SG_SCHEMA) ||
      !expect_int(e, "PRAGMA foreign_keys", 1) || !expect_int(e, "PRAGMA synchronous", 2) ||
      !expect_int(e, "PRAGMA page_size", 4096) ||
      !expect_text(e, "PRAGMA journal_mode", "delete") ||
      !single(plain(e, "PRAGMA page_count"), &count)) return 0;
  if (count > DB_PAGES) return db_fail(e, "DB_LIMIT", "database exceeds the page limit");
  if (!expect_int(e, "SELECT count(*) FROM sqlite_schema WHERE sql IS NOT NULL",
                  (int)(sizeof schema / sizeof *schema))) return 0;
  for (i = 0; i < sizeof schema / sizeof *schema; ++i) {
    if (!single(query(e, "SELECT count(*) FROM sqlite_schema WHERE sql=?", str(schema[i])), &count))
      return 0;
    if (count != 1) return db_fail(e, "DB_SCHEMA", "schema or index does not match");
  }
  r = plain(e, "SELECT * FROM profile");
  if (!step(&r) || number(&r, 0) != 1 || number(&r, 1) != SG_FORMAT ||
      number(&r, 2) != SG_SUITE || number(&r, 3) != SG_VERSION ||
      number(&r, 4) != SG_CHECKER || number(&r, 5) != SG_PROFILE ||
      number(&r, 6) != CODE_ID || number(&r, 7) != TYPE_ID || step(&r))
    db_fail(e, "DB_PROFILE", "incompatible version, hash domain, suite, checker or profile");
  return finish(&r);
}

static int progress(void *arg) {
  Editor *e = arg;
  return ++e->work > DB_PROGRESS;
}

int cancel(Editor *e) {
  if (!sqlite3_get_autocommit(e->db)) {
    int rc;
    e->work = 0;
    rc = sqlite3_exec(e->db, "ROLLBACK", NULL, NULL, NULL);
    if (rc != SQLITE_OK) e->writable = 0;
  }
  return 0;
}

int commit(Editor *e) {
  if (!run_sql(e, "COMMIT")) return cancel(e);
  e->changes = sqlite3_total_changes64(e->db);
  return 1;
}

int audit(Editor *e) {
  Rows r;
  if (!check_schema(e) || !expect_text(e, "PRAGMA integrity_check", "ok")) return 0;
  r = plain(e, "PRAGMA foreign_key_check");
  if (step(&r)) db_fail(e, "DB_FOREIGN", "foreign key check failed");
  return finish(&r) && check_history_db(e);
}

int begin_read(Editor *e) {
  int version;
  diag_init(&e->d);
  arena_release(&e->details);
  e->problem = (Problem){0};
  e->problem_context = (Digest){{0}};
  e->work = 0;
  if (!run_sql(e, "BEGIN") || !single(plain(e, "PRAGMA data_version"), &version)) return cancel(e);
  if (e->version != version || e->changes != sqlite3_total_changes64(e->db)) {
    forget_batch(e);
    if (!audit(e)) return cancel(e);
    e->version = version;
  }
  return 1;
}

static int configure(Editor *e, int create) {
  int defensive = 0;
  sqlite3_limit(e->db, SQLITE_LIMIT_LENGTH, 16 * 1024 * 1024);
  sqlite3_limit(e->db, SQLITE_LIMIT_ATTACHED, 0);
  sqlite3_progress_handler(e->db, 1000, progress, e);
  if (sqlite3_busy_timeout(e->db, DB_BUSY_MS) != SQLITE_OK ||
      sqlite3_db_config(e->db, SQLITE_DBCONFIG_DEFENSIVE, 1, &defensive) != SQLITE_OK || !defensive)
    return db_fail(e, "DB_PROFILE", "cannot set lock timeout or defensive mode");
  if (!run_sql(e, "PRAGMA trusted_schema=OFF") || !run_sql(e, "PRAGMA foreign_keys=ON")
      || !run_sql(e, "PRAGMA synchronous=FULL") || !run_sql(e, "PRAGMA fullfsync=ON")
      || !run_sql(e, "PRAGMA temp_store=MEMORY") || !run_sql(e, "PRAGMA cache_size=-4096")) return 0;
  if (create && (!run_sql(e, "PRAGMA page_size=4096") ||
                 !expect_text(e, "PRAGMA journal_mode=DELETE", "delete"))) return 0;
  if (e->writable && !expect_int(e, "PRAGMA max_page_count=32768", DB_PAGES)) return 0;
  if (create && (!run_sql(e, "BEGIN IMMEDIATE") || !install(e) || !commit(e))) return cancel(e);
  return begin_read(e) && commit(e);
}

Editor *editor_open(const char *path, int mode, Diag *error) {
  Editor *e;
  int rc, flags = mode == DB_READ ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE;
  diag_init(error);
  if (!local_path(path) || mode < DB_READ || mode > DB_CREATE) {
    diag_fail(error, "DB_FILE", NULL, "need a local file path and access mode");
    return NULL;
  }
  if (strcmp(sqlite3_libversion(), "3.54.1") || strcmp(sqlite3_sourceid(), SQL_ID) ||
      strcmp(SQLITE_SOURCE_ID, SQL_ID) || sqlite3_threadsafe() ||
      !sqlite3_compileoption_used("OMIT_LOAD_EXTENSION") ||
      !sqlite3_compileoption_used("DISABLE_INTRINSIC") ||
      !sqlite3_compileoption_used("DQS=0") || !sqlite3_compileoption_used("DEFAULT_MEMSTATUS=0")) {
    diag_fail(error, "DB_ENGINE", NULL, "wrong SQLite source or build options");
    return NULL;
  }
  if (mode == DB_CREATE) {
    int fd;
    if (!no_sidecar(path, error)) return NULL;
    fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0 || close(fd)) {
      diag_fail(error, "DB_FILE", NULL, "cannot create a new private file");
      return NULL;
    }
  }
  e = calloc(1, sizeof *e);
  if (!e) {
    diag_fail(error, "OOM", NULL, "no space for the editor");
    return NULL;
  }
  e->version = -1;
  arena_init(&e->details, 10u << 20);
  e->writable = mode != DB_READ;
  rc = sqlite3_open_v2(path, &e->db, flags | SQLITE_OPEN_NOFOLLOW, NULL);
  if (rc == SQLITE_OK && configure(e, mode == DB_CREATE)) return e;
  if (!e->d.set) sql_error(e, rc);
  *error = e->d;
  editor_close(e);
  return NULL;
}

int editor_close(Editor *e) {
  if (!e) return 1;
  if (e->db) {
    cancel(e);
    if (sqlite3_close(e->db) != SQLITE_OK) return 0;
  }
  forget_batch(e);
  arena_release(&e->details);
  free(e);
  return 1;
}
