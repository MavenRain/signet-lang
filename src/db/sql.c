#include "db/internal.h"
#include <limits.h>

int db_fail(Editor *e, const char *code, const char *why) {
  return diag_fail(&e->d, code, NULL, "%s", why);
}

int sql_error(Editor *e, int rc) {
  int base = rc & 255;
  const char *code = (base == SQLITE_BUSY || base == SQLITE_LOCKED) ? "DB_BUSY" :
                     (base == SQLITE_INTERRUPT || base == SQLITE_FULL) ? "DB_LIMIT" :
                     base == SQLITE_CONSTRAINT ? "DB_CONSTRAINT" : "DB_SQL";
  return diag_fail(&e->d, code, NULL, "SQLite status %d", rc);
}

int run_sql(Editor *e, const char *q) {
  int rc;
  if (e->d.set) return 0;
  rc = sqlite3_exec(e->db, q, NULL, NULL, NULL);
  return rc == SQLITE_OK || sql_error(e, rc);
}

Arg num(int n) { return (Arg){.type = SQLITE_INTEGER, .number = n}; }
Arg blob(Bytes b) { return (Arg){.type = SQLITE_BLOB, .value = b}; }
Arg str(const char *s) {
  return (Arg){.type = SQLITE_TEXT, .value = {(const unsigned char *)s, (unsigned)strlen(s)}};
}

Rows statement(Editor *e, const char *q, const Arg *args) {
  Rows r = {e, NULL};
  int rc, i;
  if (e->d.set) return r;
  rc = sqlite3_prepare_v2(e->db, q, -1, &r.s, NULL);
  for (i = 0; rc == SQLITE_OK && args && args[i].type; ++i) {
    Bytes b = args[i].value;
    if (args[i].type == SQLITE_INTEGER) rc = sqlite3_bind_int(r.s, i+1, args[i].number);
    else if (args[i].type == SQLITE_TEXT)
      rc = sqlite3_bind_text(r.s, i+1, (const char *)b.p, (int)b.n, SQLITE_TRANSIENT);
    else if (!b.n) rc = sqlite3_bind_zeroblob(r.s, i+1, 0);
    else rc = sqlite3_bind_blob(r.s, i+1, b.p, (int)b.n, SQLITE_TRANSIENT);
  }
  if (rc == SQLITE_OK && i != sqlite3_bind_parameter_count(r.s)) rc = SQLITE_MISUSE;
  if (rc != SQLITE_OK) {
    sql_error(e, rc);
    finish(&r);
  }
  return r;
}

int step(Rows *r) {
  int rc;
  if (r->e->d.set || !r->s) return 0;
  rc = sqlite3_step(r->s);
  if (rc == SQLITE_ROW) return 1;
  if (rc != SQLITE_DONE) sql_error(r->e, rc);
  return 0;
}

int finish(Rows *r) {
  int rc = sqlite3_finalize(r->s);
  r->s = NULL;
  if (rc != SQLITE_OK) sql_error(r->e, rc);
  return !r->e->d.set;
}

int execute(Rows r) {
  if (step(&r)) db_fail(r.e, "DB_SQL", "unexpected result");
  return finish(&r);
}

int number(Rows *r, int col) {
  sqlite3_int64 n;
  if (sqlite3_column_type(r->s, col) != SQLITE_INTEGER) {
    db_fail(r->e, "DB_RECORD", "expected a bounded integer");
    return 0;
  }
  n = sqlite3_column_int64(r->s, col);
  if (n < 0 || n > INT_MAX) {
    db_fail(r->e, "DB_RECORD", "expected a bounded integer");
    return 0;
  }
  return (int)n;
}

int single(Rows r, int *out) {
  if (!step(&r)) db_fail(r.e, "DB_RECORD", "missing integer");
  else {
    *out = number(&r, 0);
    if (step(&r)) db_fail(r.e, "DB_RECORD", "duplicate integer");
  }
  return finish(&r);
}

Bytes data(Rows *r, int col) {
  const unsigned char *p;
  int n;
  if (sqlite3_column_type(r->s, col) != SQLITE_BLOB) {
    db_fail(r->e, "DB_RECORD", "expected a bounded blob");
    return (Bytes){0};
  }
  p = sqlite3_column_blob(r->s, col);
  n = sqlite3_column_bytes(r->s, col);
  if ((n && !p) || n < 0 || n > (int)SG_BLOB) {
    db_fail(r->e, "DB_RECORD", "expected a bounded blob");
    return (Bytes){0};
  }
  return (Bytes){p, (unsigned)n};
}

Digest hash_at(Rows *r, int col) {
  Bytes b = data(r, col);
  Digest h = {{0}};
  if (b.n != 32) db_fail(r->e, "DB_RECORD", "expected 32 bytes");
  else memcpy(h.b, b.p, 32);
  return h;
}

const char *text_at(Rows *r, int col) {
  const char *s;
  if (sqlite3_column_type(r->s, col) != SQLITE_TEXT) {
    db_fail(r->e, "DB_RECORD", "expected text without zero bytes");
    return "";
  }
  s = (const char *)sqlite3_column_text(r->s, col);
  if (!s || strlen(s) != (size_t)sqlite3_column_bytes(r->s, col)) {
    db_fail(r->e, "DB_RECORD", "expected text without zero bytes");
    return "";
  }
  return s;
}
