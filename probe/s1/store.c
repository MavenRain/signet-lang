/* Local SQLite integration test. IDs stand for immutable tree hashes.
   Only the signet checker can accept an equality. No service or wallet. */
#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include "sqlite3.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static sqlite3 *open_file(const char *name, int flags);
static int scalar(sqlite3 *db, const char *q);
static void run(sqlite3 *db, const char *q);
static void setup(sqlite3 *w);
static void names(sqlite3 *w);
static void edits(sqlite3 *w, sqlite3 *r);
static void crash(void);
static void complete(sqlite3 *db);
static int journal(void);
static void close_file(sqlite3 *db) {
  int rc = sqlite3_close(db);
  assert(rc == SQLITE_OK);
}

int main(int argc, char **argv) {
  sqlite3 *w,*r;
  printf("SQLite %s source %s\n",sqlite3_libversion(),sqlite3_sourceid());
  if (argc == 2 && strcmp(argv[1],"copy") == 0) {
    r = open_file("closed/copy.db", SQLITE_OPEN_READONLY);
    complete(r);
    close_file(r);
    puts("read-only copy OK");
    return 0;
  }
  assert(argc == 1 && access("edit.db",F_OK) != 0);
  w = open_file("edit.db", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
  setup(w);
  names(w);
  r = open_file("edit.db", SQLITE_OPEN_READWRITE);
  edits(w,r);
  complete(r);
  close_file(r);
  close_file(w);
  assert(access("edit.db-journal",F_OK) == -1 && errno == ENOENT);
  crash();
  assert(journal());
  w = open_file("edit.db", SQLITE_OPEN_READWRITE);
  complete(w);
  close_file(w);
  assert(access("edit.db-journal",F_OK) == -1 && errno == ENOENT);
  assert(access("edit.db-wal",F_OK) == -1 && errno == ENOENT);
  assert(access("edit.db-shm",F_OK) == -1 && errno == ENOENT);
  puts("hot journal recovered and removed, closed database OK");
  return 0;
}

static void run(sqlite3 *db, const char *q) {
  int rc = sqlite3_exec(db,q,NULL,NULL,NULL);
  if (rc != SQLITE_OK) fprintf(stderr,"SQL %d %s\n%s\n",rc,sqlite3_errmsg(db),q);
  assert(rc == SQLITE_OK);
}
static int scalar(sqlite3 *db, const char *q) {
  int n, step_rc, done_rc, fin_rc;
  sqlite3_stmt *s = NULL;
  int rc = sqlite3_prepare_v2(db,q,-1,&s,NULL);
  if (rc != SQLITE_OK) fprintf(stderr,"prepare %s\n%s\n",sqlite3_errmsg(db),q);
  assert(rc == SQLITE_OK);
  step_rc = sqlite3_step(s);
  assert(step_rc == SQLITE_ROW);
  n = sqlite3_column_int(s,0);
  done_rc = sqlite3_step(s);
  assert(done_rc == SQLITE_DONE);
  fin_rc = sqlite3_finalize(s);
  assert(fin_rc == SQLITE_OK);
  return n;
}
static sqlite3 *open_file(const char *name, int flags) {
  sqlite3 *db = NULL;
  int rc = sqlite3_open_v2(name,&db,flags,NULL);
  assert(rc == SQLITE_OK);
  rc = sqlite3_busy_timeout(db,20);
  assert(rc == SQLITE_OK);
  run(db,"PRAGMA foreign_keys=ON");
  return db;
}
/* Check the actual guest file before the transaction can commit. */
static int check_guest(const char *file) {
  int status;
  pid_t pid, waited;
  fflush(NULL);
  pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    execl("seed/build/langc","langc","check",file,(char *)NULL);
    _exit(127);
  }
  waited = waitpid(pid,&status,0);
  assert(waited == pid && WIFEXITED(status));
  printf("guest check %s exit=%d\n",file,WEXITSTATUS(status));
  return WEXITSTATUS(status);
}
static void setup(sqlite3 *w) {
  int rc;
  run(w,"PRAGMA journal_mode=DELETE");
  run(w,"PRAGMA synchronous=FULL");
  run(w,"BEGIN IMMEDIATE");
  run(w,"CREATE TABLE d(h TEXT PRIMARY KEY NOT NULL, body TEXT NOT NULL, ty TEXT NOT NULL)");
  run(w,"CREATE INDEX by_type ON d(ty)");
  run(w,"CREATE TABLE n(name TEXT PRIMARY KEY NOT NULL, h TEXT NOT NULL REFERENCES d)");
  run(w,"CREATE TABLE edge(src TEXT NOT NULL REFERENCES d, dst TEXT NOT NULL REFERENCES d,"
        " kind TEXT NOT NULL, PRIMARY KEY(src,dst,kind))");
  run(w,"CREATE INDEX callers ON edge(dst,src)");
  run(w,"CREATE TABLE verdict(h TEXT PRIMARY KEY NOT NULL REFERENCES d, checkid INT NOT NULL)");
  run(w,"CREATE TABLE spare(id INTEGER PRIMARY KEY, data BLOB)");
  run(w,"INSERT INTO d VALUES ('a','41','Nat'),('b','add a 1','Nat'),"
        "('p','refl about a','Proof')");
  run(w,"INSERT INTO n VALUES ('amount','a'),('caller','b'),('law','p')");
  run(w,"INSERT INTO edge VALUES ('b','a','term'),('p','a','conversion')");
  rc = check_guest("cases/before.lang");
  assert(rc == 0);
  run(w,"INSERT INTO verdict VALUES ('p',1)");
  run(w,"COMMIT");
}
static void names(sqlite3 *w) {
  int count, rc;
  run(w,"BEGIN IMMEDIATE");
  /* Add reverse edges for an independent rename experiment. */
  run(w,"WITH RECURSIVE x(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM x WHERE i<1000)"
        " INSERT INTO d SELECT printf('r%d',i),printf('add a %d',i+1),'Nat' FROM x");
  run(w,"INSERT INTO edge SELECT h,'a','term' FROM d WHERE h LIKE 'r%'");
  assert(scalar(w,"SELECT count(*) FROM edge WHERE dst='a'") == 1002);
  count = sqlite3_total_changes(w);
  run(w,"UPDATE n SET name='fee' WHERE name='amount'");
  assert(sqlite3_total_changes(w)-count == 1);
  assert(scalar(w,"SELECT count(*) FROM edge WHERE dst='a'") == 1002);
  assert(scalar(w,"SELECT h='a' FROM n WHERE name='fee'"));
  run(w,"ROLLBACK");
  assert(scalar(w,"SELECT count(*) FROM edge WHERE dst='a'") == 2);
  count = sqlite3_total_changes(w);
  run(w,"UPDATE n SET name='fee' WHERE name='amount'");
  assert(sqlite3_total_changes(w)-count == 1);
  assert(scalar(w,"SELECT count(*) FROM d WHERE ty='Nat'") == 2);
  rc = sqlite3_exec(w,"INSERT INTO d VALUES ('a','40','Nat')",NULL,NULL,NULL);
  assert(rc == SQLITE_CONSTRAINT);
  rc = sqlite3_exec(w,"INSERT INTO d VALUES (NULL,'40','Nat')",NULL,NULL,NULL);
  assert(rc == SQLITE_CONSTRAINT);
  rc = sqlite3_exec(w,"INSERT INTO edge VALUES (NULL,'a','term')",NULL,NULL,NULL);
  assert(rc == SQLITE_CONSTRAINT);
  puts("rename edges=2,1002 changes=1,1 immutable ID collision refused");
}

/* This fixture has two result types. Inference only distinguishes the
   three natural bodies and the flag literal. The seed requires annotations. */
static int inferred_change(sqlite3 *db) {
  return scalar(db,"SELECT (CASE WHEN body='flagYes' THEN 'Flag' ELSE 'Nat' END)"
                   " != (SELECT ty FROM d JOIN n USING(h) WHERE name='fee')"
                   " FROM d WHERE h='a4'");
}
static void snapshot(sqlite3 *db) {
  assert(scalar(db,"SELECT count(*) FROM d") == 6);
  assert(scalar(db,"SELECT count(*) FROM edge") == 4);
  assert(scalar(db,"SELECT count(*) FROM verdict") == 2);
  assert(scalar(db,"SELECT count(*) FROM n WHERE (name='fee' AND h='a2')"
                   " OR (name='caller' AND h='b2') OR (name='law' AND h='p2')") == 3);
  assert(scalar(db,"SELECT count(*) FROM edge WHERE dst='a2' AND src IN ('b2','p2')") == 2);
  assert(scalar(db,"SELECT count(*) FROM verdict WHERE h='p2' AND checkid=1") == 1);
}
static void edits(sqlite3 *w, sqlite3 *r) {
  int rc;
  run(r,"BEGIN");
  assert(scalar(r,"SELECT h='a' FROM n WHERE name='fee'"));
  run(w,"BEGIN IMMEDIATE");
  rc = sqlite3_exec(r,"UPDATE n SET h='p' WHERE name='fee'",NULL,NULL,NULL);
  assert(rc == SQLITE_BUSY);
  run(w,"INSERT INTO d VALUES ('a2','add 40 1','Nat'),('b2','add a2 1','Nat'),"
        "('p2','refl about a2','Proof')");
  run(w,"INSERT INTO edge VALUES ('b2','a2','term'),('p2','a2','conversion')");
  run(w,"UPDATE n SET h=h||'2'");
  /* The ordinary caller reuses its type. Replay only the value proof. */
  rc = check_guest("cases/same.lang");
  assert(rc == 0);
  run(w,"INSERT INTO verdict VALUES ('p2',1)");
  assert(scalar(r,"SELECT count(*) FROM d") == 3);
  assert(scalar(r,"SELECT h='a' FROM n WHERE name='fee'"));
  rc = sqlite3_exec(w,"COMMIT",NULL,NULL,NULL);
  assert(rc == SQLITE_BUSY);
  run(r,"COMMIT");
  run(w,"COMMIT");
  snapshot(r);
  puts("snapshot old/new OK, writer and commit busy, same type proof replayed");

  run(w,"BEGIN IMMEDIATE");
  run(w,"INSERT INTO d VALUES ('a3','40','Nat'),('b3','add a3 1','Nat'),"
        "('p3','refl about a3','Proof')");
  run(w,"INSERT INTO edge VALUES ('b3','a3','term'),('p3','a3','conversion')");
  run(w,"UPDATE n SET h=substr(h,1,1)||'3'");
  run(w,"DELETE FROM verdict WHERE h='p2'");
  snapshot(r);
  rc = check_guest("cases/after.lang");
  assert(rc == 1);
  run(w,"ROLLBACK");
  snapshot(w);
  snapshot(r);
  run(w,"BEGIN IMMEDIATE");
  run(w,"UPDATE verdict SET checkid=0 WHERE h='p2'");
  assert(!scalar(w,"SELECT count(*) FROM verdict WHERE h='p2' AND checkid=1"));
  run(w,"ROLLBACK");
  snapshot(w);
  puts("proof failure and stale version rolled back names, nodes, edges and verdicts");

  run(w,"BEGIN IMMEDIATE");
  run(w,"INSERT INTO d VALUES ('a4','flagYes','Flag')");
  assert(inferred_change(w));
  run(w,"UPDATE n SET h='a4' WHERE name='fee'");
  rc = check_guest("cases/typed.lang");
  assert(rc == 1);
  run(w,"ROLLBACK");
  snapshot(r);
  run(w,"BEGIN IMMEDIATE");
  run(w,"INSERT INTO d VALUES ('a4','flagYes','Flag'),('b4','choose a4','Flag'),"
        "('p4','refl about b4','Proof')");
  assert(inferred_change(w));
  run(w,"INSERT INTO edge VALUES ('b4','a4','term'),('p4','b4','conversion')");
  run(w,"UPDATE n SET h=substr(h,1,1)||'4'");
  rc = check_guest("cases/updated.lang");
  assert(rc == 0);
  run(w,"INSERT INTO verdict VALUES ('p4',1)");
  snapshot(r);
  run(w,"COMMIT");
  puts("inference model Nat to Flag, old dependent refused, repaired graph committed");
}
static void complete(sqlite3 *db) {
  assert(scalar(db,"SELECT count(*) FROM d") == 9);
  assert(scalar(db,"SELECT count(*) FROM verdict WHERE checkid=1") == 3);
  assert(scalar(db,"SELECT body='41' FROM d WHERE h='a'"));
  assert(scalar(db,"SELECT count(*) FROM edge") == 6);
  assert(scalar(db,"SELECT count(*) FROM n WHERE (name='fee' AND h='a4') OR"
                   " (name='caller' AND h='b4') OR (name='law' AND h='p4')") == 3);
  assert(scalar(db,"SELECT count(*) FROM edge WHERE dst='a4' AND kind='term'") == 1);
  assert(scalar(db,"SELECT count(*) FROM edge WHERE dst='a2' AND kind='term'") == 1);
  assert(scalar(db,"SELECT count(*) FROM edge WHERE dst='a2'") == 2);
  assert(scalar(db,"SELECT count(*) FROM edge WHERE dst='b4' AND kind='term'") == 0);
  assert(scalar(db,"SELECT count(*) FROM edge WHERE dst='b4'") == 1);
  assert(scalar(db,"WITH RECURSIVE r(h) AS (SELECT src FROM edge WHERE dst='a4'"
                   " UNION SELECT src FROM edge JOIN r ON edge.dst=r.h)"
                   " SELECT count(*) FROM r") == 2);
  assert(scalar(db,"SELECT ty='Flag' FROM d JOIN n USING(h) WHERE name='fee'"));
  assert(scalar(db,"SELECT count(*) FROM d WHERE ty='Flag'") == 2);
  assert(scalar(db,"SELECT count(*) FROM spare") == 0);
  assert(scalar(db,"SELECT count(*) FROM pragma_foreign_key_check") == 0);
  assert(scalar(db,"SELECT integrity_check='ok' FROM pragma_integrity_check"));
  puts("callers=1 dependents=2 type=Flag matching=2 integrity=ok");
}

static int journal(void) {
  struct stat s;
  return stat("edit.db-journal",&s) == 0 && s.st_size > 512;
}
static void crash(void) {
  int rc, close_rc;
  pid_t pid, waited;
  size_t nread;
  FILE *f;
  unsigned char buf[8];
  const unsigned char magic[8] = {0xd9,0xd5,0x05,0xf9,0x20,0xa1,0x63,0xd7};
  fflush(NULL);
  pid = fork();
  assert(pid >= 0);
  if (!pid) {
    sqlite3 *w = open_file("edit.db",SQLITE_OPEN_READWRITE);
    int flush_rc;
    run(w,"PRAGMA synchronous=FULL");
    run(w,"PRAGMA cache_size=4");
    run(w,"BEGIN IMMEDIATE");
    run(w,"UPDATE n SET h='a'");
    run(w,"DELETE FROM edge");
    run(w,"DELETE FROM verdict");
    run(w,"INSERT INTO spare VALUES (1,zeroblob(262144))");
    flush_rc = sqlite3_db_cacheflush(w);
    assert(flush_rc == SQLITE_OK);
    _exit(73);
  }
  waited = waitpid(pid,&rc,0);
  assert(waited == pid && WIFEXITED(rc) && WEXITSTATUS(rc) == 73);
  f = fopen("edit.db-journal","rb");
  assert(f);
  nread = fread(buf,1,8,f);
  close_rc = fclose(f);
  assert(nread == 8 && memcmp(buf,magic,8) == 0 && close_rc == 0);
  puts("writer stopped before commit, rollback journal header OK");
}
