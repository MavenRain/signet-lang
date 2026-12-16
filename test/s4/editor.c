#include "db/internal.h"
#include "reference.h"
#ifdef NDEBUG
#error "enable assertions"
#endif
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(SIGNET_PROFILE_4)
#define SLICE "S6"
#elif defined(SIGNET_PROFILE_3)
#define SLICE "S5"
#else
#define SLICE "S4"
#endif

static void identities(void) {
  static const ObjectRole roles[] = {CODE_ID, TYPE_ID, EVIDENCE_ID, CHECKPOINT_ID, STATE_ID};
  static const unsigned sizes[] = {0, 32, 33, 34, 89, 512, 513, 1024};
  static const Octet profile = SG_FORMAT;
  Parameters p;
  Octet data[1024];
  unsigned i,j;
#if defined(SIGNET_PROFILE_4)
  assert(SG_VERSION == 1 && SG_SUITE == 3 && SG_FORMAT == 4 && SG_PROFILE == 4 && SG_CHECKER == 4);
#elif defined(SIGNET_PROFILE_3)
  assert(SG_VERSION == 1 && SG_SUITE == 3 && SG_FORMAT == 3 && SG_PROFILE == 3 && SG_CHECKER == 3);
#else
  assert(SG_VERSION == 1 && SG_SUITE == 3 && SG_FORMAT == 2 && SG_PROFILE == 2 && SG_CHECKER == 2);
#endif
  for (i = 0; i < sizeof data; ++i) data[i] = (Octet)i;
  reference_init(&p);
  for (i = 0; i < sizeof sizes / sizeof *sizes; ++i) {
    Digest seen[5];
    Part fields[] = {{&profile,1},{&profile,1},{&profile,1},{data,sizes[i]}};
    for (j = 0; j < 5; ++j) {
      unsigned q;
      Input frame = reference_frame(3, roles[j], 4, fields);
      Output expected = reference_hash(&p, frame);
      seen[j] = identify(roles[j],(Bytes){data,sizes[i]});
      assert(!memcmp(seen[j].b,expected.b,32));
      for (q = 0; q < j; ++q) assert(!digest_eq(seen[q],seen[j]));
    }
  }
  puts(SLICE " editor: 40 independent identities and role separation passed");
}

static Editor *open_store(const char *path, int mode) {
  Diag d;
  Editor *e = editor_open(path,mode,&d);
  if (!e) diag_print(&d,stderr);
  assert(e && !d.set);
  return e;
}

static Receipt edit(Editor *e, const char *ns, int version, const char *src) {
  Receipt r;
  int ok = editor_edit(e,ns,version,src,strlen(src),&r);
  if (!ok) diag_print(&e->d,stderr);
  assert(ok && !e->d.set && r.version == version+1);
  assert(!digest_eq(r.before,r.after));
  return r;
}

static int rows(Editor *e) {
  sqlite3_stmt *s = NULL;
  int count;
  assert(sqlite3_prepare_v2(e->db,
    "SELECT (SELECT count(*) FROM objects)+(SELECT count(*) FROM edits)"
    "+(SELECT count(*) FROM members)+(SELECT count(*) FROM types)"
    "+(SELECT count(*) FROM edges)+(SELECT count(*) FROM verdicts)"
    "+(SELECT count(*) FROM names)",-1,&s,NULL) == SQLITE_OK);
  assert(sqlite3_step(s) == SQLITE_ROW);
  count = sqlite3_column_int(s,0);
  assert(sqlite3_step(s) == SQLITE_DONE);
  assert(sqlite3_finalize(s) == SQLITE_OK);
  return count;
}

static void refuse(Editor *e, const char *ns, int version, const char *src, const char *reason) {
  Receipt r;
  int got, before = rows(e);
  int ok = editor_edit(e,ns,version,src,strlen(src),&r);
  if (!ok && strcmp(e->d.code,reason)) diag_print(&e->d,stderr);
  assert(!ok && e->d.set && !strcmp(e->d.code,reason));
  assert(sqlite3_get_autocommit(e->db) && rows(e) == before);
  assert(editor_version(e,ns,&got) && got == version);
}

static Definition get(Editor *e, Arena *a, const char *ns, int v, const char *name) {
  Definition def;
  int ok = editor_type(e,a,ns,v,name,NULL,&def);
  if (!ok) {
    fprintf(stderr,"type %s %d %s\n",ns,v,name);
    diag_print(&e->d,stderr);
  }
  assert(ok);
  assert(def.code.n && def.code.p[0] == SG_FORMAT && def.normal.n && def.inferred.n);
  assert(digest_eq(def.hash,identify(CODE_ID,def.code)));
  assert(digest_eq(def.type,identify(TYPE_ID,def.normal)));
  return def;
}

static Definition artifact_change(Editor *e, Arena *a) {
  Receipt first, repaired;
  Definition h, law, next;
  first = edit(e,"digest",0,
    "def art : Bytes 1 := bytes 1 (octets 1)\n"
    "def h : Digest := messageDigest (message art)\n"
    "def law : Path Digest h (messageDigest (message (bytes 1 (octets 1)))) := refl");
  h = get(e,a,"digest",1,"h");
  law = get(e,a,"digest",1,"law");
  refuse(e,"digest",1,"def art : Bytes 1 := bytes 1 (octets 2)","PATH_ENDPOINT");
  assert(digest_eq(h.hash,get(e,a,"digest",1,"h").hash));
  assert(digest_eq(law.hash,get(e,a,"digest",1,"law").hash));
  repaired = edit(e,"digest",1,
    "def art : Bytes 1 := bytes 1 (octets 2)\n"
    "def law : Path Digest h (messageDigest (message (bytes 1 (octets 2)))) := refl");
  assert(digest_eq(first.after,repaired.before));
  assert(repaired.parsed == 2 && repaired.hashed == 3 && repaired.replayed == 3);
  next = get(e,a,"digest",2,"h");
  assert(digest_eq(h.type,next.type) && !digest_eq(h.hash,next.hash));
  next = get(e,a,"digest",2,"law");
  assert(!digest_eq(law.type,next.type) && !digest_eq(law.hash,next.hash));
  return law;
}

static void edits(const char *file) {
  const char *first =
    "def art : Bytes 3 := bytes 3 (octets 1 2 3)\n"
    "def m : Message := message art\n"
    "def dig : Digest := messageDigest m\n"
    "def keep : Goldilocks := field 8";
  const char *complete =
    "def art : Bytes 4 := bytes 4 (octets 1 2 3)\n"
    "def m : Message := message art\n"
    "def dig : Digest := messageDigest m";
  const char *proof =
    "def factor : Goldilocks := field 1\n"
    "def law : Path Goldilocks (fMul factor factor) (field 1) := refl";
  const char *safe =
    "def factor : Goldilocks := field 1\n"
    "def num : Nat := fieldWord factor\n"
    "def next : Nat := natAdd num 4294967296";
  Editor *e = open_store(file,DB_CREATE);
  Arena a;
  Receipt r,old;
  Definition art, dig, next, other, original, old_law;
  Page page;
  arena_init(&a,1u << 26);
  assert(!rows(e));
  refuse(e,"first",0,"def d : Digest := hashBytes 1 (bytes 0 octets)","BASE_PURPOSE");
  refuse(e,"first",0,"def d : Flag := checkOpening (commit x) x","DB_PRIVATE");
  refuse(e,"first",0,"def d : Digest := publicKey (keyWitness (bytes 32 (octets "
                     "0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 "
                     "16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31)))","DB_PRIVATE");
  assert(!rows(e));
  old = edit(e,"first",0,first);
  art = get(e,&a,"first",1,"art");
  dig = get(e,&a,"first",1,"dig");
  original = get(e,&a,"first",1,"keep");
  assert(editor_page(e,&a,"first",1,MATCH,"Goldilocks",4,NULL,&page));
  assert(page.count == 1 && !strcmp(page.items[0].name,"keep"));
  assert(editor_page(e,&a,"first",1,MATCH,"Bytes 4",4,NULL,&page) && !page.count);
  assert(editor_page(e,&a,"first",1,DEPENDENTS,"art",4,NULL,&page) && page.count == 2);
  refuse(e,"first",1,"def art : Bytes 4 := bytes 4 (octets 1 2 3)","DB_REPAIR");
  refuse(e,"first",1,"def art : Bytes 4 := bytes 4 (octets 1 2 3)\n"
                      "def m : Message := message art","DB_REPAIR");
  next = get(e,&a,"first",1,"dig");
  assert(digest_eq(next.hash,dig.hash));
  r = edit(e,"first",1,complete);
  /* Reuse counts redirected scalar callers. The retained field
     definition keeps its identity but cannot supply a substitution. */
  assert(digest_eq(old.after,r.before) && r.parsed == 3 && r.hashed == 3);
  assert(r.reused == 0 && r.replayed == 4);
  other = get(e,&a,"first",2,"art");
  assert(!digest_eq(art.type,other.type) && !digest_eq(art.hash,other.hash));
  next = get(e,&a,"first",2,"dig");
  assert(digest_eq(dig.type,next.type) && !digest_eq(dig.hash,next.hash));
  assert(digest_eq(original.hash,get(e,&a,"first",2,"keep").hash));
  assert(editor_type(e,&a,"first",2,NULL,&dig.hash,&other) && digest_eq(dig.hash,other.hash));
  assert(editor_page(e,&a,"first",2,MATCH,"Bytes 4",4,NULL,&page) && page.count == 1);
  assert(editor_rename(e,"first",2,"dig",next.hash,"published"));
  old_law = artifact_change(e,&a);
  edit(e,"proof",0,proof);
  refuse(e,"proof",1,"def factor : Goldilocks := field 2","PATH_ENDPOINT");
  r = edit(e,"proof",1,"def factor : Goldilocks := field 2\n"
    "def law : Path Goldilocks (fMul factor factor) (field 4) := refl");
  assert(r.hashed == 2 && r.replayed == 2);
  edit(e,"safe",0,safe);
  refuse(e,"safe",1,"def factor : Goldilocks := field 18446744069414584320","SAFETY_RANGE");
  r = edit(e,"safe",1,"def factor : Goldilocks := field 3");
  assert(r.parsed == 1 && r.hashed == 3 && r.replayed == 3);
  assert(editor_close(e));
  e = open_store(file,DB_READ);
  assert(digest_eq(next.hash,get(e,&a,"first",3,"published").hash));
  get(e,&a,"safe",2,"next");
  get(e,&a,"proof",2,"law");
  assert(!editor_type(e,&a,"digest",1,"law",NULL,&original));
  assert(!strcmp(e->d.code,"DB_STALE"));
  assert(editor_type(e,&a,"digest",2,NULL,&old_law.hash,&original));
  assert(digest_eq(original.hash,old_law.hash) && digest_eq(original.type,old_law.type));
  next = get(e,&a,"digest",2,"law");
  assert(!digest_eq(original.type,next.type) && !digest_eq(original.hash,next.hash));
  assert(editor_close(e));
  arena_release(&a);
  assert(!unlink(file));
  puts(SLICE " editor: readback, repairs, proof and safety replay, history and rollback passed");
}

static void damage(const char *file) {
  static const char *const change[] = {
    "UPDATE profile SET format=1", "UPDATE profile SET suite=243",
    "UPDATE profile SET version=2", "UPDATE profile SET checker=1",
    "UPDATE profile SET profile=1", "UPDATE verdicts SET checker=1",
    "UPDATE verdicts SET profile=1", "UPDATE verdicts SET passed=0"
  };
  unsigned i;
  for (i = 0; i < sizeof change / sizeof *change; ++i) {
    Diag d;
    Editor *e = open_store(file,DB_CREATE);
    Editor *reader;
    int v;
    const char *why = i < 5 ? "DB_PROFILE" : "DB_VERDICT";
    edit(e,"check",0,"def x : Goldilocks := field 0\ndef q : Path Goldilocks x x := refl");
    reader = open_store(file,DB_READ);
    assert(!sqlite3_exec(e->db,change[i],NULL,NULL,NULL) && sqlite3_changes(e->db) > 0);
    assert(!editor_version(reader,"check",&v) && !strcmp(reader->d.code,why));
    assert(editor_close(reader));
    assert(editor_close(e));
    assert(!editor_open(file,DB_WRITE,&d) && d.set && !strcmp(d.code,why));
    assert(!unlink(file));
  }
  puts(SLICE " editor: 8 profile and verdict changes refused on read and reopen");
}

#if defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
#include "../s5/store_cases.h"
#endif
#ifdef SIGNET_PROFILE_4
#include "../s6/store_cases.h"
#endif

int main(void) {
  char dir[] = "build/profile-XXXXXX", path[128];
  assert(mkdtemp(dir));
  snprintf(path,sizeof path,"%s/store.db",dir);
  identities();
  edits(path);
  damage(path);
#if defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
  protocol_cases(path,dir);
#endif
#ifdef SIGNET_PROFILE_4
  t1_store_cases(path,dir);
#endif
  assert(!rmdir(dir));
  return 0;
}
