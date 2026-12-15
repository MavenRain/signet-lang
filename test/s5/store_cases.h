#ifndef SIGNET_TEST_STORE_CASES_H
#define SIGNET_TEST_STORE_CASES_H

static void protocol_cases(const char *path, const char *dir) {
  static const char *private_input[] = {
    "def p : Policy := flagYes",
    "def w : Flag := first (pair flagNo (holdsKey x y))",
    "def w : Flag := freshTrials (trials (proofTrial x))",
    "def w : Opening := opening x y",
    "def w : Ticket := slot 0",
    "def w : Path Flag (checksShare p r x y) flagYes := refl",
    "def w : Nat := stepMask (stepLedger p)",
    "def w : (i : I) -> Path View x x := fun j => refl",
    "def w : Share := shareRelation a b c d e",
    "def w : Certificate := combineSet p r x y",
    "def w : Request := requestFor p s 1 2 3 4 c",
    "def w : Bytes 212 := abortFrame r",
    "def w : Flag := checksRead p a b c"
  };
  static const char initial[] =
    "def tag : Digest := hashBytes 20 (bytes 0 octets)\n"
    "def place : Site := chainSite tag 11 12 4 2\n"
    "def checkId : Digest := instanceDigest place\n"
    "def law : Path Digest checkId (instanceDigest (chainSite tag 11 12 4 2)) := refl";
  static const char revised[] =
    "def place : Site := offlineSite tag 12 4 2\n"
    "def law : Path Digest checkId (instanceDigest (offlineSite tag 12 4 2)) := refl";
  static const char limits[] =
    "def bits : Bytes 1 := bytes 1 (octets 1)\n"
    "def testBit : Flag := hasQuorum 1 1 bits\n"
    "def size : Nat := byteCount bits\n"
    "def upper : Nat := natAdd 18446744073709551614 size";
  static const char grade[] =
    "def bits : Bytes 1 := bytes 1 (octets 1)\n"
    "def testBit : Flag := hasQuorum 1 1 bits\n"
    "def size : Nat := byteCount bits\n"
    "def upper : Nat := natAdd 18446744073709551613 size";
  static const char repair[] =
    "def bits : Bytes 2 := bytes 2 (octets 1 1)\n"
    "def testBit : Flag := hasQuorum 9 2 bits\n"
    "def size : Nat := byteCount bits\n"
    "def upper : Nat := natAdd 18446744073709551613 size";
  char copy[128];
  Diag diag;
  Editor *e = open_store(path,DB_CREATE);
  Arena a;
  Page page;
  Definition law,restored,prior,next;
  Receipt old,receipt;
  unsigned i;
  arena_init(&a,1u<<26);
  for (i = 0; i < sizeof private_input/sizeof *private_input; ++i)
    refuse(e,"privateTest",0,private_input[i],"DB_PRIVATE");
  assert(!rows(e));
  old = edit(e,"site",0,initial);
  law = get(e,&a,"site",1,"law");
  prior = get(e,&a,"site",1,"checkId");
  assert(editor_page(e,&a,"site",1,MATCH,"Site",4,NULL,&page) && page.count == 1);
  assert(!editor_page(e,&a,"site",1,MATCH,"Ledger",4,NULL,&page));
  assert(!strcmp(e->d.code,"DB_PRIVATE"));
  refuse(e,"site",1,"def place : Site := offlineSite tag 12 4 2","PATH_ENDPOINT");
  assert(digest_eq(prior.hash,get(e,&a,"site",1,"checkId").hash));
  receipt = edit(e,"site",1,revised);
  assert(digest_eq(old.after,receipt.before) && receipt.parsed == 2 && receipt.replayed == 4);
  next = get(e,&a,"site",2,"checkId");
  assert(!digest_eq(next.hash,prior.hash) && digest_eq(next.type,prior.type));
  restored = get(e,&a,"site",2,"law");
  assert(!digest_eq(law.hash,restored.hash) && !digest_eq(law.type,restored.type));
  old = edit(e,"limit",0,limits);
  prior = get(e,&a,"limit",1,"upper");
  edit(e,"grade",0,grade);
  refuse(e,"grade",1,"def bits : Bytes 2 := bytes 2 (octets 1 1)","DB_REPAIR");
  refuse(e,"limit",1,"def bits : Bytes 2 := bytes 2 (octets 1)","DB_REPAIR");
  refuse(e,"limit",1,"def bits : Bytes 2 := bytes 2 (octets 1 1)","SAFETY_RANGE");
  refuse(e,"limit",1,
    "def bits : Bytes 2 := bytes 2 (octets 1 1)\n"
    "def testBit : Flag := hasQuorum 9 2 bits\n"
    "def size : Nat := byteCount bits\n"
    "def upper : Nat := natAdd 18446744073709551614 size","SAFETY_RANGE");
  assert(digest_eq(prior.hash,get(e,&a,"limit",1,"upper").hash));
  receipt = edit(e,"limit",1,repair);
  assert(digest_eq(old.after,receipt.before) && receipt.parsed == 4 && receipt.replayed == 4);
  assert(editor_reconcile(e,"limit",receipt.id,&old) && digest_eq(old.after,receipt.after));
  next = get(e,&a,"limit",2,"testBit");
  assert(editor_rename(e,"limit",2,"testBit",next.hash,"countTest"));
  assert(editor_close(e));
  snprintf(copy,sizeof copy,"%s/new.db",dir);
  assert(editor_copy(path,copy,&diag));
  e = open_store(copy,DB_READ);
  assert(digest_eq(next.hash,get(e,&a,"limit",3,"countTest").hash));
  assert(editor_type(e,&a,"site",2,NULL,&law.hash,&restored));
  assert(digest_eq(law.hash,restored.hash) && digest_eq(law.type,restored.type));
  assert(editor_close(e));
  assert(!unlink(copy) && !unlink(path));
  arena_release(&a);
  puts("S5 editor: 13 private forms, private query, site replay, explicit repair and transfer");
}

#endif
