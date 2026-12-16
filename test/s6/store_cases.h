#ifndef SIGNET_TEST_S6_STORE_CASES_H
#define SIGNET_TEST_S6_STORE_CASES_H

static void t1_store_cases(const char *path, const char *dir) {
  static const char *private_t1[] = {
    "def m : Manifest := policyManifest targetT1 s p v 8192 8192 131072 16000000 1024",
    "def w : KeyWitness := keyWitness (bytes 32 (octets 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0))"
  };
  static const char initial[] =
    "def tag : Digest := hashBytes 20 (bytes 2 (octets 84 49))\n"
    "def expectPlace : Site := chainSite tag 11 12 4 4\n"
    "def place : Site := chainSite tag 11 12 4 4\n"
    "def tgt : Target := targetT1\n"
    "def cfg : Manifest := publicManifest tgt place tag tag 3 2 tag 8192 8192 131072 16000000 1024\n"
    "def cfgId : Digest := manifestDigest cfg\n"
    "def okCfg : Path Flag (checksManifest targetT1 expectPlace tag tag 3 2 tag cfg) flagYes := refl";
  static const char revised[] =
    "def expectPlace : Site := offlineSite tag 12 4 4\n"
    "def place : Site := offlineSite tag 12 4 4\n"
    "def cfg : Manifest := publicManifest tgt place tag tag 3 2 tag 8192 8192 131072 16000000 1024";
  char copy[128];
  Diag diag;
  Editor *e = open_store(path, DB_CREATE);
  Arena a;
  Page page;
  Definition d0, d1, d2, d_old;
  Receipt r0, r1;
  unsigned i;

  arena_init(&a, 1u << 26);
  for (i = 0; i < sizeof private_t1 / sizeof *private_t1; ++i)
    refuse(e, "privateT1", 0, private_t1[i], "DB_PRIVATE");
  assert(!rows(e));

  r0 = edit(e, "t1", 0, initial);
  d0 = get(e, &a, "t1", 1, "cfgId");
  d_old = get(e, &a, "t1", 1, "okCfg");
  assert(editor_page(e, &a, "t1", 1, MATCH, "Manifest", 4, NULL, &page) && page.count == 1);
  assert(editor_page(e, &a, "t1", 1, MATCH, "Target", 4, NULL, &page) && page.count == 1);
  assert(!editor_page(e, &a, "t1", 1, MATCH, "Policy", 4, NULL, &page) && !strcmp(e->d.code, "DB_PRIVATE"));

  /* Unrepaired edit breaks okCfg proof and rolls back cleanly */
  refuse(e, "t1", 1, "def place : Site := offlineSite tag 12 4 4", "PATH_ENDPOINT");
  assert(digest_eq(d0.hash, get(e, &a, "t1", 1, "cfgId").hash));

  /* Explicit repaired edit replays all 7 definitions and updates cfgId */
  r1 = edit(e, "t1", 1, revised);
  assert(digest_eq(r0.after, r1.before) && r1.parsed == 3 && r1.replayed == 7);
  d1 = get(e, &a, "t1", 2, "cfgId");
  assert(!digest_eq(d0.hash, d1.hash) && digest_eq(d0.type, d1.type));
  assert(editor_rename(e, "t1", 2, "cfgId", d1.hash, "offlineCfgId"));
  assert(editor_close(e));

  snprintf(copy, sizeof copy, "%s/t1-copy.db", dir);
  assert(editor_copy(path, copy, &diag));
  e = open_store(copy, DB_READ);
  d2 = get(e, &a, "t1", 3, "offlineCfgId");
  assert(digest_eq(d1.hash, d2.hash));
  assert(editor_type(e, &a, "t1", 3, NULL, &d_old.hash, &d2));
  assert(digest_eq(d2.hash, d_old.hash));
  assert(editor_close(e));
  assert(!unlink(copy) && !unlink(path));
  arena_release(&a);
  puts("S6 editor: public Manifest and Target storage, private policyManifest refusal, repair and transfer passed");
}

#endif
