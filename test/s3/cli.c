#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char output[65536];
static unsigned calls;
static char *editor_bin = "build/signet-db";

static void invoke(int expected, char *const *args) {
  int fds[2], rc, code;
  pid_t pid, ended;
  ssize_t n;
  size_t used = 0;
  rc = pipe(fds);
  assert(!rc);
  pid = fork();
  assert(pid >= 0);
  if (!pid) {
    close(fds[0]);
    if (dup2(fds[1], 1) < 0 || dup2(fds[1], 2) < 0) _exit(126);
    close(fds[1]);
    execv(args[0], args);
    _exit(127);
  }
  close(fds[1]);
  do {
    assert(used < sizeof output - 1);
    n = read(fds[0], output + used, sizeof output - 1 - used);
    if (n < 0 && errno == EINTR) continue;
    assert(n >= 0);
    used += (size_t)n;
  } while (n);
  output[used] = 0;
  close(fds[0]);
  ended = waitpid(pid, &code, 0);
  assert(ended == pid);
  if (!WIFEXITED(code) || WEXITSTATUS(code) != expected)
    fprintf(stderr, "%s status %d, expected %d, output %.240s\n", args[1], code, expected, output);
  assert(WIFEXITED(code) && WEXITSTATUS(code) == expected);
  ++calls;
}

#define run(expected,...) invoke(expected,(char *const[]){editor_bin,__VA_ARGS__,NULL})

static void contains(const char *s) {
  if (!strstr(output, s)) fprintf(stderr, "missing %s in %.256s\n", s, output);
  assert(strstr(output, s));
}

static void token(const char *label, char *out, size_t len) {
  const char *p;
  size_t n;
  contains(label);
  p = strstr(output, label) + strlen(label);
  n = strcspn(p, " \n");
  assert(n && n < len);
  memcpy(out, p, n);
  out[n] = 0;
}

/* Use independent builds in different processes. Also swap files at
   the same version to check replay and publication in both directions. */
#define alternate(...) invoke(0,(char *const[]){"build/signet-db-san",__VA_ARGS__,NULL})

static void cross(char *left, char *right) {
  static char *const files[] = {
    "test/s2/ua.lang", "test/s2/quot.lang", "test/s2/algebra.lang", "test/s2/box.lang",
    "test/s2/word.lang", "test/s2/mixed.lang", "test/s2/signature.lang"
  };
  static char saved[sizeof output];
  char ns[24], h[65];
  unsigned i;
  run(0, "init", left);
  alternate("init", right);
  for (i = 0; i < sizeof files / sizeof *files; ++i) {
    snprintf(ns, sizeof ns, "case%u", i);
    run(0, "edit", left, ns, "0", files[i]);
    strcpy(saved, output);
    alternate("edit", right, ns, "0", files[i]);
    assert(!strcmp(saved, output));
  }
  run(0, "edit", left, "example", "0", "probe/s1/before.lang");
  strcpy(saved, output);
  alternate("edit", right, "example", "0", "probe/s1/before.lang");
  assert(!strcmp(saved, output));
  run(0, "type", right, "example", "1", "amount");
  token("code ", h, sizeof h);
  run(0, "edit", right, "example", "1", "probe/s1/same.lang");
  strcpy(saved, output);
  alternate("edit", left, "example", "1", "probe/s1/same.lang");
  assert(!strcmp(saved, output));
  run(0, "type", left, "case0", "1", "uaFlip", "--inferred");
  strcpy(saved, output);
  alternate("type", right, "case0", "1", "uaFlip", "--inferred");
  assert(!strcmp(saved, output));
  run(0, "history", right, "example", "2", h, "--inferred");
  strcpy(saved, output);
  alternate("history", left, "example", "2", h, "--inferred");
  assert(!strcmp(saved, output));
  run(0, "callers", left, "case3", "1", "exact", "4");
  contains("hit value ");
  strcpy(saved, output);
  alternate("callers", right, "case3", "1", "exact", "4");
  assert(!strcmp(saved, output));
  run(0, "dependents", left, "example", "2", "amount", "4");
  contains("hit okAmount ");
  strcpy(saved, output);
  alternate("dependents", right, "example", "2", "amount", "4");
  assert(!strcmp(saved, output));
  run(0, "match", right, "example", "2", "Eq Nat 42 42", "4");
  contains("hit okAmount ");
  strcpy(saved, output);
  alternate("match", left, "example", "2", "Eq Nat 42 42", "4");
  assert(!strcmp(saved, output));
  printf("S3 cross: %u processes, TinyCC and Clang agree in both directions\n", calls);
}

static void profiles(char *old, char *trial, int cross_build) {
  static char *const files[] = {
    "test/s4/identity.lang", "test/s4/field.lang", "test/s4/bytes.lang",
    "test/s4/hash.lang", "test/s4/tree.lang", "test/s4/depth.lang"
  };
  static char saved[sizeof output];
  unsigned i;
  char ns[24];
  char *first = "build/signet-db-s4";
  char *second = cross_build ? "build/signet-db-s4-san" : first;
  run(0, "init", old);
  run(0, "edit", old, "classic", "0", "probe/s1/before.lang");
  strcpy(saved, output);
  run(1, "edit", old, "classic", "1", files[0]);
  editor_bin = first;
  run(1, "version", old, "classic");
  contains("DB_PROFILE");
  run(1, "edit", old, "classic", "1", files[0]);
  contains("DB_PROFILE");
  run(0, "init", trial);
  run(0, "edit", trial, "classic", "0", "probe/s1/before.lang");
  assert(strcmp(saved, output));
  for (i = 0; i < sizeof files / sizeof *files; ++i) {
    snprintf(ns, sizeof ns, "case%u", i);
    editor_bin = i % 2 ? first : second;
    run(0, "edit", trial, ns, "0", files[i]);
    editor_bin = i % 2 ? second : first;
    run(0, "version", trial, ns);
    assert(!strcmp(output, "1\n"));
  }
  editor_bin = first;
  run(0, "type", trial, "case3", "1", "dig", "--inferred");
  strcpy(saved,output);
  editor_bin = second;
  run(0, "type", trial, "case3", "1", "dig", "--inferred");
  assert(!strcmp(saved,output));
  run(0, "match", trial, "case4", "1", "MerklePath 1 3 2", "4");
  contains("hit p ");
  contains("hit alleged ");
  run(1, "edit", trial, "privateCase", "0", "test/s4/commit.lang");
  contains("DB_PRIVATE");
  run(1, "edit", trial, "privateCase", "0", "test/s4/keys.lang");
  contains("DB_PRIVATE");
  run(0, "version", trial, "privateCase");
  assert(!strcmp(output, "0\n"));
  editor_bin = "build/signet-db";
  run(1, "version", trial, "classic");
  contains("DB_PROFILE");
  run(1, "edit", trial, "classic", "1", "probe/s1/same.lang");
  contains("DB_PROFILE");
  run(0, "version", old, "classic");
  assert(!strcmp(output, "1\n"));
  editor_bin = first;
  run(0, "version", trial, "classic");
  assert(!strcmp(output, "1\n"));
  printf("S4 %s: %u processes, separate files, queries and refusals passed\n",
         cross_build ? "cross" : "profiles", calls);
}

static void protocol_profiles(char *old, char *base, char *current, int cross_build) {
  static char saved[sizeof output];
  char *newer = "build/signet-db-s5";
  char *other = cross_build ? "build/signet-db-s5-san" : newer;
  char *files[] = {old,base,current};
  char *bins[] = {"build/signet-db","build/signet-db-s4",newer};
  char *private_cases[] = {"test/s5/key.lang","test/s5/issue.lang",
                           "test/s5/register.lang","test/s5/threshold.lang","test/s5/full.lang"};
  unsigned i,j;
  for (i = 0; i < 3; ++i) {
    editor_bin = bins[i];
    run(0,"init",files[i]);
    run(0,"edit",files[i],"common","0","probe/s1/before.lang");
    if (i < 2) run(1,"edit",files[i],"protocol","0","test/s5/public.lang");
  }
  for (i = 0; i < 3; ++i) {
    editor_bin = bins[i];
    for (j = 0; j < 3; ++j) if (i != j) {
      run(1,"version",files[j],"common");
      contains("DB_PROFILE");
      run(1,"edit",files[j],"common","1","probe/s1/same.lang");
      contains("DB_PROFILE");
    }
    run(0,"version",files[i],"common");
    assert(!strcmp(output,"1\n"));
  }
  editor_bin = newer;
  run(0,"edit",current,"public","0","test/s5/public.lang");
  run(0,"type",current,"public","1","onChain","--inferred");
  strcpy(saved,output);
  editor_bin = other;
  run(0,"type",current,"public","1","onChain","--inferred");
  assert(!strcmp(saved,output));
  run(0,"match",current,"public","1","Site","4");
  contains("hit onChain ");
  contains("hit offline ");
  run(0,"edit",current,"work","0","test/s5/work.lang");
  editor_bin = newer;
  run(0,"version",current,"work");
  assert(!strcmp(output,"1\n"));
  for (i = 0; i < sizeof private_cases/sizeof *private_cases; ++i) {
    editor_bin = i%2 ? other : newer;
    run(1,"edit",current,"public","1",private_cases[i]);
    contains("DB_PRIVATE");
  }
  run(0,"version",current,"public");
  assert(!strcmp(output,"1\n"));
  assert(!unlink(current));
  printf("S5 %s: %u processes, three profiles, public readback and private refusals\n",
         cross_build ? "cross" : "CLI",calls);
}

static void t1_profiles(char *f1, char *f2, char *f3, char *f4, int cross_build) {
  static char saved[sizeof output];
  char *newer = "build/signet-db-s6";
  char *other = cross_build ? "build/signet-db-s6-san" : newer;
  char *files[] = {f1, f2, f3, f4};
  char *bins[] = {"build/signet-db", "build/signet-db-s4", "build/signet-db-s5", newer};
  char *private_cases[] = {"test/s6/policy_manifest.lang", "test/s5/key.lang",
                           "test/s5/register.lang", "test/s5/full.lang"};
  unsigned i, j;
  for (i = 0; i < 4; ++i) {
    editor_bin = bins[i];
    run(0, "init", files[i]);
    run(0, "edit", files[i], "common", "0", "probe/s1/before.lang");
    if (i < 3) run(1, "edit", files[i], "t1", "0", "test/s6/t1_chain.lang");
  }
  /* Reject all 12 incompatible cross-format pairs on both read and edit! */
  for (i = 0; i < 4; ++i) {
    editor_bin = bins[i];
    for (j = 0; j < 4; ++j) if (i != j) {
      run(1, "version", files[j], "common");
      contains("DB_PROFILE");
      run(1, "edit", files[j], "common", "1", "probe/s1/same.lang");
      contains("DB_PROFILE");
    }
    run(0, "version", files[i], "common");
    assert(!strcmp(output, "1\n"));
  }
  editor_bin = newer;
  run(0, "edit", f4, "t1", "0", "test/s6/t1_chain.lang");
  run(0, "type", f4, "t1", "1", "t1Chain", "--inferred");
  strcpy(saved, output);
  editor_bin = other;
  run(0, "type", f4, "t1", "1", "t1Chain", "--inferred");
  assert(!strcmp(saved, output));
  run(0, "match", f4, "t1", "1", "Manifest", "4");
  contains("hit t1Chain ");
  contains("hit t2Chain ");
  run(0, "edit", f4, "off", "0", "test/s6/t1_offline.lang");
  editor_bin = newer;
  run(0, "version", f4, "off");
  assert(!strcmp(output, "1\n"));
  for (i = 0; i < sizeof private_cases / sizeof *private_cases; ++i) {
    editor_bin = i % 2 ? other : newer;
    run(1, "edit", f4, "t1", "1", private_cases[i]);
    contains("DB_PRIVATE");
  }
  run(0, "version", f4, "t1");
  assert(!strcmp(output, "1\n"));
  assert(!unlink(f3) && !unlink(f4));
  printf("S6 %s: %u processes, four profiles, 12 cross-format refusals, public manifest readback and private refusals\n",
         cross_build ? "cross" : "CLI", calls);
}

int main(int argc, char **argv) {
  char tmp[] = "build/commands-XXXXXX";
  char path[128], dest[128], missing[128], extra[128], journal[144], old[65], current[65], id[65], cursor[96];
  char failure[65];
  char *where = mkdtemp(tmp);
  FILE *jf;
  struct stat st;
  int rc;
  assert(where);
  snprintf(path, sizeof path, "%s/test.db", where);
  snprintf(dest, sizeof dest, "%s/copy.db", where);
  snprintf(missing, sizeof missing, "%s/no-such.db", where);
  snprintf(extra, sizeof extra, "%s/extra.db", where);
  snprintf(journal, sizeof journal, "%s-journal", path);
  if (argc == 2) {
    if (!strcmp(argv[1], "--cross")) cross(path, dest);
    else if (!strcmp(argv[1], "--s6") || !strcmp(argv[1], "--s6-cross"))
      t1_profiles(path, dest, missing, extra, !strcmp(argv[1], "--s6-cross"));
    else if (!strcmp(argv[1],"--s5") || !strcmp(argv[1],"--s5-cross"))
      protocol_profiles(path,dest,missing,!strcmp(argv[1],"--s5-cross"));
    else {
      assert(!strcmp(argv[1], "--s4") || !strcmp(argv[1], "--s4-cross"));
      profiles(path, dest, !strcmp(argv[1], "--s4-cross"));
    }
    rc = unlink(path);
    assert(!rc);
    rc = unlink(dest);
    assert(!rc);
    rc = rmdir(where);
    assert(!rc);
    return 0;
  }
  if (argc == 3 && !strcmp(argv[1], "--bin")) editor_bin = argv[2];
  else assert(argc == 1);
  run(0, "init", path);
  run(1, "init", path);
  contains("DB_FILE");
  run(0, "version", path, "example");
  assert(!strcmp(output, "0\n"));
  run(0, "edit", path, "example", "0", "probe/s1/before.lang");
  token("pending ", id, sizeof id);
  contains("committed ");
  contains("parsed 2 hashed 2");
  run(0, "receipt", path, "example", id);
  contains(id);
  contains("version 1");
  run(0, "type", path, "example", "1", "amount", "--inferred");
  token("code ", old, sizeof old);
  contains("syntax ");
  contains("normal ");
  contains("inferred ");
  run(1, "edit", path, "example", "1", "probe/s1/after.lang");
  contains("TYPE_REFL");
  contains("okAmount");
  contains("span 2.1+3");
  contains("detail ");
  contains("old-type ");
  contains("new-type ");
  assert(!strstr(output, "pending "));
  token("detail ", failure, sizeof failure);
  run(0, "detail", path, "example", "1", "probe/s1/after.lang", failure);
  contains("okAmount");
  contains("TYPE_REFL");
  contains(failure);
  contains("old-normal ");
  contains("new-normal ");
  run(1, "detail", path, "example", "1", "probe/s1/after.lang", id);
  contains("DB_DETAIL");
  run(1, "detail", path, "example", "1", "probe/s1/same.lang", failure);
  contains("DB_DETAIL");
  run(0, "version", path, "example");
  assert(!strcmp(output, "1\n"));
  run(0, "edit", path, "example", "1", "probe/s1/same.lang");
  run(1, "detail", path, "example", "1", "probe/s1/after.lang", failure);
  contains("DB_STALE");
  run(0, "history", path, "example", "2", old);
  contains(old);
  contains("tree ");
  run(0, "type", path, "example", "2", "amount");
  token("code ", current, sizeof current);
  assert(strcmp(old, current));
  run(1, "rename", path, "example", "2", "amount", old, "units");
  contains("DB_STALE");
  run(0, "rename", path, "example", "2", "amount", current, "units");
  run(0, "callers", path, "example", "3", "units", "4");
  assert(!strcmp(output, "count 0\n"));
  run(0, "dependents", path, "example", "3", "units", "4");
  contains("hit okAmount ");
  contains("proof");
  contains("path ");
  run(0, "match", path, "example", "3", "Eq Nat 42 42", "4");
  contains("hit okAmount ");
  run(0, "match", path, "example", "3", "Nat", "4");
  contains("hit units ");
  run(0, "edit", path, "other", "0", "probe/s1/updated.lang");
  run(0, "match", path, "other", "1", "Flag", "1");
  contains("hit amount ");
  token("next ", cursor, sizeof cursor);
  run(0, "match", path, "other", "1", "Flag", "1", cursor);
  contains("hit next ");
  assert(!strstr(output, "\nnext "));
  run(1, "match", path, "other", "1", "Nat", "1", cursor);
  contains("DB_CURSOR");
  run(2, "match", path, "other", "-1", "Nat", "1");
  run(2, "match", path, "other", "1", "Nat", "999999999999999999999");
  run(2, "receipt", path, "example", "bad");
  run(2, "match", path, "other", "1", "Flag", "1", "1.00");
  /* F14/F18: validate CLI arguments and source before opening the database. */
  run(2, "bogus", missing, "example");
  run(2, "edit", missing, "example");
  run(2, "edit", missing, "example", "-1", "probe/s1/before.lang");
  run(2, "receipt", missing, "example", "bad");
  run(2, "type", missing, "example", "1", "amount", "--bad");
  run(0, "check", path);
  run(0, "recover", path);
  run(0, "copy", path, dest);
  run(0, "check", dest);
  run(0, "history", dest, "example", "3", old);
  contains(old);
  jf = fopen(journal, "wb");
  assert(jf);
  rc = fputs("pending-journal", jf) != EOF && !fclose(jf);
  assert(rc);
  run(2, "edit", path, "example");
  assert(!stat(journal, &st) && st.st_size == 15);
  run(1, "edit", path, "example", "3", missing);
  contains("DB_INPUT");
  assert(!stat(journal, &st) && st.st_size == 15);
  rc = unlink(journal);
  assert(!rc);
  rc = unlink(path);
  assert(!rc);
  rc = unlink(dest);
  assert(!rc);
  rc = rmdir(where);
  assert(!rc);
  printf("S3 CLI: %u separate processes passed\n", calls);
  return 0;
}
