/* A successful format must not change any observed output. Use the real
   CLI for both sides, including the compiler's selection of a target. */
#include "cases.h"

static char *source, *canonical;
static unsigned inputs, reports, builds, t2_builds, differences;

static Bytes10 observation(char *file, char **options, char *output, const char *code) {
  char *args[20] = {compiler, options[0], file};
  unsigned n = 3;
  Response r;
  Bytes10 result;
  while (*++options) {
    assert(n < 17);
    args[n++] = *options;
  }
  if (output) {
    write_file(output, "unchanged", 9);
    args[n++] = "-o";
    args[n++] = output;
  }
  r = invoke(code ? 1 : 0, args);
  if (output) {
    result = load_file(output);
    assert(!r.out.len);
    if (code) {
      assert(literal(result, "unchanged"));
      refused(r, code);
    } else {
      assert(result.len > 9);
      release(r);
    }
  } else {
    assert(!code);
    result = r.out;
    free(r.err.data);
  }
  return result;
}

static size_t compare(char *output, const char *code, char **options) {
  Bytes10 a = observation(source, options, output, code);
  Bytes10 b = observation(canonical, options, output, code);
  if (!equal_bytes(a, b)) {
    fprintf(stderr, "%s: %s %s %s differs after formatting\n", source, options[0],
            options[1] ? options[1] : "", output ? output : "");
    ++differences;
  }
  if (!code) {
    if (output) ++builds;
    else ++reports;
  }
  free(a.data);
  free(b.data);
  return a.len;
}

#define match(path, ...) compare(path, NULL, (char *[]){__VA_ARGS__, NULL})
#define MJS "build/s10-before-after.mjs"
#define WASM "build/s10-before-after.wasm"
#define BUNDLE "build/s10-before-after.json"
#define RUNTIME "build/s10-before-after.hex"

static void protocol(void) {
  assert(match(NULL, "manifest", "--protocol"));
  match(MJS, "build", "--protocol");
  match(WASM, "build", "--protocol", "--wasi");
}

static void fallback(void) {
  const char a[] = "-- static only\ndef point:Index 2:= ix 02 01";
  const char b[] = "def point : Index 2 := ix 2 1\n";
  const char c[] = "def point : Index 2 := ix 2 0\n";
  char *args[] = {"manifest", "--protocol", NULL};
  Bytes10 x, y;
  source = "build/s10-static.lang";
  write_file(source, a, sizeof a-1);
  write_file(canonical, b, sizeof b-1);
  protocol();
  x = observation(canonical, args, NULL, NULL);
  write_file(canonical, c, sizeof c-1);
  y = observation(canonical, args, NULL, NULL);
  assert(!equal_bytes(x, y));
  free(x.data);
  free(y.data);
  if (differences) exit(EXIT_FAILURE);
}

static void t1(char *name) {
  assert(match(NULL, "manifest", "--protocol", "--manifest", name));
  match(MJS, "build", "--protocol", "--manifest", name);
  match(WASM, "build", "--protocol", "--wasi", "--manifest", name);
}

/* The reserved default selection still takes precedence over the
   source digest, even in a file with no certified scalar entries. */
static void select_default(void) {
  const char suffix[] = "\n-- select by default\ndef manifest:Manifest:=t1Chain\n";
  Bytes10 program = load_file("test/s6/t1_chain.lang");
  char *implicit[] = {"manifest", "--protocol", NULL};
  char *named[] = {"manifest", "--protocol", "--manifest", "t1Chain", NULL};
  Bytes10 x, y;
  Response r;
  program.data = realloc(program.data, program.len + sizeof suffix);
  assert(program.data);
  memcpy(program.data + program.len, suffix, sizeof suffix);
  source = "build/s10-default.lang";
  write_file(source, program.data, program.len + sizeof suffix - 1);
  free(program.data);
  r = run(0, "fmt", source);
  write_file(canonical, r.out.data, r.out.len);
  release(r);
  protocol();
  x = observation(source, implicit, NULL, NULL);
  y = observation(source, named, NULL, NULL);
  assert(x.len && equal_bytes(x, y));
  free(x.data);
  free(y.data);
}

static void t2(char *name, int s9, int policy) {
  char *options[] = {"manifest", "--t2", "--manifest", name, NULL, NULL, NULL, NULL, NULL};
  unsigned i = 4;
  if (s9) options[i++] = "--s9";
  options[0] = "abi";
  assert(compare(NULL, NULL, options));
  if (policy) {
    options[i++] = "--policy-def";
    options[i++] = "pol3";
  }
  options[0] = "manifest";
  assert(compare(NULL, NULL, options));
  options[0] = "build";
  if (policy) {
    compare(BUNDLE, NULL, options);
    options[i] = "--runtime";
    compare(RUNTIME, NULL, options);
    t2_builds += 2;
  } else {
    compare(BUNDLE, "MANIFEST_POLICY", options);
  }
}

static void visit(unsigned stage, const char *file, const char *code) {
  Response r;
  if (code) return;
  source = (char *)file;
  r = run(0, "fmt", source);
  write_file(canonical, r.out.data, r.out.len);
  release(r);
  match(NULL, "ir");
  if (match(NULL, "abi")) {
    match(WASM, "build");
    assert(match(NULL, "manifest"));
    match(MJS, "build", "--t1");
    match(WASM, "build", "--wasi");
  }
  protocol();
  if (stage < 10) ++inputs;
  if (!strcmp(file, "test/s6/manifest.lang")) {
    t1("t1Chain");
    t1("t1Local");
  }
  if (!strcmp(file, "test/s6/t1_offline.lang")) {
    t1("t1Offline");
    t1("t1Chain");
  }
  if (!strcmp(file, "test/s6/t1_chain.lang")) t1("t1Chain");
  if (!strcmp(file, "test/s6/t1_full16.lang")) t1("t1Full16");
  if (!strcmp(file, "test/s6/policy_manifest.lang")) {
    t1("fromPublic");
    t1("fromPolicy");
  }
  if (!strcmp(file, "test/s7/t2_chain.lang")) {
    t1("t1Same");
    t2("t2Chain", 0, 0);
  }
  if (!strcmp(file, "test/s7/t2_full16.lang")) t2("t2Full16", 0, 0);
  if (!strcmp(file, "test/s7/t2_caps.lang")) {
    t2("t2Caps", 0, 0);
    t2("t2Alt", 0, 0);
  }
  if (!strcmp(file, "test/s7/t2_policy.lang")) {
    t2("t2FromPolicy", 0, 1);
    t2("t2FromPublic", 0, 1);
    compare(BUNDLE, "MANIFEST_VERIFIER", (char *[]){"build", "--t2", "--s9",
            "--manifest", "t2FromPolicy", "--policy-def", "pol3", NULL});
  }
  if (!strcmp(file, "test/s9/s9_chain.lang")) {
    t2("t2S9Chain", 1, 0);
    t2("t2FixtureSame", 0, 0);
  }
  if (!strcmp(file, "test/s9/s9_full16.lang")) t2("t2S9Full16", 1, 0);
  if (!strcmp(file, "test/s9/s9_caps.lang")) t2("t2S9Asym", 1, 0);
  if (!strcmp(file, "test/s9/s9_policy.lang")) {
    t2("t2S9Policy", 1, 1);
    t2("t2S9Public", 1, 1);
  }
  if (!strcmp(file, "test/s7/t2_scalar.lang"))
    compare(BUNDLE, "T2_UNCOVERED_ENTRY", (char *[]){"build", "--t2",
            "--manifest", "t2Scalar", NULL});
}

int main(int argc, char **argv) {
  assert(argc == 2);
  compiler = argv[1];
  canonical = "build/s10-canonical.lang";
  fallback();
  corpus(visit);
  assert(inputs == 94 && !differences && t2_builds == 8);
  assert(reports == 361 && builds == 344);
  select_default();
  assert(!differences && reports == 362 && builds == 346);
  printf("S10 artifacts: %u prior programs, %u reports, %u builds including %u T2\n",
         inputs, reports, builds, t2_builds);
  return 0;
}
