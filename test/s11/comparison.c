/* Exercise the pinned examples, rejected attempts and a one-observation
   change to each result. The optional mode checks the offline counter. */
#include "../s10/cases.h"

static void report(FILE *log, char *path, int parsed, int typed, const char *code) {
  char counts[128], field[96];
  Response r = run(code != NULL, "check", "--json", path);
  snprintf(counts, sizeof counts, "\"counts\":{\"parsed\":%d,\"typed\":%d,\"laws\":%d,",
           parsed, typed, !code);
  assert(!r.err.len && strstr(r.out.data, counts));
  if (code) {
    snprintf(field, sizeof field, "\"code\":\"%s\"", code);
    assert(strstr(r.out.data, field) && strstr(r.out.data, "\"ok\":false"));
  } else assert(strstr(r.out.data, "\"ok\":true") && strstr(r.out.data, "\"diagnostics\":[]"));
  assert(fwrite(r.out.data, 1, r.out.len, log) == r.out.len);
  release(r);
}

static void example(FILE *log, char *path, int n, const char *expected) {
  Bytes10 file = load_file(path);
  char *law = strstr(file.data, "def vectors : Path"), *at;
  Response r = run(0, "fmt", "--check", path);
  assert(!r.out.len);
  release(r);
  report(log, path, n, n, NULL);
  assert(law && (at = strstr(law, expected)) && !strstr(at + 1, expected));
  if (*at == 'f') memcpy(at, "flagNo ", 7);
  else {
    assert(*at == '3' || *at == '7');
    *at = '0';
  }
  write_file("build/s11-wrong.lang", file.data, file.len);
  free(file.data);
  report(log, "build/s11-wrong.lang", n, n - 1, "PATH_ENDPOINT");
}

static void local_counts(char *ranks) {
  Response r;
  Bytes10 want;
  char *bad = calloc(1681126, 1);
  assert(bad);
  write_file("build/s11-wrong.ranks", bad, 1681126);
  free(bad);
  r = run(2, "build/s11-wrong.ranks");
  assert(!r.out.len && literal(r.err, "tokenizer: wrong rank digest\n"));
  release(r);
  r = run(2, "docs/tokens/field.txt");
  assert(!r.out.len && literal(r.err, "tokenizer: expected a local cl100k_base rank file\n"));
  release(r);
  r = run(0, ranks);
  assert(r.out.len && !r.err.len);
  write_file("build/s11-tokens.tsv", r.out.data, r.out.len);
  want = load_file("docs/tokens/counts.tsv");
  assert(equal_bytes(want, r.out));
  assert(fwrite(r.out.data, 1, r.out.len, stdout) == r.out.len);
  release(r);
  free(want.data);
}

int main(int argc, char **argv) {
  FILE *log;
  assert(argc == 3 || argc == 4);
  if (argc == 4) {
    assert(!strcmp(argv[1], "--tokens"));
    compiler = argv[2];
    local_counts(argv[3]);
    return 0;
  }
  compiler = argv[1];
  log = fopen(argv[2], "wb");
  assert(log);
  example(log, "docs/tokens/field.lang", 4, "7) (field 0)");
  example(log, "docs/tokens/quorum.lang", 7, "flagYes flagNo");
  example(log, "docs/tokens/history.lang", 9, "3) flagNo");
  report(log, "test/s11/refuse/field.lang", 3, 0, "FINITE_LIMIT");
  report(log, "test/s11/refuse/quorum.lang", 2, 0, "NAME_UNKNOWN");
  report(log, "test/s11/refuse/quorum-product.lang", 2, 0, "NAME_UNKNOWN");
  report(log, "test/s11/refuse/history.lang", 5, 0, "REFUSE_NAME");
  assert(!fclose(log));
  puts("S11 comparison: 13 vectors, 3 laws, 3 wrong endpoints, 4 rejected attempts OK");
  return 0;
}
