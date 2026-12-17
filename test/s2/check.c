/* Check guest laws and exact refusal codes with the compiler front end. */
#include "front/check.h"
#include "front/front.h"

#include <stdio.h>
#include <string.h>

static unsigned shortages;

static int check(const char *path, const char *text, size_t len,
                 const char *want, size_t *limit) {
  Arena arena;
  DeclList ds;
  Machine m;
  Diag diag;
  int ok;
  arena_init(&arena, *limit);
  diag_init(&diag);
  ok = front_load(&arena, path, text, len, &ds, &diag)
    && ds.count && ds.items[ds.count - 1].origin == ORIGIN_PROGRAM
    && check_program(&arena, &ds, &m, &diag);
  if (arena.used_bytes > *limit || (ok ? (want != NULL || diag.set)
         : (!want || !diag.set || strcmp(want, diag.code)))) {
    fprintf(stderr, "%s at %zu bytes expected %s, got %s\n", path, *limit, want ? want : "ok",
            ok ? "ok" : diag.set ? diag.code : "no diagnostic");
    if (diag.set) diag_print(&diag, stderr);
    ok = 0;
  } else ok = 1;
  *limit = arena.used_bytes;
  arena_release(&arena);
  return ok;
}

static int sample(const char *path, const char *want) {
  static char text[SOURCE_MAX_BYTES + 1];
  FILE *file = fopen(path, "rb");
  size_t len, limit = (size_t)1 << 30;
  int ok;
  if (!file) {
    perror(path);
    return 0;
  }
  len = fread(text, 1, sizeof text, file);
  ok = len < sizeof text && !ferror(file);
  if (fclose(file) || !ok) return 0;
  text[len] = 0;
  if (!check(path, text, len, want, &limit)) return 0;
  /* Deny each arena growth in turn, from the last to the first. */
  while (!want && limit) {
    --limit;
    if (!check(path, text, len, "OOM", &limit)) return 0;
    shortages++;
  }
  return 1;
}

static int group(const char *list, const char *dir, int refusal) {
  FILE *f = fopen(list, "r");
  char row[320], name[160], code[100], path[256], extra;
  int n = 0, failures = 0;
  if (!f) {
    perror(list);
    return 0;
  }
  while (fgets(row, sizeof row, f)) {
    if (sscanf(row, "%159s %99s %c", name, code, &extra) != 1 + refusal) {
      fprintf(stderr, "%s bad row %s\n", list, row);
      failures++;
      continue;
    }
    snprintf(path, sizeof path, "%s/%s", dir, name);
    if (!sample(path, refusal ? code : NULL)) failures++;
    n++;
  }
  if (ferror(f)) failures++;
  if (fclose(f)) failures++;
  printf("%s %s: %d files, %d failures\n",
         !strncmp(dir, "test/s9", 7) ? "S9" :
         !strncmp(dir, "test/s7", 7) ? "S7" :
         !strncmp(dir, "test/s6", 7) ? "S6" :
         !strncmp(dir, "test/s5", 7) ? "S5" :
         !strncmp(dir, "test/s4", 7) ? "S4" : "S2",
         refusal ? "refusals" : "laws", n, failures);
  return n > 0 && !failures;
}

int main(int argc, char **argv) {
  int ok;
  if (argc == 2 && !strcmp(argv[1], "s9")) {
    ok = group("test/s9/accept.txt", "test/s9", 0);
    if (!group("test/s9/refuse/expect.txt", "test/s9/refuse", 1)) ok = 0;
    printf("S9 memory: %u checked arena refusals\n", shortages);
    return !ok;
  }
  if (argc == 2 && !strcmp(argv[1], "s7")) {
    ok = group("test/s7/accept.txt", "test/s7", 0);
    if (!group("test/s7/refuse/expect.txt", "test/s7/refuse", 1)) ok = 0;
    printf("S7 memory: %u checked arena refusals\n", shortages);
    return !ok;
  }
  if (argc == 2 && !strcmp(argv[1], "s6")) {
    ok = group("test/s6/accept.txt", "test/s6", 0);
    if (!group("test/s6/refuse/expect.txt", "test/s6/refuse", 1)) ok = 0;
    printf("S6 memory: %u checked arena refusals\n", shortages);
    return !ok;
  }
  if (argc == 2 && !strcmp(argv[1], "s5")) {
    ok = group("test/s5/accept.txt", "test/s5", 0);
    if (!group("test/s5/refuse/expect.txt", "test/s5/refuse", 1)) ok = 0;
    printf("S5 memory: %u checked arena refusals\n", shortages);
    return !ok;
  }
  if (argc == 2 && !strcmp(argv[1], "s4")) {
    ok = group("test/s4/accept.txt", "test/s4", 0);
    if (!group("test/s4/refuse/expect.txt", "test/s4/refuse", 1)) ok = 0;
    printf("S4 memory: %u checked arena refusals\n", shortages);
    return !ok;
  }
  if (argc != 1) return 2;
  ok = group("test/s2/accept.txt", "test/s2", 0);
  if (!group("test/s2/refuse/expect.txt", "test/s2/refuse", 1)) ok = 0;
  printf("S2 memory: %u checked arena refusals\n", shortages);
  return !ok;
}
