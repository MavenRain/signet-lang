/* Build the certified module. Generate reference results with the
   independent evaluator for the same argument tuples. */
#include "safety/request.h"
#include "front/front.h"
#include "target.h"

#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>
#include <inttypes.h>
#include <string.h>

static FILE *calls, *want;
static unsigned comparisons;

static void expect(const char *name, const char *suffix, char **args, unsigned n,
                   const char *claim, uint64_t result) {
  unsigned i;
  fprintf(calls, "%s%s", name, suffix);
  for (i = 0; i < n; ++i) fprintf(calls, " %s", args[i]);
  if (claim) fprintf(calls, " %s", claim);
  fputc('\n', calls);
  fprintf(want, "%" PRIu64 "\n", result);
  ++comparisons;
}

static void compare(Machine *m, const IrFunc *f, char **args, unsigned n) {
  static char *const numbers[] = {
    "0", "1", "2", "7", "41", "42", "4294967296", "9223372036854775808",
    "18446744073709551614", "18446744073709551615"
  };
  unsigned i;
  FILE *ref;
  uint64_t x;
  char data[24];
  /* For the 16-argument boundary case vary one position at a time.
     Check both values of the first and last flags together as well. */
  if (!n && f->param_count > 3) {
    unsigned j;
    assert(!strcmp(f->name, "widest") && f->param_count == 16);
    for (i = 0; i < 16; ++i) args[i] = numbers[0];
    for (i = 0; i < 16; ++i) {
      unsigned count = f->params[i] == IR_SCALAR_FLAG ? 2 : sizeof numbers / sizeof *numbers;
      for (j = 0; j < count; ++j) {
        args[i] = numbers[j];
        compare(m, f, args, 16);
      }
      if (count == 2) {
        args[i] = numbers[2];
        expect(f->name, "", args, 16, NULL, 0);
        expect(".status", "", NULL, 0, NULL, BAD_INPUT);
        expect(f->name, ".check", args, 16, "0", BAD_INPUT);
      }
      args[i] = numbers[0];
    }
    args[1] = numbers[5];
    args[2] = numbers[4];
    args[14] = numbers[9];
    for (i = 0; i < 4; ++i) {
      args[0] = numbers[i & 1];
      args[15] = numbers[i >> 1];
      compare(m, f, args, 16);
    }
    return;
  }
  if (n < f->param_count) {
    unsigned count = f->params[n] == IR_SCALAR_FLAG ? 2 : sizeof numbers / sizeof *numbers;
    for (i = 0; i < count; ++i) {
      args[n] = numbers[i];
      compare(m, f, args, n + 1);
    }
    if (count == 2) {
      for (i = n + 1; i < f->param_count; ++i) args[i] = numbers[0];
      args[n] = numbers[9];
      expect(f->name, "", args, (unsigned)f->param_count, NULL, 0);
      expect(".status", "", NULL, 0, NULL, BAD_INPUT);
      expect(f->name, ".check", args, (unsigned)f->param_count, "0", BAD_INPUT);
    }
    return;
  }
  ref = tmpfile();
  assert(ref);
  {
    int rc = eval_command(m, f->name, args, (int)n, ref, stderr);
    int scanned, c1, c2;
    assert(!rc && !m->diag->set);
    rewind(ref);
    scanned = fscanf(ref, "%" SCNu64, &x);
    c1 = fgetc(ref);
    c2 = fgetc(ref);
    assert(scanned == 1 && c1 == '\n' && c2 == EOF);
    rc = fclose(ref);
    assert(!rc);
  }
  assert(x >= f->evidence->low && x <= f->evidence->high);
  expect(f->name, "", args, n, NULL, x);
  expect(".status", "", NULL, 0, NULL, REPLY_OK);
  snprintf(data, sizeof data, "%" PRIu64, x);
  expect(f->name, ".check", args, n, data, REPLY_OK);
  expect(f->name, ".check", args, n, x ? "0" : "1", BAD_PROOF);
  expect(".status", "", NULL, 0, NULL, BAD_PROOF);
  if (f->result == IR_SCALAR_FLAG) expect(f->name, ".check", args, n, "2", BAD_INPUT);
}

static void reject(const IrProgram *bad) {
  FILE *out = tmpfile(), *err = tmpfile();
  int ok, c1, c2;
  assert(out && err);
  ok = target_write(bad, TARGET_PART_MAIN, out, err);
  assert(!ok && !ftell(out) && ftell(err) > 0);
  c1 = fclose(out);
  c2 = fclose(err);
  assert(!c1 && !c2);
}

static void controls(const IrProgram *p) {
  IrFunc pair[2] = {p->funcs[0], p->funcs[0]};
  char buf[256];
  FILE *list = tmpfile();
  IrEvidence stale = *pair[0].evidence;
  IrProgram bad = {pair, 1};
  int ok;
  char *line;
  assert(list);
  ok = target_abi_line(&pair[0], list, stderr);
  assert(ok);
  rewind(list);
  line = fgets(buf, sizeof buf, list);
  assert(line && strstr(buf, pair[0].name));
  line = fgets(buf, sizeof buf, list);
  assert(line && strstr(buf, ".check\n"));
  ok = fclose(list);
  assert(!ok);
  pair[0].evidence = NULL;
  reject(&bad);
  pair[0].evidence = &stale;
  --stale.code_bytes;
  reject(&bad);
  pair[0] = pair[1];
  bad.func_count = 2;
  reject(&bad);
  bad.func_count = 0;
  reject(&bad);
}

int main(int argc, char **argv) {
  static char text[SOURCE_MAX_BYTES + 1];
  char *args[ENTRY_PARAMS_MAX];
  FILE *file;
  Arena a;
  Diag d;
  Machine m;
  DeclList ds;
  IrProgram prog;
  size_t n, i;
  int ok, c1, c2;
  assert(argc == 5);
  file = fopen(argv[1], "rb");
  assert(file);
  n = fread(text, 1, sizeof text, file);
  assert(n < sizeof text && !ferror(file));
  ok = fclose(file);
  assert(!ok);
  arena_init(&a, (size_t)1 << 30);
  diag_init(&d);
  ok = front_load(&a, argv[1], text, n, &ds, &d);
  assert(ok);
  ok = check_program(&a, &ds, &m, &d);
  assert(ok);
  ok = lower_program(&m, &prog);
  assert(ok && prog.func_count);
  file = fopen(argv[2], "wb");
  assert(file);
  ok = target_write(&prog, TARGET_PART_MAIN, file, stderr);
  assert(ok);
  ok = fclose(file);
  assert(!ok);
  calls = fopen(argv[3], "w");
  want = fopen(argv[4], "w");
  assert(calls && want);
  for (i = 0; i < prog.func_count; ++i) compare(&m, prog.funcs + i, args, 0);
  assert(!ferror(calls) && !ferror(want));
  c1 = fclose(calls);
  c2 = fclose(want);
  assert(!c1 && !c2);
  controls(&prog);
  arena_release(&a);
  printf("%s replay: %s, %u observations\n",
         !strncmp(argv[1],"test/s5/",8) ? "S5" : !strncmp(argv[1], "test/s4/", 8) ? "S4" : "S2",
         argv[1], comparisons);
  return 0;
}
