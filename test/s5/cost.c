#ifdef NDEBUG
#error "the work checks need assertions"
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "front/front.h"
#include "front/check.h"
#include "kernel/internal.h"
#include "base/hash.h"

/* The test build observes calls to the permutation inside the checker. */
unsigned s5_permutations;
static unsigned checked,active,largest,full,seen;
static uint64_t peak;

void s5_account(const char *name, uint64_t work) {
  if (!name) {
    s5_permutations = 0;
    return;
  }
  assert(work <= PROTOCOL_WORK);
  if (s5_permutations > work / S4_PERM_COST)
    fprintf(stderr,"%s needs %u permutations under %llu work units\n",
            name,s5_permutations,(unsigned long long)work);
  assert(s5_permutations <= work / S4_PERM_COST);
  ++checked;
  if (s5_permutations) ++active;
  if (largest < s5_permutations) largest = s5_permutations;
  if (peak < work) peak = work;
  if (full && (!strcmp(name,"allParts") || !strcmp(name,"everyPart") || !strcmp(name,"joint"))) {
    printf("S5 cost: %s %u permutations, %llu units\n",
           name,s5_permutations,(unsigned long long)work);
    assert(s5_permutations == (!strcmp(name,"joint") ? 479u : 471u));
    ++seen;
  }
}

int main(void) {
  static char source[SOURCE_MAX_BYTES+1];
  char file[128],path[160];
  FILE *list = fopen("test/s5/accept.txt","rb");
  int rc;
  assert(list);
  while (fscanf(list,"%127s",file) == 1) {
    Arena a;
    Machine m;
    DeclList decls;
    Diag d;
    FILE *f;
    size_t n;
    int ok, ferr;
    full = !strcmp(file,"full.lang");
    snprintf(path,sizeof path,"test/s5/%s",file);
    f = fopen(path,"rb");
    assert(f);
    n = fread(source,1,sizeof source,f);
    ferr = ferror(f);
    rc = fclose(f);
    assert(n && n < sizeof source && !ferr && !rc);
    source[n] = 0;
    arena_init(&a,(size_t)1<<30);
    diag_init(&d);
    ok = front_load(&a,path,source,n,&decls,&d) && check_program(&a,&decls,&m,&d);
    assert(ok);
    arena_release(&a);
  }
  rc = feof(list) && !ferror(list);
  assert(rc);
  rc = fclose(list);
  assert(!rc);
  assert(seen == 3 && active >= seen && active <= checked);
  printf("S5 cost: %u declarations, %u with hashes, maxima %u permutations and %llu units\n",
         checked,active,largest,(unsigned long long)peak);
  return 0;
}
