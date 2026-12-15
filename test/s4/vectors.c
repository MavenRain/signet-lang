/* The reference calculation runs without a compiler, a database or
   any source in src/base. Keep the public input recipe reproducible. */
#include "reference.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#ifdef NDEBUG
#error Keep all vector assertions active
#endif

static Output vector(const Parameters *p, unsigned suite, unsigned role,
                     const char *name, unsigned n, Part fields[]) {
  Output out = reference_hash(p,reference_frame(suite,role,n,fields));
  printf("suite %u %s ",suite,name);
  reference_print(out);
  return out;
}

static void tree(const Parameters *p, unsigned suite, const Octet *a, Output m, Output c) {
  Octet purpose = 1, index[4] = {0}, two = 2;
  Octet k[] = {0,0,0,3}, d[] = {0,0,0,2}, which[] = {0,0,0,1}, siblings[64];
  Part field = {a,32}, meta[] = {{&two,1},{&two,1},{&two,1},{a,32}};
  Part v[4] = {{&purpose,1},{index,4}};
  Part path[] = {{k,4},{d,4},{which,4},{siblings,64}};
  static const char *const names[] = {"LEAF 0","LEAF 1","LEAF 2","PAD 3"};
  Output item[3],leaf[4],node[2];
  Input packet;
  unsigned i;
  item[0] = vector(p,suite,1,"KEY",1,&field);
  item[1] = m;
  item[2] = c;
  vector(p,suite,5,"MESSAGE 32",1,&field);
  vector(p,suite,20,"CHANNEL",1,&field);
  vector(p,suite,21,"CODE",4,meta);
  vector(p,suite,22,"TYPE",4,meta);
  for (i = 0; i < 4; ++i) {
    index[3] = (Octet)i;
    if (i < 3) v[2] = (Part){item[i].b,32};
    leaf[i] = vector(p,suite,i == 3 ? 3 : 2,names[i],i == 3 ? 2 : 3,v);
  }
  index[3] = 0;
  for (i = 0; i < 2; ++i) {
    v[2] = (Part){leaf[2*i].b,32};
    v[3] = (Part){leaf[2*i+1].b,32};
    node[i] = vector(p,suite,4,i ? "NODE 0 right" : "NODE 0 left",4,v);
  }
  index[3] = 1;
  v[2] = (Part){node[0].b,32};
  v[3] = (Part){node[1].b,32};
  vector(p,suite,4,"NODE 1 root",4,v);
  memcpy(siblings,leaf[0].b,32);
  memcpy(siblings+32,node[1].b,32);
  packet = reference_frame(suite,1,4,path);
  assert(packet.n == 96);
  printf("suite %u PATH 1 ",suite);
  for (i = 0; i < packet.n; ++i) printf("%02x",(unsigned)packet.b[i]);
  putchar('\n');
}

static void inputs(const Parameters *p, unsigned s) {
  static const unsigned sizes[] = {0, 1, 3, 47, 48, 49, 103, 104, 105, 127, 128, 129, 512};
  Octet a[512], salt[32];
  Output m, c;
  Part parts[2];
  unsigned i;
  for (i = 0; i < sizeof a; ++i) a[i] = (Octet)i;
  for (i = 0; i < 32; ++i) salt[i] = (Octet)(255-i);
  for (i = 0; i < sizeof sizes / sizeof *sizes; ++i) {
    unsigned n = sizes[i];
    parts[0] = (Part){a, n};
    printf("suite %u MESSAGE %u ", s, n);
    reference_print(reference_hash(p, reference_frame(s, 5, 1, parts)));
  }
  parts[0] = (Part){(const Octet *)"abc", 3};
  m = reference_hash(p, reference_frame(s, 5, 1, parts));
  printf("suite %u MESSAGE abc ", s);
  reference_print(m);
  parts[0] = (Part){m.b, 32};
  parts[1] = (Part){salt, 32};
  c = reference_hash(p, reference_frame(s, 6, 2, parts));
  printf("suite %u COMMIT abc ", s);
  reference_print(c);
  tree(p,s,a,m,c);
}

int main(void) {
  static const Word first[] = {
    UINT64_C(0xf292ab67c0f14b03), UINT64_C(0x0a32f1b37656544c),
    UINT64_C(0x053c61ab895498de), UINT64_C(0x02ff92e55b196ffb)
  };
  Parameters p;
  Word x[12], y[12];
  unsigned i;
  FILE *f;
  int result;
  reference_init(&p);
  for (i = 0; i < 12; ++i) x[i] = y[i] = i;
  reference_permute(&p, 3, x);
  reference_permute(&p, 2, y);
  assert(!memcmp(x, first, sizeof first));
  assert(y[0] == UINT64_C(15056646954853821376));
  f = fopen("build/rounds.h", "w");
  if (!f) return 1;
  fputs("/* See docs/BASE.md and test/s4/vectors.c for the derivation. */\n", f);
  fputs("static const uint64_t rounds[118] = {\n", f);
  for (i = 0; i < 118; ++i)
    fprintf(f, "%sUINT64_C(0x%016" PRIx64 ")%s%s", i%2 ? " " : "  ", p.grain[i],
            i == 117 ? "" : ",", i%2 ? "\n" : "");
  fputs("};\n", f);
  result = ferror(f);
  if (fclose(f) || result) return 1;
  for (i = 1; i <= 3; ++i) inputs(&p, i);
  return fflush(stdout) != 0 || ferror(stdout);
}
