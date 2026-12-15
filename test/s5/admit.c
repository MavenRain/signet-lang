#include "play.h"
#include "kernel/steps.h"
#include "safety/request.h"
#include "front/front.h"
#include "target.h"

static void refused(Kernel *k, unsigned shape, const uint8_t *data, unsigned n) {
  Diag *d = k->m->diag;
  k->work = KERNEL_WORK;
  diag_init(d);
  assert(!block(k,shape,REPLY_OK,data,n));
  assert(d->set && !strcmp(d->code,"BASE_BOUND"));
}

static void observations(const Play *a) {
  Arena arena;
  Diag d;
  Machine m = {.arena = &arena, .diag = &d, .def = "ledger"};
  Kernel k = {.m = &m, .work = KERNEL_WORK};
  unsigned shape = simple_shape(B_LEDGER);
  uint8_t bytes[S5_LEDGER_MAX+17];
  unsigned i,n;
  const Cube *l,*b;
  arena_init(&arena,1u<<24);
  diag_init(&d);
  n = s5_pack_ledger(a->phase+1,bytes,sizeof bytes);
  assert(n);
  l = ledger_value(&k,a->phase+1);
  b = block(&k,shape,REPLY_OK,bytes,n);
  assert(l && b && same_grid(&k,l->data,b->data) && !d.set);
  for (i = 0; i < n; ++i) {
    bytes[i] ^= 1;
    refused(&k,shape,bytes,n);
    bytes[i] ^= 1;
  }
  /* The state observation must use the same low-first bitmap. */
  assert(n == 200+120+1+64 && bytes[200+84] == 3);
  refused(&k,shape,bytes,n-1);
  refused(&k,shape,bytes,n+1);
  refused(&k,block_shape(B_LEDGER,1,0,0),bytes,n);
  refused(&k,simple_shape(B_STEP),bytes,n);
  refused(&k,simple_shape(B_CERTIFICATE),bytes,n);
  refused(&k,bytes_shape(1024),bytes,1025);
  refused(&k,shape,bytes,S5_LEDGER_MAX+1);
  refused(&k,simple_shape(B_STEP),bytes,S5_LEDGER_MAX+17);
  k.work = 100;
  diag_init(&d);
  assert(!block(&k,shape,REPLY_OK,bytes,n) && !strcmp(d.code,"KERNEL_WORK"));
  arena_release(&arena);
}

static unsigned emit(const char *src, size_t n, unsigned char *bytes, size_t cap) {
  Arena a;
  Machine m;
  DeclList ds;
  IrProgram program;
  Diag d;
  FILE *f = tmpfile();
  size_t size;
  arena_init(&a,(size_t)1<<30);
  diag_init(&d);
  assert(f && front_load(&a,"threshold.lang",src,n,&ds,&d));
  assert(check_program(&a,&ds,&m,&d) && lower_program(&m,&program));
  assert(program.func_count == 11 && target_write(&program,TARGET_PART_MAIN,f,stderr));
  rewind(f);
  size = fread(bytes,1,cap,f);
  assert(size && size < cap && !ferror(f) && !fclose(f));
  arena_release(&a);
  return (unsigned)size;
}

static void erasure(void) {
  static char src[SOURCE_MAX_BYTES+1];
  static unsigned char original[65536],changed[65536];
  FILE *f = fopen("test/s5/threshold.lang","rb");
  size_t n;
  unsigned size;
  char *key,*opening;
  assert(f);
  n = fread(src,1,sizeof src,f);
  assert(n < sizeof src && !ferror(f) && !fclose(f));
  src[n] = 0;
  size = emit(src,n,original,sizeof original);
  key = strstr(src,"0 1 2 3 4 5 6 7 8 9");
  opening = strstr(src,"255 254 253 252");
  assert(key && opening);
  *key = '9';
  assert(emit(src,n,changed,sizeof changed) == size && !memcmp(original,changed,size));
  opening[2] = '0';
  assert(emit(src,n,changed,sizeof changed) == size && !memcmp(original,changed,size));
}

static void check_guest(const char *name, const char *src, size_t n) {
  Arena a;
  Machine m;
  DeclList ds;
  Diag d;
  int ok;
  arena_init(&a,(size_t)1<<30);
  diag_init(&d);
  ok = front_load(&a,name,src,n,&ds,&d) && check_program(&a,&ds,&m,&d);
  if (!ok) diag_print(&d,stderr);
  assert(ok && !d.set);
  arena_release(&a);
}

static void ceiling_steps(void) {
  static char src[SOURCE_MAX_BYTES+1];
  static const char extra[] =
    "\ndef book0 : Ledger := startLedger roster place\n"
    "def sIss : Step := issueStep book0 roster 2 1 request sample (issueDigest request)\n"
    "def b1 : Ledger := stepLedger sIss\n"
    "def p0 : Step := shareStep b1 roster 2 request 0 sa a\n"
    "def p1 : Step := shareStep (stepLedger p0) roster 2 request 1 sb b\n"
    "def p2 : Step := shareStep (stepLedger p1) roster 2 request 2 sc c\n"
    "def p3 : Step := shareStep (stepLedger p2) roster 2 request 3 sd d\n"
    "def p4 : Step := shareStep (stepLedger p3) roster 2 request 4 se e\n"
    "def p5 : Step := shareStep (stepLedger p4) roster 2 request 5 sf f\n"
    "def p6 : Step := shareStep (stepLedger p5) roster 2 request 6 sg g\n"
    "def p7 : Step := shareStep (stepLedger p6) roster 2 request 7 sh h\n"
    "def p8 : Step := shareStep (stepLedger p7) roster 2 request 8 sj j\n"
    "def p9 : Step := shareStep (stepLedger p8) roster 2 request 9 sk k\n"
    "def p10 : Step := shareStep (stepLedger p9) roster 2 request 10 sl l\n"
    "def p11 : Step := shareStep (stepLedger p10) roster 2 request 11 sm m\n"
    "def p12 : Step := shareStep (stepLedger p11) roster 2 request 12 so o\n"
    "def p13 : Step := shareStep (stepLedger p12) roster 2 request 13 sq q\n"
    "def p14 : Step := shareStep (stepLedger p13) roster 2 request 14 su u\n"
    "def p15 : Step := shareStep (stepLedger p14) roster 2 request 15 sv v\n"
    "def bAll : Ledger := stepLedger p15\n"
    "def sComb : Step := combineStep bAll roster 9 request allParts (partials\n"
    "  (usingShare sa a) (usingShare sb b) (usingShare sc c) (usingShare sd d)\n"
    "  (usingShare se e) (usingShare sf f) (usingShare sg g) (usingShare sh h)\n"
    "  (usingShare sj j) (usingShare sk k) (usingShare sl l) (usingShare sm m)\n"
    "  (usingShare so o) (usingShare sq q) (usingShare su u) (usingShare sv v))\n"
    "def bDone : Ledger := stepLedger sComb\n"
    "def sVer : Step := verifyStep bDone roster inspectAll inspectAll claimAll\n"
    "  (offlineWitness roster request sample allParts (partials\n"
    "    (usingShare sa a) (usingShare sb b) (usingShare sc c) (usingShare sd d)\n"
    "    (usingShare se e) (usingShare sf f) (usingShare sg g) (usingShare sh h)\n"
    "    (usingShare sj j) (usingShare sk k) (usingShare sl l) (usingShare sm m)\n"
    "    (usingShare so o) (usingShare sq q) (usingShare su u) (usingShare sv v)))\n"
    "def deliv : Flag := checksDelivery roster request (ledgerDigest bDone) bDone allParts\n"
    "  (delivered sa sb sc sd se sf sg sh sj sk sl sm so sq su sv)\n"
    "def fullCheck : Path (Prod Nat (Prod Nat Flag))\n"
    "  (pair (doneCount bDone) (pair (indexNat (stepCode sVer)) deliv))\n"
    "  (pair 1 (pair 0 flagYes)) := refl\n";
  static const char four_slots[] =
    "def k0 : KeyWitness := keyWitness (bytes 32 (octets\n"
    "  0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15\n"
    "  16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31))\n"
    "def pk0 : Digest := publicKey k0\n"
    "def pol : Policy := registerSet 1 1 2 0 1 (members (memberKey 0 pk0 k0))\n"
    "def vec : DigestVec 1 := digests pk0\n"
    "def kp : MerklePath 1 1 0 := treePath 1 0 vec (ix 1 0)\n"
    "def site : Site := offlineSite (hashBytes 20 (bytes 0 octets)) 5 4 4\n"
    "def msg : Message := message (bytes 1 (octets 7))\n"
    "def op : Opening := opening msg (bytes 32 (octets\n"
    "  31 30 29 28 27 26 25 24 23 22 21 20 19 18 17 16\n"
    "  15 14 13 12 11 10 9 8 7 6 5 4 3 2 1 0))\n"
    "def cm : Commitment := commit op\n"
    "def r1 : Request := requestFor pol site 2 1 10 4 cm\n"
    "def r2 : Request := requestFor pol site 2 2 10 4 cm\n"
    "def r3 : Request := requestFor pol site 2 3 10 4 cm\n"
    "def r4 : Request := requestFor pol site 2 4 10 4 cm\n"
    "def sh1 : Share := shareRelation pol r1 0 kp k0\n"
    "def sh2 : Share := shareRelation pol r2 0 kp k0\n"
    "def sh3 : Share := shareRelation pol r3 0 kp k0\n"
    "def sh4 : Share := shareRelation pol r4 0 kp k0\n"
    "def c1 : Certificate := combineSet pol r1 1 (partials (usingShare sh1 k0))\n"
    "def c2 : Certificate := combineSet pol r2 1 (partials (usingShare sh2 k0))\n"
    "def c3 : Certificate := combineSet pol r3 1 (partials (usingShare sh3 k0))\n"
    "def c4 : Certificate := combineSet pol r4 1 (partials (usingShare sh4 k0))\n"
    "def l0 : Ledger := startLedger pol site\n"
    "def l1a : Ledger := stepLedger (issueStep l0 pol 2 1 r1 op (issueDigest r1))\n"
    "def l1b : Ledger := stepLedger (shareStep l1a pol 2 r1 0 sh1 k0)\n"
    "def l1 : Ledger := stepLedger (combineStep l1b pol 3 r1 c1 (partials (usingShare sh1 k0)))\n"
    "def l2a : Ledger := stepLedger (issueStep l1 pol 2 1 r2 op (issueDigest r2))\n"
    "def l2b : Ledger := stepLedger (shareStep l2a pol 2 r2 0 sh2 k0)\n"
    "def l2 : Ledger := stepLedger (combineStep l2b pol 3 r2 c2 (partials (usingShare sh2 k0)))\n"
    "def l3a : Ledger := stepLedger (issueStep l2 pol 2 1 r3 op (issueDigest r3))\n"
    "def l3b : Ledger := stepLedger (shareStep l3a pol 2 r3 0 sh3 k0)\n"
    "def l3 : Ledger := stepLedger (combineStep l3b pol 3 r3 c3 (partials (usingShare sh3 k0)))\n"
    "def l4a : Ledger := stepLedger (issueStep l3 pol 2 1 r4 op (issueDigest r4))\n"
    "def l4b : Ledger := stepLedger (shareStep l4a pol 2 r4 0 sh4 k0)\n"
    "def l4 : Ledger := stepLedger (combineStep l4b pol 3 r4 c4 (partials (usingShare sh4 k0)))\n"
    "def rd : Step := readStep l4 pol 2 4\n"
    "def fourOk : Path (Prod Nat (Prod Nat Nat))\n"
    "  (pair (idUse l4) (pair (doneCount l4) (indexNat (stepCode rd))))\n"
    "  (pair 4 (pair 4 0)) := refl\n";
  FILE *f = fopen("test/s5/full.lang","rb");
  size_t n;
  int ferr, rc;
  assert(f);
  n = fread(src,1,sizeof src - sizeof extra,f);
  ferr = ferror(f);
  rc = fclose(f);
  assert(n && !ferr && !rc);
  memcpy(src + n, extra, sizeof extra);
  check_guest("full-steps.lang", src, n + sizeof extra - 1);
  check_guest("four-slots.lang", four_slots, sizeof four_slots - 1);
}

int main(void) {
  Play a;
  play(&a,1);
  observations(&a);
  erasure();
  ceiling_steps();
  puts("S5 admission: changed ledger bytes refused, witness changes erased, ceiling steps passed");
  return 0;
}
