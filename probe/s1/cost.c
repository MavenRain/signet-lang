/* Arithmetic and nonlinear cost probes. All inputs are public fixtures. */
#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef uint64_t F;
#define P UINT64_C(0xffffffff00000001)
#define E UINT64_C(0xffffffff)
static F add(F a, F b);
static F sub(F a, F b);
static F mul(F a, F b);
static F power(F a, F n);
static int prime(void);
static void hash_tests(void);
static void proof_tests(void);
static void constraints(void);
static void schedule_tests(void);

/* Separate reference. Every intermediate is less than P. */
static F slow(F a, F b) {
  F z = 0;
  while (b) {
    if (b & 1) z = z < P-a ? z+a : z-(P-a);
    a = a < P-a ? a+a : a-(P-a);
    b >>= 1;
  }
  return z;
}

int main(void) {
  const F v[10] = {0, 1, 2, E-1, E, E+1, E+2, P/2, P-2, P-1};
  unsigned i, j;
  F a = 13, b = 17, root;
  assert(prime());
  assert(add(P-1,P-1) == P-2 && add(P-1,1) == 0);
  assert(mul(P-1,P-1) == 1 && mul(P-2,P-1) == 2);
  assert(mul(E+1,E+1) == E && sub(0,1) == P-1);
  for (i = 0; i < 10; i++) for (j = 0; j < 10; j++) {
    assert(mul(v[i],v[j]) == slow(v[i],v[j]));
    assert(sub(add(v[i],v[j]),v[j]) == v[i]);
  }
  for (i = 0; i < 10000; i++) {
    a = a*UINT64_C(6364136223846793005) + 1;
    b = b*UINT64_C(1442695040888963407) + 3;
    if (a >= P) a -= P;
    if (b >= P) b -= P;
    assert(mul(a,b) == slow(a,b));
  }
  root = power(7,E);
  assert(power(root,E+1) == 1 && power(root,(E+1)/2) == P-1);
  assert(power(7,(P-1)/2) == P-1);
  printf("Goldilocks p=%llu generator=7 root32=%llu products=10100\n",
         (unsigned long long)P,(unsigned long long)root);
  hash_tests();
  constraints();
  proof_tests();
  schedule_tests();
  puts("cost model OK");
  return 0;
}

static F add(F a, F b) {
  return a >= P-b ? a-(P-b) : a+b;
}
static F sub(F a, F b) {
  return a >= b ? a-b : P-(b-a);
}
static F mul(F a, F b) {
  F ll = (a&E)*(b&E), lh = (a&E)*(b>>32);
  F hl = (a>>32)*(b&E), hh = (a>>32)*(b>>32);
  F mid = (ll>>32)+(lh&E)+(hl&E);
  F lo = (ll&E)|(mid<<32);
  F hi = hh+(lh>>32)+(hl>>32)+(mid>>32);
  /* 2^64 = E and 2^32 E = -1 in the field. */
  return sub(add(lo >= P ? lo-P : lo,(hi&E)*E),hi>>32);
}
static F power(F a, F n) {
  F y = 1;
  for (; n; n >>= 1) {
    if (n & 1) y = mul(y,a);
    a = mul(a,a);
  }
  return y;
}
static F gcd(F x, F y) {
  while (y) { F r = x%y; x = y; y = r; }
  return x;
}
static int prime(void) {
  const unsigned factors[] = {2,3,5,17,257,65537};
  F rest = P-1;
  unsigned i, j;
  if (power(7,rest) != 1) return 0;
  for (i = 0; i < 6; i++) {
    unsigned f = factors[i];
    for (j = 2; j <= f/j; j++) if (f%j == 0) return 0;
    if (rest%f || gcd(sub(power(7,(P-1)/f),1),P) != 1) return 0;
    do { rest /= f; } while (rest%f == 0);
  }
  return rest == 1;
}

static void permutation(F s[25], int count);
static void keccak(const unsigned char *data, size_t len, unsigned char out[32]);
static void p2(F s[12]);
static void benchmark(void);
static void hash_tests(void) {
  static const unsigned char empty[32] = {
    0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c,0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0,
    0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b,0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70
  };
  static const unsigned char abc[32] = {
    0x4e,0x03,0x65,0x7a,0xea,0x45,0xa9,0x4f,0xc7,0xd4,0x7b,0xa8,0x26,0xc8,0xd6,0x67,
    0xc0,0xd1,0xe6,0xe3,0x3a,0x64,0xa0,0x36,0xec,0x44,0xf5,0x8f,0xa1,0x2d,0x6c,0x45
  };
  unsigned char h[32];
  F x[12];
  unsigned i;
  keccak(NULL,0,h);
  assert(!memcmp(h,empty,32));
  keccak((const unsigned char *)"abc",3,h);
  assert(!memcmp(h,abc,32));
  for (i = 0; i < 12; i++) x[i] = i;
  p2(x);
  /* Plonky3 width 12, input 0 through 11. */
  assert(x[0] == UINT64_C(0xf292ab67c0f14b03));
  assert(x[1] == UINT64_C(0x0a32f1b37656544c));
  assert(x[2] == UINT64_C(0x053c61ab895498de));
  assert(x[3] == UINT64_C(0x02ff92e55b196ffb));
  puts("Keccak empty and abc OK, Poseidon2 digest OK");
  benchmark();
}

static F rot(F a, unsigned n) {
  return n ? (a << n) | (a >> (64-n)) : a;
}
/* Log only the degree-two products. Linear links, bit checks and the
   boundary conditions need separate constraints in a full AIR. */
typedef struct { F left, right, out; unsigned is_xor; } Gate;
static Gate gates[153600];
static unsigned used, tracing;
static void record(F x, F y, F z, unsigned is_xor) {
  Gate *g;
  assert(used < sizeof gates/sizeof gates[0]);
  g = &gates[used++];
  g->left = x;
  g->right = y;
  g->out = z;
  g->is_xor = is_xor;
}
static F binary(F x, F y, unsigned is_xor) {
  F z = is_xor ? x ^ y : x & y;
  unsigned i;
  if (tracing) for (i = 0; i < 64; i++)
    record((x>>i)&1,(y>>i)&1,(z>>i)&1,is_xor);
  return z;
}
static F product(F x, F y) {
  F z = mul(x,y);
  if (tracing) record(x,y,z,0);
  return z;
}
static unsigned bit_gates;
static void permutation(F s[25], int count) {
  static const unsigned rotation[] = {
    0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14
  };
  unsigned x,y,r,lfsr = 1;
  F c[5], b[25];
  for (r = 0; r < 24; r++) {
    for (x = 0; x < 5; x++) {
      c[x] = s[x];
      for (y = 1; y < 5; y++) c[x] = binary(c[x],s[x+5*y],1);
      if (count) bit_gates += 4*64;
    }
    for (x = 0; x < 5; x++) {
      F d = binary(c[(x+4)%5],rot(c[(x+1)%5],1),1);
      if (count) bit_gates += 64;
      for (y = 0; y < 5; y++) {
        b[y+5*((2*x+3*y)%5)] = rot(binary(s[x+5*y],d,1),rotation[x+5*y]);
        if (count) bit_gates += 64;
      }
    }
    for (y = 0; y < 5; y++) for (x = 0; x < 5; x++) {
      F m = binary(~b[(x+1)%5+5*y],b[(x+2)%5+5*y],0);
      s[x+5*y] = binary(b[x+5*y],m,1);
      if (count) bit_gates += 128;
    }
    for (x = 0; x < 7; x++) {
      if (lfsr & 1) s[0] ^= UINT64_C(1) << ((1u << x)-1);
      lfsr = ((lfsr << 1) ^ (lfsr & 128 ? 0x71 : 0)) & 255;
    }
  }
}
static void keccak(const unsigned char *data, size_t len, unsigned char out[32]) {
  F a[25] = {0};
  size_t i;
  for (i = 0; i < len; i++) {
    a[(i%136)/8] ^= (F)data[i] << (8*(i%8));
    if (i%136 == 135) permutation(a,0);
  }
  a[(len%136)/8] ^= UINT64_C(1) << (8*(len%8));
  a[16] ^= UINT64_C(1) << 63;
  permutation(a,0);
  for (i = 0; i < 32; i++) out[i] = a[i/8] >> (8*(i%8));
}

/* Derive the round constants locally from the public Grain parameters. */
static unsigned clock_bit(unsigned char a[80]) {
  unsigned z = a[0]^a[13]^a[23]^a[38]^a[51]^a[62];
  memmove(a,a+1,79);
  a[79] = z;
  return z;
}
static void constants(F c[118]) {
  const unsigned fields[] = {1,0,64,12,8,22,1073741823};
  const unsigned widths[] = {2,4,12,12,10,10,30};
  unsigned char a[80];
  unsigned i,j,k=0,steps=0;
  for (i = 0; i < 7; i++)
    for (j = widths[i]; j; j--) a[k++] = (fields[i] >> (j-1)) & 1;
  for (i = 0; i < 160; i++) clock_bit(a);
  for (i = 0; i < 118; ) {
    F v = 0;
    for (j = 0; j < 64;) {
      unsigned take = clock_bit(a);
      unsigned b = clock_bit(a);
      steps++;
      assert(steps < 100000);
      if (take) { v = 2*v + b; j++; }
    }
    if (v < P) c[i++] = v;
  }
}
static unsigned boxes;
static F seventh(F x) {
  F y = product(x,x);
  F z = product(y,x);
  boxes++;
  return product(product(z,z),x);
}
static void external(F s[12]) {
  unsigned i,j;
  F sum[4] = {0};
  for (i = 0; i < 12; i += 4) {
    F v[4], t = 0;
    for (j = 0; j < 4; j++) { v[j] = s[i+j]; t = add(t,v[j]); }
    for (j = 0; j < 4; j++) {
      F q = v[(j+1)%4];
      s[i+j] = add(add(t,v[j]),add(q,q));
      sum[j] = add(sum[j],s[i+j]);
    }
  }
  for (i = 0; i < 12; i++) s[i] = add(s[i],sum[i%4]);
}
static void p2(F s[12]) {
  static F c[118];
  static int ready = 0;
  F hal = P/2+1, q = mul(hal,hal);
  const F diag[12] = {P-2,1,2,hal,3,4,P-hal,P-3,P-4,q,P-q,mul(q,hal)};
  unsigned i,j,k=0;
  if (!ready) { constants(c); ready = 1; }
  external(s);
  for (i = 0; i < 30; i++) {
    if (i < 4 || i >= 26) {
      for (j = 0; j < 12; j++) s[j] = seventh(add(s[j],c[k++]));
      external(s);
    } else {
      F sum = 0;
      s[0] = seventh(add(s[0],c[k++]));
      for (j = 0; j < 12; j++) sum = add(sum,s[j]);
      for (j = 0; j < 12; j++) s[j] = add(sum,mul(diag[j],s[j]));
    }
  }
  assert(k == 118);
}

/* For RPO, isolate the nonlinear witness work. No matrix or digest here.
   Check an inverse step with y^7 = x. A bad witness must fail that check. */
static void rpo_boxes(F v[12], int check) {
  unsigned i,j;
  for (i = 0; i < 7; i++) for (j = 0; j < 12; j++) {
    F x = add(seventh(add(v[j],i+1)),j+1);
    F y = power(x,UINT64_C(10540996611094048183));
    if (check) {
      F c = seventh(y);
      assert(c == x);
    }
    v[j] = y;
  }
}
static double millis(clock_t t) {
  return 1000.0 * (double)(clock()-t)/CLOCKS_PER_SEC;
}
static void benchmark(void) {
  unsigned i;
  F a[25] = {0}, v[12] = {0}, w[12] = {0}, probe_s7;
  clock_t t;
  probe_s7 = seventh(2);
  assert(probe_s7 != 129);
  boxes = 0;
  rpo_boxes(w,1);
  assert(boxes == 168);
  boxes = 0;
  p2(v);
  assert(boxes == 118);
  permutation(a,1);
  assert(bit_gates == 153600);
  puts("degree-2 products per schedule Keccak=153600 RPO=672 Poseidon2=472");
  t = clock();
  for (i = 0; i < 512; i++) permutation(a,0);
  printf("512 Keccak-f CPU ms %.3f sample %llu\n",millis(t),(unsigned long long)a[0]);
  t = clock();
  for (i = 0; i < 512; i++) p2(v);
  printf("512 Poseidon2 CPU ms %.3f sample %llu\n",millis(t),(unsigned long long)v[0]);
  t = clock();
  for (i = 0; i < 512; i++) rpo_boxes(w,0);
  printf("512 RPO nonlinear only CPU ms %.3f sample %llu\n",millis(t),(unsigned long long)w[0]);
}

/* A transparent, unmasked table for one affine transition. Each word is
   32 bytes. Header = before, increment, after, commitment to 8 evaluations.
   The C verifier checks the full codeword and one binary fold. */
typedef unsigned char Byte;
typedef struct { Byte w[12][32]; } Fixture;
static void set_word(Byte w[32], F v) {
  unsigned i;
  memset(w,0,32);
  for (i = 0; i < 8; i++) { w[31-i] = v & 255; v >>= 8; }
}
static F get_word(const Byte w[32]) {
  unsigned i;
  F z = 0;
  for (i = 0; i < 24; i++) if (w[i]) return P;
  for (; i < 32; i++) z = z*256+w[i];
  return z;
}
static void commit(Fixture *t) {
  keccak((const Byte *)t + 128,256,t->w[3]);
}
static void fill(Fixture *t, F a, F b) {
  unsigned i;
  F x = 1, g = power(7,(P-1)/8);
  set_word(t->w[0],a);
  set_word(t->w[1],b);
  set_word(t->w[2],add(a,b));
  for (i = 0; i < 8; i++) {
    set_word(t->w[4+i],add(a,mul(x,b)));
    x = mul(x,g);
  }
  commit(t);
}
static int verify(const Fixture *t, size_t n) {
  F a,b,c,x,g,u[8],alpha;
  Byte h[32];
  unsigned i;
  if (n != sizeof *t) return 0;
  a = get_word(t->w[0]);
  b = get_word(t->w[1]);
  c = get_word(t->w[2]);
  if (a >= P || b >= P || c >= P || add(a,b) != c) return 0;
  keccak((const Byte *)t+128,256,h);
  if (memcmp(t->w[3],h,32)) return 0;
  keccak((const Byte *)t,128,h);
  memset(h,0,24);
  alpha = get_word(h);
  if (alpha >= P) alpha -= P;
  x = 1;
  g = power(7,(P-1)/8);
  for (i = 0; i < 8; i++) {
    u[i] = get_word(t->w[4+i]);
    if (u[i] != add(a,mul(x,b))) return 0;
    x = mul(x,g);
  }
  assert(x == 1);
  for (i = 0; i < 4; i++) {
    F even = mul(add(u[i],u[i+4]),P/2+1);
    F odd = mul(sub(u[i],u[i+4]),power(add(x,x),P-2));
    if (add(even,mul(alpha,odd)) != add(a,mul(alpha,b))) return 0;
    x = mul(x,g);
  }
  return 1;
}
static void dump_hex(const char *name, const Byte *p, size_t n) {
  size_t i;
  int rc;
  FILE *f = fopen(name,"wb");
  assert(f);
  for (i = 0; i < n; i++) {
    rc = fprintf(f,"%02x",p[i]);
    assert(rc == 2);
  }
  rc = fclose(f);
  assert(rc == 0);
}
static void emit_verifier(void);
static void proof_tests(void) {
  Fixture t,u;
  unsigned i,accepted = 0;
  clock_t start;
  assert(sizeof t == 384);
  fill(&t,19,23);
  assert(verify(&t,sizeof t) && !verify(&t,sizeof t-1));
  dump_hex("good.hex",(Byte *)&t,sizeof t);
  for (i = 0; i < sizeof t; i++) {
    u = t;
    ((Byte *)&u)[i] ^= 1;
    assert(!verify(&u,sizeof u));
    if (i == 95) dump_hex("reply.hex",(Byte *)&u,sizeof u);
    if (i == 96) dump_hex("root.hex",(Byte *)&u,sizeof u);
    if (i == 129) dump_hex("opening.hex",(Byte *)&u,sizeof u);
  }
  u = t;
  u.w[11][31] ^= 1;
  commit(&u);
  assert(!verify(&u,sizeof u));
  dump_hex("row.hex",(Byte *)&u,sizeof u);
  fill(&u,0,23);
  set_word(u.w[0],P);
  assert(!verify(&u,sizeof u));
  dump_hex("range.hex",(Byte *)&u,sizeof u);
  fill(&u,19,0);
  set_word(u.w[1],P);
  assert(!verify(&u,sizeof u));
  dump_hex("range-b.hex",(Byte *)&u,sizeof u);
  fill(&u,P-1,P-1);
  assert(verify(&u,sizeof u));
  dump_hex("edge.hex",(Byte *)&u,sizeof u);
  start = clock();
  for (i = 0; i < 1000; i++) accepted += verify(i%2 ? &t : &u,sizeof t);
  assert(accepted == 1000);
  printf("1000 full-table checks CPU ms %.3f bytes=384 mutations=384 refused\n",millis(start));
  emit_verifier();
}

/* Assemble a straight-line local EVM check. No CREATE code or RPC.
   The eight explicit equations imply the folding check in verify(). */
static Byte code[24576];
static unsigned size;
static void op(unsigned v) {
  assert(v <= 255 && size < sizeof code);
  code[size++] = v;
}
static void push16(unsigned n) { op(0x61); op(n>>8); op(n&255); }
static void push64(F n) {
  unsigned i;
  op(0x67);
  for (i = 8; i > 0; i--) op((unsigned)(n >> (8*(i-1))) & 255);
}
static void load(unsigned word) { push16(32*word); op(0x35); }
static void check(void) { op(0x14); op(0x16); }
static void finish(void) {
  push16(0); op(0x52);
  push16(32); push16(0); op(0xf3);
}
static void emit_verifier(void) {
  F x = 1, g = power(7,(P-1)/8);
  unsigned i,common,fix;
  Fixture t;
  size = 0;
  push16(384); op(0x36); op(0x14);
  for (i = 0; i < 3; i++) {
    push64(P); load(i); op(0x10); op(0x16);
  }
  push64(P); load(1); load(0); op(0x08); load(2); check();
  push16(256); push16(128); push16(0); op(0x37);
  push16(256); push16(0); op(0x20); load(3); check();
  for (i = 0; i < 8; i++) {
    push64(P); push64(P); load(1); push64(x); op(0x09);
    load(0); op(0x08); load(i+4); check();
    x = mul(x,g);
  }
  common = size;
  finish();
  dump_hex("verify.hex",code,size);
  printf("verifier bytes=%u ",size);
  size = common;
  /* Require the current word, then store the new one and log the root.
     A failing predicate jumps directly to the common Boolean reply. */
  push16(0); op(0x54); load(0); check();
  op(0x80); op(0x15);
  fix = size + 1;
  push16(0); op(0x57);
  load(2); push16(0); op(0x55);
  load(3); push16(0); op(0x52);
  push16(32); push16(0); op(0xa0);
  code[fix] = size >> 8; code[fix+1] = size & 255;
  op(0x5b);
  finish();
  dump_hex("write.hex",code,size);
  printf("write bytes=%u\n",size);
  fill(&t,0,42);
  dump_hex("fresh.hex",(Byte *)&t,sizeof t);
  t.w[11][31] ^= 1;
  commit(&t);
  assert(!verify(&t,sizeof t));
  dump_hex("corrupt.hex",(Byte *)&t,sizeof t);
}

/* RPO instance 1. Derive the constants from the public ASCII parameters.
   Save the SHAKE256 stream so the driver can check it against OpenSSL. */
static void rpo_constants(F c[168]) {
  const Byte text[] = "RPO(18446744069414584321,12,4,128)";
  F a[25] = {0};
  Byte bytes[9*168];
  unsigned i,j;
  FILE *f;
  for (i = 0; i < sizeof text-1; i++) a[i/8] ^= (F)text[i] << (8*(i%8));
  a[i/8] ^= UINT64_C(31) << (8*(i%8));
  a[16] ^= UINT64_C(1)<<63;
  for (i = 0; i < sizeof bytes; i++) {
    if (i%136 == 0) permutation(a,0);
    bytes[i] = a[(i%136)/8] >> (8*(i%8));
  }
  f = fopen("rpo-shake.bin","wb");
  assert(f);
  {
    size_t wrote = fwrite(bytes,1,sizeof bytes,f);
    int rc = fclose(f);
    assert(wrote == sizeof bytes && rc == 0);
  }
  for (i = 0; i < 168; i++) {
    F value = 0;
    for (j = 9; j > 0; j--) value = add(mul(value,256),bytes[9*i+j-1]);
    c[i] = value;
  }
}
static void rpo(F s[12], const F c[168], int cross_check) {
  const unsigned row[12] = {7,23,8,26,13,10,9,7,6,22,21,8};
  unsigned half,i,j;
  for (half = 0; half < 14; half++) {
    F v[12];
    for (i = 0; i < 12; i++) {
      F x = c[12*half+i];
      for (j = 0; j < 12; j++) x = add(x,mul(row[(j+12-i)%12],s[j]));
      if (cross_check) {
        F w = 0;
        for (j = 0; j < 12; j++) w = add(w,slow(s[(i+j)%12],row[j]));
        assert(add(w,c[12*half+i]) == x);
      }
      if (half%2 == 0) v[i] = seventh(x);
      else {
        v[i] = power(x,UINT64_C(10540996611094048183));
        if (tracing || cross_check) {
          F check = seventh(v[i]);
          assert(check == x);
        }
      }
    }
    memcpy(s,v,sizeof v);
  }
}

static int valid_products(void) {
  unsigned i;
  for (i = 0; i < used; i++) {
    Gate g = gates[i];
    F v;
    if (g.left >= P || g.right >= P || g.out >= P) return 0;
    v = mul(g.left,g.right);
    if (g.is_xor) v = sub(add(g.left,g.right),add(v,v));
    if (v != g.out) return 0;
  }
  return 1;
}
static void audit(const char *name, unsigned n) {
  unsigned i;
  int ok;
  clock_t t;
  F original;
  tracing = 0;
  ok = valid_products();
  assert(used == n && ok);
  original = gates[n/2].out;
  gates[n/2].out = add(original,1);
  ok = valid_products();
  assert(!ok);
  gates[n/2].out = original;
  t = clock();
  for (i = 0; i < 16; i++) {
    ok = valid_products();
    assert(ok);
  }
  printf("%s products %u bytes %lu bad rejected, 16 checks CPU ms %.3f\n",
         name,n,(unsigned long)(n*sizeof(Gate)),millis(t));
  used = 0;
}
static void constraints(void) {
  F a[25] = {0}, v[12], w[12], c[168];
  unsigned i;
  clock_t t;
  rpo_constants(c);
  for (i = 0; i < 12; i++) v[i] = w[i] = i;
  tracing = 1;
  permutation(a,0);
  audit("Keccak-f",153600);
  tracing = 1;
  p2(v);
  audit("Poseidon2",472);
  tracing = 1;
  rpo(w,c,1);
  audit("RPO",672);
  printf("RPO 0..11 first %llu\n",(unsigned long long)w[0]);
  t = clock();
  for (i = 0; i < 512; i++) rpo(w,c,0);
  printf("512 RPO CPU ms %.3f sample %llu\n",millis(t),(unsigned long long)w[0]);
}

/* Compare a single permutation on two public blocks. The EVM must
   return the same checksum of all twelve words as this C reference.
   Keccak hashes the input directly. No proof codec is present. */
static void emit_schedules(void);
static void expected(const char *label, const Byte *data, size_t n) {
  /* Frozen after comparison with the local EVM on both inputs. */
  static const char *const checksum[6] = {
    "0xad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5",
    "0xd4b9175e6f413244f413820f6319dd1e13f1b755146ca205925463760d0acdc9",
    "0xa92cb1099812643a6601fb9abb1d7ca1c8ad65b3c2eac761c9d859352ab26bb7",
    "0xb89f9f34f0b5abec1da34a55b84469e55e93466b454a0854bb201f481bfa9698",
    "0x77fc76ba26a38047f991f768259b4153ec8acd77f65b5bddb666b50e3511e895",
    "0x339d6dcf76ce1fe22880476d63cb0f6c2c3f09b5c9b114358b3860c19d4d6809"
  };
  static unsigned index;
  char hex[67] = "0x";
  Byte h[32];
  unsigned i;
  keccak(data,n,h);
  for (i = 0; i < sizeof h; i++) {
    int nch = snprintf(hex+2+i*2,3,"%02x",(unsigned)h[i]);
    assert(nch == 2);
  }
  assert(index < 6 && strcmp(hex,checksum[index]) == 0);
  index++;
  printf("%s %s\n",label,hex);
}
static void schedule_tests(void) {
  unsigned k,i;
  for (k = 0; k < 2; k++) {
    Byte in[64] = {0}, out[12][32];
    F v[12] = {0}, w[12] = {0}, c[168];
    for (i = 0; i < 8; i++) {
      in[8*i+7] = k*(i+1);
      v[4+i] = w[4+i] = in[8*i+7];
    }
    dump_hex(k ? "rate.hex" : "zero.hex",in,sizeof in);
    expected(k ? "Keccak words" : "Keccak zero",in,sizeof in);
    p2(v);
    rpo_constants(c);
    rpo(w,c,1);
    for (i = 0; i < 12; i++) set_word(out[i],v[i]);
    expected(k ? "Poseidon2 words" : "Poseidon2 zero",(Byte *)out,sizeof out);
    for (i = 0; i < 12; i++) set_word(out[i],w[i]);
    expected(k ? "RPO words" : "RPO zero",(Byte *)out,sizeof out);
  }
  emit_schedules();
}

/* Local EVM code generator. Slots 0..11 hold the state. Slots 12..23
   hold matrix results. Slot 24 holds the base of a power. The inputs
   are fixed canonical words, without a public decoder or a sponge. */
static void read_slot(unsigned i) { push16(32*i); op(0x51); }
static void write_slot(unsigned i) { push16(32*i); op(0x52); }
static unsigned label(void) {
  unsigned pc = size;
  op(0x5b);
  return pc;
}
static void invoke(unsigned pc, int arg) {
  push16(size+7+arg);
  if (arg) op(0x90);
  push16(pc);
  op(0x56);
  label();
}
/* On entry the top word is the input. The next is a return address. */
static unsigned exp_code(F n) {
  F mask = UINT64_C(1)<<63;
  unsigned entry = label();
  assert(n);
  write_slot(24);
  read_slot(24);
  while (!(mask & n)) mask >>= 1;
  for (mask >>= 1; mask; mask >>= 1) {
    push64(P); op(0x90); op(0x80); op(0x09);
    if (mask & n) {
      push64(P); op(0x90); read_slot(24); op(0x09);
    }
  }
  op(0x90); op(0x56);
  return entry;
}
static void load_block(void) {
  unsigned i;
  assert(size < 65536);
  code[1] = size>>8;
  code[2] = size&255;
  label();
  for (i = 0; i < 8; i++) {
    push16(8*i); op(0x35); push16(192); op(0x1c);
    write_slot(i+4);
  }
}
static void checksum(const char *file) {
  push16(384); push16(0); op(0x20); finish();
  dump_hex(file,code,size);
  printf("%s runtime bytes %u\n",file,size);
}
static void emit_rpo(void) {
  const unsigned row[12] = {7,23,8,26,13,10,9,7,6,22,21,8};
  F c[168];
  unsigned i,j,half,matrix,forward,inverse;
  rpo_constants(c);
  size = 0;
  push16(0); op(0x56);
  forward = exp_code(7);
  inverse = exp_code(UINT64_C(10540996611094048183));
  matrix = label();
  for (i = 0; i < 12; i++) {
    for (j = 0; j < 12; j++) {
      read_slot((i+j)%12); push16(row[j]); op(0x02);
      if (j) op(0x01);
    }
    write_slot(12+i);
  }
  op(0x56);
  load_block();
  for (half = 0; half < 14; half++) {
    invoke(matrix,0);
    for (i = 0; i < 12; i++) {
      push64(P); read_slot(12+i); push64(c[12*half+i]);
      op(0x01); op(0x06);
      invoke(half%2 ? inverse : forward,1);
      write_slot(i);
    }
  }
  checksum("rpo.hex");
}

static void emit_p2(void) {
  F c[118], h = P/2+1, q = mul(h,h);
  const F diag[12] = {P-2,1,2,h,3,4,P-h,P-3,P-4,q,P-q,mul(q,h)};
  unsigned i,j,k=0,round,exp7,ext,in;
  constants(c);
  size = 0;
  push16(0); op(0x56);
  exp7 = exp_code(7);
  ext = label();
  for (i = 0; i < 12; i++) {
    unsigned start = i-i%4;
    read_slot(i);
    for (j = 0; j < 4; j++) { read_slot(start+j); op(0x01); }
    read_slot(start+(i+1)%4); push16(2); op(0x02); op(0x01);
    write_slot(12+i);
  }
  for (i = 0; i < 12; i++) {
    push64(P); read_slot(12+i);
    for (j = 0; j < 12; j += 4) { read_slot(12+j+i%4); op(0x01); }
    op(0x06); write_slot(i);
  }
  op(0x56);
  in = label();
  read_slot(0);
  for (i = 1; i < 12; i++) { read_slot(i); op(0x01); }
  write_slot(12);
  for (i = 0; i < 12; i++) {
    push64(P); read_slot(i); push64(diag[i]); op(0x02);
    read_slot(12); op(0x01); op(0x06); write_slot(i);
  }
  op(0x56);
  load_block();
  invoke(ext,0);
  for (round = 0; round < 30; round++) {
    unsigned width = round < 4 || round >= 26 ? 12 : 1;
    for (i = 0; i < width; i++) {
      push64(P); read_slot(i); push64(c[k++]); op(0x08);
      invoke(exp7,1); write_slot(i);
    }
    invoke(width == 12 ? ext : in,0);
  }
  assert(k == 118);
  checksum("p2.hex");
}
static void emit_schedules(void) {
  size = 0;
  push16(64); push16(0); push16(0); op(0x37);
  push16(64); push16(0); op(0x20); finish();
  dump_hex("k256.hex",code,size);
  printf("k256.hex runtime bytes %u\n",size);
  emit_p2();
  emit_rpo();
}
