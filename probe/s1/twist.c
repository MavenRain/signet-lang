/* Finite examples only. These checks do not add kernel rules. */
#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>
#include <stdio.h>

typedef struct { unsigned p, n; } Pair;
typedef struct { unsigned a, b; } Twist;
static const Pair zero = {0, 15}, one = {15, 0}, var = {10, 12};
static const unsigned terms[] = {0, 8, 10, 12, 14, 15};
static Pair rev(Pair x);
static Pair meet(Pair x, Pair y);
static Pair join(Pair x, Pair y);
static Pair sub(Pair x, Pair y);
static int equal(Pair x, Pair y);
static Pair term(unsigned i);
static int is_dual(Pair x);
static void faces(void);
static unsigned act(Twist t, unsigned x);
static Twist mul(Twist s, Twist t);
static Twist swap(Twist s);
static int same(Twist s, Twist t);
static void histories(void);

int main(void) {
  unsigned i, j, k;
  Pair w, bad00 = {0, 0}, bad11 = {15, 15};
  assert(equal(rev(zero), one) && equal(rev(one), zero));
  assert(is_dual(zero) && is_dual(one) && !is_dual(bad00) && !is_dual(bad11));
  w = meet(var, rev(var));
  assert(w.p == 8 && w.n == 14 && !equal(w, zero) && is_dual(w));
  assert(equal(sub(var, rev(var)), rev(var)));
  for (i = 0; i < 6; i++) {
    Pair a = term(i);
    assert(is_dual(a) && is_dual(rev(a)));
    assert(equal(rev(rev(a)), a));
    assert(equal(meet(one, a), a) && equal(join(zero, a), a));
    assert(equal(join(one, a), one) && equal(meet(zero, a), zero));
    assert(equal(sub(a, var), a));
    for (j = 0; j < 6; j++) {
      Pair b = term(j);
      assert(is_dual(meet(a, b)) && is_dual(join(a, b)) && is_dual(sub(a, b)));
      assert(equal(rev(meet(a, b)), join(rev(a), rev(b))));
      assert(equal(rev(join(a, b)), meet(rev(a), rev(b))));
      assert(equal(sub(rev(a), b), rev(sub(a, b))));
      for (k = 0; k < 6; k++) {
        Pair c = term(k);
        assert(equal(sub(sub(a,b),c), sub(a,sub(b,c))));
        assert(equal(sub(meet(a,b),c), meet(sub(a,c),sub(b,c))));
        assert(equal(sub(join(a,b),c), join(sub(a,c),sub(b,c))));
        assert(equal(meet(a,join(b,c)), join(meet(a,b),meet(a,c))));
      }
    }
  }
  printf("interval duals=6 pairs=36 triples=216 i&rev(i)=(8,14) zero=(0,15)\n");
  faces();
  for (i = 0; i < 16; i++) {
    Twist t = {i / 4, i % 4};
    assert(same(swap(swap(t)), t));
    for (j = 0; j < 16; j++) {
      Twist u = {j / 4, j % 4};
      assert(same(swap(mul(t,u)), mul(swap(u),swap(t))));
      for (k = 0; k < 4; k++)
        assert(act(mul(t,u),k) == act(t,act(u,k)));
    }
  }
  printf("opposite pairs=256 actions=1024\n");
  histories();
  puts("kernel model OK");
  return 0;
}

/* Dual-pair truth tables on two independent generators: (p, p*). */
static Pair term(unsigned i) {
  Pair x = {terms[i], terms[5 - i]};
  return x;
}
static int is_dual(Pair x) {
  unsigned i;
  for (i = 0; i < 6; i++) if (equal(x, term(i))) return 1;
  return 0;
}
static int equal(Pair x, Pair y) { return x.p == y.p && x.n == y.n; }
static Pair rev(Pair x) { Pair y = {x.n,x.p}; return y; }
static Pair meet(Pair x, Pair y) { Pair z = {x.p & y.p,x.n | y.n}; return z; }
static Pair join(Pair x, Pair y) { Pair z = {x.p | y.p,x.n & y.n}; return z; }
static unsigned bit(unsigned x, unsigned i) { return (x >> i) & 1; }
static unsigned plug(unsigned x, Pair y) {
  unsigned i, r = 0;
  for (i = 0; i < 4; i++)
    r |= bit(x,bit(y.p,i) + 2 * bit(y.n,i)) << i;
  return r;
}
static Pair sub(Pair x, Pair y) {
  Pair z = {plug(x.p,y),plug(x.n,y)};
  return z;
}

/* Paired partial assignments: s=0 is 0I (0,2), s=1 is free (1,1),
   s=2 is 1I (2,0). Evaluate a coordinate on lower and upper corners. */
static unsigned restrict_to(unsigned x, unsigned p, unsigned n) {
  return bit(x, (p == 2) + 2 * (n == 2)) + bit(x, (p > 0) + 2 * (n > 0));
}
static int at(Pair x, unsigned p, unsigned n, unsigned e) {
  return restrict_to(x.p,p,n) == 2 * e && restrict_to(x.n,p,n) == 2 * (1-e);
}
static void faces(void) {
  unsigned s, t, i, j, e, ok = 0, bad = 0, corners = 0;
  Pair w = meet(var, rev(var));
  assert(!at(var,1,1,0) && !at(var,1,1,1));
  assert(!at(var,0,1,0) && !at(var,1,2,0));
  for (s = 0; s < 3; s++) {
    unsigned p = s, n = 2 - s;
    for (i = 0; i < 6; i++) for (j = 0; j < 6; j++) {
      Pair a = term(i), b = term(j);
      unsigned bp = restrict_to(b.p,p,n), bn = restrict_to(b.n,p,n);
      assert(bp + bn == 2);
      assert(at(meet(a,b),p,n,0) == (at(a,p,n,0) || at(b,p,n,0)));
      assert(at(meet(a,b),p,n,1) == (at(a,p,n,1) && at(b,p,n,1)));
      assert(at(join(a,b),p,n,0) == (at(a,p,n,0) && at(b,p,n,0)));
      assert(at(join(a,b),p,n,1) == (at(a,p,n,1) || at(b,p,n,1)));
      for (e = 0; e < 2; e++) {
        assert(at(sub(a,b),p,n,e) == at(a,bp,bn,e));
        assert(at(rev(a),p,n,e) == at(a,p,n,1-e));
        assert(!(at(a,p,n,0) && at(a,p,n,1)));
      }
    }
    for (t = 0; t < 3; t++) {
      unsigned q = t, m = 2 - t;
      /* On i=0I use j (or j meet rev(j)). On j=1I compare against 1I and 0I. */
      if (at(var,p,n,0) && at(var,q,m,1)) {
        unsigned jp = restrict_to(var.p,q,m), jn = restrict_to(var.n,q,m);
        unsigned onep = restrict_to(one.p,p,n), onen = restrict_to(one.n,p,n);
        unsigned zp = restrict_to(zero.p,p,n), zn = restrict_to(zero.n,p,n);
        unsigned wp = restrict_to(w.p,q,m), wn = restrict_to(w.n,q,m);
        corners++;
        ok += jp == onep && jn == onen;
        bad += jp != zp || jn != zn;
        ok += wp == zp && wn == zn;
        bad += wp != onep || wn != onen;
      }
    }
  }
  assert(corners == 1 && ok == 2 && bad == 2);
  puts("faces partial=3 substitutions=216 boxes=9 overlap=2 conflict=2");
}

/* M is the full transformation monoid on {0,1}. Product means
   first the left map, then the right map. The identity is 2. */
static unsigned product(unsigned f, unsigned g) {
  return bit(g,bit(f,0)) + 2 * bit(g,bit(f,1));
}
static unsigned act(Twist t, unsigned x) { return product(product(t.a,x),t.b); }
static Twist mul(Twist s, Twist t) {
  Twist u = {product(s.a,t.a),product(t.b,s.b)};
  return u;
}
static Twist swap(Twist s) { Twist u = {s.b,s.a}; return u; }
static int same(Twist s, Twist t) { return s.a == t.a && s.b == t.b; }

/* A reply records the last duplicate in bit 3. Only the low three
   membership bits are durable. These inputs all concern one open request. */
static unsigned collect(unsigned state, unsigned member) {
  unsigned mask = state & 7, flag = 1u << member;
  return mask & flag ? mask | 8 : mask | flag;
}
static void histories(void) {
  unsigned len, limit = 1, cases = 0, wrong = 0, words = 0, i, j, k;
  unsigned char w[6], next[16], suffix[16];
  Twist id = {2,2};
  assert(product(0,3) != product(3,0));
  for (i = 0; i < 4; i++) {
    assert(act(id,i) == i);
    for (j = 0; j < 4; j++) {
      int related = 1;
      for (k = 0; k < 16; k++) {
        Twist t = {k / 4,k % 4};
        if (bit(act(t,i),0) != bit(act(t,j),0)) related = 0;
      }
      assert(related == (i == j));
    }
  }
  assert(collect(collect(0,0),0) == 9 && collect(collect(0,1),0) == 3);
  for (len = 0; len <= 6; len++, limit *= 3) {
    for (i = 0; i < limit; i++) {
      unsigned v = i;
      for (j = 0; j < len; j++) { w[j] = v % 3; v /= 3; }
      for (k = 0; k < 16; k++) suffix[k] = k;
      for (j = len; j > 0; j--) {
        for (k = 0; k < 16; k++) next[k] = suffix[collect(k,w[j-1])];
        for (k = 0; k < 16; k++) suffix[k] = next[k];
      }
      for (k = 0; k < 16; k++) {
        unsigned direct = k, naive = k;
        for (j = 0; j < len; j++) {
          direct = collect(direct,w[j]);
          naive = collect(naive,w[len-1-j]);
        }
        assert(direct == suffix[k]);
        wrong += naive != direct;
        cases++;
      }
      words++;
    }
  }
  assert(words == 1093 && cases == 17488 && wrong > 0);
  printf("histories=%u observations=%u naive differences=%u AA=9 BA=3\n", words,cases,wrong);
}
