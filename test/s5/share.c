#include "shares.h"

static int checked(const Example *e, const S5Share *part, unsigned witness) {
  S4Digest receipt;
  return s5_check_share(&e->p,&e->site,&e->request,part,e->members[witness].witness,&receipt);
}

static void change(const Example *e, const S5Share *original, unsigned i) {
  uint8_t bytes[S5_SHARE_MAX+1];
  unsigned j, n;
  S5Share part;
  n = s5_pack_share(original,bytes,sizeof bytes);
  assert(n && n <= S5_SHARE_MAX && !s5_pack_share(original,bytes,n-1));
  assert(s5_read_share((Slice){bytes,n},&part) && checked(e,&part,i));
  for (j = 0; j < n; ++j) {
    assert(!s5_read_share((Slice){bytes,j},&part));
    bytes[j] ^= 1;
    assert(!s5_read_share((Slice){bytes,n},&part) || !checked(e,&part,i));
    bytes[j] ^= 1;
  }
  bytes[n] = 0;
  assert(!s5_read_share((Slice){bytes,n+1},&part));
  for (j = 0; j < 4; ++j) {
    unsigned k;
    for (k = 0; k < 5; ++k) {
      part = *original;
      {
        S4Digest *digests[] = {&part.binding,&part.issue,&part.key,&part.response,&part.challenge};
        memset(digests[k]->b+8*j,255,8);
      }
      assert(!s5_pack_share(&part,bytes,sizeof bytes) && !checked(e,&part,i));
    }
  }
  part = *original;
  part.index = UINT32_MAX;
  assert(!checked(e,&part,i));
  assert(s5_pack_share(&part,bytes,sizeof bytes) == n);
  assert(s5_read_share((Slice){bytes,n},&part) && part.index == UINT32_MAX);
}

int main(void) {
  Example e, other;
  unsigned n,i,paths = 0;
  S5Share a,b,c;
  S4Digest receipt;
  for (n = 1; n <= 16; ++n) {
    example(&e,n,n,1);
    for (i = 0; i < n; ++i) {
      example_share(&e,i,&a);
      assert(checked(&e,&a,i));
      assert(!s5_check_share(&e.p,&e.site,&e.request,&a,(Slice){e.bytes[i],31},&receipt));
      if (n > 1) assert(!checked(&e,&a,(i+1)%n));
      if (n == 3 && i == 2) change(&e,&a,i);
      paths++;
    }
  }
  example(&e,3,2,1);
  example_share(&e,0,&a);
  example_share(&e,1,&b);
  example_share(&e,2,&c);
  assert(!s5_share_relation(&e.p,&e.request,1,(Slice){a.path,a.length},e.members[1].witness,&b));
  assert(!s5_share_relation(&e.p,&e.request,0,(Slice){a.path,a.length},e.members[1].witness,&b));
  assert(!s5_share_relation(&e.p,&e.request,3,(Slice){a.path,a.length},e.members[1].witness,&b));
  assert(!s5_share_relation(&e.p,&e.request,0,(Slice){a.path,a.length-1},e.members[0].witness,&b));
  for (i = 0; i < c.length; ++i) {
    c.path[i] ^= 1;
    assert(!s5_share_relation(&e.p,&e.request,2,(Slice){c.path,c.length},e.members[2].witness,&b));
    c.path[i] ^= 1;
  }
  example(&other,3,2,0);
  assert(!checked(&other,&a,0));
  example(&other,3,1,1);
  assert(!checked(&other,&a,0));
  example(&other,3,2,1);
  other.terms.id++;
  assert(s5_request(&other.p,&other.site,&other.terms,&other.request));
  example_share(&other,0,&b);
  assert(!checked(&other,&a,0) && !checked(&e,&b,0));
  assert(!same_digest(a.response,b.response) && !same_digest(a.challenge,b.challenge));
  a.response = b.response;
  assert(!checked(&e,&a,0));
  assert(paths == 136);
  puts("S5 shares: 136 eligible positions, byte, key, path, scope and replay changes passed");
  return 0;
}
