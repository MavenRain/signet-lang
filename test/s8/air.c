#include "../s5/shares.h"
#include "proof/air.h"
static void check(const S8Claim *c,const uint8_t *w) {
  Ext row[WIDTH];
  Air a={row,0,1,0,{{3,5,4}},{{0}}};
  s8_air(&a,c,w);
  assert(!a.bad && a.used==width(c) && equal(a.sum,scalar(0)));
  row[a.used-2]=add(row[a.used-2],scalar(1));
  a.used=a.writing=0;
  s8_air(&a,c,NULL);
  assert(!equal(a.sum,scalar(0)));
}
int main(void) {
  Example e;
  S5Share part;
  S8Claim c;
  uint8_t opening[64];
  unsigned i;
  example(&e,16,9,1);
  memcpy(opening,e.opening.message.b,32);
  memcpy(opening+32,e.opening.coins,32);
  assert(s8_issue(&c,&e.p,&e.site,&e.request,7,&e.issue));
  check(&c,opening);
  for(i=0;i<16;i++) {
    example_share(&e,i,&part);
    assert(s8_share(&c,&e.p,&e.site,&e.request,&part));
    check(&c,e.bytes[i]);
  }
  puts("S8 ISSUE and 16 SHARE AIR assignments and transition mutations passed");
  return 0;
}
