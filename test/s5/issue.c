#include "examples.h"

static void reject(const Example *e, const S5Request *changed) {
  S5Request copy = *changed;
  S4Digest different;
  assert(!s5_check_issue(&e->p,&e->site,changed,7,&e->opening,&e->issue));
  assert(!s5_request_valid(changed));
  if (s5_bind(&copy,&different)) assert(!same_digest(different,e->request.binding));
}

int main(void) {
  Example e,offline;
  S5Opening o;
  S5Policy p;
  S5Request r;
  S5Site s;
  S4Digest abort, other;
  unsigned i;
  uint8_t bytes[S5_REQUEST_BYTES+1];
  example(&e,3,2,1);
  example(&offline,3,2,0);
  assert(s5_check_issue(&e.p,&e.site,&e.request,7,&e.opening,&e.issue));
  assert(s5_check_issue(&e.p,&offline.site,&offline.request,7,&e.opening,&offline.issue));
  assert(!same_digest(e.request.binding,offline.request.binding));
  assert(!s5_check_issue(&e.p,&offline.site,&e.request,7,&e.opening,&e.issue));
  assert(!s5_check_issue(&e.p,&e.site,&e.request,9,&e.opening,&e.issue));
  assert(!s5_check_issue(&e.p,&e.site,&e.request,7,NULL,&e.issue));
  assert(s5_abort_digest(&e.request,&abort));
  assert(!s5_check_issue(&e.p,&e.site,&e.request,7,&e.opening,&abort));
  p = e.p;
  p.rules.other++;
  assert(!s5_check_issue(&p,&e.site,&e.request,7,&e.opening,&e.issue));
  for (i = 0; i < 32; ++i) {
    o = e.opening;
    o.coins[i] ^= 1;
    assert(!s5_check_issue(&e.p,&e.site,&e.request,7,&o,&e.issue));
    o = e.opening;
    o.message.b[i] ^= 1;
    assert(!s5_check_issue(&e.p,&e.site,&e.request,7,&o,&e.issue));
    other = e.issue;
    other.b[i] ^= 1;
    assert(!s5_check_issue(&e.p,&e.site,&e.request,7,&e.opening,&other));
  }
  r = e.request; r.site.program.b[2] ^= 1; reject(&e,&r);
  r = e.request; r.site.mode = 0; reject(&e,&r);
  r = e.request; r.site.chain++; reject(&e,&r);
  r = e.request; r.site.contract++; reject(&e,&r);
  r = e.request; r.site.retained--; reject(&e,&r);
  r = e.request; r.site.leaves++; reject(&e,&r);
  r = e.request; r.policy.b[31] ^= 1; reject(&e,&r);
  r = e.request; r.root.b[16] ^= 1; reject(&e,&r);
  r = e.request; r.n++; reject(&e,&r);
  r = e.request; r.t++; reject(&e,&r);
  r = e.request; r.terms.id++; reject(&e,&r);
  r = e.request; r.terms.expiry++; reject(&e,&r);
  r = e.request; r.terms.commitment.b[0] ^= 1; reject(&e,&r);
  r = e.request; r.terms.aborter++; reject(&e,&r);
  assert(s5_bind(&r,&r.binding) && s5_abort_digest(&r,&other) && !same_digest(abort,other));
  r = e.request; r.terms.issuer++; reject(&e,&r);
  assert(s5_bind(&r,&r.binding) && s5_issue_digest(&r,&other));
  assert(!s5_check_issue(&e.p,&e.site,&r,8,&e.opening,&other));
  s = e.site;
  s.leaves = 0;
  assert(!s5_request(&e.p,&s,&e.terms,&r));
  s = e.site;
  s.retained = S5_SLOTS+1;
  assert(!s5_request(&e.p,&s,&e.terms,&r));
  s5_pack_request(&e.request,bytes);
  assert(s5_read_request((Slice){bytes,S5_REQUEST_BYTES},&r));
  assert(s5_check_issue(&e.p,&e.site,&r,7,&e.opening,&e.issue));
  for (i = 0; i < S5_REQUEST_BYTES; ++i) {
    assert(!s5_read_request((Slice){bytes,i},&r));
    bytes[i] ^= 1;
    assert(!s5_read_request((Slice){bytes,S5_REQUEST_BYTES},&r));
    bytes[i] ^= 1;
  }
  assert(!s5_read_request((Slice){bytes,sizeof bytes},&r));
  puts("S5 issue: full scope, 32 message, opening and claim changes, both modes and exact bytes passed");
  return 0;
}
