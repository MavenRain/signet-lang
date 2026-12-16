#include "proof/proof.h"
#include "protocol/partial.h"
#include "protocol/ledger.h"

/* The batch must be independently available to the verifier.
   Check every completion in the same order for every presentation. */
int s8_present(S8Claim *out,const S5Policy *p,const S5View *view,
               const S5Ledger *l,const S8Batch *batch) {
  S8Claim c={0};
  unsigned i,j;
  if(out) memset(out,0,sizeof *out);
  if(!out || !p || !batch || !view || !l || !s5_statement(view,&c.statement) ||
     !s5_ledger_valid(p,l) || !l->count || !s5_same_site(&view->site,&l->site) ||
     !same_digest(view->policy,l->policy) ||
     (l->site.mode && (view->count!=l->count || !same_digest(view->root,l->checkpoint))))
    return 0;
  c.role=l->site.mode?H_PRESENT:H_OFFLINE_PRESENT;
  c.manifest=l->site.program;
  c.target=view->message;
  c.binding=l->checkpoint;
  c.count=l->count;
  for(i=0;i<l->used;i++) {
    const S5Slot *s=&l->slots[i];
    const S8Entry *b;
    S5Request r;
    S4Digest issue;
    S8Claim auth;
    unsigned k=0;
    if(s->phase!=S5_DONE) continue;
    b=&batch->entry[s->position-1];
    if(!s5_request(p,&l->site,&s->terms,&r) || !same_digest(r.binding,s->binding) ||
       !s5_issue_digest(&r,&issue) || !s8_issue(&auth,p,&l->site,&r,s->terms.issuer,&issue) ||
       s8_verify(&auth,b->issue)!=REPLY_OK || b->shares.count!=s5_weight(s->mask)) return 0;
    for(j=0;j<l->n;j++) if(s->mask&(1u<<j)) {
      const S5Share *part=&b->shares.parts[k];
      S4Digest receipt;
      if(part->index!=j || !s8_share(&auth,p,&l->site,&r,part) ||
         !s5_receipt(part,&receipt) || !same_digest(receipt,s->receipts[j]) ||
         s8_verify(&auth,b->proofs[k])!=REPLY_OK) return 0;
      ++k;
    }
    c.commitments[s->position-1]=s->terms.commitment;
  }
  *out=c;
  return 1;
}
