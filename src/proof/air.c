#include "proof/air.h"
#include "proof/internal.h"
#include "protocol/partial.h"
#include "base/rounds.h"

int s8_issue(S8Claim *c,const S5Policy *p,const S5Site *site,const S5Request *r,
             uint32_t caller,const S4Digest *claim) {
  S4Digest issue;
  if(c) memset(c,0,sizeof *c);
  if(!c || !p || !r || !site || !claim || caller!=r->terms.issuer ||
     !s5_context(p,site,r) || !s5_allows(p,caller) ||
     !s5_issue_digest(r,&issue) || !same_digest(issue,*claim)) return 0;
  *c=(S8Claim){.role=H_ISSUE,.manifest=site->program,.statement=issue,
               .binding=r->binding,.target=r->terms.commitment};
  return 1;
}

int s8_share(S8Claim *c,const S5Policy *p,const S5Site *site,const S5Request *r,
             const S5Share *s) {
  S4Digest issue,instance,challenge;
  if(c) memset(c,0,sizeof *c);
  if(!c || !p || !r || !site || !s5_share_shape(s) || s->index>=p->n ||
     !s5_context(p,site,r) || !s5_allows(p,r->terms.issuer) ||
     !s5_issue_digest(r,&issue) || !same_digest(issue,s->issue) ||
     !same_digest(r->binding,s->binding) || !same_digest(p->keys[s->index],s->key) ||
     s4_read32(s->path+24)!=s->index ||
     s4_verify_bytes(s5_key_tree(p->n),&p->root,&s->key,(Slice){s->path,s->length})!=S4_YES ||
     !s5_instance(site,&instance) || !s5_challenge(r,&instance,s,&challenge) ||
     !same_digest(s->challenge,challenge)) return 0;
  *c=(S8Claim){.role=H_SHARE,.index=s->index,.manifest=site->program,.statement=challenge,
               .binding=r->binding,.target=s->key,.response=s->response};
  return 1;
}

/* One horizontal row. Only the prover supplies wire assignments.
   The verifier evaluates the same residuals on polynomial openings. */
static Ext wire(Air *a,Ext x) {
  if(a->writing) a->row[a->used]=x;
  return a->row[a->used++];
}
static void require_zero(Air *a,Ext v) {
  if(a->writing && !equal(v,scalar(0))) a->bad=1;
  a->sum=add(mul(a->alpha,a->sum),v);
}
static void mix(Ext *s) {
  Ext col[4]={0},t[12];
  unsigned i,j;
  for(i=0;i<12;i+=4) {
    Ext sum=add(add(s[i],s[i+1]),add(s[i+2],s[i+3]));
    for(j=0;j<4;j++) {
      t[i+j]=add(sum,add(s[i+j],scale(s[i+(j+1)%4],2)));
      col[j]=add(col[j],t[i+j]);
    }
  }
  for(i=0;i<12;i++) s[i]=add(t[i],col[i%4]);
}
static void permutation(Air *a,Ext *s) {
  static const F diag[]={GOLD_P-2,1,2,GOLD_P-GOLD_P/2,3,4,GOLD_P/2,GOLD_P-3,
                         GOLD_P-4,GOLD_P-GOLD_P/4,GOLD_P/4,GOLD_P-GOLD_P/8};
  unsigned i,j,k=0;
  mix(s);
  for(i=0;i<30;i++) {
    unsigned boxes=(i>=4 && i<26)?1:12;
    for(j=0;j<boxes;j++) {
      Ext x=add(s[j],scalar(rounds[k++])),y=mul(x,x);
      Ext z=mul(mul(mul(y,y),y),x);
      s[j]=wire(a,z);
      require_zero(a,sub(s[j],z));
    }
    if(boxes==12) mix(s);
    else {
      Ext sum=scalar(0);
      for(j=0;j<12;j++) sum=add(sum,s[j]);
      for(j=0;j<12;j++) s[j]=add(sum,scale(s[j],diag[j]));
    }
  }
}
static void digest(Air *a,unsigned tag,const Ext *bytes,const S8Claim *c,S4Digest want) {
  Ext b[112]={0},s[12]={0};
  unsigned i,j,n=tag==H_KEY?56:112;
  b[0]=scalar(S4_VERSION); b[1]=scalar(S4_SUITE); b[2]=scalar(tag);
  b[3]=scalar(tag==H_KEY?1:tag==H_COMMIT?2:3);
  b[7]=scalar(32);
  for(i=0;i<32;i++) b[8+i]=bytes[i];
  if(tag==H_KEY) b[40]=scalar(1);
  else {
    b[43]=scalar(32);
    for(i=0;i<32;i++) b[44+i]=tag==H_COMMIT?bytes[32+i]:scalar(c->binding.b[i]);
    if(tag==H_COMMIT) b[76]=scalar(1);
    else { b[79]=scalar(4); b[83]=scalar(c->index); b[84]=scalar(1); }
  }
  for(i=0;i<n;i+=7) {
    Ext x=scalar(0);
    for(j=0;j<7;j++) x=add(scale(x,256),b[i+j]);
    s[i/7%8]=add(s[i/7%8],x);
    if(i%56==49) permutation(a,s);
  }
  if(c->role==H_PRESENT || c->role==H_OFFLINE_PRESENT) {
    for(i=0;i<4;i++) {
      Ext target=scalar(0);
      for(j=0;j<S5_LEAVES;j++)
        target=add(target,scale(a->row[256+j],gold_decode(c->commitments[j].b+8*i,8).value));
      require_zero(a,sub(s[i],target));
    }
  } else for(i=0;i<4;i++) require_zero(a,sub(s[i],scalar(gold_decode(want.b+i*8,8).value)));
  if(a->writing) { s8_wipe(b,sizeof b); s8_wipe(s,sizeof s); }
}
static Ext boundary(Air *a,uint32_t value) {
  Ext x=wire(a,scalar(value));
  require_zero(a,sub(x,scalar(value)));
  return x;
}

/* Every selector is a constrained bit. Only the selected slot may
   change. A retry, read or refusal leaves all state columns intact. */
static void transition(Air *a,const S8Step *p) {
  const S8State *x=&p->before,*y=&p->after;
  unsigned i,write=p->writes!=0,issue=write && p->op==S5_ISSUE;
  unsigned combine=write && p->op==S5_COMBINE;
  unsigned close=combine || (write && (p->op==S5_ABORT || p->op==S5_EXPIRE));
  unsigned phase=combine?S5_DONE:p->op==S5_ABORT?S5_ABORTED:
                 p->op==S5_EXPIRE?S5_EXPIRED:S5_OPEN;
  Ext selected=scalar(0),writes=scalar(write?S5_HEADER_WRITE:0);
  Ext used=boundary(a,x->used),reserved=boundary(a,x->reserved),count=boundary(a,x->count);
  Ext next=boundary(a,y->count);
  require_zero(a,sub(boundary(a,y->used),add(used,scalar(issue))));
  require_zero(a,sub(add(boundary(a,y->reserved),scalar(close)),add(reserved,scalar(issue))));
  require_zero(a,sub(next,add(count,scalar(combine))));
  require_zero(a,sub(scalar(p->events),scalar(combine)));
  require_zero(a,scalar(write && (p->code || p->op<S5_ISSUE || p->op>S5_EXPIRE)));
  if(combine) {
    if(!y->count || y->count>S5_LEAVES) require_zero(a,scalar(1));
    else writes=add(writes,scalar(1u<<(S5_SLOTS+y->count-1)));
  }
  for(i=0;i<S5_SLOTS;i++) {
    Ext b=wire(a,scalar(write && p->selected==i+1));
    Ext old=boundary(a,x->phase[i]),mask=boundary(a,x->mask[i]),pos=boundary(a,x->position[i]);
    Ext change=mul(b,sub(scalar(phase),old));
    Ext bit=scalar(p->op==S5_SHARE && p->index<16?1u<<p->index:0);
    require_zero(a,mul(b,sub(b,scalar(1))));
    require_zero(a,mul(b,sub(scalar(i+1),scalar(p->selected))));
    require_zero(a,mul(b,sub(old,scalar(issue?S5_EMPTY:S5_OPEN))));
    require_zero(a,sub(boundary(a,y->phase[i]),add(old,change)));
    require_zero(a,sub(boundary(a,y->mask[i]),add(mask,mul(b,bit))));
    require_zero(a,sub(boundary(a,y->position[i]),add(pos,combine?mul(b,next):scalar(0))));
    writes=add(writes,scale(b,1u<<i));
    selected=add(selected,b);
  }
  require_zero(a,sub(selected,scalar(write)));
  require_zero(a,sub(writes,scalar(p->writes)));
}

void s8_air(Air *a,const S8Claim *c,const uint8_t *secret) {
  Ext bytes[64]={0};
  unsigned i,j,n=c->role==H_ISSUE?64:32;
  if(execution(c->role)) {
    Ext s[12]={0};
    transition(a,&c->step);
    n=c->role==H_ACTUAL?336:280;
    for(i=0;i<n;i+=7) {
      F x=0;
      for(j=0;j<7;j++) x=(x<<8)|c->frame[i+j];
      s[i/7%8]=add(s[i/7%8],scalar(x));
      if(i%56==49) permutation(a,s);
    }
    for(i=0;i<4;i++)
      require_zero(a,sub(s[i],scalar(gold_decode(c->statement.b+8*i,8).value)));
    return;
  }
  for(i=0;i<n;i++) for(j=0;j<8;j++) {
    Ext bit=wire(a,scalar(secret?(secret[i]>>j)&1:0));
    require_zero(a,mul(bit,sub(bit,scalar(1))));
    bytes[i]=add(bytes[i],scale(bit,1u<<j));
  }
  if(c->role==H_PRESENT || c->role==H_OFFLINE_PRESENT) {
    Ext sum=scalar(0);
    for(i=0;i<S5_LEAVES;i++) {
      Ext b=wire(a,scalar(secret && secret[32]==i));
      require_zero(a,mul(b,sub(b,scalar(1))));
      if(i>=c->count) require_zero(a,b);
      sum=add(sum,b);
    }
    require_zero(a,sub(sum,scalar(1)));
    for(i=0;i<32;i++) {
      bytes[i+32]=bytes[i];
      bytes[i]=scalar(c->target.b[i]);
    }
    digest(a,H_COMMIT,bytes,c,c->target);
  } else if(c->role==H_ISSUE) {
    /* A canonical digest limb with high word 0xffffffff must have low word zero. */
    for(i=0;i<32;i+=8) {
      Ext hi=scalar(0),lo=scalar(0),d,t;
      for(j=0;j<4;j++) {
        hi=add(scale(hi,256),bytes[i+j]);
        lo=add(scale(lo,256),bytes[i+j+4]);
      }
      d=sub(scalar(UINT32_MAX),hi);
      t=wire(a,a->writing && d.a[0]?mul(lo,inverse(d)):scalar(0));
      require_zero(a,sub(mul(d,t),lo));
    }
    digest(a,H_COMMIT,bytes,c,c->target);
  } else {
    digest(a,H_KEY,bytes,c,c->target);
    digest(a,H_RESPONSE,bytes,c,c->response);
  }
  if(a->writing) s8_wipe(bytes,sizeof bytes);
}
