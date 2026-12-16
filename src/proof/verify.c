#include "proof/internal.h"

static int read_ext(const uint8_t *p,Ext *out) {
  unsigned i;
  for(i=0;i<3;i++) {
    GoldReply r=gold_decode(p+8*i,8);
    if(r.code!=REPLY_OK) return 0;
    out->a[i]=r.value;
  }
  return 1;
}
static int identity(Transcript *t,const S8Claim *c) {
  Air a={t->ood,0,0,0,t->alpha,{{0}}};
  Ext q=scalar(0),power=scalar(1);
  unsigned i;
  s8_air(&a,c,NULL);
  for(i=0;i<STRIDE;i++) power=mul(power,t->z);
  for(i=PARTS;i;i--)
    q=add(mul(q,power),join3(t->ood+t->cols+3*(i-1)));
  return equal(a.sum,mul(q,sub(t->z,scalar(1))));
}
static ReplyCode authenticate(const Transcript *t,unsigned l,unsigned index,
                              const uint8_t *p,unsigned size) {
  unsigned n=l<2?N:N>>(l-1),i=index%n;
  S4Digest d=s8_hash(H_LEAF,l,i,p,size);
  p+=size;
  for(i+=n;i>1;i>>=1,p+=32) {
    S4Digest other;
    if(s4_digest((Slice){p,32},&other)!=REPLY_OK) return BAD_INPUT;
    d=(i&1)?s8_node(l,i/2,other,d):s8_node(l,i/2,d,other);
  }
  return same_digest(d,t->roots[l])?REPLY_OK:BAD_PROOF;
}
static ReplyCode query(const Transcript *t,unsigned index,const uint8_t *p) {
  F row[WORDS];
  unsigned i,l;
  Ext expected;
  for(l=0;l<2;l++) {
    unsigned n=l?3*PARTS:t->cols;
    ReplyCode result;
    for(i=0;i<n;i++) {
      GoldReply r=gold_decode(p+8*i,8);
      if(r.code!=REPLY_OK) return BAD_INPUT;
      row[(l?t->cols:0)+i]=r.value;
    }
    result=authenticate(t,l,index,p,n*8);
    if(result!=REPLY_OK) return result;
    p+=n*8+320;
  }
  expected=deep(t,row,point(0,index));
  for(l=0;l<LAYERS;l++) {
    Ext lo,hi;
    unsigned n=N>>(l+1);
    ReplyCode result;
    if(!read_ext(p,&lo) || !read_ext(p+24,&hi)) return BAD_INPUT;
    result=authenticate(t,l+2,index,p,48);
    if(result!=REPLY_OK) return result;
    if(!equal(expected,index<n?lo:hi)) return BAD_PROOF;
    index%=n;
    expected=fold_pair(lo,hi,point(l,index),t->fold[l]);
    p+=48+(9-l)*32;
  }
  return equal(expected,evaluate(t->last,LAST,scalar(point(LAYERS,index))))?REPLY_OK:BAD_PROOF;
}

ReplyCode s8_verify(const S8Claim *c,Slice proof) {
  Transcript t;
  const uint8_t *p=proof.data;
  unsigned i,j,stride,indices[S8_QUERIES];
  Ext excess;
  if(!p || !s8_start(&t,c) || proof.n!=s8_size(c) || p[0]!=1 ||
     p[1]!=S4_SUITE || p[2]!=c->role || p[3]!=10) return BAD_INPUT;
  if(memcmp(p+4,t.channel.b,32)) return BAD_PROOF;
  p+=36;
  for(i=0;i<2;i++,p+=32) {
    if(s4_digest((Slice){p,32},&t.roots[i])!=REPLY_OK) return BAD_INPUT;
    if(!s8_absorb(&t,i+1,p,32)) return BAD_PROOF;
  }
  for(i=0;i<count(&t);i++) if(!read_ext(p+i*24,&t.ood[i])) return BAD_INPUT;
  if(!identity(&t,c)) return BAD_PROOF;
  if(!s8_absorb(&t,3,p,count(&t)*24)) return BAD_PROOF;
  p+=count(&t)*24;
  for(i=0;i<LAYERS;i++,p+=32) {
    if(s4_digest((Slice){p,32},&t.roots[2+i])!=REPLY_OK) return BAD_INPUT;
    s8_absorb(&t,4+i,p,32);
  }
  for(i=0;i<LAST;i++) if(!read_ext(p+i*24,&t.last[i])) return BAD_INPUT;
  if(!read_ext(p+LAST*24,&excess) || !equal(excess,scalar(0))) return BAD_INPUT;
  s8_absorb(&t,8,p,(LAST+1)*24);
  p+=(LAST+1)*24;
  if(!s8_indices(&t)) return BAD_PROOF;
  stride=(unsigned)(proof.n-s8_query_start(c))/S8_QUERIES;
  for(i=0;i<S8_QUERIES;i++) {
    indices[i]=s4_read32(p+i*stride);
    if(indices[i]>=N) return BAD_INPUT;
    for(j=0;j<i;j++) if(indices[i]==indices[j]) return BAD_INPUT;
  }
  for(i=0;i<S8_QUERIES;i++,p+=stride) {
    ReplyCode code;
    if(indices[i]!=t.queries[i]) return BAD_PROOF;
    code=query(&t,indices[i],p+4);
    if(code!=REPLY_OK) return code;
  }
  return p==proof.data+proof.n?REPLY_OK:BAD_INPUT;
}
