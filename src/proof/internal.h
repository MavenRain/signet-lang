#ifndef SIGNET_PROOF_INTERNAL_H
#define SIGNET_PROOF_INTERNAL_H
#include "proof/air.h"

#define N 1024u
#define PARTS 96u
#define STRIDE 4u
#define LAYERS 4u
#define WORDS (WIDTH+3+3*PARTS)
#define LAST 4u
#define ROW_BYTES (8*WORDS)
typedef struct {
  S4Digest channel,roots[2+LAYERS];
  Ext alpha,z,rho,beta,fold[LAYERS],ood[WORDS],last[LAST];
  unsigned queries[S8_QUERIES],cols;
} Transcript;

static inline void s8_wipe(void *p, size_t n) {
  volatile uint8_t *q = (volatile uint8_t *)p;
  while (n--) *q++ = 0;
}
static inline void put_ext(uint8_t *p,Ext x) {
  unsigned i;
  for(i=0;i<3;i++) gold_encode(p+i*8,x.a[i]);
}
static inline Ext join3(const Ext *p) {
  Ext u={{0,1,0}},v={{0,0,1}};
  return add(p[0],add(mul(u,p[1]),mul(v,p[2])));
}
static inline unsigned columns(const S8Claim *c) { return width(c)+3; }
static inline unsigned count(const Transcript *t) { return t->cols+PARTS*3; }
static inline F point(unsigned layer,unsigned index) {
  return gold_mul(fp_pow(7,1u<<layer),fp_pow(root(N>>layer),index));
}
static inline Ext fold_pair(Ext lo,Ext hi,F x,Ext challenge) {
  Ext odd=scale(sub(lo,hi),gold_inv(x).value);
  return scale(add(add(lo,hi),mul(challenge,odd)),GOLD_P/2+1);
}
static inline Ext deep(const Transcript *t,const F *row,F x) {
  Ext y=scalar(0);
  unsigned i;
  for(i=0;i<count(t);i++)
    y=add(mul(y,t->rho),sub(scalar(row[i]),t->ood[i]));
  return mul(mul(y,add(scalar(x),t->beta)),inverse(sub(scalar(x),t->z)));
}
S4Digest s8_hash(unsigned,unsigned,unsigned,const uint8_t *,size_t);
S4Digest s8_node(unsigned,unsigned,S4Digest,S4Digest);
int s8_start(Transcript *,const S8Claim *);
int s8_absorb(Transcript *,unsigned,const uint8_t *,size_t);
int s8_indices(Transcript *);
size_t s8_query_start(const S8Claim *);
size_t s8_size(const S8Claim *);
#endif
