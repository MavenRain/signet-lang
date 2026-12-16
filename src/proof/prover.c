#include "proof/internal.h"
#include <stdlib.h>

typedef struct {
  F rows[N][WORDS];
  Ext poly[WORDS][64],work[N],fri[LAYERS+1][N];
  S4Digest tree[LAYERS+2][2*N];
} Workspace;

static void extend(Workspace *w,unsigned col) {
  unsigned i;
  memcpy(w->work,w->poly[col],sizeof w->poly[col]);
  lde(w->work,64,N,7);
  for(i=0;i<N;i++) w->rows[i][col]=w->work[i].a[0];
}
static void mask_trace(Workspace *w,Transcript *t,Ext *assignment,const F *tape) {
  unsigned i,j;
  for(i=0;i<t->cols;i++) {
    Ext *p=w->poly[i];
    if(i+3<t->cols) {
      p[0]=assignment[i];
      for(j=0;j<63;j++) {
        Ext r=scalar(*tape++);
        p[j]=sub(p[j],r);
        p[j+1]=r;
      }
    } else for(j=0;j<64;j++) p[j]=scalar(*tape++);
    extend(w,i);
  }
}
static void interpolate(Ext *p,unsigned n,F shift) {
  unsigned i;
  F r=gold_inv(shift).value,s=1;
  ntt(p,n,1);
  for(i=0;i<n;i++,s=gold_mul(s,r)) p[i]=scale(p[i],s);
}
static int quotient(Workspace *w,Transcript *t,const S8Claim *c,unsigned fault,const F *coins) {
  Ext row[WIDTH];
  unsigned i,j,k;
  /* Evaluate the numerator on 512 points, then divide by X-1. */
  for(i=0;i<512;i++) {
    Air a={row,0,0,0,t->alpha,{{0}}};
    for(j=0;j<width(c);j++) row[j]=scalar(w->rows[2*i][j]);
    s8_air(&a,c,NULL);
    w->work[i]=a.sum;
  }
  s8_wipe(row,sizeof row);
  interpolate(w->work,512,7);
  for(i=511;i;i--) w->work[i-1]=add(w->work[i-1],w->work[i]);
  if(!fault && !equal(w->work[0],scalar(0))) return 0;
  for(i=442;i<512;i++) if(!equal(w->work[i],scalar(0))) return 0;
  for(i=0;i<PARTS;i++) for(j=0;j<3;j++) {
    unsigned col=t->cols+3*i+j;
    unsigned n=i+1==PARTS?64:STRIDE;
    for(k=0;k<n;k++) w->poly[col][k]=scalar(w->work[1+i*STRIDE+k].a[j]);
  }
  /* Cancel independent X^4 R, -R pairs in the reconstructed quotient. */
  for(i=0;i<PARTS-1;i++) for(j=0;j<3;j++) {
    unsigned col=t->cols+3*i+j;
    for(k=0;k<64-STRIDE;k++) {
      Ext r=scalar(*coins++);
      w->poly[col][k+STRIDE]=add(w->poly[col][k+STRIDE],r);
      w->poly[col+3][k]=sub(w->poly[col+3][k],r);
    }
  }
  for(i=t->cols;i<count(t);i++) extend(w,i);
  return 1;
}
static unsigned leaf(Workspace *w,Transcript *t,unsigned l,unsigned i,uint8_t *p) {
  if(l<2) {
    unsigned j,first=l?t->cols:0,n=l?3*PARTS:t->cols;
    for(j=0;j<n;j++) gold_encode(p+8*j,w->rows[i][first+j]);
    return n*8;
  }
  put_ext(p,w->fri[l-2][i]);
  put_ext(p+24,w->fri[l-2][i+(N>>(l-1))]);
  return 48;
}
static void commit(Workspace *w,Transcript *t,unsigned l,uint8_t *p) {
  S4Digest *nodes=w->tree[l];
  unsigned n=l<2?N:N>>(l-1),i;
  uint8_t bytes[ROW_BYTES];
  for(i=0;i<n;i++) {
    unsigned len=leaf(w,t,l,i,bytes);
    nodes[n+i]=s8_hash(H_LEAF,l,i,bytes,len);
  }
  s8_wipe(bytes,sizeof bytes);
  for(i=n-1;i;i--) nodes[i]=s8_node(l,i,nodes[2*i],nodes[2*i+1]);
  memcpy(p,nodes[1].b,32);
}
static uint8_t *open_leaf(Workspace *w,Transcript *t,unsigned l,unsigned i,uint8_t *p) {
  unsigned n=l<2?N:N>>(l-1);
  i%=n;
  p+=leaf(w,t,l,i,p);
  for(i+=n;i>1;i>>=1) {
    memcpy(p,w->tree[l][i^1].b,32);
    p+=32;
  }
  return p;
}
static ReplyCode generate(Workspace *w,Transcript *t,const S8Claim *c,Slice secret,
                          const F *tape,uint8_t *out,unsigned fault) {
  Ext row[WIDTH];
  Air a={row,0,1,0,{{0}},{{0}}};
  unsigned i,j,n=N;
  uint8_t *p=out;
  s8_air(&a,c,secret.data);
  if(a.bad || a.used!=width(c)) { s8_wipe(row,sizeof row); return BAD_PROOF; }
  if(fault==1) row[a.used-1]=add(row[a.used-1],scalar(1));
  if(fault==2) row[0]=scalar(2);
  mask_trace(w,t,row,tape);
  s8_wipe(row,sizeof row);
  *p++=1; *p++=S4_SUITE; *p++=(uint8_t)c->role; *p++=10;
  memcpy(p,t->channel.b,32); p+=32;
  commit(w,t,0,p);
  s8_absorb(t,1,p,32); p+=32;
  if(!quotient(w,t,c,fault,tape+63*WIDTH+3*64)) return BAD_PROOF;
  commit(w,t,1,p);
  if(!s8_absorb(t,2,p,32)) return BAD_PROOF;
  p+=32;
  for(i=0;i<count(t);i++) {
    t->ood[i]=evaluate(w->poly[i],64,t->z);
    put_ext(p+24*i,t->ood[i]);
  }
  if(!s8_absorb(t,3,p,24*count(t))) return BAD_PROOF;
  p+=24*count(t);
  for(i=0;i<N;i++) w->fri[0][i]=deep(t,w->rows[i],point(0,i));
  for(j=0;j<LAYERS;j++) {
    commit(w,t,j+2,p);
    s8_absorb(t,j+4,p,32); p+=32;
    n/=2;
    for(i=0;i<n;i++) {
      Ext v=fold_pair(w->fri[j][i],w->fri[j][i+n],point(j,i),t->fold[j]);
      w->fri[j+1][i]=fault==3 && !j?add(v,scalar(1)):v;
    }
  }
  interpolate(w->fri[LAYERS],n,point(LAYERS,0));
  for(i=LAST;i<n;i++) if(!equal(w->fri[LAYERS][i],scalar(0))) return BAD_PROOF;
  for(i=0;i<=LAST;i++) put_ext(p+24*i,w->fri[LAYERS][i]);
  s8_absorb(t,8,p,24*(LAST+1)); p+=24*(LAST+1);
  if(!s8_indices(t)) return BAD_PROOF;
  for(i=0;i<S8_QUERIES;i++) {
    s4_u32(p,t->queries[i]); p+=4;
    for(j=0;j<LAYERS+2;j++) p=open_leaf(w,t,j,t->queries[i],p);
  }
  return (size_t)(p-out)==s8_size(c)?REPLY_OK:BAD_INPUT;
}
static ReplyCode prove(const S8Claim *c,Slice secret,const F *tape,size_t words,
                       uint8_t *out,size_t cap,size_t *len,unsigned fault) {
  Workspace *w;
  Transcript t;
  ReplyCode code;
  unsigned i;
  if(!len) return BAD_INPUT;
  *len=0;
  if(!out || !s8_start(&t,c) || (secret.n && !secret.data) ||
     secret.n!=(execution(c->role)?0u:c->role==H_ISSUE?64u:c->role==H_SHARE?32u:33u)
     || !tape || words!=S8_TAPE) return BAD_INPUT;
  if(cap<s8_size(c)) return NO_SPACE;
  for(i=0;i<words;i++) if(tape[i]>=GOLD_P) return BAD_INPUT;
  w=calloc(1,sizeof *w);
  if(!w) return NO_SPACE;
  code=generate(w,&t,c,secret,tape,out,fault);
  s8_wipe(w,sizeof *w);
  free(w);
  if(code==REPLY_OK) *len=s8_size(c);
  return code;
}
ReplyCode s8_prove(const S8Claim *c,Slice secret,const F *tape,size_t words,
                   uint8_t *out,size_t cap,size_t *len) {
  return prove(c,secret,tape,words,out,cap,len,0);
}
#ifdef SIGNET_WORK_TEST
ReplyCode s8_fault_test(const S8Claim *c,Slice secret,const F *tape,unsigned fault) {
  static uint8_t bytes[S8_CAP];
  size_t n;
  if(prove(c,secret,tape,S8_TAPE,bytes,sizeof bytes,&n,fault)!=REPLY_OK) return BAD_INPUT;
  return s8_verify(c,(Slice){bytes,n});
}
#endif
