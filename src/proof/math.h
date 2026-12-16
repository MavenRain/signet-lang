#ifndef SIGNET_PROOF_MATH_H
#define SIGNET_PROOF_MATH_H
#include "base/field.h"
typedef uint64_t F;
typedef struct { F a[3]; } Ext;

static inline Ext scalar(F a) { return (Ext){{a,0,0}}; }
static inline int equal(Ext x,Ext y) {
  return x.a[0]==y.a[0] && x.a[1]==y.a[1] && x.a[2]==y.a[2];
}
static inline Ext add(Ext x,Ext y) {
  unsigned i;
  for(i=0;i<3;i++) x.a[i]=gold_add(x.a[i],y.a[i]);
  return x;
}
static inline Ext sub(Ext x,Ext y) {
  unsigned i;
  for(i=0;i<3;i++) x.a[i]=gold_sub(x.a[i],y.a[i]);
  return x;
}
static inline Ext scale(Ext x,F y) {
  unsigned i;
  for(i=0;i<3;i++) x.a[i]=gold_mul(x.a[i],y);
  return x;
}
static inline Ext mul(Ext x,Ext y) {
  F a[5]={0};
  unsigned i,j;
  for(i=0;i<3;i++) for(j=0;j<3;j++)
    a[i+j]=gold_add(a[i+j],gold_mul(x.a[i],y.a[j]));
  return (Ext){{gold_add(a[0],gold_mul(7,a[3])),gold_add(a[1],gold_mul(7,a[4])),a[2]}};
}
/* The caller excludes zero. Multiply by the adjugate in F[u]/(u^3-7). */
static inline Ext inverse(Ext x) {
  F a=x.a[0],b=x.a[1],c=x.a[2];
  Ext y={{gold_sub(gold_mul(a,a),gold_mul(7,gold_mul(b,c))),
          gold_sub(gold_mul(7,gold_mul(c,c)),gold_mul(a,b)),
          gold_sub(gold_mul(b,b),gold_mul(a,c))}};
  return scale(y,gold_inv(mul(x,y).a[0]).value);
}
static inline F fp_pow(F x,F n) {
  F y=1;
  for(;n;n>>=1,x=gold_mul(x,x)) if(n&1) y=gold_mul(y,x);
  return y;
}
static inline F root(unsigned n) { return fp_pow(7,(GOLD_P-1)/n); }
static inline Ext evaluate(const Ext *a,unsigned n,Ext x) {
  Ext y=scalar(0);
  while(n) y=add(mul(y,x),a[--n]);
  return y;
}
static inline int ntt(Ext *a,unsigned n,int backwards) {
  unsigned i,j,k,m;
  if(!a || !n || n>1024 || (n&(n-1))) return 0;
  for(i=1,j=0;i<n;i++) {
    for(k=n/2;j&k;k>>=1) j^=k;
    j^=k;
    if(i<j) { Ext t=a[i]; a[i]=a[j]; a[j]=t; }
  }
  for(m=2;m<=n;m*=2) {
    F w=root(m);
    if(backwards) w=gold_inv(w).value;
    for(i=0;i<n;i+=m) {
      F s=1;
      for(j=i;j<i+m/2;j++) {
        Ext x=a[j],y=scale(a[j+m/2],s);
        a[j]=add(x,y);
        a[j+m/2]=sub(x,y);
        s=gold_mul(s,w);
      }
    }
  }
  if(backwards) {
    F f=gold_inv(n).value;
    for(i=0;i<n;i++) a[i]=scale(a[i],f);
  }
  return 1;
}
static inline void lde(Ext *a,unsigned used,unsigned n,F shift) {
  unsigned i;
  F s=1;
  for(i=0;i<used;i++,s=gold_mul(s,shift)) a[i]=scale(a[i],s);
  for(;i<n;i++) a[i]=scalar(0);
  ntt(a,n,0);
}
static inline Ext bary(const Ext *a,unsigned n,Ext z) {
  Ext s=scalar(0),p=scalar(1);
  F w=root(n),x=1;
  unsigned i;
  for(i=0;i<n;i++,x=gold_mul(x,w)) {
    Ext d=sub(z,scalar(x));
    if(equal(d,scalar(0))) return a[i];
    s=add(s,scale(mul(a[i],inverse(d)),x));
    p=mul(p,z);
  }
  return scale(mul(sub(p,scalar(1)),s),gold_inv(n).value);
}
#endif
