#include "proof/math.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
  Ext a[1024], copy[64], u = {{0,1,0}}, z = {{9,12,34}};
  unsigned i;
  assert(fp_pow(7,(GOLD_P-1)/3) != 1);
  assert(equal(mul(mul(u,u),u),scalar(7)));
  assert(equal(mul(z,inverse(z)),scalar(1)));
  assert(!ntt(a,0,0) && !ntt(a,3,0) && !ntt(a,2048,0));
  for (i=0;i<64;i++) copy[i]=a[i]=(Ext){{i,i*i,GOLD_P-1-i}};
  assert(ntt(a,64,0));
  assert(equal(bary(a,64,z),evaluate(copy,64,z)));
  assert(equal(bary(a,64,scalar(1)),a[0]));
  assert(ntt(a,64,1));
  for (i=0;i<64;i++) assert(equal(a[i],copy[i]));
  lde(a,64,1024,7);
  for (i=0;i<1024;i++) assert(equal(a[i],evaluate(copy,64,scalar(gold_mul(7,fp_pow(root(1024),i))))));
  puts("S8 cubic field, NTT, subgroup interpolation and 1024 coset evaluations passed");
  return 0;
}
