#ifndef SIGNET_AIR_H
#define SIGNET_AIR_H
#include "proof/proof.h"
#include "proof/math.h"

#define WIDTH 760u
typedef struct {
  Ext *row;
  unsigned used,writing,bad;
  Ext alpha,sum;
} Air;
void s8_air(Air *,const S8Claim *,const uint8_t *);
static inline int execution(unsigned role) {
  return role==H_ACTUAL || role==H_RUN || role==H_PROPOSE;
}
static inline unsigned width(const S8Claim *c) {
  if(execution(c->role)) return (c->role==H_ACTUAL?708:590)+34;
  if(c->role==H_PRESENT || c->role==H_OFFLINE_PRESENT) return 256+4+236;
  return c->role==H_ISSUE ? 512+4+236 : 256+354;
}
#endif
