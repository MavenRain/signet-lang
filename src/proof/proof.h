#ifndef SIGNET_PROOF_H
#define SIGNET_PROOF_H
#include "protocol/state.h"

#define S8_QUERIES 56u
#define S8_CAP 700000u
#define S8_TAPE (760u*63u+3u*64u+95u*60u*3u)
typedef struct {
  uint32_t used,reserved,count;
  uint32_t phase[S5_SLOTS],mask[S5_SLOTS],position[S5_SLOTS];
} S8State;
typedef struct {
  S8State before,after;
  uint32_t op,code,selected,writes,events,index;
} S8Step;
typedef struct {
  unsigned role,index;
  S4Digest manifest,statement,binding,target,response;
  S4Digest commitments[S5_LEAVES];
  unsigned count;
  uint8_t frame[336];
  unsigned length;
  S8Step step;
} S8Claim;

typedef struct {
  Slice issue,proofs[S4_LEAVES];
  S5Batch shares;
} S8Entry;
typedef struct { S8Entry entry[S5_LEAVES]; } S8Batch;
int s8_present(S8Claim *,const S5Policy *,const S5View *,const S5Ledger *,const S8Batch *);

int s8_issue(S8Claim *,const S5Policy *,const S5Site *,const S5Request *,uint32_t,const S4Digest *);
int s8_share(S8Claim *,const S5Policy *,const S5Site *,const S5Request *,const S5Share *);
/* Use a checked claim from the independent expected context. Buffers
   must be disjoint. Supply fresh independent uniform field words. */
ReplyCode s8_prove(const S8Claim *,Slice,const uint64_t *,size_t,uint8_t *,size_t,size_t *);
ReplyCode s8_verify(const S8Claim *,Slice);
#ifdef SIGNET_WORK_TEST
size_t s8_query_start(const S8Claim *);
ReplyCode s8_fault_test(const S8Claim *,Slice,const uint64_t *,unsigned);
#endif
#endif
