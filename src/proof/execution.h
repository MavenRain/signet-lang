#ifndef SIGNET_EXECUTION_H
#define SIGNET_EXECUTION_H
#include "proof/proof.h"
#include "t1/manifest.h"

typedef struct {
  const T1Manifest *manifest;
  const S5Policy *policy;
  const S5Ledger *before;
  S5Host host;
  Slice command,proposal;
  uint32_t gas,steps,perms;
  S5Reply reply;
  const S8Entry *authorization;
  const S8Batch *batch;
  Slice presentation;
} S8Call;
int s8_execution(S8Claim *,unsigned,const S8Call *);
#endif
