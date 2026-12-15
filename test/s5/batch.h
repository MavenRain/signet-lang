#ifndef SIGNET_TEST_BATCH_H
#define SIGNET_TEST_BATCH_H

#include "shares.h"

static void examples(const Example *e, unsigned mask, S5Batch *parts, S5Witnesses *w) {
  unsigned i;
  memset(parts,0,sizeof *parts);
  memset(w,0,sizeof *w);
  for (i = 0; i < e->p.n; ++i) if (mask & (1u<<i)) {
    example_share(e,i,&parts->parts[parts->count]);
    w->at[parts->count++] = e->members[i].witness;
  }
}

#endif
