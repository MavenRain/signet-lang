#ifndef SIGNET_TEST_EXAMPLES_H
#define SIGNET_TEST_EXAMPLES_H
#include "protocol/relations.h"
#include <assert.h>
#include <stdio.h>

#ifdef NDEBUG
#error "the relation controls need assertions"
#endif

/* Public deterministic patterns for relation checks only. */
typedef struct {
  uint8_t bytes[S4_LEAVES][32];
  S5Member members[S4_LEAVES];
  S5Policy p;
  S5Site site;
  S5Opening opening;
  S5Terms terms;
  S5Request request;
  S4Digest issue;
} Example;

static void example(Example *e, unsigned n, unsigned t, unsigned mode) {
  unsigned i,j;
  Slice data = {(const uint8_t *)"abc",3};
  memset(e,0,sizeof *e);
  assert(n && n <= S4_LEAVES);
  for (i = 0; i < n; ++i) {
    S5Member *m = &e->members[i];
    for (j = 0; j < 32; ++j) e->bytes[i][j] = (uint8_t)(j+i);
    m->index = i;
    m->witness = (Slice){e->bytes[i],32};
    assert(s4_hash(H_KEY,1,&m->witness,&m->key) == REPLY_OK);
  }
  assert(s5_register((S5Rules){5,7,9,t},5,e->members,n,&e->p) == REG_OK);
  assert(s4_hash(H_CHANNEL,1,&data,&e->site.program) == REPLY_OK);
  e->site.mode = mode;
  e->site.chain = mode ? 11 : 0;
  e->site.contract = 12;
  e->site.retained = 4;
  e->site.leaves = 2;
  assert(s4_hash(H_MESSAGE,1,&data,&e->opening.message) == REPLY_OK);
  for (j = 0; j < 32; ++j) e->opening.coins[j] = (uint8_t)(255-j);
  e->terms.issuer = 7;
  e->terms.id = 101;
  e->terms.expiry = 10;
  e->terms.aborter = 31;
  assert(s5_commit(&e->opening,&e->terms.commitment));
  assert(s5_request(&e->p,&e->site,&e->terms,&e->request));
  assert(s5_issue_digest(&e->request,&e->issue));
}

#endif
