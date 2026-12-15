#ifndef SIGNET_TEST_SHARES_H
#define SIGNET_TEST_SHARES_H

#include "examples.h"

static void example_share(const Example *e, unsigned i, S5Share *part) {
  S4Path path;
  S4Digest root;
  uint8_t bytes[S4_PATH_CAP];
  unsigned len;
  assert(s4_tree(s5_key_tree(e->p.n),e->p.keys,e->p.n,i,&root,&path) == REPLY_OK);
  len = s4_path_bytes(&path,bytes,sizeof bytes);
  assert(len && same_digest(root,e->p.root));
  assert(s5_share_relation(&e->p,&e->request,i,(Slice){bytes,len},e->members[i].witness,part));
}

#endif
