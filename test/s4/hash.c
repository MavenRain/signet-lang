#include "reference.h"
#include "base/hash.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef NDEBUG
#error Keep the hash controls active
#endif

static Parameters params;

static S4Digest compare(unsigned tag, unsigned count, const Slice *parts) {
  Part fields[4];
  Input f;
  Output want;
  S4Digest a, b;
  unsigned i;
  ReplyCode code;
  for (i = 0; i < count; ++i) fields[i] = (Part){parts[i].data, (unsigned)parts[i].n};
  f = reference_frame(3, tag, count, fields);
  want = reference_hash(&params, f);
  code = s4_hash(tag, count, parts, &a);
  assert(code == REPLY_OK && !memcmp(a.b, want.b, 32));
  code = s4_frame(tag, (Slice){f.b, f.n}, &b);
  assert(code == REPLY_OK && !memcmp(b.b, a.b, 32));
  return a;
}

static void residues(void) {
  Octet b[33] = {0};
  S4Digest out;
  ReplyCode code;
  unsigned i, j;
  assert(s4_digest((Slice){NULL,32}, &out) == BAD_INPUT);
  assert(s4_digest((Slice){b,SIZE_MAX}, &out) == BAD_INPUT);
  for (i = 0; i <= 33; ++i)
    assert(s4_digest((Slice){b,i}, &out) == (i == 32 ? REPLY_OK : BAD_INPUT));
  for (i = 0; i < 32; i += 8) memset(b+i, 255, 4);
  code = s4_digest((Slice){b,32}, &out);
  assert(code == REPLY_OK && !memcmp(out.b,b,32));
  for (i = 0; i < 32; i += 8) {
    b[i+7] = 1;
    assert(s4_digest((Slice){b,32}, &out) == BAD_INPUT);
    for (j = 4; j < 8; ++j) b[i+j] = 255;
    assert(s4_digest((Slice){b,32}, &out) == BAD_INPUT);
    memset(b+i+4,0,4);
  }
}

static void malformed(void) {
  const Octet source[] = {97,98,99};
  Part a = {source,3};
  Slice x = {source,3};
  Input f = reference_frame(3,5,1,&a);
  S4Digest out;
  unsigned i;
  assert(s4_frame(5, (Slice){NULL,11}, &out) == BAD_INPUT);
  assert(s4_frame(5, (Slice){f.b,SIZE_MAX}, &out) == BAD_INPUT);
  for (i = 0; i <= f.n+1; ++i)
    assert(s4_frame(5, (Slice){f.b,i}, &out) == (i == f.n ? REPLY_OK : BAD_INPUT));
  for (i = 0; i < 8; ++i) {
    f.b[i] ^= 128;
    assert(s4_frame(5, (Slice){f.b,f.n}, &out) == BAD_INPUT);
    f.b[i] ^= 128;
  }
  for (i = 0; i < 256; ++i) {
    f.b[0] = (Octet)i;
    assert(s4_frame(5, (Slice){f.b,f.n}, &out) == (i == 1 ? REPLY_OK : BAD_INPUT));
    f.b[0] = 1;
    f.b[1] = (Octet)i;
    assert(s4_frame(5, (Slice){f.b,f.n}, &out) == (i == 3 ? REPLY_OK : BAD_INPUT));
    f.b[1] = 3;
    f.b[2] = (Octet)i;
    assert(s4_frame(5, (Slice){f.b,f.n}, &out) == (i == 5 ? REPLY_OK : BAD_INPUT));
    f.b[2] = 5;
    f.b[3] = (Octet)i;
    assert(s4_frame(5, (Slice){f.b,f.n}, &out) == (i == 1 ? REPLY_OK : BAD_INPUT));
    f.b[3] = 1;
  }
  memset(f.b+4,255,4);
  assert(s4_frame(5,(Slice){f.b,f.n},&out) == BAD_INPUT);
  assert(s4_hash(0, 1, &x, &out) == BAD_INPUT);
  assert(s4_hash(28, 1, &x, &out) == BAD_INPUT);
  assert(s4_hash(7, 1, &x, &out) == BAD_INPUT);
  assert(s4_hash(5, 0, NULL, &out) == BAD_INPUT);
  assert(s4_hash(5, 1, NULL, &out) == BAD_INPUT);
  assert(s4_hash(5, 1, &x, NULL) == BAD_INPUT);
  assert(s4_hash(5, 255, &x, &out) == BAD_INPUT);
  x.n = SIZE_MAX;
  assert(s4_hash(5, 1, &x, &out) == BAD_INPUT);
}

static void commitment(void) {
  const Octet abc[] = {97,98,99};
  Slice p[2] = {{abc,3},{NULL,0}};
  S4Digest m = compare(5,1,p), original, modified;
  Octet randomness[33];
  unsigned i;
  for (i = 0; i < 33; ++i) randomness[i] = (Octet)(255-i);
  p[0] = (Slice){m.b,32};
  p[1] = (Slice){randomness,32};
  original = compare(6,2,p);
  for (i = 0; i < 32; ++i) {
    randomness[i] ^= 1;
    modified = compare(6,2,p);
    assert(memcmp(original.b,modified.b,32));
    randomness[i] ^= 1;
    m.b[i] ^= 1;
    modified = compare(6,2,p);
    assert(memcmp(original.b,modified.b,32));
    m.b[i] ^= 1;
  }
  assert(s4_hash(6,1,p,&modified) == BAD_INPUT);
  p[1].n = 31;
  assert(s4_hash(6,2,p,&modified) == BAD_INPUT);
  p[1].n = 33;
  assert(s4_hash(6,2,p,&modified) == BAD_INPUT);
  p[1].n = 32;
  memset(m.b,255,8);
  assert(s4_hash(6,2,p,&modified) == BAD_INPUT);
  p[0].n = 31;
  assert(s4_hash(6,2,p,&modified) == BAD_INPUT);
}

int main(void) {
  Octet a[513], two = 2;
  Slice p[4] = {{&two,1},{&two,1},{&two,1},{a,32}};
  S4Digest m, channel, key, code, type;
  unsigned i;
  reference_init(&params);
  residues();
  malformed();
  commitment();
  for (i = 0; i < sizeof a; ++i) a[i] = (Octet)i;
  for (i = 0; i <= 512; ++i) {
    Slice payload = {i ? a : NULL,i};
    compare(5,1,&payload);
  }
  m = compare(5,1,p+3);
  channel = compare(20,1,p+3);
  key = compare(1,1,p+3);
  code = compare(21,4,p);
  type = compare(22,4,p);
  assert(memcmp(m.b,channel.b,32) && memcmp(m.b,key.b,32) && memcmp(key.b,channel.b,32));
  assert(memcmp(code.b,type.b,32) && memcmp(m.b,code.b,32));
  p[3].n = 513;
  assert(s4_hash(5,1,p+3,&m) == BAD_INPUT);
  p[3].n = 31;
  assert(s4_hash(1,1,p+3,&m) == BAD_INPUT);
  two = 1;
  assert(s4_hash(21,4,p,&m) == BAD_INPUT);
  p[3].n = 32;
  two = 2;
  for (i = 0; i < 3; ++i) {
    const Octet other = 1;
    p[i] = (Slice){&other,1};
    assert(s4_hash(21,4,p,&m) == BAD_INPUT && s4_hash(22,4,p,&m) == BAD_INPUT);
    p[i] = (Slice){&two,0};
    assert(s4_hash(21,4,p,&m) == BAD_INPUT && s4_hash(22,4,p,&m) == BAD_INPUT);
    p[i] = (Slice){&two,1};
  }
  puts("S4 hash: 513 lengths, domains, framing and all four residues passed");
  return 0;
}
