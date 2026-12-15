#include "play.h"

static void framing(S5Command *c) {
  uint8_t bytes[S5_CALL_MAX+1],again[S5_CALL_MAX];
  S5Command d;
  unsigned i,len = s5_pack_command(c,bytes,sizeof bytes);
  assert(len && len <= S5_CALL_MAX);
  assert(!s5_pack_command(c,again,len-1));
  assert(s5_read_command((Slice){bytes,len},&d));
  assert(s5_pack_command(&d,again,sizeof again) == len && !memcmp(bytes,again,len));
  for (i = 0; i < len; ++i) assert(!s5_read_command((Slice){bytes,i},&d));
  bytes[len] = 0;
  assert(!s5_read_command((Slice){bytes,len+1},&d));
  for (i = 0; i < 8; ++i) {
    bytes[i] ^= 128;
    assert(!s5_read_command((Slice){bytes,len},&d));
    bytes[i] ^= 128;
  }
  if (c->op == S5_COMBINE && c->cert.n == 16) assert(len == 6190);
  if (c->op == S5_VERIFY) assert(len == (c->view.site.mode ? 260 : 224));
}

static void answer(Play *a, unsigned op, Slice input, const S5Reply *r) {
  uint8_t b[2750],again[2749];
  unsigned i,n = s5_pack_answer(op,r,b,sizeof b);
  Slice bytes = {b,n};
  if (op == S5_PRESENT) {
    assert(!n);
    return;
  }
  assert(n && n <= sizeof again && b[0] == r->code);
  assert(!s5_pack_answer(op,r,again,n-1));
  assert(s5_answer_is(op,r,bytes));
  assert(!s5_answer_is(op,r,(Slice){b,n-1}));
  assert(!s5_answer_is(op,r,(Slice){b,n+1}));
  if (r->code != S5_OK) {
    assert(n == 1 && r->code != S5_BAD_OPENING);
    b[0] = 0;
    assert(!s5_answer_is(op,r,bytes));
    return;
  }
  assert(n > 9 && b[1] == 1 && b[2] == 3 && b[3] == op+8 && b[4] == 1);
  assert(s4_read32(b+5) == n-9);
  if (op == S5_COMBINE) {
    assert(s5_pack_certificate(&a->command.cert,again,sizeof again) == n-9);
    assert(!memcmp(again,b+9,n-9));
  } else if (op == S5_ISSUE) {
    assert(n == 50 && s4_read32(b+9) == 7 && s4_read32(b+13) == 101);
    assert(!memcmp(b+17,a->e.request.binding.b,32) && b[49] == r->after.slots[0].mask);
  } else if (op == S5_READ) {
    S5Reply got;
    S4Digest anchor = r->after.digest;
    assert(s4_read32(b+9) == r->selected);
    assert(s5_read_answer(&a->e.p,&anchor,input,bytes,&got) && !memcmp(r,&got,sizeof got));
    assert(!s5_read_answer(&a->e.p,&anchor,input,(Slice){b,n+1},&got));
    b[12] ^= 1;
    assert(!s5_read_answer(&a->e.p,&anchor,input,bytes,&got));
    b[12] ^= 1;
    b[n-1] ^= 1;
    assert(!s5_read_answer(&a->e.p,&anchor,input,bytes,&got));
    b[n-1] ^= 1;
    anchor.b[2] ^= 1;
    assert(!s5_read_answer(&a->e.p,&anchor,input,bytes,&got));
  } else {
    unsigned x = op == S5_ABORT ? S5_ABORTED : op == S5_EXPIRE ? S5_EXPIRED
               : op == S5_SHARE ? 7 : 1;
    assert(n == 10 && b[9] == x);
  }
  for (i = 0; i < n; ++i) {
    b[i] ^= 1;
    assert(!s5_answer_is(op,r,bytes));
    b[i] ^= 1;
  }
}

static void bytes_case(Play *a, unsigned op) {
  uint8_t b[S5_CALL_MAX+1];
  S5Reply typed,raw;
  S5Command c;
  S5Host h;
  unsigned i,len;
  choose(a,op);
  c = a->command;
  h = a->host;
  framing(&c);
  len = s5_pack_command(&c,b,sizeof b);
#define RUN(n) s5_wire(&a->e.p,a->phase+i,&h,(Slice){b,(n)},&a->witness,&raw)
  for (i = 0; i < 5; ++i) {
    S5Code expected = s5_transition(&a->e.p,a->phase+i,&h,&c,&a->witness,&typed);
    assert(RUN(len) == expected && !memcmp(&typed,&raw,sizeof raw));
    answer(a,op,(Slice){b,len},&raw);
    assert(RUN(len-1) == S5_BAD_INPUT && !raw.events && !raw.writes);
    assert(!memcmp(&raw.after,a->phase+i,sizeof raw.after));
    b[len] = 0;
    assert(RUN(len+1) == S5_BAD_INPUT);
    b[2] = 0;
    assert(RUN(len) == S5_BAD_INPUT);
    b[2] = (uint8_t)op;
  }
  i = 1;
  if (op != S5_VERIFY && op != S5_READ) {
    b[8+172] ^= 1;
    assert(RUN(len) == S5_WRONG_REQUEST);
    b[8+172] ^= 1;
    memset(b+8+52,255,8);
    assert(RUN(len) == S5_BAD_INPUT);
    len = s5_pack_command(&c,b,sizeof b);
  }
  if (op == S5_SHARE) {
    unsigned offset = 12+S5_REQUEST_BYTES;
    s4_u32(b+offset,3);
    assert(RUN(len) == S5_NOT_MEMBER);
    s4_u32(b+offset,UINT32_MAX);
    assert(RUN(len) == S5_NOT_MEMBER);
    h.height = 10;
    assert(RUN(len) == S5_LATE);
    i = 3;
    assert(RUN(len) == S5_CLOSED);
    memset(b+offset+4,255,8);
    assert(RUN(len) == S5_BAD_INPUT);
  }
  if (op == S5_COMBINE) {
    unsigned cert = 12+S5_REQUEST_BYTES;
    b[cert+12] |= 128;
    assert(RUN(len) == S5_BAD_INPUT);
    b[cert+12] &= 127;
    b[cert+13+160] ^= 1;
    assert(RUN(len) == S5_BAD_PROOF);
    i = 2;
    assert(RUN(len) == S5_CLOSED);
    b[cert+13+160] ^= 1;
    s4_u32(b+cert+13+32*(6+2)+4,17);
    assert(RUN(len) == S5_BAD_INPUT);
  }
  if (op == S5_VERIFY) {
    uint8_t again[S5_CALL_MAX];
    memset(&c.request,255,sizeof c.request);
    memset(&c.batch,255,sizeof c.batch);
    memset(&c.share,255,sizeof c.share);
    memset(&c.cert,255,sizeof c.cert);
    assert(s5_pack_command(&c,again,sizeof again) == len && !memcmp(b,again,len));
  }
#undef RUN
}

int main(void) {
  Example e;
  Play a;
  S5Command c = {0};
  S5Witnesses w;
  unsigned mode,op;
  for (mode = 0; mode < 2; ++mode) {
    play(&a,mode);
    for (op = S5_ISSUE; op <= S5_VERIFY; ++op) bytes_case(&a,op);
    example(&e,16,16,mode);
    c.op = S5_COMBINE;
    c.request = e.request;
    examples(&e,65535,&c.batch,&w);
    assert(s5_combine(&e.p,&e.site,&c.request,65535,&c.batch,&w,&c.cert));
    framing(&c);
  }
  puts("S5 wire: 80 typed comparisons, every proper prefix, 6190-byte maximum, unsigned indices");
  puts("S5 answers: 70 public cases, 10 local exclusions and authenticated readback");
  return 0;
}
