/* Offline cost fixture only. See probe/s1/cost.c for the slot layout.
   Each jump uses a fixed address or an internal return label. Inputs
   supply the bytes, never an address, frame header or loop count. */
#include "compare.h"
#include "base/field.h"
#ifdef NDEBUG
#error "enable assertions"
#endif
#include <assert.h>

enum {
  ADD = 0x01, MUL = 0x02, MOD = 0x06, ADDMOD = 0x08, MULMOD = 0x09,
  LT = 0x10, EQ = 0x14, ISZERO = 0x15, OR = 0x17, SHL = 0x1b, SHR = 0x1c,
  KECCAK = 0x20, LOAD = 0x35, SIZE = 0x36, COPY = 0x37, MLOAD = 0x51,
  MSTORE = 0x52, MSTORE8 = 0x53, JUMP = 0x56, JUMPI = 0x57, DEST = 0x5b,
  PUSH2 = 0x61, PUSH8 = 0x67, PUSH32 = 0x7f, DUP = 0x80, SWAP = 0x90,
  RETURN = 0xf3, FRAME = 1024
};

typedef struct {
  Octet *bytes;
  unsigned limit, n, suite, permutation;
} Code;

static void emit(Code *c, unsigned x) {
  assert(c->n < c->limit && x < 256);
  c->bytes[c->n++] = (Octet)x;
}
static void push(Code *c, unsigned x) {
  emit(c,PUSH2);
  emit(c,x >> 8);
  emit(c,x & 255);
}
static void literal(Code *c, Word x) {
  unsigned i;
  emit(c,PUSH8);
  for (i = 8; i; --i) emit(c,(unsigned)(x >> (8*(i-1))) & 255);
}
static void read_slot(Code *c, unsigned i) { push(c,32*i); emit(c,MLOAD); }
static void store(Code *c, unsigned i) { push(c,32*i); emit(c,MSTORE); }
static unsigned label(Code *c) {
  unsigned n = c->n;
  emit(c,DEST);
  return n;
}

/* Leave the return address below the optional operand. */
static void call(Code *c, unsigned target, unsigned arg) {
  unsigned back = c->n+7+arg;
  push(c,back);
  if (arg) emit(c,SWAP);
  push(c,target);
  emit(c,JUMP);
  assert(back == c->n);
  label(c);
}

static unsigned power(Code *c, Word n) {
  Word bit = UINT64_C(1)<<63;
  unsigned start = label(c);
  assert(n);
  store(c,24);
  read_slot(c,24);
  while (!(bit & n)) bit >>= 1;
  for (bit >>= 1; bit; bit >>= 1) {
    literal(c,GOLD_P); emit(c,SWAP); emit(c,DUP); emit(c,MULMOD);
    if (n & bit) {
      literal(c,GOLD_P); emit(c,SWAP); read_slot(c,24); emit(c,MULMOD);
    }
  }
  emit(c,SWAP); emit(c,JUMP);
  return start;
}

static unsigned rescue(Code *c, const Parameters *p) {
  static const unsigned row[] = {7,23,8,26,13,10,9,7,6,22,21,8};
  unsigned forward = power(c,7), inverse = power(c,UINT64_C(10540996611094048183));
  unsigned matrix = label(c), i,j,half,entry;
  for (i = 0; i < 12; ++i) {
    for (j = 0; j < 12; ++j) {
      read_slot(c,(i+j)%12); push(c,row[j]); emit(c,MUL);
      if (j) emit(c,ADD);
    }
    store(c,12+i);
  }
  emit(c,JUMP);
  entry = label(c);
  for (half = 0; half < 14; ++half) {
    call(c,matrix,0);
    for (i = 0; i < 12; ++i) {
      literal(c,GOLD_P); read_slot(c,12+i); literal(c,p->rescue[12*half+i]); emit(c,ADDMOD);
      call(c,half%2 ? inverse : forward,1); store(c,i);
    }
  }
  emit(c,JUMP);
  return entry;
}

static unsigned outer(Code *c) {
  unsigned entry = label(c), i,j;
  for (i = 0; i < 12; ++i) {
    unsigned group = i-i%4;
    read_slot(c,i);
    for (j = 0; j < 4; ++j) { read_slot(c,group+j); emit(c,ADD); }
    read_slot(c,group+(i+1)%4); push(c,2); emit(c,MUL); emit(c,ADD);
    store(c,12+i);
  }
  for (i = 0; i < 12; ++i) {
    literal(c,GOLD_P); read_slot(c,12+i);
    for (j = 0; j < 12; j += 4) { read_slot(c,12+j+i%4); emit(c,ADD); }
    emit(c,MOD); store(c,i);
  }
  emit(c,JUMP);
  return entry;
}

static unsigned inner(Code *c) {
  const Word p = GOLD_P, h = p/2+1, q = p-p/4;
  const Word diag[] = {p-2,1,2,h,3,4,p-h,p-3,p-4,q,p-q,p-p/8};
  unsigned entry = label(c),i;
  read_slot(c,0);
  for (i = 1; i < 12; ++i) { read_slot(c,i); emit(c,ADD); }
  store(c,12);
  for (i = 0; i < 12; ++i) {
    literal(c,p); read_slot(c,i); literal(c,diag[i]); emit(c,MUL);
    read_slot(c,12); emit(c,ADDMOD); store(c,i);
  }
  emit(c,JUMP);
  return entry;
}

static unsigned poseidon(Code *c, const Parameters *p) {
  unsigned full = outer(c), partial = inner(c), box = power(c,7);
  unsigned entry = label(c), i,j,n = 0;
  call(c,full,0);
  for (i = 0; i < 30; ++i) {
    unsigned width = i < 4 || i >= 26 ? 12 : 1;
    for (j = 0; j < width; ++j) {
      literal(c,GOLD_P); read_slot(c,j); literal(c,p->grain[n++]); emit(c,ADDMOD);
      call(c,box,1); store(c,j);
    }
    call(c,width == 12 ? full : partial,0);
  }
  assert(n == 118);
  emit(c,JUMP);
  return entry;
}

/* The first payload starts after its length at byte 8 or byte 21.
   Later frames are longer, so every byte beyond the end is zero. */
static void header(Code *c, unsigned purpose, unsigned count, unsigned index) {
  unsigned i;
  Octet b[32] = {1,(Octet)c->suite,(Octet)purpose,(Octet)count};
  if (count == 1) b[7] = 128;
  else {
    b[7] = 1; b[8] = 1; b[12] = 4; b[16] = (Octet)index; b[20] = 32;
  }
  emit(c,PUSH32);
  for (i = 0; i < sizeof b; ++i) emit(c,b[i]);
  push(c,FRAME); emit(c,MSTORE);
}

static void copy(Code *c, unsigned dest, unsigned source, unsigned size) {
  push(c,size); push(c,source); push(c,FRAME+dest); emit(c,COPY);
}

/* Leave the complete digest on top of the stack. */
static void hash(Code *c, unsigned size, int reset) {
  unsigned i,offset;
  if (c->suite == 1) {
    push(c,size); push(c,FRAME); emit(c,KECCAK);
    return;
  }
  if (reset)
    for (i = 0; i < 12; ++i) { push(c,0); store(c,i); }
  push(c,1); push(c,FRAME+size); emit(c,MSTORE8);
  for (offset = 0; offset <= size; offset += 56) {
    for (i = 0; i < 8; ++i) {
      literal(c,GOLD_P); read_slot(c,i);
      push(c,FRAME+offset+7*i); emit(c,MLOAD); push(c,200); emit(c,SHR);
      emit(c,ADDMOD); store(c,i);
    }
    call(c,c->permutation,0);
  }
  read_slot(c,0);
  for (i = 1; i < 4; ++i) { push(c,64); emit(c,SHL); read_slot(c,i); emit(c,OR); }
}

static void finish(Code *c, int path) {
  store(c,0);
  push(c,path ? 32 : 64); push(c,0); emit(c,RETURN);
}

unsigned compile_trial(Octet *bytes, unsigned capacity, unsigned suite, int path) {
  Code c = {bytes,capacity,0,suite,0};
  Parameters p;
  unsigned refusal,entry,i;
  assert(capacity <= 24576 && suite >= 1 && suite <= 3);
  reference_init(&p);
  push(&c,0); emit(&c,JUMP);
  refusal = label(&c);
  push(&c,2); finish(&c,path);
  if (suite == 2) c.permutation = rescue(&c,&p);
  if (suite == 3) c.permutation = poseidon(&c,&p);
  entry = label(&c);
  c.bytes[1] = (Octet)(entry >> 8);
  c.bytes[2] = (Octet)entry;
  emit(&c,SIZE); push(&c,path ? 96 : 128); emit(&c,EQ); emit(&c,ISZERO);
  push(&c,refusal); emit(&c,JUMPI);
  if (path) {
    if (suite != 1)
      for (i = 0; i < 96; i += 8) {
        literal(&c,GOLD_P); push(&c,i); emit(&c,LOAD); push(&c,192); emit(&c,SHR);
        emit(&c,LT); emit(&c,ISZERO); push(&c,refusal); emit(&c,JUMPI);
      }
    header(&c,2,3,1);
    copy(&c,21,0,32);
    hash(&c,53,0);
    store(&c,25);
    header(&c,4,4,0);
    copy(&c,21,32,32);
    /* MSTORE writes this four-byte length at bytes 53 to 56.
       Shift it into the high four bytes of the word. */
    push(&c,32); push(&c,224); emit(&c,SHL); push(&c,FRAME+53); emit(&c,MSTORE);
    read_slot(&c,25); push(&c,FRAME+57); emit(&c,MSTORE);
    hash(&c,89,1);
    push(&c,64); emit(&c,LOAD); emit(&c,EQ);
  } else {
    header(&c,5,1,0);
    copy(&c,8,0,128);
    hash(&c,136,0);
    store(&c,1);
    push(&c,1);
  }
  finish(&c,path);
  return c.n;
}
