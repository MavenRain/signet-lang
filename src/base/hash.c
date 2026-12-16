/* Trial suite 3. See docs/BASE.md for the complete permutation,
   constant generator, byte order, padding and purpose assignments. */
#include "base/hash.h"
#include "base/merkle.h"
#include "base/field.h"
#include "base/rounds.h"
#include <string.h>

static uint64_t seventh(uint64_t x) {
  uint64_t x2 = gold_mul(x,x);
  uint64_t x4 = gold_mul(x2,x2);
  return gold_mul(gold_mul(x4,x2),x);
}

static void external(uint64_t s[12]) {
  uint64_t column[4] = {0};
  unsigned i, j;
  for (i = 0; i < 12; i += 4) {
    uint64_t first = s[i];
    uint64_t total = gold_add(gold_add(s[i],s[i+1]), gold_add(s[i+2],s[i+3]));
    for (j = 0; j < 4; ++j) {
      uint64_t next = j == 3 ? first : s[i+j+1];
      s[i+j] = gold_add(gold_add(total,s[i+j]),gold_add(next,next));
      column[j] = gold_add(column[j],s[i+j]);
    }
  }
  for (i = 0; i < 12; ++i) s[i] = gold_add(s[i], column[i%4]);
}

static void internal(uint64_t s[12]) {
  static const uint64_t diagonal[] = {
    GOLD_P-2, 1, 2, GOLD_P-GOLD_P/2, 3, 4, GOLD_P/2, GOLD_P-3, GOLD_P-4,
    GOLD_P-GOLD_P/4, GOLD_P/4, GOLD_P-GOLD_P/8
  };
  uint64_t sum = 0;
  unsigned i;
  for (i = 0; i < 12; ++i) sum = gold_add(sum,s[i]);
  for (i = 0; i < 12; ++i) s[i] = gold_add(sum,gold_mul(diagonal[i],s[i]));
}

static void permute(uint64_t s[12]) {
  unsigned i, j, n = 0;
#ifdef SIGNET_WORK_TEST
  extern unsigned s5_permutations;
  ++s5_permutations;
#endif
  external(s);
  for (i = 0; i < 30; ++i) {
    if (i >= 4 && i < 26) {
      s[0] = seventh(gold_add(s[0],rounds[n++]));
      internal(s);
    } else {
      for (j = 0; j < 12; ++j) s[j] = seventh(gold_add(s[j],rounds[n++]));
      external(s);
    }
  }
}

#ifdef SIGNET_COMPARISON
/* Expose the same permutation to a separate test sponge. */
void trial_permute(uint64_t state[12]) { permute(state); }
#endif

typedef struct {
  uint64_t state[12], lane;
  unsigned used;
} Sponge;

static void absorb(Sponge *s, const uint8_t *data, size_t n) {
  size_t i;
  for (i = 0; i < n; ++i) {
    s->lane = (s->lane << 8) | data[i];
    if (++s->used % 7 == 0) {
      unsigned j = s->used/7 - 1;
      s->state[j] = gold_add(s->state[j],s->lane);
      s->lane = 0;
    }
    if (s->used == 56) {
      permute(s->state);
      s->used = 0;
    }
  }
}

void s4_u32(uint8_t out[4], uint32_t x) {
  unsigned i;
  for (i = 0; i < 4; ++i) out[3-i] = (uint8_t)(x >> (8*i));
}

uint32_t s4_read32(const uint8_t in[4]) {
  return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | in[3];
}

int s4_canonical(Slice bytes) {
  unsigned i;
  if (!bytes.data || bytes.n != 32) return 0;
  for (i = 0; i < 32; i += 8)
    if (gold_decode(bytes.data+i,8).code != REPLY_OK) return 0;
  return 1;
}

ReplyCode s4_digest(Slice bytes, S4Digest *out) {
  if (!out || !s4_canonical(bytes)) return BAD_INPUT;
  memcpy(out->b, bytes.data, 32);
  return REPLY_OK;
}

int s4_tree_tag(unsigned purpose) {
  return purpose == H_KEY || purpose == H_CHECKPOINT || purpose == H_STATE || purpose == H_FRI;
}

static int layout(unsigned tag, unsigned count, const Slice *parts) {
  unsigned i;
  if (!parts || count > 4) return 0;
  for (i = 0; i < count; ++i)
    if ((!parts[i].data && parts[i].n) || parts[i].n > UINT32_MAX) return 0;
  switch (tag) {
    case H_KEY: return count == 1 && parts[0].n == 32;
    case H_COMMIT: return count == 2 && s4_canonical(parts[0]) && parts[1].n == 32;
    case H_LEAF:
    case H_PAD:
    case H_NODE:
      if (count != (tag == H_NODE ? 4u : tag == H_LEAF ? 3u : 2u)
          || parts[0].n != 1 || !s4_tree_tag(parts[0].data[0]) || parts[1].n != 4
          || s4_read32(parts[1].data) >= (tag == H_NODE ? S4_DEPTH : S4_LEAVES)) return 0;
      for (i = 2; i < count; ++i) if (!s4_canonical(parts[i])) return 0;
      return 1;
    case H_MESSAGE:
    case H_CHANNEL: return count == 1 && parts[0].n <= S4_MESSAGE_LIMIT;
    case H_CODE:
    case H_TYPE:
      if (count != 4 || parts[3].n > S4_MESSAGE_LIMIT) return 0;
      for (i = 0; i < 3; ++i) if (parts[i].n != 1) return 0;
      return parts[0].data[0] == S4_FORMAT && parts[1].data[0] == S4_CHECKER
          && parts[2].data[0] == S4_PROFILE;
    default: return 0;
  }
}

static S4Digest framed(unsigned tag, unsigned count, const Slice *parts) {
  static const uint8_t pad[56] = {1};
  uint8_t h[4] = {S4_VERSION, S4_SUITE, (uint8_t)tag, (uint8_t)count};
  Sponge s = {{0},0,0};
  S4Digest out;
  unsigned i;
  absorb(&s,h,4);
  for (i = 0; i < count; ++i) {
    s4_u32(h,(uint32_t)parts[i].n);
    absorb(&s,h,4);
    absorb(&s,parts[i].data,parts[i].n);
  }
  absorb(&s,pad,56-s.used);
  for (i = 0; i < 4; ++i) gold_encode(out.b + 8*i,s.state[i]);
  return out;
}

#if defined(SIGNET_PROFILE_2) || defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
S4Digest s4_object(uint8_t role, const uint8_t *data, uint32_t size) {
#ifdef SIGNET_PROFILE_4
  const uint8_t meta[3] = {S6_FORMAT,S6_CHECKER,S6_PROFILE};
#elif defined(SIGNET_PROFILE_3)
  const uint8_t meta[3] = {S5_FORMAT,S5_CHECKER,S5_PROFILE};
#else
  const uint8_t meta[3] = {S4_FORMAT,S4_CHECKER,S4_PROFILE};
#endif
  Slice parts[] = {{meta,1},{meta+1,1},{meta+2,1},{data,size}};
  return framed(role,4,parts);
}
#endif

int s4_program_hash(uint8_t format, uint8_t checker, uint8_t profile,
                    uint8_t kind, const uint8_t *data, size_t size, S4Digest *out) {
  uint8_t meta[4] = {format, checker, profile, kind};
  Slice parts[] = {{meta,1},{meta+1,1},{meta+2,1},{meta+3,1},{data,size}};
  if (!out || !kind || (size && !data) || size > UINT32_MAX) return 0;
  *out = framed(H_PROGRAM,5,parts);
  return 1;
}

ReplyCode s4_hash(unsigned tag, unsigned count, const Slice *parts, S4Digest *out) {
  if (!out || !layout(tag,count,parts)) return BAD_INPUT;
  *out = framed(tag,count,parts);
  return REPLY_OK;
}

int s4_split(Slice input, unsigned tag, unsigned count, Slice *parts) {
  const uint8_t *b = input.data;
  size_t cursor = 4;
  unsigned i;
  if (!b || !parts || input.n < 4 || input.n > S4_WIRE_LIMIT || count > 4 ||
      b[0] != S4_VERSION || b[1] != S4_SUITE || b[2] != tag || b[3] != count) return 0;
  for (i = 0; i < count; ++i) {
    uint32_t n;
    if (input.n - cursor < 4) return 0;
    n = s4_read32(b+cursor);
    cursor += 4;
    if (n > input.n - cursor) return 0;
    parts[i] = (Slice){b+cursor,n};
    cursor += n;
  }
  return cursor == input.n;
}

ReplyCode s4_frame(unsigned expected, Slice input, S4Digest *out) {
  Slice parts[4];
  unsigned count;
  if (!input.data || input.n < 4 || input.n > S4_WIRE_LIMIT) return BAD_INPUT;
  count = input.data[3];
  if (!s4_split(input,expected,count,parts)) return BAD_INPUT;
  return s4_hash(expected,count,parts,out);
}

#if !defined(SIGNET_EDITOR) || defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
#include "protocol/frame.h"
#include "protocol/state.h"

/* No fall-through from the S4 byte grammar. In particular, a database
   frame and a protocol frame with the same tag must be disjoint. */
static const char *schema(unsigned tag) {
  switch (tag) {
    case H_POLICY: return "uuuuud";
    case H_REGISTER: return "duudd";
    case H_POSSESSION: return "xd";
    case H_INSTANCE: case H_OFFLINE: return "duuuuu";
    case H_REQUEST: return "duuuuuddduuuuudu";
    case H_ISSUE: return "dddud";
    case H_ABORT: return "dduuu";
    case H_RESPONSE: return "xdu";
    case H_SHARE: return "dddduuuuuudduddp";
    case H_PARTIAL: return "duddddp";
    case H_EVIDENCE: return "duv";
    case H_COMBINE: return "dduuumdd";
    case H_RECORD: return "ddumdd";
    case H_PRESENT: return "ddudddud";
    case H_OFFLINE_PRESENT: return "dduddd";
    case H_CHECKPOINT: return "du";
    case H_SLOT: return "duubuvd";
    case H_STATE: return "ddduuuuudi";
    case H_CALL_PART: return "ua";
    case H_CALL: return "uuv";
    case H_EVENT: return "uudubdd";
    case H_PROPOSE: return "ddduuudduuuud";
    case H_DRAW: return "x";
    case H_MANIFEST: return "uduuuuudduuduuuuu";
    case H_RUN: return "duduudduuuduu";
    case H_ACTUAL: return "ddduudduuuuudd";
    default: return NULL;
  }
}

int s5_key_path(Slice b) {
  if (!b.data || b.n < 32 || b.n > S4_PATH_CAP) return 0;
  return s4_path_for((S4Tree){H_KEY,s4_read32(b.data+8),s4_read32(b.data+16)},b);
}

static unsigned value(Slice field) {
  return s4_read32(field.data);
}

static int threshold(unsigned n, unsigned t) {
  return t && t <= n && n <= S4_LEAVES;
}

static int instance_fields(const Slice *f) {
  unsigned mode = value(f[1]),chain = value(f[2]);
  return (mode == 1 ? chain != 0 : !mode && !chain) && value(f[3])
    && value(f[4]) && value(f[4]) <= S5_SLOTS && value(f[5]) && value(f[5]) <= S5_LEAVES;
}

static unsigned population(Slice bits) {
  unsigned m = bits.data[0] + (bits.n == 2 ? 256u*bits.data[1] : 0),k = 0;
  for (; m; m >>= 1) k += m&1;
  return k;
}

static int valid_write_mask(unsigned writes, unsigned events) {
  unsigned slot, leaf, base;
  if (!writes) return !events;
  slot = writes & ((1u<<S5_SLOTS)-1u);
  if (!slot || (slot & (slot-1u))) return 0;
  base = S5_HEADER_WRITE | slot;
  if (!events) return writes == base;
  leaf = writes & (((1u<<S5_LEAVES)-1u)<<S5_SLOTS);
  return events == 1u && (writes & ~leaf) == base && leaf && !(leaf & (leaf-1u));
}

/* All component sizes and residues have passed the schema check. */
static int field_bounds(unsigned tag, const Slice *f) {
  static const uint8_t zero[32] = {0};
  switch (tag) {
    case H_POLICY:
      return value(f[0]) && value(f[1]) && (!value(f[2]) || value(f[2]) > value(f[1]))
        && threshold(value(f[3]),value(f[4]));
    case H_REGISTER: return value(f[1]) && value(f[2]) < S4_LEAVES;
    case H_INSTANCE: case H_OFFLINE:
      return instance_fields(f) && value(f[1]) == (unsigned)(tag == H_INSTANCE);
    case H_REQUEST:
      return instance_fields(f) && threshold(value(f[9]),value(f[10])) && value(f[11])
        && value(f[15]);
    case H_ISSUE: return value(f[3]) != 0;
    case H_ABORT: return value(f[2]) && value(f[4]);
    case H_RESPONSE: return value(f[2]) < S4_LEAVES;
    case H_SHARE:
      return threshold(value(f[4]),value(f[5])) && value(f[6]) && value(f[9])
        && value(f[12]) < value(f[4]) && value(f[4]) == s4_read32(f[15].data+8)
        && value(f[12]) == s4_read32(f[15].data+24);
    case H_PARTIAL: return value(f[1]) == s4_read32(f[6].data+24);
    case H_CHECKPOINT: return !value(f[1]);
    case H_PRESENT: return value(f[2]) == 1 && value(f[6]) && value(f[6]) <= S5_LEAVES;
    case H_OFFLINE_PRESENT: return !value(f[2]);
    case H_SLOT:
      return value(f[1]) >= S5_OPEN && value(f[1]) <= S5_EXPIRED
        && (value(f[1]) == S5_DONE ? value(f[2]) && value(f[2]) <= S5_LEAVES && value(f[4])
                                   : !value(f[2]) && !memcmp(f[6].data,zero,32))
        && population(f[3]) == value(f[4]);
    case H_STATE:
      return threshold(value(f[3]),value(f[4])) && value(f[6]) <= S5_LEAVES
        && value(f[7]) <= S5_LEAVES-value(f[6]) && value(f[6])+value(f[7]) <= value(f[5]);
    case H_CALL_PART:
      return value(f[0]) < (S5_CALL_MAX+511)/512
        && f[1].n <= S5_CALL_MAX - value(f[0])*S4_MESSAGE_LIMIT;
    case H_CALL:
      return value(f[0]) && value(f[0]) <= S5_CALL_MAX && value(f[1]) == (value(f[0])+511)/512;
    case H_EVENT: return value(f[0]) && value(f[3]) && value(f[3]) <= population(f[4]);
    case H_PROPOSE: {
      unsigned op = value(f[3]), selected = value(f[9]), writes = value(f[10]);
      unsigned events = value(f[11]), base, leaf;
      if (op < S5_ISSUE || op > S5_EXPIRE || value(f[8]) || !selected || selected > S5_SLOTS
          || events != (unsigned)(op == S5_COMBINE)) return 0;
      base = S5_HEADER_WRITE | (1u<<(selected-1));
      if (!events) return writes == base && !memcmp(f[12].data,zero,32);
      leaf = writes & (((1u<<S5_LEAVES)-1u)<<S5_SLOTS);
      return (writes & ~leaf) == base && leaf && !(leaf & (leaf-1u));
    }
    case H_MANIFEST:
      return (value(f[0]) == 1u || value(f[0]) == 2u) && instance_fields(f + 1)
        && threshold(value(f[9]), value(f[10]))
        && value(f[12]) && value(f[12]) <= 16384u
        && value(f[13]) && value(f[13]) <= 8192u
        && value(f[14]) && value(f[14]) <= 131072u
        && value(f[15]) && value(f[15]) <= 134217728u
        && value(f[16]) && value(f[16]) <= 4096u;
    case H_RUN:
      return value(f[7]) <= S5_STALE_STATE && value(f[9]) <= 1u
        && value(f[11]) <= 4096u && value(f[12]) <= 134217728u
        && valid_write_mask(value(f[8]), value(f[9]))
        && (!value(f[7]) || (!value(f[8]) && !value(f[9]) && !memcmp(f[5].data, f[6].data, 32)));
    case H_ACTUAL:
      return value(f[7]) <= S5_STALE_STATE && value(f[9]) <= 1u && value(f[11]) <= 1u
        && valid_write_mask(value(f[8]), value(f[9]))
        && (value(f[9]) || !memcmp(f[12].data, zero, 32))
        && (value(f[8]) || (!value(f[9]) && !value(f[11]) && !memcmp(f[5].data, f[6].data, 32)))
        && (!value(f[7]) || !value(f[8]));
    default: return 1;
  }
}

int s5_hash(unsigned tag, unsigned count, const Slice *f, S4Digest *out) {
  const char *types = schema(tag);
  unsigned i;
  size_t n = 4;
  if (!out || !f || !types || count > S5_FIELDS || count != strlen(types)) return 0;
  for (i = 0; i < count; ++i) {
    if (!f[i].data || n > S4_WIRE_LIMIT-4 || f[i].n > S4_WIRE_LIMIT-4-n) return 0;
    n += 4+f[i].n;
    switch (types[i]) {
      case 'u': if (f[i].n != 4) return 0; break;
      case 'x': if (f[i].n != 32) return 0; break;
      case 'd': if (!s4_canonical(f[i])) return 0; break;
      case 'p': if (!s5_key_path(f[i])) return 0; break;
      case 'v': {
        size_t j;
        unsigned k = s4_read32(f[i-1].data);
        if ((!k && tag != H_SLOT) || k > S4_LEAVES || f[i].n != k*32) return 0;
        for (j = 0; j < f[i].n; j += 32)
          if (!s4_canonical((Slice){f[i].data+j,32})) return 0;
        break;
      }
      case 'i': {
        size_t j;
        unsigned used = s4_read32(f[5].data);
        if (used > S5_SLOTS || f[i].n != used*32) return 0;
        for (j = 0; j < f[i].n; j += 32)
          if (!s4_canonical((Slice){f[i].data+j,32})) return 0;
        break;
      }
      case 'b': if (!f[i].n || f[i].n > 2) return 0; break;
      case 'a': if (!f[i].n || f[i].n > S4_MESSAGE_LIMIT) return 0; break;
      case 'm': {
        unsigned m,k;
        if (!f[i].n || f[i].n > 2) return 0;
        m = f[i].data[0] + (f[i].n == 2 ? 256u*f[i].data[1] : 0);
        if (tag == H_COMBINE) {
          unsigned width = s4_read32(f[2].data);
          if (!width || width > S4_LEAVES || f[i].n != (width+7)/8 || (m>>width)) return 0;
        }
        k = population(f[i]);
        if (!s4_read32(f[tag == H_COMBINE ? 3 : 2].data)
            || k < s4_read32(f[tag == H_COMBINE ? 3 : 2].data)
            || (tag == H_COMBINE && k != s4_read32(f[4].data))) return 0;
        break;
      }
      default: return 0;
    }
  }
  if (!field_bounds(tag,f)) return 0;
  *out = framed(tag,count,f);
  return 1;
}

int s5_frame(unsigned expected, Slice wire, S4Digest *out) {
  Slice parts[S5_FIELDS];
  const uint8_t *p = wire.data;
  unsigned i;
  size_t at = 4;
  if (!p || wire.n < 4 || wire.n > S4_WIRE_LIMIT || p[0] != S4_VERSION
      || p[1] != S4_SUITE || p[2] != expected || p[3] > S5_FIELDS) return 0;
  for (i = 0; i < p[3]; ++i) {
    uint32_t len;
    if (wire.n-at < 4) return 0;
    len = s4_read32(p+at);
    at += 4;
    if (len > wire.n-at) return 0;
    parts[i] = (Slice){p+at,len};
    at += len;
  }
  return at == wire.n && s5_hash(expected,p[3],parts,out);
}
#endif
