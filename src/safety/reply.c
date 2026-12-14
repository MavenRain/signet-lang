#include "safety/reply.h"

const char *reply_name(ReplyCode code) {
  static const char *const names[REPLY_COUNT] = {
    "Ok", "BadInput", "Range", "ZeroDivisor", "BadIndex", "NotMember",
    "Duplicate", "KeyUnavailable", "BadProof", "NoSpace"
  };
  return (unsigned)code < REPLY_COUNT ? names[code] : NULL;
}

int word_state_valid(WordState s) {
  return s.members < 64 && !(s.mask & ~s.members);
}

int command_size(unsigned tag, size_t n) {
  switch (tag) {
  case ADD_WORD:
  case SUB_WORD:
  case MUL_WORD:
  case MEMBER_WORD:
  case SINGLE_WORD:
    return n == 1;
  case DIV_WORD:
    return n == 3;
  case AT_WORD:
    return n >= 1 && n <= COMMAND_WORDS;
  default:
    return 0;
  }
}

WordReply checked_words(WordState s, unsigned tag, size_t n, const uint64_t *w) {
  WordReply r = {BAD_INPUT, s};
  if (!word_state_valid(s) || !w || !command_size(tag, n)) return r;
  switch (tag) {
  case ADD_WORD:
    if (UINT64_MAX - s.value < w[0]) return (WordReply){RANGE, s};
    r.after.value = s.value + w[0];
    break;
  case SUB_WORD:
    if (s.value < w[0]) return (WordReply){RANGE, s};
    r.after.value = s.value - w[0];
    break;
  case MUL_WORD:
    if (w[0] && UINT64_MAX / w[0] < s.value) return (WordReply){RANGE, s};
    r.after.value = s.value * w[0];
    break;
  case DIV_WORD:
    if (!w[0]) return (WordReply){ZERO_DIVISOR, s};
    /* Compare both witnesses. Never multiply an untrusted quotient. */
    if (s.value / w[0] != w[1] || s.value % w[0] != w[2])
      return (WordReply){BAD_PROOF, s};
    r.after.value = w[1];
    break;
  case AT_WORD:
    if (w[0] >= n - 1) return (WordReply){BAD_INDEX, s};
    r.after.value = w[1 + w[0]];
    break;
  case MEMBER_WORD:
  case SINGLE_WORD: {
    uint64_t bit;
    if (w[0] >= 6) return (WordReply){NOT_MEMBER, s};
    bit = UINT64_C(1) << w[0];
    if (!(bit & s.members)) return (WordReply){NOT_MEMBER, s};
    if (bit & s.mask) return (WordReply){DUPLICATE, s};
    /* This host has no durable reservation primitive. */
    if (tag == SINGLE_WORD) return (WordReply){KEY_UNAVAILABLE, s};
    r.after.mask |= bit;
    break;
  }
  default:
    return r;
  }
  r.code = REPLY_OK;
  return r;
}

/* Version, command, word count, reserved byte and little-endian words.
   Scratch is disjoint from the input. No copy until the entire frame fits. */
WordReply check_bytes(WordState s, const uint8_t *b, size_t len,
                      uint64_t *scratch, size_t capacity) {
  size_t n, i, j;
  WordReply bad = {BAD_INPUT, s};
  if (!b || len < 4 || len > ENVELOPE_BYTES || !word_state_valid(s)) return bad;
  n = b[2];
  if (b[0] != 1 || b[3] || n > COMMAND_WORDS || 4 + 8 * n != len || !command_size(b[1], n))
    return bad;
  if (!scratch || n > capacity) return (WordReply){NO_SPACE, s};
  for (i = 0; i < n; ++i) {
    uint64_t x = 0;
    for (j = 0; j < 8; ++j)
      x |= (uint64_t)b[4 + i * 8 + j] << (8 * j);
    scratch[i] = x;
  }
  return checked_words(s, b[1], n, scratch);
}
