#include "safety/reply.h"

#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>

static unsigned checks;

static void result(WordReply got, ReplyCode code, WordState before, uint64_t x, uint64_t mask) {
  assert(got.code == code);
  assert(got.after.members == before.members);
  assert(got.after.value == (code == REPLY_OK ? x : before.value));
  assert(got.after.mask == (code == REPLY_OK ? mask : before.mask));
  ++checks;
}

static void envelope(void) {
  WordState s = {43, 7, 2};
  uint8_t b[PHYSICAL_BYTES + 1] = {1, 4, 3, 0, 7, 0, 0, 0, 0, 0, 0, 0, 6};
  uint64_t frame[COMMAND_WORDS + 2];
  size_t i, j;
  b[20] = 1;
  for (i = 0; i <= PHYSICAL_BYTES + 1; ++i) {
    memset(frame, 0xff, sizeof frame);
    result(check_bytes(s, b, i, frame + 1, COMMAND_WORDS),
           i == 28 ? REPLY_OK : BAD_INPUT, s, 6, 2);
    for (j = 0; j < COMMAND_WORDS + 2; ++j)
      if (i != 28 || j < 1 || j > 3) assert(frame[j] == UINT64_MAX);
  }
  result(check_bytes(s, b, SIZE_MAX, NULL, 0), BAD_INPUT, s, 0, 0);
  result(check_bytes(s, NULL, 28, frame, 3), BAD_INPUT, s, 0, 0);
  result(check_bytes(s, b, 28, NULL, 3), NO_SPACE, s, 0, 0);
  for (i = 0; i < 3; ++i) {
    result(check_bytes(s, b, 28, frame, i), NO_SPACE, s, 0, 0);
    for (j = 0; j < COMMAND_WORDS + 2; ++j) assert(frame[j] == UINT64_MAX);
  }
  for (i = 0; i < 4; ++i) {
    uint8_t save = b[i];
    for (j = 0; j < 256; ++j) {
      if (j == save) continue;
      b[i] = (uint8_t)j;
      result(check_bytes(s, b, 28, frame, 3), i == 1 && j == AT_WORD ? BAD_INDEX : BAD_INPUT,
             s, 0, 0);
    }
    b[i] = save;
  }
  for (i = 12; i < 28; ++i) {
    b[i] ^= 128;
    result(check_bytes(s, b, 28, frame, 3), BAD_PROOF, s, 0, 0);
    b[i] ^= 128;
  }
  b[4] = 0;
  result(check_bytes(s, b, 28, frame, 3), ZERO_DIVISOR, s, 0, 0);
  memset(b, 0, sizeof b);
  b[0] = 1;
  b[1] = AT_WORD;
  b[2] = COMMAND_WORDS;
  b[4] = COMMAND_WORDS - 2;
  b[4 + 8 * COMMAND_WORDS - 1] = 128;
  result(check_bytes(s, b, 4 + 8 * COMMAND_WORDS, frame, COMMAND_WORDS), REPLY_OK,
         s, UINT64_C(1) << 63, 2);
  b[4]++;
  result(check_bytes(s, b, 4 + 8 * COMMAND_WORDS, frame, COMMAND_WORDS), BAD_INDEX, s, 0, 0);
  b[2]++;
  result(check_bytes(s, b, 4 + 8 * (COMMAND_WORDS + 1), frame, COMMAND_WORDS), BAD_INPUT, s, 0, 0);
}

static void membership(void) {
  unsigned members, mask;
  for (members = 0; members < 64; ++members) for (mask = 0; mask < 64; ++mask) {
    WordState s = {UINT64_MAX, members, mask};
    uint64_t slot;
    for (slot = 0; slot <= 7; ++slot) {
      unsigned bit = 1u << slot;
      ReplyCode code = (mask & ~members) ? BAD_INPUT : !(members & bit) ? NOT_MEMBER
        : (mask & bit) ? DUPLICATE : REPLY_OK;
      result(checked_words(s, MEMBER_WORD, 1, &slot), code, s, s.value, mask | bit);
      result(checked_words(s, SINGLE_WORD, 1, &slot),
             code == REPLY_OK ? KEY_UNAVAILABLE : code, s, 0, 0);
    }
  }
}

int main(void) {
  envelope();
  membership();
  printf("S2 word replies: %u code and state checks\n", checks);
  return 0;
}
