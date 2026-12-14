#ifndef SIGNET_REPLY_H
#define SIGNET_REPLY_H

#include <stddef.h>
#include <stdint.h>

/* The local source model has a register and six possible members.
   Each refusal carries all of the original application state. */
typedef struct {
  uint64_t value, members, mask;
} WordState;

typedef enum {
  REPLY_OK, BAD_INPUT, RANGE, ZERO_DIVISOR, BAD_INDEX, NOT_MEMBER,
  DUPLICATE, KEY_UNAVAILABLE, BAD_PROOF, NO_SPACE, REPLY_COUNT
} ReplyCode;

typedef struct WordReply {
  ReplyCode code;
  WordState after;
} WordReply;

#define COMMAND_WORDS 17u
#define PHYSICAL_BYTES 256u
#define ENVELOPE_BYTES (4u + 8u * COMMAND_WORDS)
typedef enum {
  ADD_WORD = 1, SUB_WORD, MUL_WORD, DIV_WORD, AT_WORD, MEMBER_WORD, SINGLE_WORD
} WordOp;

const char *reply_name(ReplyCode code);
int word_state_valid(WordState state);
int command_size(unsigned tag, size_t n);
WordReply checked_words(WordState before, unsigned tag, size_t n, const uint64_t *words);
WordReply check_bytes(WordState before, const uint8_t *bytes, size_t len,
                      uint64_t *scratch, size_t capacity);

#endif
