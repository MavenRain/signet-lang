/* Arena allocation and the diagnostic sink. SHARED by the tcc kits. */
#ifndef LANG_FRONT_BASE_H
#define LANG_FRONT_BASE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct ArenaChunk ArenaChunk;

/* Every compiler object lives in one arena. The arena frees all at once. */
typedef struct {
  ArenaChunk *head;
  size_t used_bytes;
  size_t limit_bytes;
} Arena;

void arena_init(Arena *arena, size_t limit_bytes);
/* Returns zeroed memory, or NULL when the limit is reached. */
void *arena_alloc(Arena *arena, size_t size);
char *arena_strndup(Arena *arena, const char *text, size_t len);
void arena_release(Arena *arena);

/* Optional observer for one check. Parsed counts complete program
   declarations. Checked is the length of the elaborated prefix including
   the domain. DEF borrows the full source name until arena release.
   The observer's owner frees LONG_MESSAGE after reporting. */
typedef struct {
  size_t parsed, checked;
  int line, col;
  const char *def;
  char *long_message;
} CheckProgress;

/* The first failure wins. Later failures do not overwrite it. */
typedef struct {
  int set;
  int def_truncated;
  const char *code;
  char def[64];
  char msg[512];
  CheckProgress *progress;
} Diag;

void diag_init(Diag *diag);
void diag_at(Diag *diag, int line, int col);
/* Records the failure and returns 0, so a caller can write
   `return diag_fail(...)`. DEF is NULL when no definition applies. */
int diag_fail(Diag *diag, const char *code, const char *def, const char *fmt, ...);
/* Prints `langc: CODE: DEF: message`. */
void diag_print(const Diag *diag, FILE *out);

#endif
