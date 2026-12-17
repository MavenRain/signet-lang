#ifndef SIGNET_FORMAT_H
#define SIGNET_FORMAT_H

#include "front/front.h"

typedef struct {
  const char *data;
  size_t len;
} Formatted;

/* Render just the program portion of a parsed declaration list. Leave
   OUT empty on failure. Both input and result live in the caller's arena. */
int format_program(Arena *a, const DeclList *list, Formatted *out, Diag *d);
int format_source(Arena *a, const char *source, const char *text, size_t n,
                  Formatted *out, Diag *d);

#endif
