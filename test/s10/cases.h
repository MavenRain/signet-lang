#ifndef SIGNET_S10_CASES_H
#define SIGNET_S10_CASES_H

#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  char *data;
  size_t len;
} Bytes10;

typedef struct {
  int status;
  Bytes10 out, err;
} Response;

void corpus(void (*visit)(unsigned stage, const char *file, const char *code));
Bytes10 load_file(const char *name);
void write_file(const char *name, const void *data, size_t len);
int equal_bytes(Bytes10 a, Bytes10 b);
int literal(Bytes10 b, const char *s);

extern char *compiler;
struct Kernel;
unsigned compare_kernel(const struct Kernel *a, const struct Kernel *b);
Response invoke(int status, char *const args[]);
#define run(status, ...) invoke(status, (char *const[]){compiler, __VA_ARGS__, NULL})
void release(Response r);
void refused(Response r, const char *code);

#endif
