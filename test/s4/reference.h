#ifndef SIGNET_TEST_REFERENCE_H
#define SIGNET_TEST_REFERENCE_H
#include <stdint.h>

/* Test data only. Compare the candidate with a separate frame builder,
   a dense linear map and independent field arithmetic. */
typedef uint64_t Word;
typedef unsigned char Octet;
typedef struct { Octet b[32]; } Output;
typedef struct { const Octet *p; unsigned n; } Part;
/* Largest editor fixture with all four field headers and full padding. */
typedef struct { Octet b[1024 + 23 + 56]; unsigned n; } Input;
typedef struct { Word grain[118], rescue[168]; } Parameters;

void reference_init(Parameters *p);
Input reference_frame(unsigned suite, unsigned tag, unsigned count, const Part parts[]);
Output reference_hash(const Parameters *p, Input in);
void reference_permute(const Parameters *p, unsigned suite, Word v[12]);
void reference_print(Output out);
#endif
