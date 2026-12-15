#ifndef SIGNET_TRIAL_H
#define SIGNET_TRIAL_H

#include "reference.h"

/* Fixed public comparison. Index 1 in a two-leaf KEY tree. */
typedef struct { Output item, sibling, root; } Sample;
Input leaf_frame(unsigned suite, unsigned index, Output value);
Input node_frame(unsigned suite, Output left, Output right);
Input message_frame(unsigned suite);
Sample sample_path(const Parameters *p, unsigned suite);
Output trial_hash(const Parameters *p, Input in);
unsigned trial_verify(const Parameters *p, unsigned suite, Sample path);
unsigned compile_trial(Octet *code, unsigned capacity, unsigned suite, int path);

#endif
