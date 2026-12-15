#ifndef SIGNET_MERKLE_H
#define SIGNET_MERKLE_H

#include "base/hash.h"

#define S4_DEPTH 4u
#define S4_LEAVES (1u << S4_DEPTH)
#define S4_PATH_CAP (32u + 32u * S4_DEPTH)

typedef struct { uint32_t purpose, k, depth; } S4Tree;
typedef struct {
  S4Tree tree;
  uint32_t index;
  S4Digest sibling[S4_DEPTH];
} S4Path;
typedef struct { S4Path at[S4_LEAVES]; } S4Paths;

/* The first two cases carry the checked bit. Other cases refuse. */
typedef enum {
  S4_NO, S4_YES, S4_MALFORMED, S4_INELIGIBLE, S4_CONTEXT
} S4Check;

int s4_context(S4Tree tree);
ReplyCode s4_tree(S4Tree tree, const S4Digest *items, size_t count, uint32_t index,
                  S4Digest *root, S4Path *path);
ReplyCode s4_all_paths(S4Tree tree, const S4Digest *items, size_t count,
                       S4Digest *root, S4Paths *paths);
unsigned s4_path_bytes(const S4Path *path, uint8_t *out, size_t capacity);
int s4_path_for(S4Tree tree, Slice bytes);
S4Check s4_verify(S4Tree tree, const S4Digest *root, const S4Digest *item, const S4Path *path);
S4Check s4_verify_bytes(S4Tree tree, const S4Digest *root, const S4Digest *item, Slice bytes);

#endif
