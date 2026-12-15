#ifndef SIGNET_PARTIAL_H
#define SIGNET_PARTIAL_H

#include "protocol/relations.h"

/* All paths come from the same policy check. */
int s5_policy_paths(const S5Policy *p, S4Paths *paths);
int s5_context_paths(const S5Policy *p, const S5Site *site, const S5Request *r, S4Paths *paths);
int s5_issue_fields(const S5Request *r, const S4Digest *instance, S4Digest *out);
int s5_check_set(const S5Policy *p, const S5Site *site, const S5Request *r, uint32_t mask,
                 const S5Batch *parts, const S5Witnesses *w, S5Certificate *cert);

/* Rebuild stored public digests only. Never substitutes for checking a share. */
int s5_bind_all(S5Certificate *c);
int s5_share_shape(const S5Share *s);
int s5_challenge(const S5Request *r, const S4Digest *instance, const S5Share *s, S4Digest *out);
int s5_receipt(const S5Share *s, S4Digest *receipt);
int s5_certificate_shape(const S5Certificate *c);
int s5_parse_certificate(Slice input, S5Certificate *c);
int s5_request_shape(const S5Request *r);
int s5_parse_request(Slice input, S5Request *r);

#endif
