#ifndef SIGNET_SIGNER_H
#define SIGNET_SIGNER_H

/* For a nonempty word, last is zero if the final signer occurred
   earlier in that word. Otherwise it is the bit of the final signer. */
typedef struct {
  unsigned set, last;
} Signer;

Signer signer_letter(unsigned member);
Signer signer_mul(Signer x, Signer y);
unsigned signer_apply(Signer x, unsigned flag, unsigned initial);

#endif
