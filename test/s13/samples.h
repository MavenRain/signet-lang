#ifndef SIGNET_S13_SAMPLES_H
#define SIGNET_S13_SAMPLES_H

/* Independent inputs for the local EVM and expected CLI results. */
typedef struct {
  char *name, *account;
  unsigned chain, nonce, rate, limit, balance;
  const char *address, *reference;
} Sample;

static const Sample tests[] = {
  {"adiri",   "0x1313131313131313131313131313131313131301", 13001, 0, 3, 17000000, 20000000,
   "0xe866445ff4eb8046c8f628423a6aaf25a068c9f1",
   "0x498d7f3d53498ed2dbf863580cef0b78534f12598f0a738f36b0894de15bf67a"},
  {"sepolia", "0x1313131313131313131313131313131313131302", 13002, 7, 5, 27500000, 27500000,
   "0x92da9601a6222758858825ed3129cff0b908564f",
   "0xc4a953786c6faa79ea6e73d2bc2545a634a2208312b3d905f74e29f24ed7dd1c"}
};

static const Sample later[] = {
  {"telcoin",  "0x1313131313131313131313131313131313131303", 13003, 1, 7, 39000000, 40000000,
   "0xd09af1efed77be7c8de494750c7715b43ceb24aa",
   "0x80a113e5db6989f9a35abd62f85e69b198f9bd2108f28826f53eaf4375cf4886"},
  {"ethereum", "0x1313131313131313131313131313131313131304", 13004, 127, 11, 60500000, 60500000,
   "0x6ed31078db3566f12f4d87dae97105a00a9b00b0",
   "0x82e8c3460e330b0c50e0ea1a2996bf300bc9cf1a0ff7ad9e15311d3757409c45"}
};

#endif
