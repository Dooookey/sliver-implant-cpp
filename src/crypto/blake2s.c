/* src/crypto/blake2s.c - BLAKE2s-256 (RFC 7693), one-shot, optional key.
 * Used by the WireGuard Noise_IK implementation in src/transport/wg_noise.c. */
#include "sliver/blake2s.h"

#include <stdint.h>
#include <string.h>

static const uint32_t blake2s_iv[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                       0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

static const unsigned char blake2s_sigma[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};

static uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void blake2s_compress(uint32_t h[8], const unsigned char block[64], uint32_t t_lo,
                             uint32_t t_hi, int last) {
  uint32_t m[16];
  uint32_t v[16];
  int i;
  int r;

  for (i = 0; i < 16; ++i) {
    m[i] = (uint32_t)block[4 * i] | ((uint32_t)block[4 * i + 1] << 8) |
           ((uint32_t)block[4 * i + 2] << 16) | ((uint32_t)block[4 * i + 3] << 24);
  }
  for (i = 0; i < 8; ++i) {
    v[i] = h[i];
    v[i + 8] = blake2s_iv[i];
  }
  v[12] ^= t_lo;
  v[13] ^= t_hi;
  if (last) {
    v[14] = ~v[14];
  }

#define WG_G(a, b, c, d, x, y)          \
  do {                                  \
    a = a + b + (x);                    \
    d = rotr32(d ^ a, 16);              \
    c = c + d;                          \
    b = rotr32(b ^ c, 12);              \
    a = a + b + (y);                    \
    d = rotr32(d ^ a, 8);               \
    c = c + d;                          \
    b = rotr32(b ^ c, 7);               \
  } while (0)

  for (r = 0; r < 10; ++r) {
    WG_G(v[0], v[4], v[8], v[12], m[blake2s_sigma[r][0]], m[blake2s_sigma[r][1]]);
    WG_G(v[1], v[5], v[9], v[13], m[blake2s_sigma[r][2]], m[blake2s_sigma[r][3]]);
    WG_G(v[2], v[6], v[10], v[14], m[blake2s_sigma[r][4]], m[blake2s_sigma[r][5]]);
    WG_G(v[3], v[7], v[11], v[15], m[blake2s_sigma[r][6]], m[blake2s_sigma[r][7]]);
    WG_G(v[0], v[5], v[10], v[15], m[blake2s_sigma[r][8]], m[blake2s_sigma[r][9]]);
    WG_G(v[1], v[6], v[11], v[12], m[blake2s_sigma[r][10]], m[blake2s_sigma[r][11]]);
    WG_G(v[2], v[7], v[8], v[13], m[blake2s_sigma[r][12]], m[blake2s_sigma[r][13]]);
    WG_G(v[3], v[4], v[9], v[14], m[blake2s_sigma[r][14]], m[blake2s_sigma[r][15]]);
  }
#undef WG_G

  for (i = 0; i < 8; ++i) {
    h[i] ^= v[i] ^ v[i + 8];
  }
}

int sliver_blake2s(unsigned char *out, size_t outlen, const void *key, size_t keylen,
                   const void *in, size_t inlen) {
  uint32_t h[8];
  uint64_t t = 0;
  const unsigned char *data = (const unsigned char *)in;
  unsigned char block[64];
  size_t pos = 0;
  size_t i;

  if (out == NULL || outlen == 0 || outlen > 32 || keylen > 32) {
    return -1;
  }
  if ((keylen > 0 && key == NULL) || (inlen > 0 && data == NULL)) {
    return -1;
  }
  for (i = 0; i < 8; ++i) {
    h[i] = blake2s_iv[i];
  }
  h[0] ^= 0x01010000u ^ ((uint32_t)keylen << 8) ^ (uint32_t)outlen;

  if (keylen > 0) {
    memset(block, 0, sizeof(block));
    memcpy(block, key, keylen);
    t = 64;
    blake2s_compress(h, block, (uint32_t)t, (uint32_t)(t >> 32), inlen == 0 ? 1 : 0);
    if (inlen == 0) {
      goto finish;
    }
  }
  if (inlen == 0) {
    memset(block, 0, sizeof(block));
    blake2s_compress(h, block, 0, 0, 1);
  } else {
    while (inlen - pos > 64) {
      t += 64;
      blake2s_compress(h, data + pos, (uint32_t)t, (uint32_t)(t >> 32), 0);
      pos += 64;
    }
    memset(block, 0, sizeof(block));
    memcpy(block, data + pos, inlen - pos);
    t += (uint64_t)(inlen - pos);
    blake2s_compress(h, block, (uint32_t)t, (uint32_t)(t >> 32), 1);
  }

finish:
  for (i = 0; i < outlen; ++i) {
    out[i] = (unsigned char)(h[i / 4] >> (8 * (i % 4)));
  }
  return 0;
}
