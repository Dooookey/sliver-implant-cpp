/* sliver/blake2s.h - BLAKE2s-256 (RFC 7693) one-shot with optional key.
 *
 * The vendored mbedTLS tree does not ship BLAKE2s, and WireGuard's Noise_IK
 * (used by the wg:// transport) needs it for the Noise hash, HKDF-HMAC and MAC1.
 */
#ifndef SLIVER_BLAKE2S_H
#define SLIVER_BLAKE2S_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* outlen 1..32; keylen 0..32 (key may be NULL when keylen == 0).
 * Returns 0 on success, -1 on bad arguments. */
int sliver_blake2s(unsigned char *out, size_t outlen, const void *key, size_t keylen,
                   const void *in, size_t inlen);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_BLAKE2S_H */
