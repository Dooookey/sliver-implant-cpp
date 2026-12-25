/* sliver/crypto.h - cryptographic primitives used by the implant runtime.
 *
 * Backends:
 *   mbedTLS 3.6   TLS 1.3, SHA-256/HMAC/HKDF, ChaCha20-Poly1305, X25519
 *   monocypher    Ed25519, BLAKE2b (parameterised output)
 *
 * Every function returns 0 on success and a negative value on failure; no
 * function allocates unless it explicitly returns a buffer.
 */
#ifndef SLIVER_CRYPTO_H
#define SLIVER_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* Encoder kinds (HTTP C2). Declared here so the crypto API does not have to pull
 * in the whole configuration header; config.h exposes the ids for them. */
typedef enum {
  SLIVER_ENCODER_NOP = 0,
  SLIVER_ENCODER_BASE64,
  SLIVER_ENCODER_BASE58,
  SLIVER_ENCODER_BASE32,
  SLIVER_ENCODER_HEX,
  SLIVER_ENCODER_ENGLISH,
  SLIVER_ENCODER_GZIP,
  SLIVER_ENCODER_PNG
} sliver_encoder_kind_t;

#ifdef __cplusplus
extern "C" {
#endif

#define SLIVER_SHA256_LEN 32
#define SLIVER_ED25519_PK_LEN 32
#define SLIVER_ED25519_SIG_LEN 64
#define SLIVER_X25519_LEN 32
#define SLIVER_CHACHAPOLY_KEY_LEN 32
#define SLIVER_CHACHAPOLY_NONCE_LEN 12
#define SLIVER_CHACHAPOLY_TAG_LEN 16
#define SLIVER_MINISIGN_RAW_SIG_LEN 74

/* --- randomness --------------------------------------------------------- */
int sliver_random_bytes(void *buf, size_t len);

/* --- hashes / KDF ------------------------------------------------------- */
int sliver_sha256(const void *data, size_t len, unsigned char out[SLIVER_SHA256_LEN]);
int sliver_hmac_sha256(const void *key, size_t key_len, const void *data, size_t data_len,
                       unsigned char out[SLIVER_SHA256_LEN]);
int sliver_hkdf_sha256(const void *salt, size_t salt_len,
                       const void *ikm, size_t ikm_len,
                       const void *info, size_t info_len,
                       void *out, size_t out_len);
int sliver_blake2b(const void *data, size_t len, unsigned char *out, size_t out_len);

/* --- AEAD (IETF ChaCha20-Poly1305, 12 byte nonce, 16 byte tag) ---------- */
/* out must hold plaintext_len + 16 bytes (tag appended). */
int sliver_chachapoly_seal(const unsigned char key[SLIVER_CHACHAPOLY_KEY_LEN],
                           const unsigned char nonce[SLIVER_CHACHAPOLY_NONCE_LEN],
                           const void *aad, size_t aad_len,
                           const void *plaintext, size_t plaintext_len,
                           unsigned char *out);
/* in_len includes the trailing 16 byte tag. */
int sliver_chachapoly_open(const unsigned char key[SLIVER_CHACHAPOLY_KEY_LEN],
                           const unsigned char nonce[SLIVER_CHACHAPOLY_NONCE_LEN],
                           const void *aad, size_t aad_len,
                           const void *ciphertext, size_t ciphertext_len,
                           unsigned char *out);

/* --- XChaCha20-Poly1305 (24 byte nonce, HChaCha20 subkey; WireGuard cookie reply) --- */
#define SLIVER_XCHACHAPOLY_NONCE_LEN 24
int sliver_xchachapoly_seal(const unsigned char key[SLIVER_CHACHAPOLY_KEY_LEN],
                            const unsigned char nonce[SLIVER_XCHACHAPOLY_NONCE_LEN],
                            const void *aad, size_t aad_len,
                            const void *plaintext, size_t plaintext_len,
                            unsigned char *out);
/* in_len includes the trailing 16 byte tag. */
int sliver_xchachapoly_open(const unsigned char key[SLIVER_CHACHAPOLY_KEY_LEN],
                            const unsigned char nonce[SLIVER_XCHACHAPOLY_NONCE_LEN],
                            const void *aad, size_t aad_len,
                            const void *ciphertext, size_t ciphertext_len,
                            unsigned char *out);

/* --- X25519 ------------------------------------------------------------- */
int sliver_x25519_keypair(unsigned char secret[SLIVER_X25519_LEN], unsigned char public_key[SLIVER_X25519_LEN]);
int sliver_x25519_shared(const unsigned char secret[SLIVER_X25519_LEN],
                         const unsigned char peer_public[SLIVER_X25519_LEN],
                         unsigned char shared[SLIVER_X25519_LEN]);

/* --- Ed25519 ------------------------------------------------------------ */
/* Sliver derives the signing key from a 32 byte seed (SHA256 of the age
 * private key string), so the API is seed based. */
int sliver_ed25519_public_from_seed(const unsigned char seed[32], unsigned char public_key[SLIVER_ED25519_PK_LEN]);
int sliver_ed25519_sign(const unsigned char seed[32], const void *msg, size_t len,
                        unsigned char sig[SLIVER_ED25519_SIG_LEN]);
int sliver_ed25519_verify(const unsigned char public_key[SLIVER_ED25519_PK_LEN],
                          const void *msg, size_t len,
                          const unsigned char sig[SLIVER_ED25519_SIG_LEN]);

/* --- minisign (raw 74 byte signatures) ---------------------------------- */
/* pubkey_text is the two line minisign public key file injected at build time
 * ("untrusted comment: ...\n<base64>"). */
int sliver_minisign_keyid(const unsigned char public_key[32], uint64_t *key_id);
int sliver_minisign_raw_verify(const char *pubkey_text,
                               const unsigned char raw_sig[SLIVER_MINISIGN_RAW_SIG_LEN],
                               const void *msg, size_t msg_len);

/* --- age (Sliver flavour, X25519 recipient) ----------------------------- */
/* The Sliver protocol trims the 32 byte "age-encryption.org/v1\n-> X25519 "
 * prefix from the ciphertext and re-adds it on decrypt; these helpers do the
 * same so the wire format matches the Go implementation byte for byte. */
/* recipient_public_key is the bech32 "age1..." string. */
int sliver_age_encrypt(const char *recipient_public_key,
                       const void *plaintext, size_t plaintext_len,
                       unsigned char **out, size_t *out_len);
/* identity is the bech32 "AGE-SECRET-KEY-1..." string. Caller frees *out. */
int sliver_age_decrypt(const char *identity,
                       const void *ciphertext, size_t ciphertext_len,
                       unsigned char **out, size_t *out_len);

/* --- gzip (CipherContext payload) -------------------------------------- */
/* Sliver gzips before encrypting and after decrypting. compress emits a valid
 * gzip stream with stored blocks; decompress handles the full DEFLATE set.
 * Caller frees *out. */
int sliver_gzip_compress(const void *data, size_t len, unsigned char **out,
                         size_t *out_len);
int sliver_gzip_decompress(const void *data, size_t len, unsigned char **out,
                           size_t *out_len, size_t max_out);

/* --- CipherContext frame (Sliver HTTP C2 payload) ---------------------- */
/* Encrypt = 12 random nonce || ChaCha20-Poly1305(gzip(plaintext)).
 * Decrypt reverses it. Caller frees *out. */
int sliver_cipher_encrypt(const unsigned char key[SLIVER_CHACHAPOLY_KEY_LEN],
                          const void *plaintext, size_t plaintext_len,
                          unsigned char **out, size_t *out_len);
int sliver_cipher_decrypt(const unsigned char key[SLIVER_CHACHAPOLY_KEY_LEN],
                          const void *ciphertext, size_t ciphertext_len,
                          unsigned char **out, size_t *out_len);
/* cryptography.deriveKeyFrom(): SHA256 over the source material. */
int sliver_cipher_derive_key(const void *data, size_t len,
                             unsigned char out[SLIVER_CHACHAPOLY_KEY_LEN]);

/* --- age key exchange (HTTP C2 session init) ---------------------------- */
/* Builds AgeKeyExToServer(): SHA256(peer.public) || age_encrypt(server.public,
 * HMAC-SHA256(SHA256(peer.private), plaintext) || plaintext). Caller frees *out. */
int sliver_age_keyex_to_server(const char *server_age_public, const char *peer_public,
                               const char *peer_private, const void *plaintext,
                               size_t plaintext_len, unsigned char **out,
                               size_t *out_len);
/* Same, taking the three keys from the injected configuration. */
int sliver_age_keyex_to_server_config(const void *plaintext, size_t plaintext_len,
                                      unsigned char **out, size_t *out_len);
/* Derives the bech32 age1... recipient for an AGE-SECRET-KEY-1... identity. */
int sliver_age_peer_public(const char *identity, char *out, size_t out_cap);

/* --- encoders (HTTP C2) ------------------------------------------------ */
int sliver_encoder_from_nonce(unsigned long long nonce, sliver_encoder_kind_t *out,
                              unsigned long long *id_out);
int sliver_encoder_pick_nonce(sliver_encoder_kind_t kind, unsigned long long *nonce);
int sliver_encoder_encode(sliver_encoder_kind_t kind, const void *data, size_t len,
                          unsigned char **out, size_t *out_len);
int sliver_encoder_decode(sliver_encoder_kind_t kind, const void *data, size_t len,
                          unsigned char **out, size_t *out_len);
const char *sliver_encoder_kind_name(sliver_encoder_kind_t kind);

/* --- bech32 (age key strings, not bech32m) ------------------------------ */
/* Decodes an arbitrary length bech32 payload (checksum verified).
 * Returns 0 on success; out_len is in/out (capacity in, length out). */
int sliver_bech32_decode(const char *str, uint8_t *out, size_t *out_len);
int sliver_bech32_encode(const char *hrp, const uint8_t *data, size_t data_len,
                         char *out, size_t out_cap);

/* --- misc --------------------------------------------------------------- */
void sliver_secure_zero(void *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_CRYPTO_H */
