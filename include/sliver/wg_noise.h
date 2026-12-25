/* sliver/wg_noise.h - WireGuard Noise_IK initiator (stage B of the wg:// transport).
 *
 * Mirrors the initiator half of golang.zx2c4.com/wireguard/device/noise-protocol.go:
 *   - sliver_wg_session_init: clamp the local static key, derive its public key, precompute
 *     DH(static, remote static).
 *   - sliver_wg_handshake_initiate: build the 148-byte handshake initiation (type 1):
 *     Noise_IK message 1 (ephemeral, encrypted static, encrypted TAI64N timestamp),
 *     BLAKE2s transcript hash, HMAC-BLAKE2s KDF, keyed-BLAKE2s MAC1 against the responder key.
 *   - sliver_wg_handshake_consume_response: consume the 92-byte handshake response (type 2),
 *     verify the empty AEAD block, derive transport keys send_key/recv_key (initiator:
 *     KDF2(chain_key, nil)).
 *   - sliver_wg_transport_seal/open: type 4 transport packets (16-byte header with receiver
 *     index + counter, ChaCha20-Poly1305 with the 12-byte nonce = 0||counter LE, padding to a
 *     16-byte multiple as wireguard-go does).
 *
 * The 16-byte MAC1 check on incoming handshake responses is not done (wireguard-go's
 * ConsumeMessageResponse does not check it either).
 * W3: MAC2 is computed from a fresh cookie (sliver_wg_consume_cookie_reply handles the type 3
 * cookie reply) and sliver_wg_transport_open enforces a 2048-packet replay window.
 */
#ifndef SLIVER_WG_NOISE_H
#define SLIVER_WG_NOISE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SLIVER_WG_KEY_LEN 32
#define SLIVER_WG_INIT_MSG_SIZE 148
#define SLIVER_WG_RESP_MSG_SIZE 92
#define SLIVER_WG_TRANSPORT_HEADER 16
#define SLIVER_WG_MSG_INITIATION 1u
#define SLIVER_WG_MSG_RESPONSE 2u
#define SLIVER_WG_MSG_TRANSPORT 4u
#define SLIVER_WG_MSG_COOKIE_REPLY 3u
#define SLIVER_WG_COOKIE_REPLY_SIZE 64u

typedef struct sliver_wg_session {
  uint8_t local_static_priv[SLIVER_WG_KEY_LEN];
  uint8_t local_static_pub[SLIVER_WG_KEY_LEN];
  uint8_t remote_static_pub[SLIVER_WG_KEY_LEN];
  uint8_t static_static[SLIVER_WG_KEY_LEN];
  uint8_t chain_key[SLIVER_WG_KEY_LEN];
  uint8_t hash[SLIVER_WG_KEY_LEN];
  uint8_t local_ephemeral_priv[SLIVER_WG_KEY_LEN];
  uint8_t local_ephemeral_pub[SLIVER_WG_KEY_LEN];
  uint8_t remote_ephemeral_pub[SLIVER_WG_KEY_LEN];
  uint32_t local_index;
  uint32_t remote_index;
  int state; /* 0 = fresh, 1 = initiation created, 2 = response consumed */
  uint8_t send_key[SLIVER_WG_KEY_LEN];
  uint8_t recv_key[SLIVER_WG_KEY_LEN];
  uint64_t send_counter;
  uint64_t recv_counter;
  int keys_ready;
  /* --- replay window (P-C2): recv_max is the highest authenticated counter; bit i of
   * recv_bitmap records recv_max - i (i < 2048). Out-of-order packets inside the window
   * are accepted once; duplicates and anything older than the window are dropped. */
  uint64_t recv_max;
  uint64_t recv_bitmap[32];
  int recv_max_valid;
  /* --- cookie / MAC2 (P-C1, initiator side): last_mac1 is the MAC1 of the most recent
   * initiation; a cookie reply (type 3) is decrypted with XChaCha20-Poly1305 keyed by
   * BLAKE2s("cookie--" || remote_static_pub) and bound to that MAC1 as AAD. A fresh
   * cookie (< 120 s) makes the next initiation carry MAC2 = BLAKE2s-128(key=cookie). */
  uint8_t last_mac1[16];
  int has_last_mac1;
  uint8_t cookie[16];
  int64_t cookie_set_ms;
} sliver_wg_session_t;

/* Clamp the private key (RFC 7748) and derive its X25519 public key. */
void sliver_wg_x25519_pub(const uint8_t priv[SLIVER_WG_KEY_LEN],
                          uint8_t pub[SLIVER_WG_KEY_LEN]);

/* InitialChainKey = BLAKE2s("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"),
 * InitialHash = BLAKE2s(InitialChainKey || "WireGuard v1 zx2c4 Jason@zx2c4.com"). */
void sliver_wg_initial_state(uint8_t chain_key[SLIVER_WG_KEY_LEN],
                             uint8_t hash[SLIVER_WG_KEY_LEN]);

/* Prepares a session: clamps/privatises the local static key, derives its public key and
 * precomputes DH(local static, remote static). Returns 0, or -1 on bad arguments / a zero
 * X25519 shared secret. */
int sliver_wg_session_init(sliver_wg_session_t *s, const uint8_t local_priv[SLIVER_WG_KEY_LEN],
                           const uint8_t remote_pub[SLIVER_WG_KEY_LEN]);

/* Builds the handshake initiation with a fresh ephemeral key and the current UTC time
 * (TAI64N). Returns 0 or -1. */
int sliver_wg_handshake_initiate(sliver_wg_session_t *s, uint32_t sender_index,
                                 uint8_t msg[SLIVER_WG_INIT_MSG_SIZE]);

/* Deterministic variant (fixed ephemeral private key + 12-byte TAI64N timestamp) used by the
 * test vectors and retries; same wire format. */
int sliver_wg_handshake_initiate_det(sliver_wg_session_t *s, const uint8_t eph_priv[SLIVER_WG_KEY_LEN],
                                     const uint8_t timestamp[12], uint32_t sender_index,
                                     uint8_t msg[SLIVER_WG_INIT_MSG_SIZE]);

/* Consumes a 92-byte handshake response (type 2), authenticates the empty block and derives
 * send_key/recv_key. On failure the session is left in the "initiation created" state.
 * Returns 0 on success, -1 otherwise. */
int sliver_wg_handshake_consume_response(sliver_wg_session_t *s, const uint8_t *msg, size_t len);

/* Encrypts `len` bytes as a type 4 transport message. The plaintext is zero-padded to a
 * 16-byte multiple and sealed; out_len = 16 + padded_len + 16. Returns 0 or -1 (no keys /
 * buffer too small). */
int sliver_wg_transport_seal(sliver_wg_session_t *s, const uint8_t *plain, size_t len,
                             uint8_t *out, size_t out_cap, size_t *out_len);

/* Decrypts a type 4 transport message. *plain_len is the padded plaintext length; the caller
 * parses the inner IP total-length field. Returns 0 or -1 (bad type/index/tag, or a replayed
 * / too-old counter). A successfully opened packet is recorded in the replay window. */
int sliver_wg_transport_open(sliver_wg_session_t *s, const uint8_t *pkt, size_t len,
                             uint8_t *plain, size_t plain_cap, size_t *plain_len);

/* Resets the replay window (call when a new recv keypair is installed). */
void sliver_wg_replay_reset(sliver_wg_session_t *s);

/* Marks an authenticated counter in the replay window (exposed for tests). */
void sliver_wg_replay_mark(sliver_wg_session_t *s, uint64_t counter);
/* Returns 1 when the counter is acceptable (new or not seen), 0 when replayed / too old. */
int sliver_wg_replay_ok(const sliver_wg_session_t *s, uint64_t counter);

/* Sets the cookie for the next initiation's MAC2 and marks it fresh now (tests, or an
 * externally obtained cookie). Normally sliver_wg_consume_cookie_reply does this. */
void sliver_wg_set_cookie(sliver_wg_session_t *s, const uint8_t cookie[16]);

/* Consumes a 64-byte cookie reply (type 3): validates the receiver index, decrypts the
 * cookie with XChaCha20-Poly1305 (AAD = the last initiation's MAC1) and stores it for
 * MAC2. Returns 0 on success and leaves the session unchanged on failure. */
int sliver_wg_consume_cookie_reply(sliver_wg_session_t *s, const uint8_t *msg, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_WG_NOISE_H */
