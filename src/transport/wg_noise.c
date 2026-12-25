/* src/transport/wg_noise.c - WireGuard Noise_IK initiator (stage B).
 *
 * Mirrors vendor/golang.zx2c4.com/wireguard/device/noise-protocol.go:
 *   InitialChainKey = BLAKE2s(NoiseConstruction)
 *   InitialHash     = BLAKE2s(InitialChainKey || WGIdentifier)
 *   KDF1/2/3        = HMAC-BLAKE2s (HKDF-expand with counters 1..3)
 *   mixHash         = BLAKE2s(hash || data)
 * The handshake message layout follows noise-types.go / noise-protocol.go marshal():
 *   initiation (148): type u32 | sender u32 | ephemeral 32 | encrypted static 48 |
 *                     encrypted timestamp 28 | mac1 16 | mac2 16
 *   response   (92):  type u32 | sender u32 | receiver u32 | ephemeral 32 |
 *                     encrypted empty 16 | mac1 16 | mac2 16
 *   transport:        type u32 | receiver u32 | counter u64 | ChaCha20-Poly1305(padded)
 */
#if !defined(_WIN32) && (!defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L)
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L /* clock_gettime / CLOCK_REALTIME */
#endif

#include "sliver/wg_noise.h"

#include <string.h>

#include "sliver/blake2s.h"
#include "sliver/crypto.h"
#include "sliver/platform.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif

static const char wg_noise_construction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char wg_noise_identifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const char wg_label_mac1[] = "mac1----";
static const char wg_label_cookie[] = "cookie--";
#define WG_COOKIE_FRESH_MS 120000

/* Maximum transport plaintext we are willing to pad/seal in one call. TCP MSS is ~1400. */
#define WG_SEAL_MAX 4096

static void put_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_u32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u64_le(uint8_t *p, uint64_t v) {
  int i;
  for (i = 0; i < 8; ++i) {
    p[i] = (uint8_t)(v >> (8 * i));
  }
}

static uint64_t get_u64_le(const uint8_t *p) {
  uint64_t v = 0;
  int i;
  for (i = 0; i < 8; ++i) {
    v |= (uint64_t)p[i] << (8 * i);
  }
  return v;
}

static void put_u64_be(uint8_t *p, uint64_t v) {
  int i;
  for (i = 0; i < 8; ++i) {
    p[i] = (uint8_t)(v >> (8 * (7 - i)));
  }
}

static void put_u32_be(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void wg_clamp(uint8_t k[SLIVER_WG_KEY_LEN]) {
  k[0] &= 248;
  k[31] = (uint8_t)((k[31] & 127) | 64);
}

void sliver_wg_x25519_pub(const uint8_t priv[SLIVER_WG_KEY_LEN], uint8_t pub[SLIVER_WG_KEY_LEN]) {
  uint8_t base[SLIVER_WG_KEY_LEN];
  uint8_t clamped[SLIVER_WG_KEY_LEN];
  memset(base, 0, sizeof(base));
  base[0] = 9;
  memcpy(clamped, priv, sizeof(clamped));
  wg_clamp(clamped);
  (void)sliver_x25519_shared(clamped, base, pub);
}

static int wg_dh(const uint8_t priv[SLIVER_WG_KEY_LEN], const uint8_t pub[SLIVER_WG_KEY_LEN],
                 uint8_t out[SLIVER_WG_KEY_LEN]) {
  uint8_t clamped[SLIVER_WG_KEY_LEN];
  uint8_t acc = 0;
  int i;
  memcpy(clamped, priv, sizeof(clamped));
  wg_clamp(clamped);
  if (sliver_x25519_shared(clamped, pub, out) != 0) {
    return -1;
  }
  for (i = 0; i < SLIVER_WG_KEY_LEN; ++i) {
    acc = (uint8_t)(acc | out[i]);
  }
  return acc == 0 ? -1 : 0;
}

/* HMAC-BLAKE2s with a 32-byte key (Go: hmac.New(blake2s.New256(nil), key) - block size 64). */
static int wg_hmac(const uint8_t key[SLIVER_WG_KEY_LEN], const uint8_t *data, size_t len,
                   uint8_t out[SLIVER_WG_KEY_LEN]) {
  uint8_t kblock[64];
  uint8_t buf[64 + 48];
  uint8_t inner[SLIVER_WG_KEY_LEN];
  int i;

  if (len > 48) {
    return -1;
  }
  memset(kblock, 0, sizeof(kblock));
  memcpy(kblock, key, SLIVER_WG_KEY_LEN);
  for (i = 0; i < 64; ++i) {
    buf[i] = (uint8_t)(kblock[i] ^ 0x36);
  }
  if (len > 0 && data != NULL) {
    memcpy(buf + 64, data, len);
  }
  if (sliver_blake2s(inner, sizeof(inner), NULL, 0, buf, 64 + len) != 0) {
    return -1;
  }
  for (i = 0; i < 64; ++i) {
    buf[i] = (uint8_t)(kblock[i] ^ 0x5c);
  }
  memcpy(buf + 64, inner, sizeof(inner));
  return sliver_blake2s(out, SLIVER_WG_KEY_LEN, NULL, 0, buf, 64 + SLIVER_WG_KEY_LEN);
}

static int wg_kdf1(uint8_t out[SLIVER_WG_KEY_LEN], const uint8_t key[SLIVER_WG_KEY_LEN],
                   const uint8_t *input, size_t ilen) {
  uint8_t prk[SLIVER_WG_KEY_LEN];
  uint8_t one = 1;
  if (wg_hmac(key, input, ilen, prk) != 0) {
    return -1;
  }
  return wg_hmac(prk, &one, 1, out);
}

static int wg_kdf2(uint8_t out1[SLIVER_WG_KEY_LEN], uint8_t out2[SLIVER_WG_KEY_LEN],
                   const uint8_t key[SLIVER_WG_KEY_LEN], const uint8_t *input, size_t ilen) {
  uint8_t prk[SLIVER_WG_KEY_LEN];
  uint8_t t0[SLIVER_WG_KEY_LEN];
  uint8_t buf[33];
  uint8_t two = 2;
  if (wg_hmac(key, input, ilen, prk) != 0) {
    return -1;
  }
  if (wg_hmac(prk, (const uint8_t *)"\x01", 1, t0) != 0) {
    return -1;
  }
  memcpy(buf, t0, SLIVER_WG_KEY_LEN);
  buf[SLIVER_WG_KEY_LEN] = two;
  if (wg_hmac(prk, buf, sizeof(buf), out2) != 0) {
    return -1;
  }
  memcpy(out1, t0, SLIVER_WG_KEY_LEN);
  return 0;
}

static int wg_kdf3(uint8_t out1[SLIVER_WG_KEY_LEN], uint8_t out2[SLIVER_WG_KEY_LEN],
                   uint8_t out3[SLIVER_WG_KEY_LEN], const uint8_t key[SLIVER_WG_KEY_LEN],
                   const uint8_t *input, size_t ilen) {
  uint8_t prk[SLIVER_WG_KEY_LEN];
  uint8_t t0[SLIVER_WG_KEY_LEN];
  uint8_t t1[SLIVER_WG_KEY_LEN];
  uint8_t t2[SLIVER_WG_KEY_LEN];
  uint8_t buf[33];
  if (wg_hmac(key, input, ilen, prk) != 0) {
    return -1;
  }
  if (wg_hmac(prk, (const uint8_t *)"\x01", 1, t0) != 0) {
    return -1;
  }
  memcpy(buf, t0, SLIVER_WG_KEY_LEN);
  buf[SLIVER_WG_KEY_LEN] = 2;
  if (wg_hmac(prk, buf, sizeof(buf), t1) != 0) {
    return -1;
  }
  memcpy(buf, t1, SLIVER_WG_KEY_LEN);
  buf[SLIVER_WG_KEY_LEN] = 3;
  if (wg_hmac(prk, buf, sizeof(buf), t2) != 0) {
    return -1;
  }
  memcpy(out1, t0, SLIVER_WG_KEY_LEN);
  memcpy(out2, t1, SLIVER_WG_KEY_LEN);
  memcpy(out3, t2, SLIVER_WG_KEY_LEN);
  return 0;
}

static int wg_mix_hash(uint8_t h[SLIVER_WG_KEY_LEN], const uint8_t *data, size_t len) {
  uint8_t in[32 + 48];
  if (len > 48) {
    return -1;
  }
  memcpy(in, h, SLIVER_WG_KEY_LEN);
  if (len > 0) {
    memcpy(in + SLIVER_WG_KEY_LEN, data, len);
  }
  return sliver_blake2s(h, SLIVER_WG_KEY_LEN, NULL, 0, in, SLIVER_WG_KEY_LEN + len);
}

static int wg_mix_key(uint8_t chain[SLIVER_WG_KEY_LEN], const uint8_t *data, size_t len) {
  uint8_t out[SLIVER_WG_KEY_LEN];
  if (wg_kdf1(out, chain, data, len) != 0) {
    return -1;
  }
  memcpy(chain, out, SLIVER_WG_KEY_LEN);
  return 0;
}

void sliver_wg_initial_state(uint8_t chain_key[SLIVER_WG_KEY_LEN],
                             uint8_t hash[SLIVER_WG_KEY_LEN]) {
  uint8_t in[32 + sizeof(wg_noise_identifier) - 1];
  (void)sliver_blake2s(chain_key, SLIVER_WG_KEY_LEN, NULL, 0, wg_noise_construction,
                       sizeof(wg_noise_construction) - 1);
  memcpy(in, chain_key, SLIVER_WG_KEY_LEN);
  memcpy(in + SLIVER_WG_KEY_LEN, wg_noise_identifier, sizeof(wg_noise_identifier) - 1);
  (void)sliver_blake2s(hash, SLIVER_WG_KEY_LEN, NULL, 0, in, sizeof(in));
}

static void wg_mac1(const uint8_t peer_static_pub[SLIVER_WG_KEY_LEN], const uint8_t *msg,
                    size_t len, uint8_t out[16]) {
  uint8_t key[SLIVER_WG_KEY_LEN];
  uint8_t in[8 + SLIVER_WG_KEY_LEN];
  memcpy(in, wg_label_mac1, 8);
  memcpy(in + 8, peer_static_pub, SLIVER_WG_KEY_LEN);
  (void)sliver_blake2s(key, SLIVER_WG_KEY_LEN, NULL, 0, in, sizeof(in));
  (void)sliver_blake2s(out, 16, key, SLIVER_WG_KEY_LEN, msg, len);
}

/* Cookie key: BLAKE2s("cookie--" || peer static public key). */
static void wg_cookie_key(const uint8_t peer_static_pub[SLIVER_WG_KEY_LEN],
                          uint8_t key[SLIVER_WG_KEY_LEN]) {
  uint8_t in[8 + SLIVER_WG_KEY_LEN];
  memcpy(in, wg_label_cookie, 8);
  memcpy(in + 8, peer_static_pub, SLIVER_WG_KEY_LEN);
  (void)sliver_blake2s(key, SLIVER_WG_KEY_LEN, NULL, 0, in, sizeof(in));
}

/* MAC2 = keyed BLAKE2s-128 with the fresh cookie over msg[0 .. len-16) (MAC1 included). */
static void wg_mac2(const uint8_t cookie[16], const uint8_t *msg, size_t len, uint8_t out[16]) {
  (void)sliver_blake2s(out, 16, cookie, 16, msg, len);
}

void sliver_wg_set_cookie(sliver_wg_session_t *s, const uint8_t cookie[16]) {
  if (s == NULL || cookie == NULL) {
    return;
  }
  memcpy(s->cookie, cookie, 16);
  s->cookie_set_ms = (int64_t)sliver_now_ms();
}

int sliver_wg_consume_cookie_reply(sliver_wg_session_t *s, const uint8_t *msg, size_t len) {
  uint8_t key[SLIVER_WG_KEY_LEN];
  uint8_t nonce[24];
  uint8_t cookie[16];
  if (s == NULL || msg == NULL || len != SLIVER_WG_COOKIE_REPLY_SIZE) {
    return -1;
  }
  if (get_u32_le(msg) != SLIVER_WG_MSG_COOKIE_REPLY) {
    return -1;
  }
  if (get_u32_le(msg + 4) != s->local_index || !s->has_last_mac1) {
    return -1;
  }
  wg_cookie_key(s->remote_static_pub, key);
  memcpy(nonce, msg + 8, sizeof(nonce));
  /* ciphertext = 16-byte cookie + 16-byte tag; AAD = last MAC1. */
  if (sliver_xchachapoly_open(key, nonce, s->last_mac1, 16, msg + 32, 32, cookie) != 0) {
    return -1;
  }
  memcpy(s->cookie, cookie, 16);
  s->cookie_set_ms = (int64_t)sliver_now_ms();
  return 0;
}

/* --- replay window ------------------------------------------------------- */

void sliver_wg_replay_reset(sliver_wg_session_t *s) {
  if (s == NULL) {
    return;
  }
  s->recv_max = 0;
  s->recv_max_valid = 0;
  memset(s->recv_bitmap, 0, sizeof(s->recv_bitmap));
}

int sliver_wg_replay_ok(const sliver_wg_session_t *s, uint64_t counter) {
  uint64_t diff;
  if (s == NULL) {
    return 0;
  }
  if (!s->recv_max_valid || counter > s->recv_max) {
    return 1;
  }
  diff = s->recv_max - counter;
  if (diff >= 2048u) {
    return 0;
  }
  return ((s->recv_bitmap[diff >> 6] >> (diff & 63)) & 1u) == 0 ? 1 : 0;
}

void sliver_wg_replay_mark(sliver_wg_session_t *s, uint64_t counter) {
  uint64_t diff;
  int i;
  if (s == NULL) {
    return;
  }
  if (!s->recv_max_valid) {
    memset(s->recv_bitmap, 0, sizeof(s->recv_bitmap));
    s->recv_max = counter;
    s->recv_max_valid = 1;
    s->recv_bitmap[0] = 1;
    return;
  }
  if (counter > s->recv_max) {
    uint32_t shift = (uint32_t)(counter - s->recv_max);
    if (shift >= 2048u) {
      memset(s->recv_bitmap, 0, sizeof(s->recv_bitmap));
      s->recv_bitmap[0] = 1;
    } else {
      uint32_t ws = shift / 64u;
      uint32_t bs = shift % 64u;
      for (i = 31; i >= 0; --i) {
        uint64_t v = 0;
        if (i - (int)ws >= 0) {
          v = s->recv_bitmap[i - (int)ws] << bs;
          if (bs != 0 && i - (int)ws - 1 >= 0) {
            v |= s->recv_bitmap[i - (int)ws - 1] >> (64u - bs);
          }
        } else if (bs != 0 && i - (int)ws - 1 >= 0) {
          v = s->recv_bitmap[i - (int)ws - 1] >> (64u - bs);
        }
        s->recv_bitmap[i] = v;
      }
      s->recv_bitmap[0] |= 1;
    }
    s->recv_max = counter;
    return;
  }
  diff = s->recv_max - counter;
  if (diff < 2048u) {
    s->recv_bitmap[diff >> 6] |= 1u << (diff & 63);
  }
}

int sliver_wg_session_init(sliver_wg_session_t *s, const uint8_t local_priv[SLIVER_WG_KEY_LEN],
                           const uint8_t remote_pub[SLIVER_WG_KEY_LEN]) {
  if (s == NULL || local_priv == NULL || remote_pub == NULL) {
    return -1;
  }
  memset(s, 0, sizeof(*s));
  memcpy(s->local_static_priv, local_priv, SLIVER_WG_KEY_LEN);
  wg_clamp(s->local_static_priv);
  sliver_wg_x25519_pub(s->local_static_priv, s->local_static_pub);
  memcpy(s->remote_static_pub, remote_pub, SLIVER_WG_KEY_LEN);
  if (wg_dh(s->local_static_priv, remote_pub, s->static_static) != 0) {
    return -1;
  }
  sliver_wg_initial_state(s->chain_key, s->hash);
  s->state = 0;
  s->keys_ready = 0;
  return 0;
}

int sliver_wg_handshake_initiate_det(sliver_wg_session_t *s, const uint8_t eph_priv[SLIVER_WG_KEY_LEN],
                                     const uint8_t timestamp[12], uint32_t sender_index,
                                     uint8_t msg[SLIVER_WG_INIT_MSG_SIZE]) {
  uint8_t hash[SLIVER_WG_KEY_LEN];
  uint8_t chain[SLIVER_WG_KEY_LEN];
  uint8_t eph[SLIVER_WG_KEY_LEN];
  uint8_t eph_pub[SLIVER_WG_KEY_LEN];
  uint8_t ss[SLIVER_WG_KEY_LEN];
  uint8_t key[SLIVER_WG_KEY_LEN];
  uint8_t enc_static[48];
  uint8_t enc_ts[28];
  uint8_t nonce[12];

  if (s == NULL || eph_priv == NULL || timestamp == NULL || msg == NULL) {
    return -1;
  }
  memcpy(eph, eph_priv, SLIVER_WG_KEY_LEN);
  wg_clamp(eph);
  sliver_wg_x25519_pub(eph, eph_pub);
  sliver_wg_initial_state(chain, hash);

  memset(nonce, 0, sizeof(nonce));
  memset(msg, 0, SLIVER_WG_INIT_MSG_SIZE);
  put_u32_le(msg, SLIVER_WG_MSG_INITIATION);
  put_u32_le(msg + 4, sender_index);
  memcpy(msg + 8, eph_pub, 32);

  if (wg_mix_hash(hash, s->remote_static_pub, 32) != 0 || wg_mix_key(chain, eph_pub, 32) != 0 ||
      wg_mix_hash(hash, eph_pub, 32) != 0) {
    return -1;
  }
  if (wg_dh(eph, s->remote_static_pub, ss) != 0) {
    return -1;
  }
  if (wg_kdf2(chain, key, chain, ss, 32) != 0) {
    return -1;
  }
  if (sliver_chachapoly_seal(key, nonce, hash, 32, s->local_static_pub, 32, enc_static) != 0) {
    return -1;
  }
  memcpy(msg + 40, enc_static, sizeof(enc_static));
  if (wg_mix_hash(hash, enc_static, sizeof(enc_static)) != 0) {
    return -1;
  }
  if (wg_kdf2(chain, key, chain, s->static_static, 32) != 0) {
    return -1;
  }
  if (sliver_chachapoly_seal(key, nonce, hash, 32, timestamp, 12, enc_ts) != 0) {
    return -1;
  }
  memcpy(msg + 88, enc_ts, sizeof(enc_ts));
  if (wg_mix_hash(hash, enc_ts, sizeof(enc_ts)) != 0) {
    return -1;
  }
  wg_mac1(s->remote_static_pub, msg, 116, msg + 116);

  memcpy(s->local_ephemeral_priv, eph, 32);
  memcpy(s->local_ephemeral_pub, eph_pub, 32);
  memcpy(s->chain_key, chain, 32);
  memcpy(s->hash, hash, 32);
  s->local_index = sender_index;
  s->remote_index = 0;
  s->state = 1;
  s->keys_ready = 0;
  /* Remember MAC1 and add MAC2 when a fresh cookie is held (responder under load). */
  memcpy(s->last_mac1, msg + 116, 16);
  s->has_last_mac1 = 1;
  {
    int64_t now = (int64_t)sliver_now_ms();
    if (s->cookie_set_ms != 0 && now >= s->cookie_set_ms &&
        now - s->cookie_set_ms <= WG_COOKIE_FRESH_MS) {
      wg_mac2(s->cookie, msg, 132, msg + 132);
    } else {
      memset(msg + 132, 0, 16);
    }
  }
  return 0;
}

static void wg_tai64n_now(uint8_t ts[12]) {
  uint64_t sec;
  uint32_t ns;
#if defined(_WIN32)
  FILETIME ft;
  ULARGE_INTEGER li;
  uint64_t unix100;
  GetSystemTimeAsFileTime(&ft);
  li.LowPart = ft.dwLowDateTime;
  li.HighPart = ft.dwHighDateTime;
  unix100 = li.QuadPart - 116444736000000000ULL;
  sec = unix100 / 10000000ULL;
  ns = (uint32_t)((unix100 % 10000000ULL) * 100ULL);
#else
  struct timespec tv;
  if (clock_gettime(CLOCK_REALTIME, &tv) != 0) {
    memset(ts, 0, 12);
    put_u64_be(ts, 0x4000000000000000ULL);
    return;
  }
  sec = (uint64_t)tv.tv_sec;
  ns = (uint32_t)tv.tv_nsec;
#endif
  put_u64_be(ts, 0x4000000000000000ULL + sec);
  put_u32_be(ts + 8, ns);
}

int sliver_wg_handshake_initiate(sliver_wg_session_t *s, uint32_t sender_index,
                                 uint8_t msg[SLIVER_WG_INIT_MSG_SIZE]) {
  uint8_t eph_priv[SLIVER_WG_KEY_LEN];
  uint8_t ts[12];
  if (s == NULL || msg == NULL) {
    return -1;
  }
  if (sliver_random_bytes(eph_priv, sizeof(eph_priv)) != 0) {
    return -1;
  }
  wg_tai64n_now(ts);
  return sliver_wg_handshake_initiate_det(s, eph_priv, ts, sender_index, msg);
}

int sliver_wg_handshake_consume_response(sliver_wg_session_t *s, const uint8_t *msg, size_t len) {
  uint8_t hash[SLIVER_WG_KEY_LEN];
  uint8_t chain[SLIVER_WG_KEY_LEN];
  uint8_t eph[SLIVER_WG_KEY_LEN];
  uint8_t ss[SLIVER_WG_KEY_LEN];
  uint8_t key[SLIVER_WG_KEY_LEN];
  uint8_t tau[SLIVER_WG_KEY_LEN];
  uint8_t psk[SLIVER_WG_KEY_LEN];
  uint8_t nonce[12];
  uint8_t empty_plain[16];
  uint32_t sender;
  uint32_t receiver;

  if (s == NULL || msg == NULL || len != SLIVER_WG_RESP_MSG_SIZE) {
    return -1;
  }
  if (s->state != 1) {
    return -1;
  }
  if (get_u32_le(msg) != SLIVER_WG_MSG_RESPONSE) {
    return -1;
  }
  sender = get_u32_le(msg + 4);
  receiver = get_u32_le(msg + 8);
  if (receiver != s->local_index) {
    return -1;
  }
  memcpy(chain, s->chain_key, sizeof(chain));
  memcpy(hash, s->hash, sizeof(hash));
  memcpy(eph, msg + 12, 32);

  if (wg_mix_hash(hash, eph, 32) != 0 || wg_mix_key(chain, eph, 32) != 0) {
    return -1;
  }
  if (wg_dh(s->local_ephemeral_priv, eph, ss) != 0) {
    return -1;
  }
  if (wg_mix_key(chain, ss, 32) != 0) {
    return -1;
  }
  if (wg_dh(s->local_static_priv, eph, ss) != 0) {
    return -1;
  }
  if (wg_mix_key(chain, ss, 32) != 0) {
    return -1;
  }
  memset(psk, 0, sizeof(psk));
  if (wg_kdf3(chain, tau, key, chain, psk, sizeof(psk)) != 0) {
    return -1;
  }
  if (wg_mix_hash(hash, tau, 32) != 0) {
    return -1;
  }
  memset(nonce, 0, sizeof(nonce));
  if (sliver_chachapoly_open(key, nonce, hash, 32, msg + 44, 16, empty_plain) != 0) {
    return -1;
  }
  if (wg_mix_hash(hash, msg + 44, 16) != 0) {
    return -1;
  }

  memcpy(s->chain_key, chain, 32);
  memcpy(s->hash, hash, 32);
  memcpy(s->remote_ephemeral_pub, eph, 32);
  s->remote_index = sender;
  s->state = 2;
  if (wg_kdf2(s->send_key, s->recv_key, chain, NULL, 0) != 0) {
    return -1;
  }
  s->send_counter = 0;
  s->recv_counter = 0;
  sliver_wg_replay_reset(s);
  s->keys_ready = 1;
  return 0;
}

int sliver_wg_transport_seal(sliver_wg_session_t *s, const uint8_t *plain, size_t len,
                             uint8_t *out, size_t out_cap, size_t *out_len) {
  size_t padded = (len + 15u) & ~(size_t)15u;
  size_t total = SLIVER_WG_TRANSPORT_HEADER + padded + 16u;
  uint8_t nonce[12];
  uint8_t tmp[WG_SEAL_MAX];

  if (s == NULL || out == NULL || out_len == NULL || !s->keys_ready) {
    return -1;
  }
  if (len > 0 && plain == NULL) {
    return -1;
  }
  if (padded > sizeof(tmp) || out_cap < total) {
    return -1;
  }
  put_u32_le(out, SLIVER_WG_MSG_TRANSPORT);
  put_u32_le(out + 4, s->remote_index);
  put_u64_le(out + 8, s->send_counter);
  memset(tmp, 0, padded);
  if (len > 0) {
    memcpy(tmp, plain, len);
  }
  memset(nonce, 0, 4);
  put_u64_le(nonce + 4, s->send_counter);
  if (sliver_chachapoly_seal(s->send_key, nonce, NULL, 0, tmp, padded,
                             out + SLIVER_WG_TRANSPORT_HEADER) != 0) {
    return -1;
  }
  *out_len = total;
  s->send_counter++;
  return 0;
}

int sliver_wg_transport_open(sliver_wg_session_t *s, const uint8_t *pkt, size_t len,
                             uint8_t *plain, size_t plain_cap, size_t *plain_len) {
  uint64_t counter;
  size_t plen;
  uint8_t nonce[12];

  if (s == NULL || pkt == NULL || plain_len == NULL || !s->keys_ready) {
    return -1;
  }
  if (len < SLIVER_WG_TRANSPORT_HEADER + 16u) {
    return -1;
  }
  if (get_u32_le(pkt) != SLIVER_WG_MSG_TRANSPORT) {
    return -1;
  }
  if (get_u32_le(pkt + 4) != s->local_index) {
    return -1;
  }
  counter = get_u64_le(pkt + 8);
  if (!sliver_wg_replay_ok(s, counter)) {
    return -1; /* replayed or older than the 2048-packet window */
  }
  plen = len - SLIVER_WG_TRANSPORT_HEADER - 16u;
  if (plen > plain_cap || (plen > 0 && plain == NULL)) {
    return -1;
  }
  memset(nonce, 0, 4);
  put_u64_le(nonce + 4, counter);
  if (sliver_chachapoly_open(s->recv_key, nonce, NULL, 0, pkt + SLIVER_WG_TRANSPORT_HEADER,
                             plen + 16u, plain) != 0) {
    return -1;
  }
  sliver_wg_replay_mark(s, counter);
  *plain_len = plen;
  s->recv_counter = counter + 1;
  return 0;
}
