/* src/transport/channel_wg.c - WireGuard C2 channel (STREAM) - seam only.
 *
 * The inside of a WireGuard tunnel is not new work: the Go implant runs the very
 * same pipeline the mTLS channel already implements here
 *
 *   "MUX/1" preface -> yamux -> signed frame (74B minisign + u32 len + envelope)
 *
 * so channel_mtls.c's framing half can be factored out and shared once the
 * device layer exists. What is genuinely missing is the WG side:
 *
 *   1. key exchange bootstrap: the implant dials *TCP* <serverTunIP>:<wgKeyExchange
 *      Port>, runs the WG key exchange and receives per-session private key,
 *      server public key and its tunnel IP (implant/sliver/transports/wireguard
 *      getSessKeys/doKeyExchange). The build already injects what the 0th step
 *      needs: SLIVER_SECRET_WG_IMPLANT_PRIV_KEY / WG_SERVER_PUB_KEY /
 *      WG_PEER_TUN_IP.
 *   2. Noise_IK handshake + transport keys (Curve25519 + ChaCha20Poly1305 +
 *      BLAKE2s), keepalives, and a UDP socket so the implant can speak L3.
 *   3. a minimal IP stack (or a TUN adapter) to carry the TCP stream that yamux
 *      runs on. mbedTLS already ships the primitives for 1/2 (X25519, ChaCha20,
 *      BLAKE2s), so no new dependency is required.
 *
 * None of that is in place yet, so the dial fails with a precise reason rather
 * than silently behaving like mTLS: a build that never checks in is worse than a
 * build that says why.
 */
#include "sliver/channel.h"

#include <stdio.h>
#include <string.h>

#include "sliver/log.h"

int sliver_channel_wg_dial(const char *c2_url, const char *host, uint16_t port,
                           const char *age_private_key,
                           const char *server_minisign_pubkey, sliver_channel_t **out,
                           char *err, size_t err_len) {
  (void)host;
  (void)port;
  (void)age_private_key;
  (void)server_minisign_pubkey;
  if (out != NULL) {
    *out = NULL;
  }
  LOG_WARN("wg: transport not implemented yet (noise handshake + ip stack)");
  if (err != NULL && err_len != 0) {
    (void)snprintf(err, err_len,
                   "wg: transport not implemented yet (%s) - see "
                   "docs/refactor/26-dns-wg-transport-plan.md",
                   c2_url != NULL ? c2_url : "wg://");
  }
  return -1;
}

/* ------------------------------------------------------------------------- */
/* Stage A: key-exchange response parser (Go doKeyExchange equivalent)       */
/* ------------------------------------------------------------------------- */

static int wg_is_hex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* Strict dotted-quad IPv4 (Go netip.ParseAddr(...).Is4()). */
static int wg_parse_ipv4(const char *s, size_t len) {
  size_t i = 0;
  int part = 0;
  while (i < len && part < 4) {
    size_t start = i;
    unsigned int v = 0;
    while (i < len && s[i] >= '0' && s[i] <= '9') {
      v = v * 10u + (unsigned int)(s[i] - '0');
      if (v > 255u) {
        return 0;
      }
      i++;
    }
    if (i == start) {
      return 0;
    }
    /* no leading zeros like "01" (Go netip rejects them) */
    if (i - start > 1 && s[start] == '0') {
      return 0;
    }
    part++;
    if (part < 4) {
      if (i >= len || s[i] != '.') {
        return 0;
      }
      i++;
    }
  }
  return (part == 4 && i == len) ? 1 : 0;
}

int sliver_wg_parse_key_exchange(const char *buf, size_t len, char *priv_hex, size_t priv_cap,
                                 char *pub_hex, size_t pub_cap, char *tun_ip, size_t ip_cap,
                                 char *err, size_t err_cap) {
  const char *bar1;
  const char *bar2;
  const char *bar3;
  size_t keylen;
  size_t iplen;
  size_t i;

  if (err != NULL && err_cap > 0) {
    err[0] = 0;
  }
  if (buf == NULL) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "empty WireGuard key exchange response");
    }
    return -1;
  }
  if (len > 256) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "WireGuard key exchange response exceeds maximum length");
    }
    return -1;
  }
  bar1 = memchr(buf, '|', len);
  bar2 = bar1 != NULL ? memchr(bar1 + 1, '|', len - (size_t)(bar1 + 1 - buf)) : NULL;
  if (bar1 == NULL || bar2 == NULL) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "invalid WireGuard key exchange response: got %d fields",
                     bar1 == NULL ? 1 : 2);
    }
    return -1;
  }
  bar3 = memchr(bar2 + 1, '|', len - (size_t)(bar2 + 1 - buf));
  if (bar3 != NULL) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "invalid WireGuard key exchange response: got 4 fields");
    }
    return -1;
  }
  keylen = (size_t)(bar1 - buf);
  if (keylen != 64 || (size_t)(bar2 - bar1 - 1) != 64) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "invalid WireGuard key exchange key length");
    }
    return -1;
  }
  for (i = 0; i < 64; ++i) {
    if (!wg_is_hex(buf[i])) {
      if (err != NULL && err_cap > 0) {
        (void)snprintf(err, err_cap, "invalid WireGuard key exchange key 1 encoding");
      }
      return -1;
    }
  }
  for (i = 0; i < 64; ++i) {
    if (!wg_is_hex(bar1[i + 1])) {
      if (err != NULL && err_cap > 0) {
        (void)snprintf(err, err_cap, "invalid WireGuard key exchange key 2 encoding");
      }
      return -1;
    }
  }
  iplen = len - (size_t)(bar2 + 1 - buf);
  if (!wg_parse_ipv4(bar2 + 1, iplen)) {
    if (err != NULL && err_cap > 0) {
      char shown[64];
      size_t n = iplen < sizeof(shown) - 1 ? iplen : sizeof(shown) - 1;
      memcpy(shown, bar2 + 1, n);
      shown[n] = 0;
      (void)snprintf(err, err_cap, "invalid WireGuard key exchange tunnel IP \"%s\"", shown);
    }
    return -1;
  }
  if (priv_hex == NULL || priv_cap < 65 || pub_hex == NULL || pub_cap < 65 || tun_ip == NULL ||
      ip_cap < iplen + 1) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "output buffer too small");
    }
    return -1;
  }
  memcpy(priv_hex, buf, 64);
  priv_hex[64] = 0;
  memcpy(pub_hex, bar1 + 1, 64);
  pub_hex[64] = 0;
  memcpy(tun_ip, bar2 + 1, iplen);
  tun_ip[iplen] = 0;
  return 0;
}
