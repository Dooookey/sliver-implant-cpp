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
