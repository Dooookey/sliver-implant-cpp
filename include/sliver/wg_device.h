/* sliver/wg_device.h - WireGuard device over UDP (stage C, part 1).
 *
 * Binds the stage B Noise_IK initiator to a connected UDP socket: handshake initiation +
 * response consumption with retries, transport seal/open over UDP, keepalive (empty
 * transport packet). This is the datagram half of the wg:// transport; the minimal IPv4/TCP
 * stack that carries the yamux stream lives above it (wg_tcp.c, stage C part 2).
 */
#ifndef SLIVER_WG_DEVICE_H
#define SLIVER_WG_DEVICE_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/wg_noise.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sliver_wg_device {
  sliver_wg_session_t session;
  void *sock; /* sliver_socket_t *, connected UDP */
  char peer_ip[64];
  uint16_t peer_port;
  int handshake_done;
  int64_t last_send_ms;
  int64_t last_recv_ms;
  uint32_t index_counter;
  /* --- rekey (WireGuard RekeyAfterTime is 120 s, RejectAfterTime 180 s) -------------
   * The initiator must install a fresh keypair before the responder rejects the old one.
   * The handshake runs on `rekey` (a scratch session with the same static keys) so the
   * live keypair in `session` keeps carrying traffic until the new keys are installed. */
  uint8_t static_priv[SLIVER_WG_KEY_LEN];
  uint8_t static_pub[SLIVER_WG_KEY_LEN];
  sliver_wg_session_t rekey;
  int rekey_active;
  int64_t rekey_started_ms;
  int64_t keys_installed_ms;
  /* Previous keypair kept briefly after a rekey so late packets encrypted with the old
   * keys are still accepted (the responder keeps its previous keypair too). */
  sliver_wg_session_t prev;
  int64_t prev_until_ms;
} sliver_wg_device_t;

/* Opens a connected UDP socket to peer_ip:peer_port and prepares the Noise session from
 * two 64-char hex keys (the build-time WGImplantPrivKey / WGServerPubKey). Returns 0, or
 * -1 with a reason in err. */
int sliver_wg_device_open(sliver_wg_device_t *d, const char *peer_ip, uint16_t peer_port,
                          const char *local_priv_hex, const char *remote_pub_hex, char *err,
                          size_t err_cap);
void sliver_wg_device_close(sliver_wg_device_t *d);

/* Sends a handshake initiation and waits up to timeout_ms for the response, retrying
 * `tries` times. Returns 0 when the transport keys are ready. */
int sliver_wg_device_handshake(sliver_wg_device_t *d, int timeout_ms, int tries, char *err,
                               size_t err_cap);

/* Encrypts and sends one IPv4 packet (len == 0 sends a keepalive). Returns 0 or -1. */
int sliver_wg_device_send(sliver_wg_device_t *d, const uint8_t *ip_pkt, size_t len);

/* Waits up to timeout_ms for a datagram. A transport packet is decrypted into `out` (the
 * zero padding is kept; the caller reads the IPv4 total-length field) and 1 is returned.
 * A handshake response arriving while the session expects one is consumed here (sets
 * handshake_done). Returns 0 on timeout and -1 on error. */
int sliver_wg_device_poll(sliver_wg_device_t *d, uint8_t *out, size_t out_cap, size_t *out_len,
                          int timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_WG_DEVICE_H */
