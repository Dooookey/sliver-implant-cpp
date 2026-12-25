/* sliver/channel.h - message-level channel abstraction.
 *
 * A channel moves whole signed Envelopes, not raw bytes. This is the seam the
 * schedulers (session / beacon) are written against, so a new transport only
 * needs a new channel implementation:
 *
 *   STREAM  mtls, wg   - long-lived, the peer may open streams at will
 *   POLL    http, dns  - one request/response round trip carries a batch
 *
 * The mTLS pipeline (TLS -> "MUX/1" -> yamux -> signed frame) is an
 * implementation detail of channel_mtls.c and must not leak into modes/.
 */
#ifndef SLIVER_CHANNEL_H
#define SLIVER_CHANNEL_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/proto.h"
#include "sliver/transport.h"

/* Parses the text "a[:port][,b[:port]]..." of the dns:// URL into host/port arrays.
 * Returns the number of entries written (capped at `max`), or -1 on a malformed
 * entry. Exposed so the parser can be unit tested without a socket. */
/* Best-effort transport shutdown before process exit (kill-session): the wg channel sends
 * FIN on its tunnel TCP so the server's yamux sees EOF instead of waiting for its keepalive
 * to time out. Other transports no-op (the OS closes a TLS socket with FIN on exit). */
void sliver_channel_shutdown_transport(void);

int sliver_dns_parse_resolvers(const char *value, size_t value_len, char hosts[][128],
                               uint16_t *ports, size_t max);

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  SLIVER_CHANNEL_STREAM = 0, /* duplex: send + blocking recv */
  SLIVER_CHANNEL_POLL = 1    /* request/response: send + poll */
} sliver_channel_kind_t;

typedef struct sliver_channel sliver_channel_t;

struct sliver_channel {
  sliver_channel_kind_t kind;
  /* Human readable link description, e.g. "TLSv1.3 / TLS1-3-CHACHA20-...". */
  const char *(*describe)(sliver_channel_t *c);

  /* Sends one signed Envelope (envelope bytes, not the payload). 0 on success. */
  int (*send)(sliver_channel_t *c, const void *envelope, size_t len);

  /* Largest envelope this transport can carry in one send (0 = no practical
   * limit). DNS derives it from the per-query payload: a 291 KB reply would need
   * ~1900 chunks and overruns the server's RPC deadline, so the schedulers answer
   * an oversized reply with an explicit error instead of a mysterious timeout. */
  size_t max_envelope;

  /* STREAM only. Returns:
   *   0  an envelope was read into env_out (caller owns env_out->data)
   *   1  the link is gone (peer closed / accept failed): stop the loop
   *  -1  the frame was unusable but the link may still be alive: continue */
  int (*recv)(sliver_channel_t *c, sliver_buf_t *env_out);

  /* POLL only: one round trip carrying up to out_count envelopes and returning
   * up to in_cap replies. NULL for STREAM channels. */
  int (*poll)(sliver_channel_t *c, const sliver_buf_t *out, size_t out_count,
              sliver_buf_t *in, size_t in_cap, size_t *in_count);

  /* Releases the link (safe to call once). */
  void (*close)(sliver_channel_t *c);

  void *state;

  /* Non-NULL only for channels that reference-count their state (sliver/refcount.h).
   * sliver_channel_free() then refuses new sends and waits for the in-flight ones
   * before tearing the state down. */
  void *refcount;
};

/* Establishes a channel for the given C2 URL. The scheme selects the
 * implementation:
 *   mtls://  STREAM  TLS1.3 mTLS + "MUX/1" + yamux + signed frame
 *   http://  POLL    HTTP/1.1 POST, one envelope per request/response
 *   https:// POLL    same over TLS (no client cert, no server verification; the
 *                    envelope signature is the real authentication)
 *   dns://   POLL    reserved: fails with an explicit "not implemented" reason
 *   wg://    STREAM  reserved: same
 * On success *out is set and 0 returned; otherwise -1 with a printable reason.
 *
 * POLL channels keep the scheduler unchanged: send() performs the round trip and
 * queues any reply envelope, recv() pops it (or performs an empty poll). */
int sliver_channel_dial(const char *c2_url, const char *host, uint16_t port,
                        const char *ca_pem, const char *cert_pem, const char *key_pem,
                        const char *age_private_key, const char *server_minisign_pubkey,
                        sliver_channel_t **out, char *err, size_t err_len);

/* Implementations, called by sliver_channel_dial (src/transport/channel.c). */
int sliver_channel_mtls_dial(const char *host, uint16_t port, const char *ca_pem,
                             const char *cert_pem, const char *key_pem,
                             const char *age_private_key,
                             const char *server_minisign_pubkey, sliver_channel_t **out,
                             char *err, size_t err_len);
int sliver_channel_http_dial(const char *c2_url, const char *age_private_key,
                             const char *server_minisign_pubkey, sliver_channel_t **out,
                             char *err, size_t err_len);

/* DNS C2 (POLL): one round trip carries a batch of queries; the scheduler keeps
 * calling send()/recv() exactly as it does for HTTP. Reserved seam: the wire
 * protocol (dnspb messages, base32 subdomains, TXT/AAAA, split buffers) is
 * described in docs/refactor/26-dns-wg-transport-plan.md and is not implemented
 * yet - the dial returns -1 with a precise reason instead of pretending. */
int sliver_channel_dns_dial(const char *c2_url, const char *age_private_key,
                            const char *server_minisign_pubkey, sliver_channel_t **out,
                            char *err, size_t err_len);

/* WireGuard C2 (STREAM): the envelope framing inside the tunnel is the same
 * "MUX/1" + yamux + signed frame pipeline channel_mtls.c already implements, so
 * only the device/noise/key-exchange layer is missing (see the plan document). */
int sliver_channel_wg_dial(const char *c2_url, const char *host, uint16_t port,
                           const char *age_private_key,
                           const char *server_minisign_pubkey, sliver_channel_t **out,
                           char *err, size_t err_len);

/* Parses the WireGuard key-exchange response: "<implantPrivHex64>|<serverPubHex64>|<tunIPv4>"
 * (the server writes it on the TCP connection inside the tunnel, server/c2/wireguard.go
 * writeWGKeyExchangeResponse; the Go implant parses it in doKeyExchange: at most 256 bytes,
 * exactly 3 fields, each key exactly 64 hex digits, an IPv4 tunnel address). Outputs are
 * NUL-terminated; returns 0 on success, -1 and a reason in `err` otherwise. */
int sliver_wg_parse_key_exchange(const char *buf, size_t len, char *priv_hex, size_t priv_cap,
                                 char *pub_hex, size_t pub_cap, char *tun_ip, size_t ip_cap,
                                 char *err, size_t err_cap);

/* Builds a STREAM channel on an already-connected byte-stream transport: takes ownership
 * of `transport`, writes the "MUX/1" preface, starts yamux and wraps signed envelope
 * frames (the pipeline shared by mTLS and WireGuard). Returns 0 or -1 with a reason. */
int sliver_channel_stream_from_transport(sliver_transport_t *transport,
                                         const char *age_private_key,
                                         const char *server_minisign_pubkey,
                                         sliver_channel_t **out, char *err, size_t err_len);

/* Closes and frees a channel returned by sliver_channel_dial. */
void sliver_channel_free(sliver_channel_t *c);

/* Parses the text "a[:port][,b[:port]]..." of the dns:// URL into host/port arrays.
 * Returns the number of entries written (capped at `max`), or -1 on a malformed
 * entry. Exposed so the parser can be unit tested without a socket. */
int sliver_dns_parse_resolvers(const char *value, size_t value_len, char hosts[][128],
                               uint16_t *ports, size_t max);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_CHANNEL_H */
