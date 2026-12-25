/* sliver/wg_tcp.h - minimal IPv4 + TCP *client* over a sliver_wg_device (stage C part 2).
 *
 * Just enough TCP to carry the yamux stream of the wg:// channel:
 *   SYN (with MSS option) -> SYN-ACK -> ACK, in-order data both ways, cumulative ACKs,
 *   a 64 KiB receive buffer, a send buffer with go-back-N retransmission, FIN/RST.
 * No options negotiation beyond MSS, no SACK / window scaling / timestamps, out-of-order
 * segments are dropped and recovered by the peer's retransmission.
 */
#ifndef SLIVER_WG_TCP_H
#define SLIVER_WG_TCP_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/wg_device.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sliver_wg_tcp sliver_wg_tcp_t;

/* Parses "a.b.c.d" into host-order 32 bits; returns 0 or -1. */
int sliver_wg_parse_ipv4(const char *s, uint32_t *out);

/* Connects (SYN/SYN-ACK) to remote_ip:remote_port from local_ip:local_port through `dev`.
 * On success returns the connection (0); on failure NULL and a reason in `err`. */
sliver_wg_tcp_t *sliver_wg_tcp_connect(sliver_wg_device_t *dev, uint32_t local_ip,
                                       uint16_t local_port, uint32_t remote_ip,
                                       uint16_t remote_port, int timeout_ms, char *err,
                                       size_t err_cap);

/* Rebinds the device the connection uses. sliver_channel_wg_dial copies the device
 * struct into its heap transport state, so the connection must point at that copy (the
 * stack local passed to sliver_wg_tcp_connect dies when the dial returns). */
void sliver_wg_tcp_set_device(sliver_wg_tcp_t *t, sliver_wg_device_t *dev);

/* Writes up to `len` bytes (all of them, or -1). Blocks while the send buffer is full. */
long sliver_wg_tcp_write(sliver_wg_tcp_t *t, const void *buf, size_t len);

/* Reads up to `len` bytes, waiting up to ~30s for data. Returns >0, 0 on EOF (peer FIN) or
 * -1 on error/timeout with nothing received. */
long sliver_wg_tcp_read(sliver_wg_tcp_t *t, void *buf, size_t len);

/* 1 while the connection is open (established, peer has not closed). */
int sliver_wg_tcp_is_open(sliver_wg_tcp_t *t);

/* Sends FIN (best effort) and frees the connection. */
void sliver_wg_tcp_close(sliver_wg_tcp_t *t);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_WG_TCP_H */
