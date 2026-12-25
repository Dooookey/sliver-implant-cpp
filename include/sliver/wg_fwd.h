/* sliver/wg_fwd.h - WireGuard port forwarders (stage D-1: wg-portfwd add/rm/list).
 *
 * The Go implant forwards through its user-space WireGuard netstack: a forwarder listens on
 * <implant tunnel IP>:<bind port>, accepts TCP connections that arrive over the WireGuard
 * tunnel, dials the real target with a normal OS socket and relays bytes both ways.
 *
 * The C implant keeps the tunnel single-threaded: all TCP state lives here and is driven from
 * the wg_tcp pump (sliver_wgfwd_rx / sliver_wgfwd_tick, called with the channel's state lock
 * held, so they may call sliver_wg_device_send directly). One worker thread per accepted
 * connection owns the OS-side socket (connect, read, write); it swaps data with the pump
 * through the connection's rx/tx buffers under this module's mutex.
 */
#ifndef SLIVER_WG_FWD_H
#define SLIVER_WG_FWD_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/wg_device.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sliver_wgfwd sliver_wgfwd_t;

/* One entry of the wg-portfwd list (same fields as the protobuf WGTCPForwarder). */
typedef struct {
  int32_t id;
  char local[64];  /* "<tunnel ip>:<bind port>" */
  char remote[128]; /* target host:port as given by the operator */
} sliver_wgfwd_entry_t;

/* Creates the forwarder context for a wg channel and makes it the current one for the RPC
 * handlers. `local_ip` is the session tunnel IP in host byte order (from key exchange). */
sliver_wgfwd_t *sliver_wgfwd_create(uint32_t local_ip);
/* The forwarder context of the current wg channel, or NULL (non-wg transport). */
sliver_wgfwd_t *sliver_wgfwd_current(void);
/* Marks the context dead and stops all listeners/connections. The memory is kept: relay
 * workers may still be on their way out. */
void sliver_wgfwd_destroy(sliver_wgfwd_t *f);

/* Pump entry points: called from the wg TCP pump while the channel state lock is held. */
void sliver_wgfwd_rx(sliver_wgfwd_t *f, sliver_wg_device_t *dev, const uint8_t *ip_pkt,
                     size_t len);
void sliver_wgfwd_tick(sliver_wgfwd_t *f, sliver_wg_device_t *dev, int64_t now_ms);

/* Control plane (called from the RPC handler thread). All return 0 on success, -1 on error. */
int sliver_wgfwd_add(sliver_wgfwd_t *f, int32_t port, const char *remote, int32_t *id_out,
                     char *local_out, size_t local_cap);
/* Fills the entry that was removed; -1 when no forwarder has that id. */
int sliver_wgfwd_remove(sliver_wgfwd_t *f, int32_t id, sliver_wgfwd_entry_t *removed);
int sliver_wgfwd_count(sliver_wgfwd_t *f);
int sliver_wgfwd_get(sliver_wgfwd_t *f, int index, sliver_wgfwd_entry_t *out);

/* --- wg-socks (SOCKS5 listeners on the tunnel IP, message 76/77/79) ---------------------- */
int sliver_wgfwd_socks_add(sliver_wgfwd_t *f, int32_t port, int32_t *id_out, char *local_out,
                           size_t local_cap);
/* -1 when no socks server has that id; fills id/local of the removed listener. */
int sliver_wgfwd_socks_remove(sliver_wgfwd_t *f, int32_t id, int32_t *id_out, char *local_out,
                              size_t local_cap);
int sliver_wgfwd_socks_count(sliver_wgfwd_t *f);
int sliver_wgfwd_socks_get(sliver_wgfwd_t *f, int index, int32_t *id_out, char *local_out,
                           size_t local_cap);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_WG_FWD_H */
