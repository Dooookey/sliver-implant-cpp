/* sliver/rpc.h - RPC dispatch: request envelope in, response envelope out.
 *
 * Sliver semantics: the server writes an Envelope{ID, Type, Data} on a fresh
 * yamux stream, the implant answers on another fresh stream with the *same* ID
 * and the response message type (e.g. MsgLsReq(5) -> MsgLs(6)).
 */
#ifndef SLIVER_RPC_H
#define SLIVER_RPC_H

#include "sliver/proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Result of dispatching one request. */
typedef struct {
  int handled;          /* 1 when a handler produced `message` */
  int no_response;      /* 1 when the handler already replied itself */
  uint32_t resp_type;   /* message type of `message` */
  sliver_buf_t message; /* response payload, owned by the dispatcher */
} sliver_rpc_result_t;

/* Handles `req` (already decoded). Always fills `result`: when no handler
 * matches, `handled` is 0 and the caller should answer with
 * UnknownMessageType. `result.message` must be released with
 * sliver_rpc_result_free(). */
/* Records a one-line reason for the current handler failure; dispatch turns it into
 * a typed Response.Err so the peer does not just see UnknownMessageType. */
void sliver_rpc_set_error(const char *fmt, ...);

/* Per-transport reply budget (0 = unlimited); the mode sets it after dialing. */
void sliver_rpc_set_reply_limit(size_t limit);
size_t sliver_rpc_reply_limit(void);

void sliver_rpc_dispatch(const sliver_envelope_t *req, sliver_rpc_result_t *result);

void sliver_rpc_result_free(sliver_rpc_result_t *result);

/* Individual handlers (exposed for tests). Return 0 on success. */
int sliver_rpc_handle_ls(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_pwd(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_cd(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_rm(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_mkdir(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_ps(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_terminate(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_env(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_download(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_upload(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_shell(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_tunnel_data(const sliver_envelope_t *req, sliver_buf_t *out);
/* SOCKS relay. Frames arrive as MsgSocksData; outbound frames go through the tunnel sender the mode
 * installs (the same callback the shell tunnel uses). */
int sliver_rpc_handle_socks_data(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_tunnel_close(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_shell_resize(const sliver_envelope_t *req, sliver_buf_t *out);

/* Shell tunnel plumbing (used by the session to deliver peer data). */
typedef int (*sliver_shell_send_fn)(uint32_t type, const void *data, size_t len);
void sliver_shell_set_sender(sliver_shell_send_fn fn);
void sliver_shell_shutdown(void);

/* Port forwarding (in-band TCP relay over a tunnel). */
int sliver_rpc_handle_portfwd(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_token_owner(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_portfwd_tunnel_data(const sliver_tunnel_data_t *td);
int sliver_portfwd_bind(uint64_t tunnel_id);
int sliver_portfwd_tunnel_close(uint64_t tunnel_id);
void sliver_portfwd_set_sender(sliver_shell_send_fn fn);
void sliver_socks_set_sender(sliver_shell_send_fn fn);
void sliver_portfwd_shutdown(void);
/* Reverse port forwarding (rportfwd): 104 start / 103 stop / 107 list -> 105 / 105 / 106. */
int sliver_rpc_handle_rportfwd_start(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_rportfwd_stop(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rpc_handle_rportfwd_list(const sliver_envelope_t *req, sliver_buf_t *out);
int sliver_rportfwd_tunnel_data(const sliver_tunnel_data_t *td);
int sliver_rportfwd_tunnel_close(uint64_t tunnel_id);
void sliver_rportfwd_set_sender(sliver_shell_send_fn fn);
void sliver_rportfwd_shutdown(void);

/* Long running handlers (execute) answer out-of-band so the read loop keeps
 * servicing yamux keepalives; the response reuses the request envelope id. */
typedef int (*sliver_rpc_send_fn)(int64_t envelope_id, uint32_t type, const void *data,
                                  size_t len);
void sliver_rpc_set_sender(sliver_rpc_send_fn fn);
/* Returns 0 when the work was handed to a worker thread (no immediate reply). */
int sliver_rpc_execute_async(const sliver_envelope_t *req);

/* --- capabilities ---------------------------------------------------------
 * A few handlers need a live duplex link to the operator: shell (a child whose
 * output streams through a tunnel), tunnel data/close, shell resize and port
 * forwarding. A beacon cannot serve those - the client would block forever
 * waiting for frames it can never get - so they are refused up front instead.
 *
 * Each scheduler declares its capabilities at startup. The default is "full"
 * so any code path that does not call the setter (and therefore every session
 * build) keeps the previous behaviour. */
#define SLIVER_CAP_TUNNEL 0x1u
/* Beacon has no duplex link, but tunnel frames can be queued and delivered on the
 * next check-in (buffered shell). Kept separate from SLIVER_CAP_TUNNEL so
 * port forwarding, which needs a live round trip, stays refused there. */
#define SLIVER_CAP_SHELL_BUFFERED 0x2u
void sliver_rpc_set_capabilities(unsigned caps);
int sliver_rpc_has_capability(unsigned cap);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_RPC_H */
/* --- handler table introspection (tests) --------------------------------- */
/* The table is the single place that maps a request message to its handler; these
 * accessors let the unit tests assert its invariants (no duplicate req_type, every
 * must-have row present on every platform, fn never NULL) without exporting the
 * function pointers themselves. */
size_t sliver_rpc_table_count(void);

/* Fills req_type/resp_type for one row. Returns 0 on success, -1 when the index is
 * out of range or the row has no handler. */
int sliver_rpc_table_info(size_t index, uint32_t *req_type, uint32_t *resp_type,
                          int *has_handler);
