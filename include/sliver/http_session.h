/* sliver/http_session.h - Sliver HTTP(S) C2 session layer.
 *
 * Wraps the real listener's session handshake (age key exchange -> cookie) and
 * its encoder + CipherContext payload format, so a scheduler can keep using plain
 * envelopes.
 */
#ifndef SLIVER_HTTP_SESSION_H
#define SLIVER_HTTP_SESSION_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/crypto.h"
#include "sliver/proto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  char host[256];
  uint16_t port;
  int use_tls;
  char base_path[512];
  /* The listener sets a cookie whose NAME is random per response
   * (server/c2/http.go getCookieName), so remember whatever it sent last. */
  char cookie_name[128];
  char cookie_value[128];
  int have_cookie;
  unsigned char key[SLIVER_CHACHAPOLY_KEY_LEN];
  /* Encoder selected by the URL nonce (EncoderFromNonce id). Keeping it in the
   * session means send and recv always agree on the same codec. */
  sliver_encoder_kind_t enc;
  long long poll_timeout_ns;
  int timeout_ms; /* current request timeout (long poll for GET) */
  int established;

  /* Keep-alive connections. POSTs and the long-poll GET never share one: a
   * blocking poll would stall the send pipeline. Opaque here; the transport owns
   * the layout (session_conn_t in http_session.c). */
  void *post_conn;
  void *poll_conn;

  /* Coalescing queue: complete HTTP requests waiting for a flush (see
   * SLIVER_HTTP_SESSION_FLUSH_WINDOW_MS). Batching is a latency optimisation
   * only; every queued request is already framed and encoded. */
  unsigned char *pending;
  size_t pending_len;
  size_t pending_cap;
  size_t pending_count;
  long long pending_since_ms;

  /* The session loop flushes the queue at the top of every poll while the shell
   * reader or an async worker may be appending and flushing at the same time. Two
   * concurrent flushes clear the queue under each other, the server then sees a
   * half-written batch and drops the session ("connection closed" in the field log
   * right after "flushed 3 frames" / "flushed 0 frames"). This lock serialises the
   * queue and the flush; the poll itself stays concurrent. */
  void *flush_lock;
} sliver_http_session_t;

int sliver_http_session_init(sliver_http_session_t *s, const char *host, uint16_t port,
                             int use_tls, const char *base_path);

/* One HTTP request/response. Exposed for tests: returns 0 on a complete response
 * and fills status_out / resp_body (caller frees). */
int sliver_http_session_exchange(sliver_http_session_t *s, const char *method,
                                 const char *path, const void *body, size_t body_len,
                                 int *status_out, unsigned char **resp_body,
                                 size_t *resp_len);

/* HTTPSessionInit + age key exchange + POST; 0 on success. */
int sliver_http_session_establish(sliver_http_session_t *s);
/* Stage-tagged reason for the last failure: "tcp: ...", "tls: ...", "request: ...",
 * "response: ...", "http <status> ...", "encoder: ...", "age: ...". Callers append
 * it to their own message so a bare "establish failed" stops hiding the layer. */
const char *sliver_http_session_last_error(void);
void sliver_http_session_clear_error(void);

/* Queues one envelope (POST, expects 202/204). The request may be held for up to
 * SLIVER_HTTP_SESSION_FLUSH_WINDOW_MS so that a burst of frames goes out in one
 * pipelined write; a beacon build always flushes immediately. 0 on success. */
int sliver_http_session_send(sliver_http_session_t *s, const void *envelope, size_t len);

/* Writes everything queued and drains the responses. 0 when the queue is empty or
 * fully acknowledged, -1 on a link failure (the queue is dropped either way). */
int sliver_http_session_flush(sliver_http_session_t *s);

/* Polls: 0 = envelope in env_out, 1 = idle or a body that had to be dropped,
 * -1 = the link must be rebuilt (stale session / transport failure). */
int sliver_http_session_recv(sliver_http_session_t *s, sliver_buf_t *env_out);

void sliver_http_session_close(sliver_http_session_t *s);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_HTTP_SESSION_H */
