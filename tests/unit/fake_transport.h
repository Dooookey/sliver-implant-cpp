/* tests/unit/fake_transport.h - in-memory transport for yamux tests.
 *
 * yamux had no unit tests because everything went through TLS. This pipe speaks for the
 * implant side (read/write callbacks) while the test acts as the peer: it pushes raw
 * frames in and reads back what the implant wrote. It can also inject the conditions that
 * matter for a stream multiplexer: "nothing yet" (-2), partial writes and a peer that
 * closes.
 */
#ifndef SLIVER_TESTS_FAKE_TRANSPORT_H
#define SLIVER_TESTS_FAKE_TRANSPORT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  unsigned char *to_impl;  /* peer -> implant (read by yamux) */
  size_t to_impl_len;
  size_t to_impl_off;
  size_t to_impl_cap;

  unsigned char *to_peer;  /* implant -> peer (written by yamux) */
  size_t to_peer_len;
  size_t to_peer_off;
  size_t to_peer_cap;

  int peer_closed;       /* read returns 0 once the inbound buffer is drained */
  long max_write_chunk;  /* >0: write returns at most this many bytes (partial writes) */
  int write_fail_after;  /* >=0: fail writes after N successful calls; -1 = never */
  int write_calls;
  int reads_with_no_data; /* how often read returned -2 */
} fake_pipe_t;

void fake_pipe_init(fake_pipe_t *p);
void fake_pipe_free(fake_pipe_t *p);

/* yamux IO callbacks (implant side). read: >0 bytes, 0 EOF, -1 error, -2 "nothing yet". */
long fake_pipe_read(void *ctx, void *buf, size_t len);
long fake_pipe_write(void *ctx, const void *buf, size_t len);

/* Peer side helpers. */
int fake_pipe_peer_push(fake_pipe_t *p, const void *buf, size_t len);
size_t fake_pipe_peer_take(fake_pipe_t *p, void *buf, size_t len);
size_t fake_pipe_peer_available(const fake_pipe_t *p);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_TESTS_FAKE_TRANSPORT_H */
