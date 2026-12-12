/* sliver/yamux.h - client side of the hashicorp/yamux protocol.
 *
 * Sliver uses yamux (protoVersion 0) after the transport handshake and writes
 * exactly one Envelope per stream. Header layout (12 bytes, big endian fields):
 *
 *   [0] version (0)  [1] type  [2..3] flags  [4..7] streamID  [8..11] length
 *
 *   type: 0 data, 1 windowUpdate, 2 ping, 3 goAway
 *   flags: SYN=1, ACK=2, FIN=4, RST=8
 *
 * The client opens odd stream ids (1, 3, ...), the server even ones, the
 * initial stream window is 256 KiB. FIN and RST travel on windowUpdate frames
 * (hashicorp/yamux stream.sendClose / session.incomingStream); a FIN on a data
 * frame is also accepted, because Go processes the flags of both frame types.
 */
#ifndef SLIVER_YAMUX_H
#define SLIVER_YAMUX_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/frame.h"
#include "sliver/platform.h"
#include "sliver/proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SLIVER_YAMUX_INITIAL_WINDOW (256u * 1024u)
#define SLIVER_YAMUX_MAX_STREAMS 1024
/* Go's yamux caps a stream frame at its 256 KiB window and the server uses that: `getsystem`
 * sends a ~262 KB implant payload in one frame, which a 64 KiB limit rejected by failing the
 * whole session. The header carries a 32-bit length, so 1 MiB is a safe ceiling. */
#define SLIVER_YAMUX_MAX_FRAME (1024u * 1024u)
/* How much a stream may buffer while the reader catches up. It has to exceed the largest envelope
 * (a getsystem request is ~22 MB), otherwise the pump resets a stream that is perfectly valid. */
#define SLIVER_YAMUX_MAX_BUFFERED (32u * 1024u * 1024u)
/* Pending accepts: the session thread may be busy in a handler while several
 * server streams open (Go keeps a 256 slot backlog). */
#define SLIVER_YAMUX_MAX_PENDING 32u
/* A frame body may trickle in over several TLS records; give it a bound
 * instead of declaring the session dead on the first timeout. */
#define SLIVER_YAMUX_BODY_TIMEOUT_MS 30000u
/* Bounded wait for send window, so a peer that stops replenishing cannot pin
 * the sender (and the tx lock it holds) forever. */
#define SLIVER_YAMUX_WRITE_TIMEOUT_MS 10000u

typedef struct {
  uint32_t id;
  int used;
  int fin_received;
  int closed_write;
  uint32_t send_window;
  sliver_buf_t in;
  size_t in_off;
} sliver_yamux_stream_t;

typedef struct {
  sliver_io_read_fn read_fn;
  sliver_io_write_fn write_fn;
  void *ctx;
  sliver_yamux_stream_t streams[SLIVER_YAMUX_MAX_STREAMS];
  uint32_t next_stream_id;
  /* Observability (v0.20): how many streams were allocated and how many were refused
   * because the table was exhausted. Logged every 512 allocations. */
  uint32_t alloc_total;
  uint32_t alloc_refused;
  /* Session-level flags: written by the reader thread inside pump(), read by
   * open/write/accept on other threads. Atomic, not plain int (data race otherwise). */
  sliver_atomic_int_t failed;
  sliver_atomic_int_t go_away;
  /* A partially read frame header is kept across pump() calls: a 100 ms TLS
   * timeout in the middle of a header must not kill the session. */
  uint8_t hdr_buf[12];
  size_t hdr_got;
  /* Ring of stream ids the peer opened and we have not accepted yet. */
  uint32_t pending_ids[SLIVER_YAMUX_MAX_PENDING];
  size_t pending_head;
  size_t pending_count;
  /* Ids we opened ourselves: a SYN/window-update on them is not a peer stream
   * (the slot may already be released), it is the ACK of our own SYN. */
  /* Serialises frame writes: open/write/close and the pump (ACK/window updates)
   * run on different threads, and interleaved headers corrupt the stream. */
  sliver_mutex_t *write_lock;
  /* Only one thread may read frames: pump() is called from the session thread and
   * from worker threads that need a window update. Two readers split a header. */
  sliver_mutex_t *pump_lock;
  /* Guards the streams[] table and every per-stream flag/field. Order:
   * tx_lock -> pump_lock -> streams_lock -> write_lock. */
  sliver_mutex_t *streams_lock;
} sliver_yamux_t;

int sliver_yamux_client(sliver_yamux_t *y, sliver_io_read_fn read_fn,
                        sliver_io_write_fn write_fn, void *ctx);
void sliver_yamux_free(sliver_yamux_t *y);

/* Opens a new stream (sends the SYN window update). Returns 0 on success. */
int sliver_yamux_open(sliver_yamux_t *y, uint32_t *stream_id);
/* Writes len bytes; returns 0 on success. */
int sliver_yamux_write(sliver_yamux_t *y, uint32_t stream_id, const void *buf, size_t len);
/* Half-closes the stream (FIN). */
int sliver_yamux_close_write(sliver_yamux_t *y, uint32_t stream_id);
/* Frees our local bookkeeping for a write-only stream (called right after the
 * FIN of a one-shot envelope: the peer's own FIN may never arrive, and leaking
 * the slot eventually blocks every new stream). */
void sliver_yamux_forget(sliver_yamux_t *y, uint32_t stream_id);
/* Reads up to len bytes; >0 data, 0 clean EOF, -1 error. */
long sliver_yamux_read(sliver_yamux_t *y, uint32_t stream_id, void *buf, size_t len);
/* Pumps one incoming frame (used by blocking helpers and by the session loop). */
int sliver_yamux_pump(sliver_yamux_t *y);
/* Blocks until the peer opens a stream; returns 0 and its id on success. */
int sliver_yamux_accept(sliver_yamux_t *y, uint32_t *stream_id);

/* Accept with a deadline: 0 = accepted, 1 = nothing yet (retry), -1 = dead. The
 * session loop uses the "nothing yet" answer to stay responsive: a half-open link
 * (NAT silently dropping packets) is otherwise never noticed while it waits. */
int sliver_yamux_accept_timeout(sliver_yamux_t *y, uint32_t *stream_id, int timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_YAMUX_H */






