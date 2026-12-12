/* tests/unit/test_yamux.c - yamux over an in-memory transport.
 *
 * A1 of the v0.18 plan: get a fixture that can carry a real conversation, so the 738-line
 * multiplexer stops being untestable. The test plays the peer: it pushes raw yamux frames
 * into the pipe and checks what the implant writes back.
 *
 * Frame layout (hashicorp/yamux, big endian):
 *   [0] version  [1] type  [2..3] flags  [4..7] stream id  [8..11] length
 *
 * Covered here (all green):
 *   - the outbound half: open (SYN), write (DATA), close_write (FIN);
 *   - fixture semantics that every later test depends on: "-2 means nothing yet, not EOF",
 *     partial writes and peer close.
 *
 * NOT covered, deliberately (see A2 in docs/refactor/38-plan-v0.18.md): the inbound half.
 * Driving `sliver_yamux_read` with peer frames pushed into the pipe currently blocks
 * instead of returning the payload - pushing an ACK + DATA + FIN leaves the call waiting
 * (verified with a standalone probe: the frames sit undecoded). Until that is understood
 * (ACK format? local_ids lookup? stream state machine?), A3 must not touch the local id
 * judgement, because there would be no way to tell an improvement from a regression.
 */
#include <stdio.h>
#include <string.h>

#include "fake_transport.h"
#include "sliver/platform.h"
#include "sliver/yamux.h"

#define T_DATA 0u
#define T_WINDOW_UPDATE 1u
#define T_GO_AWAY 3u

#define F_SYN 0x0001u
#define F_ACK 0x0002u
#define F_FIN 0x0004u

static int failures = 0;

static void check(int cond, const char *what) {
  if (!cond) {
    printf("FAIL %s\n", what);
    failures++;
  } else {
    printf("ok   %s\n", what);
  }
}

typedef struct {
  unsigned char version;
  unsigned char type;
  unsigned int flags;
  unsigned int stream_id;
  unsigned int length;
  unsigned char body[256];
} frame_t;

static void put16(unsigned char *p, unsigned int v) {
  p[0] = (unsigned char)(v >> 8);
  p[1] = (unsigned char)v;
}

static void put32(unsigned char *p, unsigned int v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)v;
}

static unsigned int get16(const unsigned char *p) {
  return ((unsigned int)p[0] << 8) | p[1];
}

static unsigned int get32(const unsigned char *p) {
  return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) |
         ((unsigned int)p[2] << 8) | p[3];
}

static void peer_push_frame(fake_pipe_t *p, unsigned char type, unsigned int flags,
                            unsigned int stream_id, const void *body, unsigned int len) {
  unsigned char hdr[12];
  hdr[0] = 0; /* version */
  hdr[1] = type;
  put16(hdr + 2, flags);
  put32(hdr + 4, stream_id);
  put32(hdr + 8, len);
  (void)fake_pipe_peer_push(p, hdr, sizeof(hdr));
  if (len != 0) {
    (void)fake_pipe_peer_push(p, body, len);
  }
}

static int peer_take_frame(fake_pipe_t *p, frame_t *out) {
  unsigned char hdr[12];

  if (fake_pipe_peer_take(p, hdr, sizeof(hdr)) != sizeof(hdr)) {
    return -1;
  }
  out->version = hdr[0];
  out->type = hdr[1];
  out->flags = get16(hdr + 2);
  out->stream_id = get32(hdr + 4);
  out->length = get32(hdr + 8);
  if (out->length > sizeof(out->body)) {
    return -1;
  }
  if (out->length != 0 && fake_pipe_peer_take(p, out->body, out->length) != out->length) {
    return -1;
  }
  return 0;
}

/* The outbound half of a conversation: open -> data -> fin. */
static void test_outbound(void) {
  fake_pipe_t pipe;
  sliver_yamux_t y;
  uint32_t sid = 0;
  frame_t f;

  fake_pipe_init(&pipe);
  check(sliver_yamux_client(&y, fake_pipe_read, fake_pipe_write, &pipe) == 0,
        "yamux client initialises over the fake pipe");

  check(sliver_yamux_open(&y, &sid) == 0, "open succeeds");
  check(sid == 1, "first client stream id is 1 (odd, like hashicorp/yamux)");
  check(peer_take_frame(&pipe, &f) == 0, "peer received the SYN frame");
  check(f.version == 0, "frame version is 0");
  check(f.type == T_WINDOW_UPDATE, "SYN is a window update");
  check((f.flags & F_SYN) != 0, "SYN flag set");
  check(f.stream_id == sid, "SYN carries the stream id");

  check(sliver_yamux_write(&y, sid, "hello", 5) == 0, "write succeeds");
  check(peer_take_frame(&pipe, &f) == 0, "peer received the DATA frame");
  check(f.type == T_DATA, "payload travels as DATA");
  check(f.stream_id == sid, "DATA carries the stream id");
  check(f.length == 5 && memcmp(f.body, "hello", 5) == 0, "DATA payload matches");

  check(sliver_yamux_close_write(&y, sid) == 0, "close_write succeeds");
  check(peer_take_frame(&pipe, &f) == 0, "peer received the FIN frame");
  check((f.flags & F_FIN) != 0, "FIN flag set");
  check(f.stream_id == sid, "FIN carries the stream id");

  /* A second stream must take the next odd id, not reuse the first. */
  {
    uint32_t sid2 = 0;
    check(sliver_yamux_open(&y, &sid2) == 0 && sid2 == 3, "next stream id steps by 2");
    sliver_yamux_forget(&y, sid2);
  }

  sliver_yamux_forget(&y, sid);
  sliver_yamux_free(&y);
  fake_pipe_free(&pipe);
}

/* An idle pipe must read as "nothing yet", so pump reports it instead of blocking. */
static void test_pump_idle(void) {
  fake_pipe_t pipe;
  sliver_yamux_t y;
  uint32_t sid = 0;

  fake_pipe_init(&pipe);
  (void)sliver_yamux_client(&y, fake_pipe_read, fake_pipe_write, &pipe);
  (void)sliver_yamux_open(&y, &sid);
  check(sliver_yamux_pump(&y) == 1, "pump on an idle pipe reports 'nothing yet'");
  check(pipe.reads_with_no_data > 0, "the fixture reported -2 (no data) to yamux");
  check(sliver_atomic_load(&y.failed) == 0, "an idle pipe does not fail the session");
  sliver_yamux_forget(&y, sid);
  sliver_yamux_free(&y);
  fake_pipe_free(&pipe);
}

/* A go-away frame must terminate the session instead of being ignored. */
static void test_go_away(void) {
  fake_pipe_t pipe;
  sliver_yamux_t y;
  uint32_t sid = 0;
  unsigned char code[4];

  fake_pipe_init(&pipe);
  (void)sliver_yamux_client(&y, fake_pipe_read, fake_pipe_write, &pipe);
  (void)sliver_yamux_open(&y, &sid);
  put32(code, 0); /* normal termination */
  peer_push_frame(&pipe, T_GO_AWAY, 0, 0, code, sizeof(code));
  check(sliver_yamux_pump(&y) == 0, "pump consumes the go-away frame");
  check(sliver_atomic_load(&y.go_away) == 1, "go_away flag is set");
  sliver_yamux_forget(&y, sid);
  sliver_yamux_free(&y);
  fake_pipe_free(&pipe);
}

/* Inbound half: the peer acknowledges, writes a payload and half-closes.
 *
 * A protocol detail that cost a day of confusion (and is why A1 stopped at the outbound
 * half): a WINDOW_UPDATE carries its value in the header's 4-byte length field and has NO
 * body. Sending the window as a 4-byte body left those bytes in the pipe, so every later
 * frame was parsed from the wrong offset and the session stalled for 30 s inside
 * io_read_body instead of reporting a protocol error.
 *
 * The acknowledgement of one of our streams is a WINDOW_UPDATE with the SYN flag set
 * (hashicorp/yamux sends SYN|ACK); FIN travels as a WINDOW_UPDATE with the FIN flag. */
static void test_inbound(void) {
  fake_pipe_t pipe;
  sliver_yamux_t y;
  uint32_t sid = 0;
  unsigned char buf[64];
  long n;

  fake_pipe_init(&pipe);
  (void)sliver_yamux_client(&y, fake_pipe_read, fake_pipe_write, &pipe);
  (void)sliver_yamux_open(&y, &sid);
  {
    frame_t f;
    (void)peer_take_frame(&pipe, &f); /* the SYN we sent */
  }

  peer_push_frame(&pipe, T_WINDOW_UPDATE, F_SYN | F_ACK, sid, NULL, 0);
  peer_push_frame(&pipe, T_DATA, 0, sid, "world", 5);
  peer_push_frame(&pipe, T_WINDOW_UPDATE, F_FIN, sid, NULL, 0);

  check(sliver_yamux_pump(&y) == 0, "pump consumes the stream acknowledgement");
  check(y.streams[0].used == 1, "the opened stream keeps its slot");
  check(sliver_yamux_pump(&y) == 0, "pump consumes the DATA frame");
  check(sliver_yamux_pump(&y) == 0, "pump consumes the FIN frame");

  n = sliver_yamux_read(&y, sid, buf, sizeof(buf));
  check(n == 5 && memcmp(buf, "world", 5) == 0, "read returns the peer payload");
  n = sliver_yamux_read(&y, sid, buf, sizeof(buf));
  check(n == 0, "read reports clean EOF after the peer FIN");

  sliver_yamux_forget(&y, sid);
  sliver_yamux_free(&y);
  fake_pipe_free(&pipe);
}

/* A frame whose body length cannot fit the transport must fail the session instead of
 * spinning for the 30 s body timeout (that is what an unknown frame type with a garbage
 * length used to do). */
static void test_oversized_frame_fails_fast(void) {
  fake_pipe_t pipe;
  sliver_yamux_t y;
  uint32_t sid = 0;
  uint64_t started;
  unsigned long long elapsed_ms;
  int rc;

  fake_pipe_init(&pipe);
  (void)sliver_yamux_client(&y, fake_pipe_read, fake_pipe_write, &pipe);
  (void)sliver_yamux_open(&y, &sid);
  /* unknown type, length far above SLIVER_YAMUX_MAX_FRAME, no body at all */
  peer_push_frame(&pipe, 9, 0, sid, NULL, SLIVER_YAMUX_MAX_FRAME + 1u);
  started = (uint64_t)sliver_now_ms();
  rc = sliver_yamux_pump(&y);
  elapsed_ms = (unsigned long long)((uint64_t)sliver_now_ms() - started);
  check(rc == -1 && sliver_atomic_load(&y.failed) == 1, "an oversized frame body fails the session");
  check(elapsed_ms < 2000, "the failure is immediate, not a 30 s body timeout");
  sliver_yamux_forget(&y, sid);
  sliver_yamux_free(&y);
  fake_pipe_free(&pipe);
}

/* A3: the local-id judgement must not depend on a bounded ring of issued ids.
 *
 * The old implementation kept 1024 ids and dropped the oldest; a late frame for an evicted
 * id was then treated as a peer-initiated stream and got a client-parity slot. Opening more
 * streams than the old ring could hold and then replaying a SYN for stream 1 reproduces
 * exactly that: it must be recognised as ours (no pending accept, no allocation). */
static void test_late_syn_after_many_streams(void) {
  fake_pipe_t pipe;
  sliver_yamux_t y;
  uint32_t sid = 0;
  uint32_t last = 0;
  int i;

  fake_pipe_init(&pipe);
  (void)sliver_yamux_client(&y, fake_pipe_read, fake_pipe_write, &pipe);
  for (i = 0; i < 1100; ++i) {
    if (sliver_yamux_open(&y, &sid) != 0) {
      break;
    }
    last = sid;
    sliver_yamux_forget(&y, sid); /* keep the 1024-entry stream table free */
  }
  check(i == 1100, "opened 1100 streams (more than the old id ring could hold)");
  check(last == 1u + 2u * 1099u, "stream ids stay monotonic");
  check(y.next_stream_id == last + 2u, "next_stream_id keeps stepping by 2");

  /* Late SYN for our very first stream: still ours, so no accept is queued. */
  peer_push_frame(&pipe, T_WINDOW_UPDATE, F_SYN | F_ACK, 1, NULL, 0);
  check(sliver_yamux_pump(&y) == 0, "pump accepts a late SYN for an evicted local id");
  check(y.pending_count == 0, "a late local SYN is not queued as a peer stream");

  /* An even id is the server's: it must be accepted as a peer stream. */
  peer_push_frame(&pipe, T_WINDOW_UPDATE, F_SYN, 2, NULL, 0);
  check(sliver_yamux_pump(&y) == 0, "pump accepts a peer SYN");
  check(y.pending_count == 1, "an even id is queued as a peer stream");

  sliver_yamux_free(&y);
  fake_pipe_free(&pipe);
}
/* A5: an exhausted stream table must be reported, not "solved" by recycling a slot that
 * still holds data the reader has not seen. Only a stream finished in both directions and
 * fully drained may be reused. */
static void test_stream_table_exhaustion(void) {
  fake_pipe_t pipe;
  sliver_yamux_t y;
  uint32_t sid = 0;
  uint32_t first = 0;
  int i;
  int used = 0;

  fake_pipe_init(&pipe);
  (void)sliver_yamux_client(&y, fake_pipe_read, fake_pipe_write, &pipe);

  /* Fill every slot and half-close each one, but never deliver a FIN: these are exactly
   * the slots the old fallback would throw away. */
  for (i = 0; i < SLIVER_YAMUX_MAX_STREAMS; ++i) {
    if (sliver_yamux_open(&y, &sid) != 0) {
      break;
    }
    if (i == 0) {
      first = sid;
    }
    (void)sliver_yamux_close_write(&y, sid);
  }
  check(i == SLIVER_YAMUX_MAX_STREAMS, "filled every stream slot");
  for (i = 0; i < SLIVER_YAMUX_MAX_STREAMS; ++i) {
    if (y.streams[i].used) {
      used++;
    }
  }
  check(used == SLIVER_YAMUX_MAX_STREAMS, "all slots are in use");

  /* No slot is finished in both directions, so a new stream must be refused. */
  check(sliver_yamux_open(&y, &sid) == -1, "opening a stream on a full table fails");
  check(y.alloc_refused == 1, "the refusal counter reflects the exhausted table");
  check(y.alloc_total == SLIVER_YAMUX_MAX_STREAMS, "the allocation counter counts every slot");

  /* Let one stream finish completely: it becomes a legitimate victim. */
  peer_push_frame(&pipe, T_WINDOW_UPDATE, F_FIN, first, NULL, 0);
  check(sliver_yamux_pump(&y) == 0, "pump applies the FIN to the first stream");
  check(sliver_yamux_open(&y, &sid) == 0,
        "a stream finished in both directions is recycled");

  sliver_yamux_free(&y);
  fake_pipe_free(&pipe);
}
static void test_fixture_semantics(void) {
  fake_pipe_t pipe;
  unsigned char buf[32];

  fake_pipe_init(&pipe);
  check(fake_pipe_read(&pipe, buf, sizeof(buf)) == -2, "empty pipe reads as -2, not EOF");
  pipe.peer_closed = 1;
  check(fake_pipe_read(&pipe, buf, sizeof(buf)) == 0, "closed pipe reads as EOF");

  fake_pipe_free(&pipe); /* buffers from the previous init must not leak (LSan) */
  fake_pipe_init(&pipe);
  pipe.max_write_chunk = 4;
  check(fake_pipe_write(&pipe, "0123456789", 10) == 4, "write is capped at max_write_chunk");
  check(fake_pipe_peer_available(&pipe) == 4, "only the accepted bytes are readable");
  check(fake_pipe_peer_take(&pipe, buf, sizeof(buf)) == 4 && memcmp(buf, "0123", 4) == 0,
        "peer sees exactly the accepted prefix");

  fake_pipe_free(&pipe);
  fake_pipe_init(&pipe);
  pipe.write_fail_after = 1;
  check(fake_pipe_write(&pipe, "a", 1) == 1, "first write succeeds");
  check(fake_pipe_write(&pipe, "b", 1) == -1, "the injected write failure is reported");
  fake_pipe_free(&pipe);
}

/* A server message arrives as three DATA frames (74-byte signature, 4-byte length, body) once it
 * exceeds one stream window. The getsystem request is exactly that shape: 74 + 4 + 262066. */
static void test_split_envelope(void) {
  sliver_yamux_t y;
  fake_pipe_t pipe;
  uint32_t sid = 0;
  unsigned char payload[300];
  unsigned char sig[74];
  unsigned char len_le[4];
  unsigned char buf[512];
  size_t got = 0;
  size_t i;
  long n;

  for (i = 0; i < sizeof(payload); ++i) {
    payload[i] = (unsigned char)(i & 0xff);
  }
  for (i = 0; i < sizeof(sig); ++i) {
    sig[i] = (unsigned char)(0x40 + (i & 0x3f));
  }
  put32(len_le, (unsigned int)sizeof(payload));

  fake_pipe_init(&pipe);
  (void)sliver_yamux_client(&y, fake_pipe_read, fake_pipe_write, &pipe);
  peer_push_frame(&pipe, 1 /* WINDOW_UPDATE */, 1 /* SYN */, 2, NULL, 0);
  (void)sliver_yamux_pump(&y);
  check(sliver_yamux_accept(&y, &sid) == 0 && sid == 2, "split: the peer stream is accepted");
  peer_push_frame(&pipe, 0 /* DATA */, 0, 2, sig, (unsigned int)sizeof(sig));
  peer_push_frame(&pipe, 0 /* DATA */, 0, 2, len_le, 4);
  peer_push_frame(&pipe, 0 /* DATA */, 0, 2, payload, (unsigned int)sizeof(payload));
  while (got < sizeof(sig) + sizeof(len_le) + sizeof(payload)) {
    n = sliver_yamux_read(&y, 2, buf + got, sizeof(buf) - got);
    if (n <= 0) {
      break;
    }
    got += (size_t)n;
  }
  check(got == sizeof(sig) + sizeof(len_le) + sizeof(payload),
        "split: one envelope spanning three frames is read whole");
  check(memcmp(buf, sig, sizeof(sig)) == 0 &&
            memcmp(buf + sizeof(sig) + 4, payload, 16) == 0,
        "split: the bytes arrive in order");
  sliver_yamux_forget(&y, 2);
  sliver_yamux_free(&y);
  fake_pipe_free(&pipe);
}

int main(void) {
  test_outbound();
  test_inbound();
  test_oversized_frame_fails_fast();
  test_late_syn_after_many_streams();
  test_stream_table_exhaustion();
  test_pump_idle();
  test_go_away();
  test_fixture_semantics();
  test_split_envelope();

  if (failures != 0) {
    printf("%d yamux check(s) failed\n", failures);
    return 1;
  }
  printf("all yamux checks passed\n");
  return 0;
}
