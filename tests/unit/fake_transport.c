/* tests/unit/fake_transport.c - see fake_transport.h. */
#include "fake_transport.h"

#include <stdlib.h>
#include <string.h>

static int grow(unsigned char **buf, size_t *cap, size_t need) {
  unsigned char *grown;
  size_t want = *cap != 0 ? *cap : 256;

  if (need <= *cap) {
    return 0;
  }
  while (want < need) {
    if (want > (size_t)-1 / 2) {
      return -1;
    }
    want *= 2;
  }
  grown = (unsigned char *)realloc(*buf, want);
  if (grown == NULL) {
    return -1;
  }
  *buf = grown;
  *cap = want;
  return 0;
}

void fake_pipe_init(fake_pipe_t *p) {
  if (p == NULL) {
    return;
  }
  memset(p, 0, sizeof(*p));
  p->write_fail_after = -1;
}

void fake_pipe_free(fake_pipe_t *p) {
  if (p == NULL) {
    return;
  }
  free(p->to_impl);
  free(p->to_peer);
  memset(p, 0, sizeof(*p));
  p->write_fail_after = -1;
}

long fake_pipe_read(void *ctx, void *buf, size_t len) {
  fake_pipe_t *p = (fake_pipe_t *)ctx;
  size_t avail;
  size_t n;

  if (p == NULL || buf == NULL || len == 0) {
    return -1;
  }
  avail = p->to_impl_len - p->to_impl_off;
  if (avail == 0) {
    if (p->peer_closed) {
      return 0; /* clean EOF */
    }
    p->reads_with_no_data++;
    return -2; /* "nothing yet": yamux keeps a partial header and retries */
  }
  n = avail < len ? avail : len;
  memcpy(buf, p->to_impl + p->to_impl_off, n);
  p->to_impl_off += n;
  if (p->to_impl_off == p->to_impl_len) {
    p->to_impl_off = 0;
    p->to_impl_len = 0;
  }
  return (long)n;
}

long fake_pipe_write(void *ctx, const void *buf, size_t len) {
  fake_pipe_t *p = (fake_pipe_t *)ctx;
  size_t n = len;

  if (p == NULL || (buf == NULL && len != 0)) {
    return -1;
  }
  if (p->write_fail_after >= 0 && p->write_calls >= p->write_fail_after) {
    return -1;
  }
  if (p->max_write_chunk > 0 && n > (size_t)p->max_write_chunk) {
    n = (size_t)p->max_write_chunk;
  }
  if (p->to_peer_off != 0) {
    /* Compact: the peer only ever reads from the front. */
    memmove(p->to_peer, p->to_peer + p->to_peer_off, p->to_peer_len - p->to_peer_off);
    p->to_peer_len -= p->to_peer_off;
    p->to_peer_off = 0;
  }
  if (grow(&p->to_peer, &p->to_peer_cap, p->to_peer_len + n) != 0) {
    return -1;
  }
  memcpy(p->to_peer + p->to_peer_len, buf, n);
  p->to_peer_len += n;
  p->write_calls++;
  return (long)n;
}

int fake_pipe_peer_push(fake_pipe_t *p, const void *buf, size_t len) {
  if (p == NULL || (buf == NULL && len != 0)) {
    return -1;
  }
  if (p->to_impl_off != 0) {
    memmove(p->to_impl, p->to_impl + p->to_impl_off, p->to_impl_len - p->to_impl_off);
    p->to_impl_len -= p->to_impl_off;
    p->to_impl_off = 0;
  }
  if (grow(&p->to_impl, &p->to_impl_cap, p->to_impl_len + len) != 0) {
    return -1;
  }
  if (len != 0) {
    memcpy(p->to_impl + p->to_impl_len, buf, len);
    p->to_impl_len += len;
  }
  return 0;
}

size_t fake_pipe_peer_take(fake_pipe_t *p, void *buf, size_t len) {
  size_t avail;
  size_t n;

  if (p == NULL || buf == NULL) {
    return 0;
  }
  avail = p->to_peer_len - p->to_peer_off;
  n = avail < len ? avail : len;
  if (n != 0) {
    memcpy(buf, p->to_peer + p->to_peer_off, n);
    p->to_peer_off += n;
  }
  if (p->to_peer_off == p->to_peer_len) {
    p->to_peer_off = 0;
    p->to_peer_len = 0;
  }
  return n;
}

size_t fake_pipe_peer_available(const fake_pipe_t *p) {
  if (p == NULL) {
    return 0;
  }
  return p->to_peer_len - p->to_peer_off;
}
