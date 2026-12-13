/* src/modes/socks.c - SOCKS5 relay over tunnels (MsgSocksData).
 *
 * The console runs the SOCKS5 protocol itself: it opens a tunnel per connection, carries the
 * destination in SocksData.Username (host) and SocksData.Password (port), and forwards the raw bytes.
 * The implant dials that destination and pumps bytes both ways.
 */
#include "sliver/rpc.h"

#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/proto.h"

#include <stdlib.h>
#include <string.h>

#define SLIVER_SOCKS_MAX_TUNNELS 8
#define SLIVER_SOCKS_READ_CHUNK 16384
/* Bounded recv so the reader notices a close or a stop request instead of blocking forever. */
#define SLIVER_SOCKS_RECV_TIMEOUT_MS 1000

typedef struct {
  uint64_t id;
  int used;
  sliver_socket_t *sock;
  int stop;
  uint64_t sequence;
  sliver_mutex_t *lock;
} socks_tunnel_t;

typedef struct {
  socks_tunnel_t *tunnel;
} socks_reader_arg_t;

static socks_tunnel_t g_socks[SLIVER_SOCKS_MAX_TUNNELS];
static sliver_shell_send_fn g_socks_send = NULL;

void sliver_socks_set_sender(sliver_shell_send_fn fn) { g_socks_send = fn; }

/* "8080" -> 8080. Zero when the field is not a plain port number. */
static uint16_t socks_parse_port(const char *text) {
  unsigned long port = 0;
  const char *p;

  if (text == NULL || text[0] == '\0') {
    return 0;
  }
  for (p = text; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9') {
      return 0;
    }
    port = port * 10 + (unsigned long)(*p - '0');
    if (port > 65535ul) {
      return 0;
    }
  }
  return (uint16_t)port;
}

static socks_tunnel_t *socks_find(uint64_t id) {
  size_t i;
  for (i = 0; i < SLIVER_SOCKS_MAX_TUNNELS; ++i) {
    if (g_socks[i].used && g_socks[i].id == id) {
      return &g_socks[i];
    }
  }
  return NULL;
}

static socks_tunnel_t *socks_alloc(uint64_t id, sliver_socket_t *sock) {
  size_t i;
  for (i = 0; i < SLIVER_SOCKS_MAX_TUNNELS; ++i) {
    if (!g_socks[i].used) {
      g_socks[i].used = 1;
      g_socks[i].id = id;
      g_socks[i].sock = sock;
      g_socks[i].stop = 0;
      g_socks[i].sequence = 0;
      g_socks[i].lock = sliver_mutex_create();
      sliver_socket_set_recv_timeout(sock, SLIVER_SOCKS_RECV_TIMEOUT_MS);
      return &g_socks[i];
    }
  }
  return NULL;
}

static void socks_release(socks_tunnel_t *t) {
  if (t == NULL || !t->used) {
    return;
  }
  t->stop = 1;
  if (t->sock != NULL) {
    sliver_socket_close(t->sock);
    t->sock = NULL;
  }
  if (t->lock != NULL) {
    sliver_mutex_destroy(t->lock);
    t->lock = NULL;
  }
  memset(t, 0, sizeof(*t));
}

/* Sends one frame to the console. Sequence is taken under the tunnel lock so two producers cannot
 * reuse an id; the peer treats them as an ordered stream. */
static int socks_send_frame(socks_tunnel_t *t, const void *data, size_t len, int close_conn) {
  sliver_buf_t msg;
  uint64_t seq;
  int rc;

  if (g_socks_send == NULL || t == NULL) {
    return -1;
  }
  if (t->lock != NULL) {
    sliver_mutex_lock(t->lock);
  }
  seq = t->sequence;
  t->sequence++;
  if (t->lock != NULL) {
    sliver_mutex_unlock(t->lock);
  }
  sliver_buf_init(&msg);
  if (sliver_socks_data_encode(&msg, data, len, close_conn, seq, t->id) != 0) {
    sliver_buf_free(&msg);
    return -1;
  }
  rc = g_socks_send(SLIVER_MSG_SOCKS_DATA, msg.data, msg.len);
  sliver_buf_free(&msg);
  LOG_DEBUG("socks: tunnel %llu send seq=%llu len=%u close=%d rc=%d", (unsigned long long)t->id,
            (unsigned long long)seq, (unsigned)len, close_conn, rc);
  return rc == 0 ? 0 : -1;
}

/* Return path: whatever the target says goes back as frames until EOF, then one CloseConn frame. */
static void socks_reader(void *arg) {
  socks_reader_arg_t *r = (socks_reader_arg_t *)arg;
  socks_tunnel_t *t = r->tunnel;
  char buf[SLIVER_SOCKS_READ_CHUNK];
  long n;

  free(r);
  for (;;) {
    if (t->stop || t->sock == NULL) {
      break;
    }
    n = sliver_socket_recv(t->sock, buf, sizeof(buf));
    if (n < 0) {
      break; /* timeout or a dead socket: timeout is -1 with the recv timeout in place */
    }
    if (n == 0) {
      break; /* EOF */
    }
    if (socks_send_frame(t, buf, (size_t)n, 0) != 0) {
      break;
    }
  }
  if (!t->stop) {
    (void)socks_send_frame(t, NULL, 0, 1);
    LOG_INFO("socks: tunnel %llu relay finished", (unsigned long long)t->id);
  }
  socks_release(t);
}

int sliver_rpc_handle_socks_data(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_socks_data_t sd;
  socks_tunnel_t *t;

  (void)out; /* data frame: no response envelope, exactly like the shell tunnel */
  if (sliver_socks_data_decode(req->data, req->data_len, &sd) != 0) {
    LOG_WARN("socks: malformed frame dropped");
    return -2;
  }
  LOG_DEBUG("socks: tunnel %llu frame seq=%llu ack=%llu len=%u close=%d caps=0x%llx",
            (unsigned long long)sd.tunnel_id, (unsigned long long)sd.sequence,
            (unsigned long long)sd.ack, (unsigned)sd.data_len, sd.close_conn,
            (unsigned long long)sd.capabilities);

  t = socks_find(sd.tunnel_id);
  if (sd.close_conn) {
    if (t != NULL) {
      LOG_INFO("socks: tunnel %llu closed by the peer", (unsigned long long)sd.tunnel_id);
      socks_release(t);
    }
    return -2;
  }
  if (t == NULL) {
    uint16_t port = socks_parse_port(sd.password);
    sliver_socket_t *sock;
    socks_reader_arg_t *arg;
    sliver_thread_t *thread;

    if (sd.username[0] == '\0' || port == 0) {
      LOG_WARN("socks: tunnel %llu has no destination (user=%s pass=%s)",
               (unsigned long long)sd.tunnel_id, sd.username, sd.password);
      return -2;
    }
    sock = sliver_tcp_connect(sd.username, port);
    if (sock == NULL) {
      LOG_WARN("socks: tunnel %llu target %s:%u unreachable", (unsigned long long)sd.tunnel_id,
               sd.username, (unsigned)port);
      return -2;
    }
    t = socks_alloc(sd.tunnel_id, sock);
    if (t == NULL) {
      LOG_WARN("socks: tunnel table full, dropping %s:%u", sd.username, (unsigned)port);
      sliver_socket_close(sock);
      return -2;
    }
    arg = (socks_reader_arg_t *)calloc(1, sizeof(*arg));
    if (arg == NULL) {
      sliver_socket_close(sock);
      socks_release(t);
      return -2;
    }
    arg->tunnel = t;
    thread = sliver_thread_create(socks_reader, arg);
    if (thread == NULL) {
      free(arg);
      socks_release(t);
      LOG_WARN("socks: cannot start the relay thread for tunnel %llu",
               (unsigned long long)sd.tunnel_id);
      return -2;
    }
    sliver_thread_detach(thread);
    LOG_INFO("socks: tunnel %llu relay to %s:%u open", (unsigned long long)sd.tunnel_id, sd.username,
             (unsigned)port);
  }
  if (sd.data_len != 0 && t != NULL && t->sock != NULL) {
    long sent = sliver_socket_send(t->sock, sd.data, sd.data_len);
    LOG_DEBUG("socks: tunnel %llu forwarded %u byte(s) -> %ld", (unsigned long long)sd.tunnel_id,
              (unsigned)sd.data_len, sent);
  }
  /* -2: this handler answers through the reader thread, so the dispatcher must not try to emit an
   * empty reply - that wrote a 0-byte frame and killed the session. */
  return -2;
}
