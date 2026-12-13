/* src/modes/socks.c - SOCKS5 relay over tunnels (MsgSocksData).
 *
 * The console runs the SOCKS5 protocol itself: it opens a tunnel per connection, carries the
 * destination in SocksData.Username (host) and SocksData.Password (port), and forwards the raw bytes.
 * The implant only has to dial that destination and pump bytes both ways.
 *
 * Step 1 (this file): the tunnel table, the frame encoder use, and the destination dial. The reader
 * thread that pumps the target's output back is the next step; until then the dial verdict is logged
 * so the operator's real error (unreachable target) is visible.
 */
#include "sliver/rpc.h"

#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/proto.h"

#define SLIVER_SOCKS_MAX_TUNNELS 8

typedef struct {
  uint64_t id;
  int used;
  sliver_socket_t *sock;
  int stop;
  uint64_t sequence;
  sliver_mutex_t *lock;
} socks_tunnel_t;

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

int sliver_rpc_handle_socks_data(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_socks_data_t sd;
  socks_tunnel_t *t;

  (void)out; /* data frame: no response envelope, exactly like the shell tunnel */
  if (sliver_socks_data_decode(req->data, req->data_len, &sd) != 0) {
    LOG_WARN("socks: malformed frame dropped");
    return 0;
  }
  LOG_INFO("socks: tunnel %llu frame seq=%llu ack=%llu len=%u close=%d caps=0x%llx",
           (unsigned long long)sd.tunnel_id, (unsigned long long)sd.sequence,
           (unsigned long long)sd.ack, (unsigned)sd.data_len, sd.close_conn,
           (unsigned long long)sd.capabilities);

  t = socks_find(sd.tunnel_id);
  if (sd.close_conn) {
    if (t != NULL) {
      LOG_INFO("socks: tunnel %llu closed by the peer", (unsigned long long)sd.tunnel_id);
      socks_release(t);
    }
    return 0;
  }
  if (t == NULL) {
    uint16_t port = socks_parse_port(sd.password);
    sliver_socket_t *sock;

    if (sd.username[0] == '\0' || port == 0) {
      LOG_WARN("socks: tunnel %llu has no destination (user=%s pass=%s)",
               (unsigned long long)sd.tunnel_id, sd.username, sd.password);
      return 0;
    }
    sock = sliver_tcp_connect(sd.username, port);
    if (sock == NULL) {
      LOG_WARN("socks: tunnel %llu target %s:%u unreachable", (unsigned long long)sd.tunnel_id,
               sd.username, (unsigned)port);
      return 0;
    }
    t = socks_alloc(sd.tunnel_id, sock);
    if (t == NULL) {
      LOG_WARN("socks: tunnel table full, dropping %s:%u", sd.username, (unsigned)port);
      sliver_socket_close(sock);
      return 0;
    }
    LOG_INFO("socks: tunnel %llu relay to %s:%u open (pump is the next step)",
             (unsigned long long)sd.tunnel_id, sd.username, (unsigned)port);
  }
  /* Forwarding the peer's bytes to the target lands with the pump step: the socket is kept per
   * tunnel so the reader can start from exactly this state. */
  if (sd.data_len != 0 && t != NULL && t->sock != NULL) {
    long sent = sliver_socket_send(t->sock, sd.data, sd.data_len);
    LOG_DEBUG("socks: tunnel %llu forwarded %u byte(s) -> %ld", (unsigned long long)sd.tunnel_id,
              (unsigned)sd.data_len, sent);
  }
  (void)g_socks_send; /* the reader thread will use this sender for the return path */
  return 0;
}
