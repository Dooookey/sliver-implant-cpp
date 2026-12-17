/* src/modes/socks.c - SOCKS5 relay over tunnels (MsgSocksData).
 *
 * The console's in-band proxy forwards the local application's bytes verbatim, so the implant is the
 * SOCKS5 server: greeting -> optional username/password auth (credentials arrive in
 * SocksData.Username/Password) -> CONNECT(address,port) -> dial -> bidirectional relay. No flow control
 * is advertised, so frames are plain sequence-numbered data.
 */
#include "sliver/rpc.h"

#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLIVER_SOCKS_MAX_TUNNELS 8
#define SLIVER_SOCKS_READ_CHUNK 32768
#define SLIVER_SOCKS_RECV_TIMEOUT_MS 1000
#define SLIVER_SOCKS_HANDSHAKE_MAX 600

typedef enum {
  SOCKS_STATE_GREETING = 0,
  SOCKS_STATE_AUTH,
  SOCKS_STATE_CONNECT,
  SOCKS_STATE_RELAY
} socks_state_t;

typedef struct {
  uint64_t id;
  int used;
  sliver_socket_t *sock;
  int stop;
  uint64_t sequence;
  sliver_mutex_t *lock;
  socks_state_t state;
  char want_user[256];
  char want_pass[256];
  unsigned char hs[SLIVER_SOCKS_HANDSHAKE_MAX];
  size_t hs_len;
  /* SOCKS flow control V1: enabled when the peer's first data frame carries
   * CapabilitySocksFlowControlV1 (the server sends the negotiated bit on Sequence 0). */
  int flow_enabled;
  uint64_t outbound_ack;     /* cumulative ack from the console (frames it consumed) */
  uint64_t inbound_consumed; /* next inbound data sequence (frames we consumed) */
  uint64_t inbound_ack_sent;
  sliver_cond_t *flow_cond;  /* wakes a sender blocked on the V1 send window */
  int reader_running;        /* the reader thread owns t->sock; it closes it on exit */
  int closing;               /* release requested; slot waits for the reader to clean up */
} socks_tunnel_t;

typedef struct {
  socks_tunnel_t *tunnel;
} socks_reader_arg_t;

static socks_tunnel_t g_socks[SLIVER_SOCKS_MAX_TUNNELS];
static sliver_shell_send_fn g_socks_send = NULL;

void sliver_socks_set_sender(sliver_shell_send_fn fn) { g_socks_send = fn; }

static socks_tunnel_t *socks_find(uint64_t id) {
  size_t i;
  for (i = 0; i < SLIVER_SOCKS_MAX_TUNNELS; ++i) {
    if (g_socks[i].used && !g_socks[i].closing && g_socks[i].id == id) {
      return &g_socks[i];
    }
  }
  return NULL;
}

static socks_tunnel_t *socks_alloc(uint64_t id) {
  size_t i;
  for (i = 0; i < SLIVER_SOCKS_MAX_TUNNELS; ++i) {
    if (!g_socks[i].used) {
      sliver_mutex_t *lock = g_socks[i].lock;
      sliver_cond_t *cond = g_socks[i].flow_cond;
      memset(&g_socks[i], 0, sizeof(g_socks[i]));
      g_socks[i].used = 1;
      g_socks[i].id = id;
      g_socks[i].state = SOCKS_STATE_GREETING;
      /* The lock/cond belong to the slot, not to one tunnel generation: a sender
       * blocked in sliver_cond_wait must never wake on a destroyed primitive. */
      g_socks[i].lock = lock != NULL ? lock : sliver_mutex_create();
      g_socks[i].flow_cond = cond != NULL ? cond : sliver_cond_create();
      return &g_socks[i];
    }
  }
  return NULL;
}

/* Requires nothing; callers may hold no lock. The reader thread owns t->sock while
 * reader_running is set: release only marks stop/closing, wakes the window waiters and
 * shutdown()s the socket (wakes a blocked recv). The reader closes the socket and clears the
 * slot when it exits, so a fast close can no longer free the socket under the reader
 * (the old code closed/freed t->sock here while socks_reader was inside recv -> crash). */
static void socks_release(socks_tunnel_t *t) {
  if (t == NULL) {
    return;
  }
  if (t->lock != NULL) {
    sliver_mutex_lock(t->lock);
  }
  if (!t->used || t->closing) {
    if (t->lock != NULL) {
      sliver_mutex_unlock(t->lock);
    }
    return;
  }
  t->stop = 1;
  t->closing = 1;
  if (t->flow_cond != NULL) {
    sliver_cond_broadcast(t->flow_cond);
  }
  if (t->reader_running) {
    if (t->sock != NULL) {
      sliver_socket_shutdown(t->sock); /* only wakes the reader; it closes the socket itself */
    }
    if (t->lock != NULL) {
      sliver_mutex_unlock(t->lock);
    }
    return;
  }
  /* No reader thread (handshake stage or start failure): clean up here. */
  if (t->sock != NULL) {
    sliver_socket_close(t->sock);
    t->sock = NULL;
  }
  t->state = SOCKS_STATE_GREETING;
  t->hs_len = 0;
  t->sequence = 0;
  t->flow_enabled = 0;
  t->outbound_ack = 0;
  t->inbound_consumed = 0;
  t->inbound_ack_sent = 0;
  t->want_user[0] = '\0';
  t->want_pass[0] = '\0';
  t->stop = 0;
  t->closing = 0;
  t->used = 0;
  if (t->lock != NULL) {
    sliver_mutex_unlock(t->lock);
  }
}

static int socks_send_frame(socks_tunnel_t *t, const void *data, size_t len, int close_conn) {
  sliver_buf_t msg;
  uint64_t seq = 0;
  int rc;

  if (g_socks_send == NULL || t == NULL) {
    return -1;
  }
  /* V1 flow control: at most SocksFlowControlWindowV1 (64) unacknowledged data frames in
   * flight. The terminal CloseConn frame is not windowed (mirrors the Go implant). */
  for (;;) {
    int blocked = 0;

    if (t->lock != NULL) {
      sliver_mutex_lock(t->lock);
    }
    if (t->stop) {
      if (t->lock != NULL) {
        sliver_mutex_unlock(t->lock);
      }
      return -1;
    }
    if (!close_conn && t->flow_enabled &&
        (t->sequence - t->outbound_ack) >= SLIVER_SOCKS_FLOW_WINDOW_V1) {
      blocked = 1;
    } else {
      seq = t->sequence;
      t->sequence++;
    }
    if (!blocked) {
      if (t->lock != NULL) {
        sliver_mutex_unlock(t->lock);
      }
      break;
    }
    if (t->flow_cond != NULL && t->lock != NULL) {
      /* ACK frames and socks_release broadcast; the lock is released while waiting
       * and re-acquired before return, so the next loop re-checks the window. */
      (void)sliver_cond_wait(t->flow_cond, t->lock);
      sliver_mutex_unlock(t->lock);
    } else {
      if (t->lock != NULL) {
        sliver_mutex_unlock(t->lock);
      }
      sliver_sleep_ms(5);
    }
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

/* V1 pure cumulative ACK: SocksData{TunnelID, Ack}. No data, no sequence, never a new tunnel. */
static int socks_send_ack(socks_tunnel_t *t, uint64_t ack) {
  sliver_buf_t msg;
  int rc;

  if (g_socks_send == NULL || t == NULL || ack == 0) {
    return -1;
  }
  sliver_buf_init(&msg);
  if (sliver_socks_data_encode_ack(&msg, t->id, ack) != 0) {
    sliver_buf_free(&msg);
    return -1;
  }
  rc = g_socks_send(SLIVER_MSG_SOCKS_DATA, msg.data, msg.len);
  sliver_buf_free(&msg);
  LOG_DEBUG("socks: tunnel %llu ack=%llu rc=%d", (unsigned long long)t->id,
            (unsigned long long)ack, rc);
  return rc == 0 ? 0 : -1;
}

/* Return path: whatever the target says goes back as frames until EOF, then one CloseConn frame. */
static void socks_reader(void *arg) {
  socks_reader_arg_t *r = (socks_reader_arg_t *)arg;
  socks_tunnel_t *t = r->tunnel;
  uint64_t tunnel_id = t->id;
  sliver_socket_t *sock;
  char buf[SLIVER_SOCKS_READ_CHUNK];
  long n;
  int stop;

  free(r);
  if (t->lock != NULL) {
    sliver_mutex_lock(t->lock);
  }
  sock = t->sock; /* this thread owns the socket while reader_running */
  if (t->lock != NULL) {
    sliver_mutex_unlock(t->lock);
  }
  for (;;) {
    if (t->lock != NULL) {
      sliver_mutex_lock(t->lock);
    }
    stop = t->stop;
    if (t->lock != NULL) {
      sliver_mutex_unlock(t->lock);
    }
    if (stop || sock == NULL) {
      break;
    }
    n = sliver_socket_recv(sock, buf, sizeof(buf));
    if (n <= 0) {
      break; /* timeout, EOF or a dead socket */
    }
    if (socks_send_frame(t, buf, (size_t)n, 0) != 0) {
      break;
    }
  }
  if (t->lock != NULL) {
    sliver_mutex_lock(t->lock);
  }
  stop = t->stop;
  if (t->lock != NULL) {
    sliver_mutex_unlock(t->lock);
  }
  if (!stop) {
    if (t->flow_enabled && t->inbound_consumed > t->inbound_ack_sent) {
      if (socks_send_ack(t, t->inbound_consumed) == 0) {
        t->inbound_ack_sent = t->inbound_consumed;
      }
    }
    (void)socks_send_frame(t, NULL, 0, 1);
    LOG_INFO("socks: tunnel %llu relay finished", (unsigned long long)tunnel_id);
  }
  /* The reader thread owns the socket and the slot until it exits. */
  if (t->lock != NULL) {
    sliver_mutex_lock(t->lock);
  }
  if (sock != NULL) {
    sliver_socket_close(sock);
  }
  t->sock = NULL;
  t->state = SOCKS_STATE_GREETING;
  t->hs_len = 0;
  t->sequence = 0;
  t->flow_enabled = 0;
  t->outbound_ack = 0;
  t->inbound_consumed = 0;
  t->inbound_ack_sent = 0;
  t->want_user[0] = '\0';
  t->want_pass[0] = '\0';
  t->stop = 0;
  t->closing = 0;
  t->reader_running = 0;
  t->used = 0;
  if (t->lock != NULL) {
    sliver_mutex_unlock(t->lock);
  }
}

/* Drops the consumed prefix of the handshake buffer. */
static void socks_hs_consume(socks_tunnel_t *t, size_t n) {
  if (n >= t->hs_len) {
    t->hs_len = 0;
    return;
  }
  memmove(t->hs, t->hs + n, t->hs_len - n);
  t->hs_len -= n;
}

static void socks_reply(socks_tunnel_t *t, const unsigned char *reply, size_t len) {
  (void)socks_send_frame(t, reply, len, 0);
}

/* Sends a SOCKS5 CONNECT failure: 05 REP 00 01 0 0 0 0. */
static void socks_reply_fail(socks_tunnel_t *t, unsigned char rep) {
  unsigned char buf[10];
  buf[0] = 0x05;
  buf[1] = rep;
  buf[2] = 0x00;
  buf[3] = 0x01;
  memset(buf + 4, 0, 6);
  socks_reply(t, buf, sizeof(buf));
}

static int socks_start_relay(socks_tunnel_t *t, const char *host, uint16_t port) {
  sliver_socket_t *sock;
  socks_reader_arg_t *arg;
  sliver_thread_t *thread;
  unsigned char ok[10];

  sock = sliver_tcp_connect(host, port);
  if (sock == NULL) {
    LOG_WARN("socks: tunnel %llu target %s:%u unreachable", (unsigned long long)t->id, host,
             (unsigned)port);
    socks_reply_fail(t, 0x05); /* connection refused */
    return -1;
  }
  t->sock = sock;
  sliver_socket_set_recv_timeout(sock, SLIVER_SOCKS_RECV_TIMEOUT_MS);
  t->state = SOCKS_STATE_RELAY;
  ok[0] = 0x05;
  ok[1] = 0x00;
  ok[2] = 0x00;
  ok[3] = 0x01;
  memset(ok + 4, 0, 6); /* BND.ADDR 0.0.0.0:0 - the console only needs the success code */
  socks_reply(t, ok, sizeof(ok));

  arg = (socks_reader_arg_t *)calloc(1, sizeof(*arg));
  if (arg == NULL) {
    socks_release(t);
    return -1;
  }
  arg->tunnel = t;
  t->reader_running = 1; /* from here on the reader thread owns t->sock */
  thread = sliver_thread_create(socks_reader, arg);
  if (thread == NULL) {
    t->reader_running = 0;
    free(arg);
    socks_release(t);
    LOG_WARN("socks: cannot start the relay thread for tunnel %llu", (unsigned long long)t->id);
    return -1;
  }
  sliver_thread_detach(thread);
  LOG_INFO("socks: tunnel %llu relay to %s:%u open", (unsigned long long)t->id, host,
           (unsigned)port);
  return 0;
}

/* Consumes whatever handshake bytes are buffered. Returns 1 when the handshake is done and the rest of
 * the buffer (if any) is payload, 0 when more bytes are needed, -1 when the tunnel must be dropped. */
static int socks_handshake(socks_tunnel_t *t) {
  for (;;) {
    if (t->state == SOCKS_STATE_RELAY) {
      return 1;
    }
    if (t->state == SOCKS_STATE_GREETING) {
      size_t need;
      unsigned char reply[2];
      int want_auth;

      if (t->hs_len < 2) {
        return 0;
      }
      if (t->hs[0] != 0x05) {
        LOG_WARN("socks: tunnel %llu bad version %02x", (unsigned long long)t->id, t->hs[0]);
        return -1;
      }
      need = 2u + (size_t)t->hs[1];
      if (t->hs_len < need) {
        return 0;
      }
      want_auth = (t->want_user[0] != '\0');
      reply[0] = 0x05;
      reply[1] = want_auth ? 0x02 : 0x00;
      socks_reply(t, reply, sizeof(reply));
      socks_hs_consume(t, need);
      t->state = want_auth ? SOCKS_STATE_AUTH : SOCKS_STATE_CONNECT;
      continue;
    }
    if (t->state == SOCKS_STATE_AUTH) {
      size_t ulen, plen, need;
      unsigned char reply[2];

      if (t->hs_len < 2) {
        return 0;
      }
      if (t->hs[0] != 0x01) {
        LOG_WARN("socks: tunnel %llu bad auth version %02x", (unsigned long long)t->id, t->hs[0]);
        return -1;
      }
      ulen = (size_t)t->hs[1];
      if (t->hs_len < 2 + ulen + 1) {
        return 0;
      }
      plen = (size_t)t->hs[2 + ulen];
      need = 2 + ulen + 1 + plen;
      if (t->hs_len < need) {
        return 0;
      }
      reply[0] = 0x01;
      reply[1] = 0x00;
      socks_reply(t, reply, sizeof(reply));
      socks_hs_consume(t, need);
      t->state = SOCKS_STATE_CONNECT;
      continue;
    }
    /* CONNECT: 05 CMD RSV ATYP ADDR PORT */
    if (t->hs_len < 4) {
      return 0;
    }
    if (t->hs[0] != 0x05) {
      return -1;
    }
    if (t->hs[1] != 0x01) {
      LOG_WARN("socks: tunnel %llu unsupported CMD %02x", (unsigned long long)t->id, t->hs[1]);
      socks_reply_fail(t, 0x07); /* command not supported */
      return -1;
    }
    {
      unsigned char atyp = t->hs[3];
      size_t addr_off = 4;
      size_t addr_len = 0;
      size_t need;
      char host[256];
      uint16_t port = 0;

      host[0] = '\0';
      if (atyp == 0x01) {
        addr_len = 4;
      } else if (atyp == 0x03) {
        if (t->hs_len < 5) {
          return 0;
        }
        addr_len = (size_t)t->hs[4];
        addr_off = 5;
      } else if (atyp == 0x04) {
        addr_len = 16;
      } else {
        LOG_WARN("socks: tunnel %llu bad ATYP %02x", (unsigned long long)t->id, atyp);
        socks_reply_fail(t, 0x08); /* address type not supported */
        return -1;
      }
      need = addr_off + addr_len + 2;
      if (t->hs_len < need) {
        return 0;
      }
      if (atyp == 0x01) {
        (void)snprintf(host, sizeof(host), "%u.%u.%u.%u", t->hs[addr_off], t->hs[addr_off + 1],
                       t->hs[addr_off + 2], t->hs[addr_off + 3]);
      } else if (atyp == 0x03) {
        size_t i;
        if (addr_len >= sizeof(host)) {
          socks_reply_fail(t, 0x08);
          return -1;
        }
        for (i = 0; i < addr_len; ++i) {
          host[i] = (char)t->hs[addr_off + i];
        }
        host[addr_len] = '\0';
      } else {
        (void)snprintf(host, sizeof(host), "%x:%x:%x:%x:%x:%x:%x:%x", t->hs[addr_off],
                       (unsigned)((t->hs[addr_off + 1] << 8) | t->hs[addr_off + 2]),
                       (unsigned)((t->hs[addr_off + 3] << 8) | t->hs[addr_off + 4]),
                       (unsigned)((t->hs[addr_off + 5] << 8) | t->hs[addr_off + 6]),
                       (unsigned)((t->hs[addr_off + 7] << 8) | t->hs[addr_off + 8]),
                       (unsigned)((t->hs[addr_off + 9] << 8) | t->hs[addr_off + 10]),
                       (unsigned)((t->hs[addr_off + 11] << 8) | t->hs[addr_off + 12]),
                       (unsigned)((t->hs[addr_off + 13] << 8) | t->hs[addr_off + 14]));
        LOG_WARN("socks: tunnel %llu IPv6 target %s (dial may fail)", (unsigned long long)t->id, host);
      }
      port = (uint16_t)(((uint16_t)t->hs[addr_off + addr_len] << 8) | t->hs[addr_off + addr_len + 1]);
      socks_hs_consume(t, need);
      if (socks_start_relay(t, host, port) != 0) {
        return -1;
      }
      return 1;
    }
  }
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

  /* V1 ACK control frames are out-of-band: they must never allocate or resurrect a tunnel. */
  if (sd.ack != 0) {
    int canonical = (sd.data_len == 0 && !sd.close_conn && sd.sequence == 0 &&
                     sd.username[0] == '\0' && sd.password[0] == '\0' &&
                     sd.capabilities == 0);
    t = socks_find(sd.tunnel_id);
    if (!canonical) {
      LOG_WARN("socks: tunnel %llu malformed ack frame", (unsigned long long)sd.tunnel_id);
      if (t != NULL) {
        socks_release(t);
      }
      return -2;
    }
    if (t == NULL || t->stop) {
      return -2;
    }
    if (t->flow_enabled) {
      int violation = 0;
      if (t->lock != NULL) {
        sliver_mutex_lock(t->lock);
      }
      if (sd.ack > t->sequence) {
        violation = 1;
      } else if (sd.ack > t->outbound_ack) {
        t->outbound_ack = sd.ack;
        if (t->flow_cond != NULL) {
          sliver_cond_broadcast(t->flow_cond); /* wake a sender waiting on the window */
        }
      }
      if (t->lock != NULL) {
        sliver_mutex_unlock(t->lock);
      }
      if (violation) {
        LOG_WARN("socks: tunnel %llu ack %llu ahead of sent %llu",
                 (unsigned long long)sd.tunnel_id, (unsigned long long)sd.ack,
                 (unsigned long long)t->sequence);
        socks_release(t);
      }
    }
    return -2;
  }

  t = socks_find(sd.tunnel_id);
  if (sd.close_conn) {
    if (t != NULL) {
      /* V1: flush the cumulative ack for everything consumed before the terminal. */
      if (t->flow_enabled && t->inbound_consumed > t->inbound_ack_sent) {
        if (socks_send_ack(t, t->inbound_consumed) == 0) {
          t->inbound_ack_sent = t->inbound_consumed;
        }
      }
      LOG_INFO("socks: tunnel %llu closed by the peer", (unsigned long long)sd.tunnel_id);
      socks_release(t);
    }
    return -2;
  }
  if (t == NULL) {
    t = socks_alloc(sd.tunnel_id);
    if (t == NULL) {
      LOG_WARN("socks: tunnel table full, dropping tunnel %llu",
               (unsigned long long)sd.tunnel_id);
      return -2;
    }
    (void)snprintf(t->want_user, sizeof(t->want_user), "%s", sd.username);
    (void)snprintf(t->want_pass, sizeof(t->want_pass), "%s", sd.password);
    /* Only the first ordered frame (Sequence 0) can activate the extension. */
    t->flow_enabled = (sd.sequence == 0 &&
                       (sd.capabilities & SLIVER_REG_CAP_SOCKS_FLOW_CONTROL_V1) != 0);
    LOG_INFO("socks: tunnel %llu opened (auth=%s, flow=%s)", (unsigned long long)sd.tunnel_id,
             t->want_user[0] != '\0' ? "user/pass" : "none",
             t->flow_enabled ? "V1" : "V0");
  }

  /* V1 receive side: data frames must arrive as 0,1,2,... (the transport is ordered). */
  if (t->flow_enabled && sd.data_len != 0 && sd.sequence != t->inbound_consumed) {
    LOG_WARN("socks: tunnel %llu sequence %llu != expected %llu, closing",
             (unsigned long long)t->id, (unsigned long long)sd.sequence,
             (unsigned long long)t->inbound_consumed);
    socks_release(t);
    return -2;
  }

  if (sd.data_len != 0) {
    size_t room;
    size_t take;

    room = sizeof(t->hs) - t->hs_len;
    take = sd.data_len < room ? sd.data_len : room;
    if (take != 0) {
      memcpy(t->hs + t->hs_len, sd.data, take);
      t->hs_len += take;
    }
    if (t->state != SOCKS_STATE_RELAY) {
      int hs = socks_handshake(t);
      if (hs < 0) {
        socks_release(t);
        return -2;
      }
    }
    if (t->state == SOCKS_STATE_RELAY && t->hs_len != 0) {
      long sent = sliver_socket_send(t->sock, t->hs, t->hs_len);
      LOG_DEBUG("socks: tunnel %llu forwarded %u byte(s) -> %ld", (unsigned long long)t->id,
                (unsigned)t->hs_len, sent);
      t->hs_len = 0;
    }
  }
  /* V1: count the consumed inbound frame and emit a cumulative ACK every AckBatchV1 frames. */
  if (t->flow_enabled && sd.data_len != 0 && t->used) {
    t->inbound_consumed = sd.sequence + 1;
    if (t->inbound_consumed - t->inbound_ack_sent >= SLIVER_SOCKS_FLOW_ACK_BATCH_V1) {
      if (socks_send_ack(t, t->inbound_consumed) == 0) {
        t->inbound_ack_sent = t->inbound_consumed;
      }
    }
  }
  /* -2: this handler answers through its own frames (handshake replies and the reader thread), so the
   * dispatcher must not emit an empty reply - that wrote a 0-byte frame and killed the session. */
  return -2;
}
