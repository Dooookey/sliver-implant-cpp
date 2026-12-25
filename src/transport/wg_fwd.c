/* src/transport/wg_fwd.c - wg-portfwd forwarders over the WireGuard tunnel (stage D-1). */
#include "sliver/wg_fwd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sliver/crypto.h"
#include "sliver/log.h"
#include "sliver/platform.h"

#define WGFWD_MAX_LISTENERS 16
#define WGFWD_MAX_CONNS 32
#define WGFWD_RX_CAP 65536u
#define WGFWD_TX_CAP (256u * 1024u)
#define WGFWD_MSS 1200u
#define WGFWD_RTO_MS 300
#define WGFWD_SYN_TIMEOUT_MS 10000
#define WGFWD_MAX_SOCKS 8
#define WGFWD_SOCKS_TIMEOUT_MS 15000

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

typedef struct {
  int used;
  int32_t id;
  uint16_t port;
  char remote[128];
} wgfwd_listener_t;

typedef struct {
  int used;
  int32_t id;
  uint16_t port;
} wgfwd_socks_t;

typedef struct {
  int used;
  int state; /* 1 = SYN received, SYN-ACK sent; 2 = established */
  int stop;
  int dead;
  int rst_sent;
  int fin_sent;
  int fin_acked;
  int peer_fin;
  int os_eof;
  int worker_running;
  int worker_done;
  uint32_t remote_ip, local_ip;
  uint16_t remote_port, local_port;
  uint32_t snd_una, snd_nxt, rcv_nxt;
  size_t sent_off;
  uint16_t peer_wnd;
  uint32_t mss;
  uint8_t *rx;
  size_t rx_len, rx_cap;
  uint8_t *tx;
  size_t tx_len, tx_cap;
  int64_t created_ms;
  int64_t last_data_tx_ms;
  int32_t listener_id;
  int socks; /* 1 = wg-socks listener connection (SOCKS5 handshake then dial) */
  int32_t socks_id;
  char remote[128];
  sliver_socket_t *os;
} wgfwd_conn_t;

struct sliver_wgfwd {
  int dead;
  uint32_t local_ip;
  sliver_mutex_t *lock;
  wgfwd_listener_t listeners[WGFWD_MAX_LISTENERS];
  wgfwd_socks_t socks[WGFWD_MAX_SOCKS];
  wgfwd_conn_t conns[WGFWD_MAX_CONNS];
  int32_t next_id;
  int32_t next_socks_id;
};

static sliver_wgfwd_t *g_current = NULL;

/* --- byte helpers ------------------------------------------------------- */

static void put_be16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void put_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static uint16_t get_be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }

static uint32_t get_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t csum_add(uint32_t sum, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  while (len > 1) {
    sum += ((uint32_t)p[0] << 8) | p[1];
    p += 2;
    len -= 2;
  }
  if (len != 0) {
    sum += (uint32_t)p[0] << 8;
  }
  return sum;
}

static uint16_t csum_fold(uint32_t sum) {
  while ((sum >> 16) != 0) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

static void fwd_ip_str(uint32_t ip, char *out, size_t cap) {
  (void)snprintf(out, cap, "%u.%u.%u.%u", (unsigned)((ip >> 24) & 255),
                 (unsigned)((ip >> 16) & 255), (unsigned)((ip >> 8) & 255),
                 (unsigned)(ip & 255));
}

static uint32_t fwd_random_iss(void) {
  uint8_t rb[4];
  uint32_t v;
  if (sliver_random_bytes(rb, sizeof(rb)) != 0) {
    return 0x12345678u;
  }
  v = get_be32(rb);
  return v == 0 ? 1 : v;
}

/* --- TCP segment building ----------------------------------------------- */

static int fwd_seg_send(wgfwd_conn_t *c, sliver_wg_device_t *dev, uint8_t flags,
                        uint32_t seq, const uint8_t *data, size_t len) {
  uint8_t pkt[1500];
  uint8_t pseudo[12];
  uint8_t *tcp;
  size_t total = 20 + 20 + len;
  uint32_t sum;
  uint16_t win;

  if (len > WGFWD_MSS || total > sizeof(pkt) || dev == NULL) {
    return -1;
  }
  memset(pkt, 0, total);
  pkt[0] = 0x45;
  put_be16(pkt + 2, (uint16_t)total);
  put_be16(pkt + 6, 0x4000);
  pkt[8] = 64;
  pkt[9] = 6;
  put_be32(pkt + 12, c->local_ip);
  put_be32(pkt + 16, c->remote_ip);
  put_be16(pkt + 10, csum_fold(csum_add(0, pkt, 20)));

  tcp = pkt + 20;
  put_be16(tcp, c->local_port);
  put_be16(tcp + 2, c->remote_port);
  put_be32(tcp + 4, seq);
  put_be32(tcp + 8, c->rcv_nxt);
  tcp[12] = 0x50;
  tcp[13] = flags;
  win = (uint16_t)((WGFWD_RX_CAP - c->rx_len) > 65535u ? 65535u : (WGFWD_RX_CAP - c->rx_len));
  put_be16(tcp + 14, win);
  if (len != 0) {
    memcpy(tcp + 20, data, len);
  }
  put_be32(pseudo, c->local_ip);
  put_be32(pseudo + 4, c->remote_ip);
  pseudo[8] = 0;
  pseudo[9] = 6;
  put_be16(pseudo + 10, (uint16_t)(20 + len));
  sum = csum_add(0, pseudo, sizeof(pseudo));
  sum = csum_add(sum, tcp, 20 + len);
  put_be16(tcp + 16, csum_fold(sum));

  return sliver_wg_device_send(dev, pkt, total);
}

/* --- lookups / allocation ----------------------------------------------- */

static wgfwd_listener_t *fwd_find_listener(wgfwd_listener_t *listeners, uint16_t port) {
  int i;
  for (i = 0; i < WGFWD_MAX_LISTENERS; ++i) {
    if (listeners[i].used && listeners[i].port == port) {
      return &listeners[i];
    }
  }
  return NULL;
}

static wgfwd_socks_t *fwd_find_socks(wgfwd_socks_t *socks, uint16_t port) {
  int i;
  for (i = 0; i < WGFWD_MAX_SOCKS; ++i) {
    if (socks[i].used && socks[i].port == port) {
      return &socks[i];
    }
  }
  return NULL;
}

static wgfwd_conn_t *fwd_find_conn(sliver_wgfwd_t *f, uint32_t remote_ip, uint16_t remote_port,
                                   uint32_t local_ip, uint16_t local_port) {
  int i;
  for (i = 0; i < WGFWD_MAX_CONNS; ++i) {
    wgfwd_conn_t *c = &f->conns[i];
    if (c->used && c->remote_ip == remote_ip && c->remote_port == remote_port &&
        c->local_ip == local_ip && c->local_port == local_port) {
      return c;
    }
  }
  return NULL;
}

static wgfwd_conn_t *fwd_alloc_conn(sliver_wgfwd_t *f) {
  int i;
  for (i = 0; i < WGFWD_MAX_CONNS; ++i) {
    if (!f->conns[i].used) {
      wgfwd_conn_t *c = &f->conns[i];
      memset(c, 0, sizeof(*c));
      c->used = 1;
      c->mss = WGFWD_MSS;
      c->peer_wnd = 65535;
      return c;
    }
  }
  return NULL;
}

/* --- pump-side helpers (called with f->lock held) ----------------------- */

static void fwd_flush(sliver_wgfwd_t *f, sliver_wg_device_t *dev, wgfwd_conn_t *c,
                      int64_t now) {
  (void)f;
  if (c->state != 2 || c->dead) {
    return;
  }
  for (;;) {
    size_t inflight = c->sent_off;
    size_t n;
    if (c->sent_off >= c->tx_len) {
      break;
    }
    if (c->peer_wnd != 0 && inflight >= (size_t)c->peer_wnd) {
      break;
    }
    n = c->tx_len - c->sent_off;
    if (n > c->mss) {
      n = c->mss;
    }
    if (c->peer_wnd != 0) {
      size_t room = (size_t)c->peer_wnd - inflight;
      if (n > room) {
        n = room;
      }
    }
    if (n == 0) {
      break;
    }
    if (fwd_seg_send(c, dev, F_ACK, c->snd_nxt, c->tx + c->sent_off, n) != 0) {
      break;
    }
    c->sent_off += n;
    c->snd_nxt += n;
    c->last_data_tx_ms = now;
  }
  if (c->os_eof && !c->fin_sent && c->sent_off >= c->tx_len) {
    if (fwd_seg_send(c, dev, F_FIN | F_ACK, c->snd_nxt, NULL, 0) == 0) {
      c->snd_nxt += 1;
      c->fin_sent = 1;
      c->last_data_tx_ms = now;
    }
  }
}

/* --- relay worker ------------------------------------------------------- */

/* --- socks worker helpers ------------------------------------------------- */

/* Worker-side read of the tunnel rx buffer; blocks until n bytes or the conn dies. */
static int fwd_worker_rx_read(sliver_wgfwd_t *f, wgfwd_conn_t *c, uint8_t *out, size_t n,
                              int timeout_ms) {
  size_t got = 0;
  uint64_t deadline = sliver_now_ms() + (uint64_t)timeout_ms;
  while (got < n) {
    size_t take = 0;
    sliver_mutex_lock(f->lock);
    if (f->dead || c->stop || c->dead) {
      sliver_mutex_unlock(f->lock);
      return -1;
    }
    take = c->rx_len;
    if (take > n - got) {
      take = n - got;
    }
    if (take != 0) {
      memcpy(out + got, c->rx, take);
      memmove(c->rx, c->rx + take, c->rx_len - take);
      c->rx_len -= take;
      got += take;
    }
    sliver_mutex_unlock(f->lock);
    if (take != 0) {
      continue;
    }
    if (sliver_now_ms() >= deadline) {
      return -1;
    }
    sliver_sleep_ms(5);
  }
  return 0;
}

/* Worker-side append to the tunnel tx buffer (the pump flushes it as TCP segments). */
static int fwd_worker_tx_write(sliver_wgfwd_t *f, wgfwd_conn_t *c, const uint8_t *data,
                               size_t n) {
  size_t off = 0;
  while (off < n) {
    int stop = 0;
    size_t room;
    sliver_mutex_lock(f->lock);
    stop = f->dead || c->stop || c->dead;
    if (!stop) {
      room = WGFWD_TX_CAP - c->tx_len;
      if (room > n - off) {
        room = n - off;
      }
      if (room != 0) {
        if (c->tx_len + room > c->tx_cap) {
          size_t ncap = c->tx_cap == 0 ? 8192 : c->tx_cap * 2;
          uint8_t *nb;
          while (ncap < c->tx_len + room) {
            ncap *= 2;
          }
          if (ncap > WGFWD_TX_CAP) {
            ncap = WGFWD_TX_CAP;
          }
          nb = (uint8_t *)realloc(c->tx, ncap);
          if (nb != NULL) {
            c->tx = nb;
            c->tx_cap = ncap;
          } else {
            room = 0;
          }
        }
        if (room != 0) {
          memcpy(c->tx + c->tx_len, data + off, room);
          c->tx_len += room;
          off += room;
        }
      }
    }
    sliver_mutex_unlock(f->lock);
    if (stop) {
      return -1;
    }
    if (off >= n) {
      break;
    }
    sliver_sleep_ms(5);
  }
  return 0;
}

/* SOCKS5 reply: VER REP RSV ATYP=1 BND=0.0.0.0:0 (10 bytes). */
static int fwd_socks_reply(sliver_wgfwd_t *f, wgfwd_conn_t *c, uint8_t rep) {
  uint8_t r[10];
  memset(r, 0, sizeof(r));
  r[0] = 0x05;
  r[1] = rep;
  r[3] = 0x01;
  return fwd_worker_tx_write(f, c, r, sizeof(r));
}

/* SOCKS5 server side: no-auth greeting + CONNECT request (IPv4 / domain / IPv6).
 * Returns 0 and fills host/port; errors reply to the client (0x07/0x08/0x01) where the
 * protocol expects it. */
static int fwd_socks_handshake(sliver_wgfwd_t *f, wgfwd_conn_t *c, char *host, size_t host_cap,
                               uint16_t *port_out) {
  uint8_t b[300];
  uint8_t nm, i, has_noauth = 0, rep[2], atyp;

  if (fwd_worker_rx_read(f, c, b, 2, WGFWD_SOCKS_TIMEOUT_MS) != 0 || b[0] != 0x05) {
    return -1;
  }
  nm = b[1];
  if (nm == 0) {
    rep[0] = 0x05;
    rep[1] = 0xFF;
    (void)fwd_worker_tx_write(f, c, rep, 2);
    return -1;
  }
  if (fwd_worker_rx_read(f, c, b, nm, WGFWD_SOCKS_TIMEOUT_MS) != 0) {
    return -1;
  }
  for (i = 0; i < nm; ++i) {
    if (b[i] == 0x00) {
      has_noauth = 1;
    }
  }
  rep[0] = 0x05;
  rep[1] = has_noauth ? 0x00 : 0xFF;
  if (fwd_worker_tx_write(f, c, rep, 2) != 0 || !has_noauth) {
    return -1;
  }
  if (fwd_worker_rx_read(f, c, b, 4, WGFWD_SOCKS_TIMEOUT_MS) != 0 || b[0] != 0x05) {
    return -1;
  }
  if (b[1] != 0x01) { /* only CONNECT */
    (void)fwd_socks_reply(f, c, 0x07);
    return -1;
  }
  atyp = b[3];
  if (atyp == 0x01) {
    if (fwd_worker_rx_read(f, c, b, 4, WGFWD_SOCKS_TIMEOUT_MS) != 0) {
      return -1;
    }
    (void)snprintf(host, host_cap, "%u.%u.%u.%u", (unsigned)b[0], (unsigned)b[1],
                   (unsigned)b[2], (unsigned)b[3]);
  } else if (atyp == 0x03) {
    uint8_t dlen;
    if (fwd_worker_rx_read(f, c, &dlen, 1, WGFWD_SOCKS_TIMEOUT_MS) != 0 || dlen == 0) {
      return -1;
    }
    if (fwd_worker_rx_read(f, c, b, dlen, WGFWD_SOCKS_TIMEOUT_MS) != 0) {
      return -1;
    }
    if ((size_t)dlen + 1 > host_cap) {
      (void)fwd_socks_reply(f, c, 0x01);
      return -1;
    }
    memcpy(host, b, dlen);
    host[dlen] = '\0';
  } else if (atyp == 0x04) {
    char *w = host;
    size_t left = host_cap;
    int g;
    if (fwd_worker_rx_read(f, c, b, 16, WGFWD_SOCKS_TIMEOUT_MS) != 0) {
      return -1;
    }
    for (g = 0; g < 8; ++g) {
      unsigned v = ((unsigned)b[2 * g] << 8) | b[2 * g + 1];
      int wl = snprintf(w, left, "%s%x", g == 0 ? "" : ":", v);
      if (wl < 0 || (size_t)wl >= left) {
        (void)fwd_socks_reply(f, c, 0x01);
        return -1;
      }
      w += wl;
      left -= (size_t)wl;
    }
  } else {
    (void)fwd_socks_reply(f, c, 0x08);
    return -1;
  }
  if (fwd_worker_rx_read(f, c, b, 2, WGFWD_SOCKS_TIMEOUT_MS) != 0) {
    return -1;
  }
  *port_out = (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
  return 0;
}

typedef struct {
  sliver_wgfwd_t *f;
  int idx;
} fwd_worker_arg_t;

static void fwd_worker(void *argp) {
  fwd_worker_arg_t *arg = (fwd_worker_arg_t *)argp;
  sliver_wgfwd_t *f = arg->f;
  wgfwd_conn_t *c = &f->conns[arg->idx];
  sliver_socket_t *s = NULL;
  char host[120];
  uint16_t port = 0;
  char *colon;
  int normal_close = 0;
  uint8_t buf[8192];
  int i;

  free(arg);
  if (c->socks) {
    uint16_t sport2 = 0;
    if (fwd_socks_handshake(f, c, host, sizeof(host), &sport2) != 0) {
      /* A protocol error may have queued an error reply (0x07/0x08/0x01): let the pump
       * flush it and send FIN instead of resetting the operator's connection. */
      normal_close = 1;
      goto done;
    }
    port = sport2;
    s = sliver_tcp_connect(host, port);
    if (s == NULL) {
      LOG_DEBUG("wg-socks: target connect failed (%s:%u)", host, (unsigned)port);
      (void)fwd_socks_reply(f, c, 0x05);
      /* Deliver the 0x05 reply, then close with FIN: previously the RST raced ahead of
       * the queued reply (dead conn is never flushed), so the operator saw only a reset. */
      normal_close = 1;
      goto done;
    }
    if (fwd_socks_reply(f, c, 0x00) != 0) {
      sliver_socket_close(s);
      s = NULL;
      goto done;
    }
  } else {
    (void)snprintf(host, sizeof(host), "%s", c->remote);
    colon = strrchr(host, ':');
    if (colon == NULL) {
      goto done;
    }
    *colon = '\0';
    port = (uint16_t)atoi(colon + 1);
    if (host[0] == '\0' || port == 0) {
      goto done;
    }
    s = sliver_tcp_connect(host, port);
    if (s == NULL) {
      LOG_DEBUG("wg-portfwd: target connect failed (%s:%u)", host, (unsigned)port);
      goto done;
    }
  }
  sliver_socket_set_recv_timeout(s, 50);
  sliver_socket_set_send_timeout(s, 5000);
  sliver_mutex_lock(f->lock);
  c->os = s;
  sliver_mutex_unlock(f->lock);
  LOG_DEBUG("wg-portfwd: relay up -> %s:%u", host, (unsigned)port);

  for (;;) {
    size_t take = 0;
    int peer_fin = 0, rx_empty = 1, stop = 0, dead = 0;
    long n;

    sliver_mutex_lock(f->lock);
    stop = f->dead || c->stop;
    dead = c->dead;
    if (!stop && !dead) {
      take = c->rx_len;
      if (take > sizeof(buf)) {
        take = sizeof(buf);
      }
      if (take != 0) {
        memcpy(buf, c->rx, take);
        memmove(c->rx, c->rx + take, c->rx_len - take);
        c->rx_len -= take;
      }
      peer_fin = c->peer_fin;
      rx_empty = c->rx_len == 0;
    }
    sliver_mutex_unlock(f->lock);
    if (stop || dead) {
      break;
    }
    if (take != 0) {
      if (sliver_socket_send(s, buf, take) != (long)take) {
        break; /* target gone */
      }
      continue;
    }
    if (peer_fin && rx_empty) {
      normal_close = 1;
      break;
    }
    n = sliver_socket_recv(s, buf, sizeof(buf));
    if (n > 0) {
      int aborted = 0;
      for (;;) {
        int room;
        sliver_mutex_lock(f->lock);
        aborted = f->dead || c->stop || c->dead;
        room = !aborted && (c->tx_len + (size_t)n <= WGFWD_TX_CAP);
        if (room) {
          if (c->tx_len + (size_t)n > c->tx_cap) {
            size_t ncap = c->tx_cap == 0 ? 8192 : c->tx_cap * 2;
            uint8_t *nb;
            while (ncap < c->tx_len + (size_t)n) {
              ncap *= 2;
            }
            if (ncap > WGFWD_TX_CAP) {
              ncap = WGFWD_TX_CAP;
            }
            nb = (uint8_t *)realloc(c->tx, ncap);
            if (nb == NULL) {
              room = 0;
            } else {
              c->tx = nb;
              c->tx_cap = ncap;
            }
          }
          if (room) {
            memcpy(c->tx + c->tx_len, buf, (size_t)n);
            c->tx_len += (size_t)n;
          }
        }
        sliver_mutex_unlock(f->lock);
        if (aborted) {
          break;
        }
        if (room) {
          break;
        }
        sliver_sleep_ms(5);
      }
      if (aborted) {
        break;
      }
      continue;
    }
    if (n == 0) {
      normal_close = 1;
      break;
    }
    /* n < 0: receive timeout (nothing to read yet) or a hard error; loop. */
  }
done:
  if (s != NULL) {
    sliver_socket_close(s);
    sliver_mutex_lock(f->lock);
    c->os = NULL;
    sliver_mutex_unlock(f->lock);
  }
  sliver_mutex_lock(f->lock);
  c->worker_done = 1;
  c->worker_running = 0;
  if (normal_close) {
    c->os_eof = 1;
  } else if (!c->dead) {
    c->stop = 1;
    c->dead = 1;
  }
  sliver_mutex_unlock(f->lock);
  (void)i;
}

static void fwd_start_worker(sliver_wgfwd_t *f, wgfwd_conn_t *c) {
  fwd_worker_arg_t *arg;
  sliver_thread_t *thr;

  if (c->worker_running) {
    return;
  }
  arg = (fwd_worker_arg_t *)calloc(1, sizeof(*arg));
  if (arg == NULL) {
    c->stop = 1;
    c->dead = 1;
    return;
  }
  arg->f = f;
  arg->idx = (int)(c - f->conns);
  c->worker_running = 1;
  thr = sliver_thread_create(fwd_worker, arg);
  if (thr == NULL) {
    c->worker_running = 0;
    c->stop = 1;
    c->dead = 1;
    free(arg);
    return;
  }
  sliver_thread_detach(thr);
}

/* Is this port one of the listener ports? Returns listener id (portfwd/socks) + kind. */
static wgfwd_conn_t *fwd_accept_syn(sliver_wgfwd_t *f, sliver_wg_device_t *dev, uint32_t src,
                                    uint16_t sport, uint32_t dst, uint16_t dport, uint32_t seq,
                                    uint16_t win, const uint8_t *tcp, size_t off, int64_t now,
                                    wgfwd_listener_t *l, wgfwd_socks_t *sk) {
  uint32_t iss = fwd_random_iss();
  wgfwd_conn_t *c = fwd_alloc_conn(f);
  if (c == NULL) {
    return NULL;
  }
  c->remote_ip = src;
  c->remote_port = sport;
  c->local_ip = dst;
  c->local_port = dport;
  c->rcv_nxt = seq + 1;
  c->snd_una = iss;
  c->peer_wnd = win != 0 ? win : 65535;
  c->created_ms = now;
  if (l != NULL) {
    c->listener_id = l->id;
    (void)snprintf(c->remote, sizeof(c->remote), "%s", l->remote);
  } else if (sk != NULL) {
    c->socks = 1;
    c->socks_id = sk->id;
  }
  /* Peer MSS option (kind 2, len 4). */
  if (off > 20 && tcp != NULL) {
    size_t o = 20;
    while (o < off) {
      uint8_t kind = tcp[o];
      if (kind == 0) {
        break;
      }
      if (kind == 1) {
        o++;
        continue;
      }
      if (o + 1 >= off) {
        break;
      }
      {
        uint8_t olen = tcp[o + 1];
        if (olen < 2 || o + olen > off) {
          break;
        }
        if (kind == 2 && olen == 4) {
          uint16_t m = get_be16(tcp + o + 2);
          if (m >= 536 && m < c->mss) {
            c->mss = m;
          }
        }
        o += olen;
      }
    }
  }
  if (fwd_seg_send(c, dev, F_SYN | F_ACK, iss, NULL, 0) == 0) {
    c->snd_nxt = iss + 1;
    c->state = 1;
    c->last_data_tx_ms = now;
    LOG_DEBUG("%s: SYN on %u from %u.%u.%u.%u:%u", c->socks ? "wg-socks" : "wg-portfwd",
              (unsigned)dport, (unsigned)((src >> 24) & 255), (unsigned)((src >> 16) & 255),
              (unsigned)((src >> 8) & 255), (unsigned)(src & 255), (unsigned)sport);
  } else {
    c->dead = 1;
  }
  return c;
}

void sliver_wgfwd_rx(sliver_wgfwd_t *f, sliver_wg_device_t *dev, const uint8_t *buf,
                     size_t len) {
  size_t ihl, total, tlen, off, dlen;
  const uint8_t *tcp;
  uint32_t src, dst, seq, ack;
  uint16_t sport, dport, win;
  uint8_t flags;
  int64_t now;
  wgfwd_conn_t *c;

  if (f == NULL || f->dead || dev == NULL || buf == NULL) {
    return;
  }
  if (len < 40 || (buf[0] >> 4) != 4) {
    return;
  }
  ihl = (size_t)(buf[0] & 0x0f) * 4;
  total = get_be16(buf + 2);
  if (ihl != 20 || total < ihl + 20 || total > len || buf[9] != 6) {
    return;
  }
  if ((get_be16(buf + 6) & 0x3fff) != 0) {
    return; /* fragmented: not supported */
  }
  src = get_be32(buf + 12);
  dst = get_be32(buf + 16);
  if (dst != f->local_ip) {
    return;
  }
  tcp = buf + ihl;
  tlen = total - ihl;
  sport = get_be16(tcp);
  dport = get_be16(tcp + 2);
  off = (size_t)(tcp[12] >> 4) * 4;
  if (off < 20 || off > tlen) {
    return;
  }
  flags = tcp[13];
  dlen = tlen - off;
  seq = get_be32(tcp + 4);
  ack = get_be32(tcp + 8);
  win = get_be16(tcp + 14);
  now = (int64_t)sliver_now_ms();

  sliver_mutex_lock(f->lock);
  if (f->dead) {
    sliver_mutex_unlock(f->lock);
    return;
  }
  c = fwd_find_conn(f, src, sport, dst, dport);
  if (c == NULL) {
    if ((flags & (F_SYN | F_ACK | F_RST)) == F_SYN) {
      wgfwd_listener_t *l = fwd_find_listener(f->listeners, dport);
      wgfwd_socks_t *sk = l == NULL ? fwd_find_socks(f->socks, dport) : NULL;
      if (l != NULL || sk != NULL) {
        (void)fwd_accept_syn(f, dev, src, sport, dst, dport, seq, win, tcp, off, now, l, sk);
      }
    }
    sliver_mutex_unlock(f->lock);
    return;
  }

  if (flags & F_RST) {
    c->stop = 1;
    c->dead = 1;
    sliver_mutex_unlock(f->lock);
    return;
  }

  if (c->state == 1) {
    if ((flags & F_ACK) && ack == c->snd_nxt) {
      c->snd_una = ack;
      c->state = 2;
      c->last_data_tx_ms = now;
      fwd_start_worker(f, c);
    }
  }

  if (c->state == 2 && !c->dead) {
    if (flags & F_ACK) {
      int32_t adv = (int32_t)(ack - c->snd_una);
      if (adv > 0) {
        uint32_t delta = (uint32_t)adv;
        int fin_ack = c->fin_sent && delta == (uint32_t)c->sent_off + 1;
        if (delta > c->sent_off) {
          delta = (uint32_t)c->sent_off;
        }
        if (delta > c->tx_len) {
          delta = (uint32_t)c->tx_len;
        }
        if (delta != 0) {
          memmove(c->tx, c->tx + delta, c->tx_len - delta);
          c->tx_len -= delta;
          c->sent_off -= delta;
        }
        c->snd_una += delta;
        if (fin_ack) {
          c->fin_acked = 1;
          c->dead = 1;
          c->snd_una += 1;
        }
      }
      c->peer_wnd = win;
    }
    if (dlen != 0) {
      if (seq == c->rcv_nxt && c->rx_len + dlen <= WGFWD_RX_CAP) {
        if (c->rx_len + dlen > c->rx_cap) {
          size_t ncap = c->rx_cap == 0 ? 8192 : c->rx_cap * 2;
          uint8_t *nb;
          while (ncap < c->rx_len + dlen) {
            ncap *= 2;
          }
          if (ncap > WGFWD_RX_CAP) {
            ncap = WGFWD_RX_CAP;
          }
          nb = (uint8_t *)realloc(c->rx, ncap);
          if (nb != NULL) {
            c->rx = nb;
            c->rx_cap = ncap;
          }
        }
        if (c->rx_cap >= c->rx_len + dlen) {
          memcpy(c->rx + c->rx_len, tcp + off, dlen);
          c->rx_len += dlen;
          c->rcv_nxt += (uint32_t)dlen;
        }
      }
      (void)fwd_seg_send(c, dev, F_ACK, c->snd_nxt, NULL, 0);
    }
    if (flags & F_FIN) {
      if (seq + (uint32_t)dlen == c->rcv_nxt) {
        c->rcv_nxt += 1;
        c->peer_fin = 1;
        (void)fwd_seg_send(c, dev, F_ACK, c->snd_nxt, NULL, 0);
      }
    }
    if (!c->dead) {
      fwd_flush(f, dev, c, now);
    }
  }
  sliver_mutex_unlock(f->lock);
}

void sliver_wgfwd_tick(sliver_wgfwd_t *f, sliver_wg_device_t *dev, int64_t now) {
  int i;

  if (f == NULL || f->dead) {
    return;
  }
  sliver_mutex_lock(f->lock);
  for (i = 0; i < WGFWD_MAX_CONNS; ++i) {
    wgfwd_conn_t *c = &f->conns[i];
    if (!c->used) {
      continue;
    }
    if (c->state == 1 && !c->dead) {
      if (now - c->last_data_tx_ms >= WGFWD_RTO_MS) {
        if (fwd_seg_send(c, dev, F_SYN | F_ACK, c->snd_una, NULL, 0) != 0) {
          c->dead = 1;
        } else {
          c->last_data_tx_ms = now;
        }
      }
      if (now - c->created_ms > WGFWD_SYN_TIMEOUT_MS) {
        c->dead = 1;
      }
    } else if (c->state == 2) {
      if (c->stop && !c->rst_sent) {
        /* Relay failed (target unreachable / removed): reset the operator's connection
         * instead of leaving it hanging forever. Runs even when `dead` is already set. */
        (void)fwd_seg_send(c, dev, F_RST | F_ACK, c->snd_nxt, NULL, 0);
        c->rst_sent = 1;
      }
      if (!c->dead) {
        if ((int32_t)(c->snd_nxt - c->snd_una) > 0 &&
            now - c->last_data_tx_ms >= WGFWD_RTO_MS) {
          c->sent_off = 0;
          c->fin_sent = 0;
          c->snd_nxt = c->snd_una;
        }
        fwd_flush(f, dev, c, now);
      }
    }
    if ((c->dead || c->fin_acked) && c->worker_done) {
      /* FIN was sent and acked, or the relay failed: release the slot. */
      free(c->rx);
      free(c->tx);
      memset(c, 0, sizeof(*c));
    }
  }
  sliver_mutex_unlock(f->lock);
}

/* --- control plane ------------------------------------------------------ */

sliver_wgfwd_t *sliver_wgfwd_create(uint32_t local_ip) {
  sliver_wgfwd_t *f = (sliver_wgfwd_t *)calloc(1, sizeof(*f));
  if (f == NULL) {
    return NULL;
  }
  f->lock = sliver_mutex_create();
  if (f->lock == NULL) {
    free(f);
    return NULL;
  }
  f->local_ip = local_ip;
  f->next_id = 0;
  g_current = f;
  return f;
}

sliver_wgfwd_t *sliver_wgfwd_current(void) { return g_current; }

void sliver_wgfwd_destroy(sliver_wgfwd_t *f) {
  int i;
  if (f == NULL) {
    return;
  }
  sliver_mutex_lock(f->lock);
  f->dead = 1;
  for (i = 0; i < WGFWD_MAX_LISTENERS; ++i) {
    f->listeners[i].used = 0;
  }
  for (i = 0; i < WGFWD_MAX_SOCKS; ++i) {
    f->socks[i].used = 0;
  }
  for (i = 0; i < WGFWD_MAX_CONNS; ++i) {
    if (f->conns[i].used) {
      f->conns[i].stop = 1;
      f->conns[i].dead = 1;
    }
  }
  sliver_mutex_unlock(f->lock);
  if (g_current == f) {
    g_current = NULL;
  }
  /* The memory is intentionally kept: relay workers may still be on their way out. */
}

int sliver_wgfwd_add(sliver_wgfwd_t *f, int32_t port, const char *remote, int32_t *id_out,
                     char *local_out, size_t local_cap) {
  int i;
  wgfwd_listener_t *l = NULL;
  char ip[32];

  if (f == NULL || f->dead || port <= 0 || port > 65535 || remote == NULL || remote[0] == '\0') {
    return -1;
  }
  if (strchr(remote, ':') == NULL || strlen(remote) >= sizeof(l->remote)) {
    return -1;
  }
  sliver_mutex_lock(f->lock);
  for (i = 0; i < WGFWD_MAX_LISTENERS; ++i) {
    if (!f->listeners[i].used) {
      l = &f->listeners[i];
      break;
    }
  }
  if (l == NULL) {
    sliver_mutex_unlock(f->lock);
    return -1;
  }
  memset(l, 0, sizeof(*l));
  l->used = 1;
  l->id = f->next_id++;
  l->port = (uint16_t)port;
  (void)snprintf(l->remote, sizeof(l->remote), "%s", remote);
  if (id_out != NULL) {
    *id_out = l->id;
  }
  if (local_out != NULL && local_cap != 0) {
    fwd_ip_str(f->local_ip, ip, sizeof(ip));
    (void)snprintf(local_out, local_cap, "%s:%u", ip, (unsigned)l->port);
  }
  sliver_mutex_unlock(f->lock);
  LOG_DEBUG("wg-portfwd: listener %d on port %d -> %s", (int)l->id, (int)port, remote);
  return 0;
}

int sliver_wgfwd_remove(sliver_wgfwd_t *f, int32_t id, sliver_wgfwd_entry_t *removed) {
  int i;
  int found = 0;
  wgfwd_listener_t l;
  char ip[32];

  if (f == NULL || f->dead) {
    return -1;
  }
  sliver_mutex_lock(f->lock);
  memset(&l, 0, sizeof(l));
  for (i = 0; i < WGFWD_MAX_LISTENERS; ++i) {
    if (f->listeners[i].used && f->listeners[i].id == id) {
      l = f->listeners[i];
      f->listeners[i].used = 0;
      found = 1;
      break;
    }
  }
  if (found) {
    for (i = 0; i < WGFWD_MAX_CONNS; ++i) {
      wgfwd_conn_t *c = &f->conns[i];
      if (c->used && !c->socks && c->listener_id == id) {
        c->stop = 1;
        c->dead = 1;
      }
    }
  }
  sliver_mutex_unlock(f->lock);
  if (!found) {
    return -1;
  }
  if (removed != NULL) {
    memset(removed, 0, sizeof(*removed));
    removed->id = l.id;
    fwd_ip_str(f->local_ip, ip, sizeof(ip));
    (void)snprintf(removed->local, sizeof(removed->local), "%s:%u", ip, (unsigned)l.port);
    (void)snprintf(removed->remote, sizeof(removed->remote), "%s", l.remote);
  }
  LOG_DEBUG("wg-portfwd: listener %d removed", (int)id);
  return 0;
}

int sliver_wgfwd_count(sliver_wgfwd_t *f) {
  int i, n = 0;
  if (f == NULL) {
    return 0;
  }
  sliver_mutex_lock(f->lock);
  for (i = 0; i < WGFWD_MAX_LISTENERS; ++i) {
    if (f->listeners[i].used) {
      n++;
    }
  }
  sliver_mutex_unlock(f->lock);
  return n;
}

int sliver_wgfwd_get(sliver_wgfwd_t *f, int index, sliver_wgfwd_entry_t *out) {
  int i, n = 0;
  char ip[32];
  if (f == NULL || out == NULL) {
    return -1;
  }
  sliver_mutex_lock(f->lock);
  for (i = 0; i < WGFWD_MAX_LISTENERS; ++i) {
    if (f->listeners[i].used) {
      if (n == index) {
        memset(out, 0, sizeof(*out));
        out->id = f->listeners[i].id;
        fwd_ip_str(f->local_ip, ip, sizeof(ip));
        (void)snprintf(out->local, sizeof(out->local), "%s:%u", ip,
                       (unsigned)f->listeners[i].port);
        (void)snprintf(out->remote, sizeof(out->remote), "%s", f->listeners[i].remote);
        sliver_mutex_unlock(f->lock);
        return 0;
      }
      n++;
    }
  }
  sliver_mutex_unlock(f->lock);
  return -1;
}

/* --- wg-socks control plane ---------------------------------------------- */

int sliver_wgfwd_socks_add(sliver_wgfwd_t *f, int32_t port, int32_t *id_out, char *local_out,
                           size_t local_cap) {
  int i;
  wgfwd_socks_t *sk = NULL;
  char ip[32];

  if (f == NULL || f->dead || port <= 0 || port > 65535) {
    return -1;
  }
  sliver_mutex_lock(f->lock);
  for (i = 0; i < WGFWD_MAX_SOCKS; ++i) {
    if (!f->socks[i].used) {
      sk = &f->socks[i];
      break;
    }
  }
  if (sk == NULL) {
    sliver_mutex_unlock(f->lock);
    return -1;
  }
  memset(sk, 0, sizeof(*sk));
  sk->used = 1;
  sk->id = f->next_socks_id++;
  sk->port = (uint16_t)port;
  if (id_out != NULL) {
    *id_out = sk->id;
  }
  if (local_out != NULL && local_cap != 0) {
    fwd_ip_str(f->local_ip, ip, sizeof(ip));
    (void)snprintf(local_out, local_cap, "%s:%u", ip, (unsigned)sk->port);
  }
  sliver_mutex_unlock(f->lock);
  LOG_DEBUG("wg-socks: listener %d on port %d", (int)sk->id, (int)port);
  return 0;
}

int sliver_wgfwd_socks_remove(sliver_wgfwd_t *f, int32_t id, int32_t *id_out, char *local_out,
                              size_t local_cap) {
  int i;
  int found = 0;
  uint16_t port = 0;
  char ip[32];

  if (f == NULL || f->dead) {
    return -1;
  }
  sliver_mutex_lock(f->lock);
  for (i = 0; i < WGFWD_MAX_SOCKS; ++i) {
    if (f->socks[i].used && f->socks[i].id == id) {
      port = f->socks[i].port;
      f->socks[i].used = 0;
      found = 1;
      break;
    }
  }
  if (found) {
    for (i = 0; i < WGFWD_MAX_CONNS; ++i) {
      wgfwd_conn_t *c = &f->conns[i];
      if (c->used && c->socks && c->socks_id == id) {
        c->stop = 1;
        c->dead = 1;
      }
    }
  }
  sliver_mutex_unlock(f->lock);
  if (!found) {
    return -1;
  }
  if (id_out != NULL) {
    *id_out = id;
  }
  if (local_out != NULL && local_cap != 0) {
    fwd_ip_str(f->local_ip, ip, sizeof(ip));
    (void)snprintf(local_out, local_cap, "%s:%u", ip, (unsigned)port);
  }
  LOG_DEBUG("wg-socks: listener %d removed", (int)id);
  return 0;
}

int sliver_wgfwd_socks_count(sliver_wgfwd_t *f) {
  int i, n = 0;
  if (f == NULL) {
    return 0;
  }
  sliver_mutex_lock(f->lock);
  for (i = 0; i < WGFWD_MAX_SOCKS; ++i) {
    if (f->socks[i].used) {
      n++;
    }
  }
  sliver_mutex_unlock(f->lock);
  return n;
}

int sliver_wgfwd_socks_get(sliver_wgfwd_t *f, int index, int32_t *id_out, char *local_out,
                           size_t local_cap) {
  int i, n = 0;
  char ip[32];
  if (f == NULL) {
    return -1;
  }
  sliver_mutex_lock(f->lock);
  for (i = 0; i < WGFWD_MAX_SOCKS; ++i) {
    if (f->socks[i].used) {
      if (n == index) {
        if (id_out != NULL) {
          *id_out = f->socks[i].id;
        }
        if (local_out != NULL && local_cap != 0) {
          fwd_ip_str(f->local_ip, ip, sizeof(ip));
          (void)snprintf(local_out, local_cap, "%s:%u", ip, (unsigned)f->socks[i].port);
        }
        sliver_mutex_unlock(f->lock);
        return 0;
      }
      n++;
    }
  }
  sliver_mutex_unlock(f->lock);
  return -1;
}
